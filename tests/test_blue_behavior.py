import json
import subprocess

import pytest

from autosecops.evaluation import blue_behavior as behavior


@pytest.fixture
def artifacts(tmp_path):
    artifact_dir = tmp_path / "smoke"
    artifact_dir.mkdir()
    (artifact_dir / "report.json").write_text(json.dumps({
        "fixture": "synthetic-sqli",
        "model": "offline-fixture",
        "outcome": "CANDIDATE_VALIDATED",
        "checks": {"syntax": True, "scope": True, "diff": True},
    }))
    (artifact_dir / "candidate.json").write_text(json.dumps({
        "target_file": "synthetic/directory.py",
        "patched_content": "raise AssertionError('must not execute in host tests')",
    }))
    return artifact_dir


def _passing_observations():
    return {
        "matching": {"status": "OK", "rows": [["Ada"]]},
        "unknown": {"status": "OK", "rows": []},
        "apostrophe": {"status": "OK", "rows": [["O'Brien"]]},
    }


def test_passed_functional_checks_do_not_claim_security_verification():
    baseline = _passing_observations()
    baseline["apostrophe"] = {"status": "LOOKUP_ERROR"}
    result = behavior._aggregate(baseline, _passing_observations())

    assert result["outcome"] == "INCONCLUSIVE"
    assert result["functional_checks_passed"] is True
    assert result["baseline"]["checks"]["apostrophe"] is False
    assert all(result["candidate"]["checks"].values())
    assert result["security_checks"] == "NOT_EVALUATED"


def test_candidate_failed_check():
    candidate = _passing_observations()
    candidate["apostrophe"] = {"status": "INVALID_STRUCTURE"}
    result = behavior._aggregate(_passing_observations(), candidate)

    assert result["outcome"] == "BEHAVIOR_FAILED"
    assert result["functional_checks_passed"] is False
    assert result["candidate"]["checks"]["apostrophe"] is False


def test_incomplete_observations_are_inconclusive():
    candidate = _passing_observations()
    del candidate["unknown"]
    result = behavior._aggregate(_passing_observations(), candidate)

    assert result["outcome"] == "INCONCLUSIVE"
    assert result["functional_checks_passed"] is False


def test_failing_baseline_control_is_inconclusive():
    baseline = _passing_observations()
    baseline["matching"] = {"status": "LOOKUP_ERROR"}
    result = behavior._aggregate(baseline, _passing_observations())

    assert result["outcome"] == "INCONCLUSIVE"
    assert result["functional_checks_passed"] is False


def test_missing_artifact_never_checks_docker(tmp_path, monkeypatch):
    monkeypatch.setattr(behavior.shutil, "which", lambda _: pytest.fail("Docker checked"))
    result = behavior.evaluate(tmp_path / "missing", tmp_path)

    assert result["outcome"] == "INCONCLUSIVE"
    assert "Artifact unavailable" in result["reason"]


def test_unavailable_docker_preserves_input_hashes(artifacts, tmp_path, monkeypatch):
    monkeypatch.setattr(behavior.shutil, "which", lambda _: None)
    result = behavior.evaluate(artifacts, tmp_path)

    assert result["outcome"] == "BLOCKED_SANDBOX"
    assert len(result["baseline_sha256"]) == len(result["candidate_sha256"]) == 64
    assert "baseline" not in result
    assert "candidate" not in result


def test_policy_and_cleanup_on_timeout(tmp_path, monkeypatch):
    calls = []

    def timeout(command):
        calls.append(command)
        raise subprocess.TimeoutExpired(command, behavior.TIMEOUT)

    def cleanup(command, **kwargs):
        calls.append(command)
        assert kwargs["timeout"] > 0

    monkeypatch.setattr(behavior, "_bounded_stdout", timeout)
    monkeypatch.setattr(behavior.subprocess, "run", cleanup)

    with pytest.raises(subprocess.TimeoutExpired):
        behavior._run_worker("docker", "sha256:fixture", "unexecuted input", tmp_path)

    run, remove = calls
    assert {
        "--network=none", "--user=65534:65534", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--memory=128m", "--pids-limit=32", "--pull=never",
    }.issubset(run)
    assert sum(item.endswith(",readonly") for item in run) == 2
    assert remove == ["docker", "rm", "-f", run[run.index("--name") + 1]]


def test_candidate_timeout_retains_completed_baseline(artifacts, tmp_path, monkeypatch):
    monkeypatch.setattr(behavior.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(behavior, "_docker_image", lambda _: "sha256:fixture")
    calls = []

    def run_worker(docker, image, source, inputs):
        calls.append(source)
        if len(calls) == 1:
            return _passing_observations()
        raise subprocess.TimeoutExpired("docker", behavior.TIMEOUT)

    monkeypatch.setattr(behavior, "_run_worker", run_worker)
    result = behavior.evaluate(artifacts, tmp_path)

    assert result["outcome"] == "INCONCLUSIVE"
    assert "timed out" in result["reason"]
    assert all(result["baseline"]["checks"].values())
    assert len(calls) == 2
