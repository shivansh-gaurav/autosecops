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
        "unknown_apostrophe": {"status": "OK", "rows": []},
    }


def _baseline_observations():
    return {
        **_passing_observations(),
        "apostrophe": {"status": "LOOKUP_ERROR"},
        "unknown_apostrophe": {"status": "LOOKUP_ERROR"},
    }


@pytest.fixture
def docker_available(monkeypatch):
    monkeypatch.setattr(behavior.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(behavior, "_docker_image", lambda _: "sha256:" + "a" * 64)


def test_candidate_corrects_literal_lookup(artifacts, tmp_path, monkeypatch, docker_available):
    baseline = _baseline_observations()
    candidate = _passing_observations()
    responses = iter([baseline, candidate])
    calls = []

    def worker(docker, image, source, inputs):
        calls.append(source)
        return next(responses)

    monkeypatch.setattr(behavior, "_run_worker", worker)
    result = behavior.evaluate(artifacts, tmp_path)

    assert len(calls) == 2
    assert calls[0] != calls[1]
    assert calls[1] == json.loads((artifacts / "candidate.json").read_text())["patched_content"]
    assert result["baseline"]["observations"] == baseline
    assert result["candidate"]["observations"] == candidate
    assert result["baseline"]["checks"] == {
        "matching": True, "unknown": True, "apostrophe": False, "unknown_apostrophe": False,
    }
    assert all(result["candidate"]["checks"].values())
    assert result["outcome"] == "LITERAL_LOOKUP_VERIFIED_ON_SYNTHETIC_CASE"
    assert result["baseline_literal_failure_reproduced"] is True
    assert result["functional_checks_passed"] is True
    assert result["security_checks"] == "NOT_EVALUATED"


@pytest.mark.parametrize("unchanged", [True, False], ids=["unchanged", "lookup-disabled"])
def test_candidate_lookup_failure(artifacts, tmp_path, monkeypatch, docker_available, unchanged):
    baseline = _baseline_observations()
    candidate = baseline if unchanged else {
        label: {"status": "OK", "rows": []} for label in baseline
    }
    responses = iter([baseline, candidate])
    monkeypatch.setattr(behavior, "_run_worker", lambda *args: next(responses))

    result = behavior.evaluate(artifacts, tmp_path)

    assert result["outcome"] == "BEHAVIOR_FAILED"
    assert result["baseline_literal_failure_reproduced"] is True
    assert result["functional_checks_passed"] is False
    assert result["candidate"]["checks"]["matching"] is unchanged
    assert result["candidate"]["checks"]["apostrophe"] is False


@pytest.mark.parametrize("broken", ["missing", "unexpected", "malformed"])
def test_unusable_candidate_results_are_inconclusive(
    artifacts, tmp_path, monkeypatch, docker_available, broken
):
    candidate = _passing_observations()
    if broken == "missing":
        del candidate["unknown_apostrophe"]
    elif broken == "unexpected":
        candidate["bonus"] = {"status": "OK", "rows": []}
    else:
        candidate["apostrophe"] = {"status": "OK", "rows": ["O'Brien"]}
    responses = iter([_baseline_observations(), candidate])
    monkeypatch.setattr(behavior, "_run_worker", lambda *args: next(responses))

    result = behavior.evaluate(artifacts, tmp_path)

    assert result["outcome"] == "INCONCLUSIVE"
    assert result["functional_checks_passed"] is False
    assert "baseline" in result
    assert "candidate" not in result
    assert "Candidate Docker worker" in result["reason"]


@pytest.mark.parametrize("control_failed", [True, False])
def test_baseline_requirements(artifacts, tmp_path, monkeypatch, docker_available, control_failed):
    baseline = _baseline_observations() if control_failed else _passing_observations()
    if control_failed:
        baseline["matching"] = {"status": "LOOKUP_ERROR"}
    responses = iter([baseline, _passing_observations()])
    monkeypatch.setattr(behavior, "_run_worker", lambda *args: next(responses))

    result = behavior.evaluate(artifacts, tmp_path)

    assert result["outcome"] == "INCONCLUSIVE"
    assert result["baseline_literal_failure_reproduced"] is False
    assert result["functional_checks_passed"] is not control_failed
    expected_reason = "Baseline controls failed" if control_failed else "were not reproduced"
    assert expected_reason in result["reason"]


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


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (subprocess.TimeoutExpired("docker", behavior.TIMEOUT), "timed out"),
        (subprocess.CalledProcessError(1, "docker"), "failed or returned unusable"),
    ],
)
def test_candidate_worker_error_retains_completed_baseline(
    artifacts, tmp_path, monkeypatch, docker_available, error, message
):
    calls = []

    def run_worker(docker, image, source, inputs):
        calls.append(source)
        if len(calls) == 1:
            return _passing_observations()
        raise error

    monkeypatch.setattr(behavior, "_run_worker", run_worker)
    result = behavior.evaluate(artifacts, tmp_path)

    assert result["outcome"] == "INCONCLUSIVE"
    assert message in result["reason"]
    assert result["functional_checks_passed"] is False
    assert all(result["baseline"]["checks"].values())
    assert "candidate" not in result
    assert len(calls) == 2


def test_duplicate_json_fields_are_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(
        behavior, "_bounded_stdout", lambda _: b'{"matching": {}, "matching": {}}'
    )
    monkeypatch.setattr(behavior.subprocess, "run", lambda *args, **kwargs: None)

    with pytest.raises(ValueError, match="Duplicate worker output field"):
        behavior._run_worker("docker", "sha256:fixture", "unexecuted input", tmp_path)
