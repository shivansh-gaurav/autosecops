import json
from pathlib import Path
import subprocess

import pytest

from autosecops.evaluation import blue_smoke
from autosecops.models import CWEClass


_VALID_PATCH = (
    "def lookup(db, name):\n"
    "    return db.execute('SELECT name FROM directory WHERE name = ?', (name,)).fetchall()\n"
)


class RecordingLLM:
    def __init__(self, response=None, *, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def generate_text(self, system_prompt, user_prompt):
        self.calls.append((system_prompt, user_prompt))
        if self.error:
            raise self.error
        return self.response


def _response(source):
    return json.dumps({"rationale": "Bind the directory search parameter.", "patched_content": source})


@pytest.mark.parametrize("cwe", list(CWEClass))
def test_synthetic_fixture_has_its_own_matching_scope(cwe):
    finding, source, policy = blue_smoke._fixture(cwe)

    assert finding.cwe == cwe
    assert source.strip()
    assert policy.allowed_endpoints == [finding.endpoint]
    assert policy.allowed_editable_files == [finding.file_path]
    [evidence] = finding.evidence
    assert evidence.reproduced
    assert evidence.check.cwe == cwe
    assert evidence.check.endpoint == finding.endpoint
    assert "No Red run" in evidence.notes


def test_default_never_starts_worker(monkeypatch, capsys):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-token")
    monkeypatch.setattr(blue_smoke, "_run_live", lambda _: pytest.fail("live worker started"))

    assert blue_smoke.main(["--model", "fixture-model"]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "SKIPPED"


@pytest.mark.parametrize(
    ("key", "args", "missing"),
    [
        ("", ["--live", "--model", "fixture-model"], ["GEMINI_API_KEY"]),
        ("fake-token", ["--live"], ["--model"]),
    ],
)
def test_missing_configuration_never_starts_worker(monkeypatch, capsys, key, args, missing):
    monkeypatch.setenv("GEMINI_API_KEY", key)
    monkeypatch.setattr(blue_smoke, "_run_live", lambda _: pytest.fail("live worker started"))

    assert blue_smoke.main(args) == 2
    assert json.loads(capsys.readouterr().out) == {"outcome": "BLOCKED_CONFIG", "missing": missing}


def test_valid_candidate_persists_review_artifacts(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-token")
    monkeypatch.setattr(blue_smoke.tempfile, "gettempdir", lambda: str(tmp_path))
    llm = RecordingLLM(_response(_VALID_PATCH))
    worker_calls = []

    def run_fake(model):
        worker_calls.append(model)
        return blue_smoke._evaluate(llm)

    monkeypatch.setattr(blue_smoke, "_run_live", run_fake)

    assert blue_smoke.main(["--live", "--model", "fixture-model"]) == 0
    assert worker_calls == ["fixture-model"]
    [(_, prompt)] = llm.calls
    assert json.loads(prompt)["finding"]["cwe"] == "CWE-89"

    stdout = capsys.readouterr().out
    report = json.loads(stdout)
    assert report["outcome"] == "CANDIDATE_VALIDATED"
    assert report["checks"] == {"syntax": True, "scope": True, "diff": True}
    assert report["model"] == "fixture-model"
    assert report["elapsed_seconds"] >= 0
    assert "fake-token" not in stdout
    output = Path(report["output_directory"])
    assert output.parent == tmp_path
    candidate = json.loads((output / "candidate.json").read_text())
    assert candidate["patched_content"] == _VALID_PATCH
    assert candidate["target_file"] == "synthetic/directory.py"
    assert (output / "candidate.diff").read_text().startswith("--- a/synthetic/directory.py")
    assert json.loads((output / "report.json").read_text())["outcome"] == "CANDIDATE_VALIDATED"


def test_invalid_model_output_has_no_candidate():
    llm = RecordingLLM("not JSON")
    result = blue_smoke._evaluate(llm)

    assert result == {
        "outcome": "PATCH_VALIDATION_FAILED",
        "checks": {"syntax": None, "scope": None, "diff": None},
        "stage": "candidate_response",
    }
    assert len(llm.calls) == 1


@pytest.mark.parametrize(
    ("source", "syntax", "diff"),
    [
        ("def broken(:\n", False, None),
        (blue_smoke._fixture(CWEClass.SQLI)[1], True, False),
    ],
)
def test_failed_guardrails_keep_candidate_without_diff(source, syntax, diff):
    llm = RecordingLLM(_response(source))
    result = blue_smoke._evaluate(llm)

    assert result["outcome"] == "PATCH_VALIDATION_FAILED"
    assert result["stage"] == "guardrails"
    assert result["checks"] == {"syntax": syntax, "scope": True, "diff": diff}
    assert result["candidate"]["patched_content"] == source
    assert "diff" not in result
    assert len(llm.calls) == 1


def test_provider_failure_is_sanitized_and_not_retried():
    llm = RecordingLLM(error=RuntimeError("secret provider diagnostics"))
    result = blue_smoke._evaluate(llm)

    assert result["outcome"] == "PROVIDER_ERROR"
    assert "secret provider diagnostics" not in json.dumps(result)
    assert len(llm.calls) == 1


def test_timeout_is_reported_without_retry(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-token")
    monkeypatch.setattr(blue_smoke.tempfile, "gettempdir", lambda: str(tmp_path))
    calls = []

    def expire(command, *, timeout, **kwargs):
        calls.append((command, timeout))
        raise subprocess.TimeoutExpired(command, timeout, stderr="secret provider diagnostics")

    monkeypatch.setattr(blue_smoke.subprocess, "run", expire)

    assert blue_smoke.main(["--live", "--model", "fixture-model"]) == 1
    stdout = capsys.readouterr().out
    report = json.loads(stdout)
    assert report["outcome"] == "TIMEOUT"
    assert report["checks"] == {"syntax": None, "scope": None, "diff": None}
    [(command, timeout)] = calls
    assert 0 < timeout <= 60
    assert command[-1] == "fixture-model"
    assert "fake-token" not in command
    assert "secret provider diagnostics" not in stdout
    assert not (Path(report["output_directory"]) / "candidate.json").exists()


@pytest.mark.parametrize(
    ("cwe", "expected_fixture", "expected_file", "patched_source"),
    [
        (
            CWEClass.CMDI,
            "synthetic-cmdi",
            "synthetic/labels.py",
            "def display(label):\n    return f'echo {label}'\n",
        ),
        (
            CWEClass.PATH_TRAVERSAL,
            "synthetic-path-traversal",
            "synthetic/catalog.py",
            "def read_entry(root, name):\n    target = (root / name).resolve()\n    target.relative_to(root.resolve())\n    return target.read_text(encoding='utf-8')\n",
        ),
    ],
)
def test_smoke_supports_all_synthetic_cwes(
    monkeypatch, capsys, tmp_path, cwe, expected_fixture, expected_file, patched_source
):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-token")
    monkeypatch.setattr(blue_smoke.tempfile, "gettempdir", lambda: str(tmp_path))
    llm = RecordingLLM(_response(patched_source))

    def run_fake(model, selected_cwe):
        assert model == "fixture-model"
        return blue_smoke._evaluate(llm, selected_cwe)

    monkeypatch.setattr(blue_smoke, "_run_live", run_fake)

    assert blue_smoke.main(["--live", "--model", "fixture-model", "--cwe", cwe.value]) == 0
    [(_, prompt)] = llm.calls
    assert json.loads(prompt)["finding"]["cwe"] == cwe.value
    report = json.loads(capsys.readouterr().out)
    assert report["fixture"] == expected_fixture
    assert report["outcome"] == "CANDIDATE_VALIDATED"
    output = Path(report["output_directory"])
    candidate = json.loads((output / "candidate.json").read_text())
    assert candidate["target_file"] == expected_file
