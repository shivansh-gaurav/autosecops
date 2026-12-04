"""Evidence retention with synthetic provider responses and worker observations."""

from hashlib import sha256
import json
from pathlib import Path
import stat
import subprocess
from subprocess import CompletedProcess, TimeoutExpired

import pytest

from autosecops.evaluation import blue_generalization as evaluation
from autosecops.evaluation.generalization_cases import CASES
from autosecops.llm.gemini_client import GeminiClient


def test_retains_private_evidence_with_original_scoring(tmp_path, monkeypatch, capsys):
    case = CASES[1]
    credential = "fictional-credential-for-exclusion"
    candidate_source = case.sources[case.primary] + f"\n# echo {credential}\n"
    provider_calls = []

    def respond(self, system_prompt, user_prompt):
        provider_calls.append({"system_prompt": system_prompt, "user_prompt": user_prompt})
        return json.dumps({"rationale": "Synthetic fixture", "patched_content": candidate_source})

    actual_run = subprocess.run

    def provider_process(args, **kwargs):
        if args[0] == "git":
            return actual_run(args, **kwargs)
        evaluation._live_worker(*args[-4:])
        return CompletedProcess(args, 0, capsys.readouterr().out, "")

    def worker(docker, image, sources, inputs, **kwargs):
        values = {
            label: {"status": "OK", "value": probe.expected}
            for label, probe in case.probes.items()
        }
        values["maximum"] = {"status": "OK", "value": None}
        if json.loads(sources) != case.sources:
            values["zero"] = {"status": "ERROR"}
        return values

    monkeypatch.setenv("GEMINI_API_KEY", credential)
    monkeypatch.setattr(evaluation, "CASES", (case,))
    monkeypatch.setattr(evaluation.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(evaluation, "_docker_image", lambda _: "sha256:fixture")
    monkeypatch.setattr(GeminiClient, "__init__", lambda self, **_: None)
    monkeypatch.setattr(GeminiClient, "generate_text", respond)
    monkeypatch.setattr(evaluation.subprocess, "run", provider_process)
    monkeypatch.setattr(evaluation, "_run_worker", worker)

    report = evaluation.evaluate(live=True, model="fixture", output_dir=tmp_path)

    run = Path(report["artifact_directory"])
    assert run.parent == tmp_path
    assert stat.S_IMODE(run.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in run.iterdir())
    assert all(credential not in path.read_text() for path in run.iterdir())
    metadata = json.loads((run / "run.json").read_text())
    assert metadata["run_id"] == run.name and len(metadata["code_commit"]) == 40
    assert metadata["case_ids"] == [case.name]
    assert metadata["model"] == "fixture" and metadata["timestamp_utc"]
    assert report["provider_calls"] == len(provider_calls) == 1
    assert json.loads((run / f"{case.name}.prompt.json").read_text()) == provider_calls[0]
    assert "headers" not in json.loads(provider_calls[0]["user_prompt"])["evidence"][0]["check"]
    archived = json.loads((run / f"{case.name}.json").read_text())
    evidence = archived["evidence"]
    [candidate] = evidence["parsed_candidate"]
    assert "# echo [REDACTED]" in candidate["source"] and "+# echo [REDACTED]" in candidate["diff"]
    assert evidence["candidate_source_sha256"][case.primary] == sha256(candidate["source"].encode()).hexdigest()
    assert evidence["fixture_source_sha256"][case.primary] == sha256(case.sources[case.primary].encode()).hexdigest()
    assert archived["proposal"]["proposal_seconds"] >= 0
    assert evidence["candidate_checks"]["maximum"] == {
        "expected": 12, "actual": {"status": "OK", "value": None}, "outcome": "WRONG_RESULT",
    }
    assert evidence["candidate_checks"]["zero"] == {
        "expected": None, "actual": {"status": "ERROR"}, "outcome": "EXCEPTION",
    }
    assert report["cases"][0]["candidate"]["functional_pass_rate"] == 3 / 5
    assert report["cases"][0]["status"] == "FAIL"
    assert "parsed_candidate" not in json.dumps(report)
    stored_hashes = json.loads((run / "sha256.json").read_text())
    assert stored_hashes == {
        path.name: sha256(path.read_bytes()).hexdigest()
        for path in run.iterdir() if path.name != "sha256.json"
    }


@pytest.mark.parametrize(
    ("error", "reason"),
    [(TimeoutExpired("fixture", 1), "CANDIDATE_TIMEOUT"),
     (ValueError("private worker diagnostics"), "UNUSABLE_CANDIDATE_WORKER_RESULT")],
)
def test_candidate_worker_failures_have_distinct_saved_reasons(error, reason, tmp_path, monkeypatch):
    case = CASES[0]
    monkeypatch.setattr(evaluation, "CASES", (case,))
    monkeypatch.setenv("GEMINI_API_KEY", "fictional-key")
    monkeypatch.setattr(evaluation.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(evaluation, "_docker_image", lambda _: "sha256:fixture")
    responses = iter([{}, error])

    def behavior(*_):
        outcome = next(responses)
        if isinstance(outcome, Exception):
            raise outcome
        return {"checks": {"fixture": False}, "failed_regression_controls": []}

    monkeypatch.setattr(evaluation, "_behavior", behavior)
    monkeypatch.setattr(evaluation, "_live_proposal", lambda *_: {
        "outcome": "CANDIDATE_VALIDATED", "provider_calls": 1, "sources": case.sources,
    })

    report = evaluation.evaluate(live=True, model="fixture", output_dir=tmp_path)

    saved = Path(report["artifact_directory"]) / f"{case.name}.json"
    result = json.loads(saved.read_text())
    assert result["status"] == "FAIL" and result["reason"] == reason
    assert result["provider_calls"] == 1
    assert "private worker diagnostics" not in saved.read_text()


def test_rejects_output_directory_resolving_inside_checkout(tmp_path):
    link = tmp_path / "inside"
    link.symlink_to(Path(evaluation.__file__).resolve().parents[2], target_is_directory=True)

    with pytest.raises(ValueError, match="outside every checkout"):
        evaluation.evaluate(output_dir=link)

    assert list(tmp_path.iterdir()) == [link]


def test_blocked_run_still_has_metadata_and_report(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    report = evaluation.evaluate(live=True, model="fixture", output_dir=tmp_path)

    run = Path(report["artifact_directory"])
    assert report["outcome"] == "BLOCKED_CONFIG"
    assert report["provider_calls"] == 0
    assert {path.name for path in run.iterdir()} == {"run.json", "report.json", "sha256.json"}


@pytest.mark.parametrize(
    ("failure", "outcome", "called"),
    [
        ("setup", "PROVIDER_ERROR", False),
        ("provider", "PROVIDER_ERROR", True),
        ("parser", "INVALID_RESPONSE", True),
        ("worker", "WORKER_ERROR", False),
    ],
)
def test_live_worker_reports_failure_at_its_boundary(
    failure, outcome, called, tmp_path, monkeypatch, capsys,
):
    monkeypatch.setenv("GEMINI_API_KEY", "fictional-key")

    def setup(self, **kwargs):
        if failure == "setup":
            raise RuntimeError("private setup diagnostics")

    def respond(self, *args):
        if failure == "provider":
            raise RuntimeError("private provider diagnostics")
        return "private malformed response"

    def finding(_):
        raise RuntimeError("private worker diagnostics")

    monkeypatch.setattr(GeminiClient, "__init__", setup)
    monkeypatch.setattr(GeminiClient, "generate_text", respond)
    if failure == "worker":
        monkeypatch.setattr(evaluation, "_finding", finding)

    marker = tmp_path / "called"
    evaluation._live_worker(CASES[0].name, "fixture", str(marker), str(tmp_path))

    output = capsys.readouterr().out
    assert json.loads(output)["outcome"] == outcome
    assert marker.exists() is called
    assert "private" not in output and "fictional-key" not in output


@pytest.mark.parametrize(
    ("kind", "stage", "expected_class", "expected_code"),
    [
        ("sdk", "invocation", "APIError", 429),
        ("http", "invocation", "HTTPStatusError", 401),
        ("timeout", "invocation", "ReadTimeout", None),
        ("transport", "invocation", "ConnectError", None),
        ("configuration", "setup", "ValueError", None),
        ("unsafe-name", "invocation", "Exception", None),
        ("api-status", "invocation", "RuntimeError", "RESOURCE_EXHAUSTED"),
    ],
)
def test_provider_error_diagnostic_retention(
    kind, stage, expected_class, expected_code, tmp_path, monkeypatch, capsys,
):
    import httpx
    from google.genai.errors import APIError

    secret = "syntheticPrivateKey"
    request = httpx.Request(
        "GET", "https://fixture.invalid", headers={"Authorization": f"Bearer {secret}"},
    )
    response = httpx.Response(401, request=request, text=f"response body {secret}")
    unsafe = type(secret, (RuntimeError,), {})("raw diagnostic")
    unsafe.code = secret
    api_status = RuntimeError(f"raw diagnostic {secret}")
    api_status.status = "RESOURCE_EXHAUSTED"
    error = {
        "sdk": APIError(429, {"error": {"message": f"raw diagnostic {secret}"}}),
        "http": httpx.HTTPStatusError("raw diagnostic", request=request, response=response),
        "timeout": httpx.ReadTimeout(f"raw diagnostic {secret}", request=request),
        "transport": httpx.ConnectError(f"raw diagnostic {secret}", request=request),
        "configuration": ValueError(f"raw diagnostic {secret}"),
        "unsafe-name": unsafe,
        "api-status": api_status,
    }[kind]

    def setup(self, **kwargs):
        if stage == "setup":
            raise error

    def respond(self, *_):
        raise error

    actual_run = subprocess.run

    def run(args, **kwargs):
        if args[0] == "git":
            return actual_run(args, **kwargs)
        evaluation._live_worker(*args[-4:])
        return CompletedProcess(args, 0, capsys.readouterr().out, "")

    monkeypatch.setenv("GEMINI_API_KEY", secret)
    monkeypatch.setattr(GeminiClient, "__init__", setup)
    monkeypatch.setattr(GeminiClient, "generate_text", respond)
    monkeypatch.setattr(evaluation.subprocess, "run", run)
    monkeypatch.setattr(evaluation.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(evaluation, "_docker_image", lambda _: "sha256:fixture")
    monkeypatch.setattr(evaluation, "_behavior", lambda *_: {
        "checks": {"fixture": False}, "failed_regression_controls": [],
    })

    report = evaluation.evaluate(
        live=True, model="fixture", case_name="seed-catalog", output_dir=tmp_path,
    )

    [case] = report["cases"]
    assert case["proposal"]["outcome"] == "PROVIDER_ERROR"
    assert case["provider_calls"] == int(stage == "invocation") == report["provider_calls"]
    run = Path(report["artifact_directory"])
    archived = json.loads((run / "seed-catalog.json").read_text())
    diagnostic = archived["proposal"]["provider_error"]
    expected = {"exception_class": expected_class, "stage": stage}
    if expected_code is not None:
        expected["status_code"] = expected_code
    assert diagnostic.pop("elapsed_seconds") >= 0
    assert diagnostic == expected
    assert json.loads((run / "run.json").read_text())["case_ids"] == ["seed-catalog"]
    assert not (run / "parcel-count.json").exists()
    for artifact in run.iterdir():
        text = artifact.read_text()
        assert secret not in text
        assert "raw diagnostic" not in text and "response body" not in text
        assert "Authorization" not in text


def test_provider_worker_deadline_retains_only_safe_diagnostic(tmp_path, monkeypatch):
    def timeout(args, **kwargs):
        assert kwargs["timeout"] == evaluation._PROVIDER_TIMEOUT == 45
        Path(args[-2]).touch()
        raise TimeoutExpired(args, kwargs["timeout"], output="private output", stderr="private errors")

    monkeypatch.setattr(evaluation.subprocess, "run", timeout)
    result = evaluation._live_proposal(CASES[0], "fixture", tmp_path)

    assert result["outcome"] == "PROVIDER_TIMEOUT"
    assert result["provider_calls"] == 1
    diagnostic = result["provider_error"]
    assert diagnostic.pop("elapsed_seconds") >= 0
    assert diagnostic == {"exception_class": "TimeoutExpired", "stage": "worker_deadline"}
    assert "private" not in json.dumps(result)
