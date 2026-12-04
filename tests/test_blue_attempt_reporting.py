"""Exercise saved Blue attempt reports without running generated code."""

import json
from subprocess import CompletedProcess, TimeoutExpired

import pytest
import httpx
from google.genai.errors import APIError

import autosecops.orchestrator as orchestration
from autosecops.agents.blue_agent import BlueAgent, BlueProviderError
from autosecops.models import DecisionOutcome, EvidenceRecord, Finding, PoCCheck, RunReport, ScopePolicy


VALID = json.dumps({"rationale": "Update label.", "patched_content": "LABEL = 'new'\n"})


class Client:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.attempts = []

    def generate_text(self, system_prompt, user_prompt):
        self.attempts.append(json.loads(user_prompt)["attempt"])
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


@pytest.fixture
def workflow(tmp_path, monkeypatch):
    source = tmp_path / "labels.py"
    source.write_text("LABEL = 'old'\n", encoding="utf-8")
    check = PoCCheck(
        cwe="CWE-20", endpoint="/labels", rationale="Fictional label",
        indicator_description="Fixture observation",
    )
    evidence = EvidenceRecord(check=check, status_code=200, response_body="fixture", reproduced=True)
    finding = Finding(
        cwe=check.cwe, endpoint=check.endpoint, file_path=source.name,
        summary="Fixture", reproduced=True, evidence=[evidence],
    )
    monkeypatch.setattr(orchestration, "create_disposable_workspace", lambda *_: tmp_path)
    monkeypatch.setattr(orchestration, "apply_patch_in_workspace", lambda *_: None)
    monkeypatch.setattr(orchestration, "run_pytest_in_workspace", lambda *_, **__: (True, "fixture"))
    replay_checks = []

    def replay(*_, **__):
        replay_checks.append(check)
        return CompletedProcess([], 0, json.dumps([evidence.model_dump(mode="json")]), "")

    monkeypatch.setattr(orchestration.subprocess, "run", replay)

    def setup(responses, budget=2, **options):
        client = Client(responses)
        policy = ScopePolicy(
            allowed_endpoints=[check.endpoint], allowed_editable_files=[source.name], max_retries=budget,
        )
        agent = orchestration.Orchestrator(
            tmp_path, None, BlueAgent(client, scope_policy=policy), policy, **options,
        )
        return agent, client, finding, replay_checks

    return setup


def assert_saved(agent, report):
    saved = agent.runs_dir / report.run_id / "report.json"
    assert RunReport.model_validate_json(saved.read_text()) == report
    assert "private diagnostics" not in saved.read_text()


@pytest.mark.parametrize(
    ("response", "decision", "reason", "multi_file"),
    [
        (APIError(503, {"error": {"message": "private diagnostics"}}),
         DecisionOutcome.INCONCLUSIVE, "provider failed", False),
        (httpx.ConnectError("private diagnostics"),
         DecisionOutcome.INCONCLUSIVE, "provider failed", False),
        (BlueProviderError("private diagnostics"),
         DecisionOutcome.INCONCLUSIVE, "provider failed", True),
        ("private diagnostics", DecisionOutcome.FAIL, "malformed proposal", False),
        ('{"patches": []}', DecisionOutcome.FAIL, "malformed proposal", True),
    ],
)
def test_proposal_failure_is_saved(workflow, response, decision, reason, multi_file):
    agent, client, finding, calls = workflow([response], multi_file=multi_file)

    report = agent.patch_and_verify_finding(finding)

    assert_saved(agent, report)
    assert report.decision is decision
    assert any(reason in message for message in report.audit_log)
    assert client.attempts == [1]
    assert not calls
    assert report.patch is report.verification is None
    assert report.patches == []


@pytest.mark.parametrize("changes", [{"evidence": []}, {"file_path": "../outside.py"}])
def test_invalid_input_is_saved_without_requesting_proposal(workflow, changes):
    agent, client, finding, calls = workflow([])

    report = agent.patch_and_verify_finding(finding.model_copy(update=changes))

    assert_saved(agent, report)
    assert report.decision is DecisionOutcome.FAIL
    assert not client.attempts and not calls
    assert report.patch is report.verification is None


@pytest.mark.parametrize("boundary", ["run_pytest_in_workspace", "replay"])
def test_verification_timeout_is_saved(workflow, monkeypatch, boundary):
    agent, client, finding, _ = workflow([VALID])

    def timeout(*_, **__):
        raise TimeoutExpired(["fixture"], 1, output="private diagnostics")

    if boundary == "replay":
        monkeypatch.setattr(orchestration.subprocess, "run", timeout)
    else:
        monkeypatch.setattr(orchestration, boundary, timeout)
    report = agent.patch_and_verify_finding(finding)

    assert_saved(agent, report)
    assert report.decision is DecisionOutcome.INCONCLUSIVE
    assert any("verification timed out" in message for message in report.audit_log)
    assert client.attempts == [1]
    assert report.patch.attempt_number == 1
    assert report.verification is None


def test_second_attempt_failure_does_not_retain_first_attempt_state(workflow):
    agent, client, finding, calls = workflow([VALID, "private diagnostics"])

    report = agent.patch_and_verify_finding(finding)

    assert_saved(agent, report)
    assert report.decision is DecisionOutcome.FAIL
    assert client.attempts == [1, 2]
    assert len(calls) == 1
    assert report.attempts == 2
    assert report.patch is report.verification is None
    assert report.patches == []


def test_attempt_budget_counts_initial_attempt(workflow):
    agent, client, finding, calls = workflow([VALID, VALID], budget=2)

    report = agent.patch_and_verify_finding(finding)

    assert_saved(agent, report)
    assert report.decision is DecisionOutcome.FAIL
    assert client.attempts == [1, 2]
    assert len(calls) == 2
    assert report.patch.attempt_number == report.attempts == 2
    assert report.verification.reattack_blocked is False


def test_programming_error_propagates(workflow):
    agent, _, finding, _ = workflow([RuntimeError("fixture programming error")])

    with pytest.raises(RuntimeError, match="fixture programming error"):
        agent.patch_and_verify_finding(finding)


def test_report_saving_error_propagates(workflow, monkeypatch):
    agent, _, finding, _ = workflow(["private diagnostics"])

    def saving_failed(_):
        raise OSError("report storage unavailable")

    monkeypatch.setattr(agent, "_save_report", saving_failed)
    with pytest.raises(OSError, match="report storage unavailable"):
        agent.patch_and_verify_finding(finding)
