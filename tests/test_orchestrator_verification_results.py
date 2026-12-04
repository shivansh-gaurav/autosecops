"""Exercise the verification decision with synthetic subprocess output."""

import json
from subprocess import CompletedProcess

import pytest

import autosecops.orchestrator as orchestration
from autosecops.agents.blue_agent import BlueAgent
from autosecops.models import DecisionOutcome, EvidenceRecord, Finding, PoCCheck, ScopePolicy


class FixtureClient:
    def generate_text(self, system_prompt, user_prompt):
        return json.dumps({"rationale": "Update label.", "patched_content": "LABEL = 'new'\n"})


@pytest.fixture
def verify(tmp_path, monkeypatch):
    target = "labels.py"
    source = tmp_path / target
    source.write_text("LABEL = 'old'\n", encoding="utf-8")
    checks = [
        PoCCheck(
            cwe="CWE-20", endpoint="/labels", params={"name": name},
            rationale="Fictional label", indicator_description="Fixture observation",
        )
        for name in ("A", "B")
    ]
    evidence = [
        EvidenceRecord(check=check, status_code=200, response_body="fixture", reproduced=True)
        for check in checks
    ]
    finding = Finding(
        cwe="CWE-20", endpoint="/labels", file_path=target,
        summary="Fictional label lookup", reproduced=True, evidence=evidence,
    )
    policy = ScopePolicy(
        allowed_endpoints=["/labels"], allowed_editable_files=[target], max_retries=1,
    )
    agent = orchestration.Orchestrator(
        tmp_path, None, BlueAgent(FixtureClient(), scope_policy=policy), policy,
    )
    monkeypatch.setattr(orchestration, "create_disposable_workspace", lambda *_: tmp_path)
    monkeypatch.setattr(orchestration, "apply_patch_in_workspace", lambda *_: None)

    def run(make_response, *, functional_ok=True):
        monkeypatch.setattr(
            orchestration, "run_pytest_in_workspace", lambda *_, **__: (functional_ok, "fixture"),
        )
        records = [
            item.model_copy(update={"reproduced": False}).model_dump(mode="json")
            for item in evidence
        ]
        response = make_response(records)
        monkeypatch.setattr(orchestration.subprocess, "run", lambda *_, **__: response)
        report = agent.patch_and_verify_finding(finding)
        saved_path = tmp_path / "runs" / report.run_id / "report.json"
        assert json.loads(saved_path.read_text()) == report.model_dump(mode="json")
        assert source.read_text() == "LABEL = 'old'\n"
        return report

    return run


def response(records):
    return CompletedProcess([], 0, json.dumps(records), "")


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (lambda r: response([]), "Missing observed results for 2"),
        (lambda r: response(r[:1]), "Missing observed results for 1"),
        (lambda r: response([*r, {**r[0], "check": {**r[0]["check"], "endpoint": "/extra"}}]),
         "does not match an expected check"),
        (lambda r: response([r[0], r[0]]), "duplicate identity"),
        (lambda r: response([r[0], {**r[1], "check": {**r[1]["check"], "params": {}}}]),
         "does not match an expected check"),
        (lambda r: response([r[0], {**r[1], "reproduced": "false"}]), "is malformed"),
        (lambda r: response({"records": r}), "must be a list or tuple"),
        (lambda r: response([r[0], {**r[1], "status_code": 503}]), "operational HTTP status"),
        (lambda _: CompletedProcess([], 0, "{", ""), "expected a JSON result batch"),
        (lambda r: CompletedProcess([], 1, json.dumps(r), "private output"), "exit code 1"),
    ],
    ids=["empty", "missing", "extra", "duplicate", "mismatch", "wrong-type",
         "wrong-batch-type", "operational-status", "invalid-json", "failed-process"],
)
def test_invalid_batch_cannot_reach_pass(verify, result, expected):
    report = verify(result)

    assert report.decision is DecisionOutcome.FAIL
    assert report.verification.pytest_passed is True
    assert report.verification.reattack_blocked is False
    assert expected in report.verification.reattack_details
    assert "private output" not in report.verification.reattack_details


@pytest.mark.parametrize(
    ("reproduced", "functional_ok", "decision"),
    [(False, True, DecisionOutcome.PASS),
     (True, True, DecisionOutcome.FAIL),
     (False, False, DecisionOutcome.FAIL)],
)
def test_complete_valid_batch_preserves_existing_decision(
    verify, reproduced, functional_ok, decision
):
    report = verify(
        lambda r: response([{**r[1], "reproduced": reproduced}, r[0]]),
        functional_ok=functional_ok,
    )

    assert report.decision is decision
    assert report.verification.reattack_blocked is not reproduced
    assert report.verification.pytest_passed is functional_ok
