"""Exercise Red's Finding handoff with synthetic observations and no check execution."""

import json

import pytest
from fastapi import FastAPI

from autosecops.agents.red_agent import RedAgent
from autosecops.agents.blue_agent import BlueAgent
from autosecops.models import CWEClass, EvidenceRecord, ScopePolicy


PRIMARY = "fictional/routes.py"
SECONDARY = "fictional/labels.py"
STATUS = "/fictional/status"
LABELS = "/fictional/labels"
SOURCE = """
from fastapi import FastAPI

app = FastAPI()

@app.get("/fictional/status")
def status():
    return {"status": "ready"}

@app.get("/fictional/labels")
def labels():
    return {"label": "example"}
"""
RESPONSE = {"rationale": "Use a consistent status label.", "patched_content": "# candidate\n"}


class RedClient:
    def __init__(self, response):
        self.response = response

    def generate_json(self, system_prompt, user_prompt):
        assert STATUS in user_prompt
        return self.response


class BlueClient:
    def __init__(self, response=None):
        self.response = json.dumps(RESPONSE) if response is None else response
        self.calls = []

    def generate_text(self, system_prompt, user_prompt):
        self.calls.append((system_prompt, json.loads(user_prompt)))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


@pytest.fixture
def handoff(tmp_path, monkeypatch):
    app_file = tmp_path / "routes.py"
    app_file.write_text(SOURCE, encoding="utf-8")
    policy = ScopePolicy(
        allowed_endpoints=[STATUS, LABELS],
        allowed_editable_files=[PRIMARY, SECONDARY],
    )

    def observe_without_execution(app, check, scope):
        assert scope is policy
        assert check.endpoint in scope.allowed_endpoints
        assert not check.params
        assert check.json_body is None
        return EvidenceRecord(
            check=check,
            status_code=200,
            response_body="synthetic observation",
            reproduced=check.endpoint == STATUS,
        )

    monkeypatch.setattr(
        "autosecops.agents.red_agent.run_poc_check", observe_without_execution
    )

    def red(response):
        return RedAgent(RedClient(response), FastAPI(), app_file, PRIMARY, max_rounds=1)

    return red, policy


@pytest.fixture
def single_finding(handoff):
    red, policy = handoff
    finding = red({"checks": [{"endpoint": STATUS}]}).investigate(CWEClass.SQLI, policy)
    assert finding.cwe is CWEClass.SQLI
    assert finding.reproduced is True
    assert finding.evidence[0].check.endpoint == finding.endpoint == STATUS
    return finding


def test_investigate_to_single_candidate_with_retry_context(handoff, single_finding):
    _, policy = handoff
    client = BlueClient()
    target = f"./{PRIMARY}"
    candidate = BlueAgent(client, scope_policy=policy).propose_patch(
        single_finding, SOURCE, target, attempt=2, error_feedback="Keep the response format."
    )
    assert candidate.target_file == target
    assert candidate.attempt_number == 2
    assert candidate.patched_content == RESPONSE["patched_content"]
    assert candidate.rationale == RESPONSE["rationale"]
    [(system, context)] = client.calls
    assert system.count("Return only a JSON object") == 1
    assert '"patches"' not in system
    assert context["target_file"] == target
    assert context["source_code"] == SOURCE
    assert context["attempt"] == 2
    assert context["error_feedback"] == "Keep the response format."
    assert context["evidence"][0]["check"]["cwe"] == CWEClass.SQLI.value
    assert context["evidence"][0]["response_body"] == "synthetic observation"


def test_investigate_all_individual_handoff(handoff):
    red, policy = handoff
    payload = {"findings": [
        {"cwe": "CWE-20", "endpoint": STATUS, "checks": [{"endpoint": STATUS}]},
        {"cwe": "CWE-20", "endpoint": LABELS, "checks": [{"endpoint": STATUS}]},
        {"cwe": "CWE-116", "endpoint": LABELS, "checks": [{"endpoint": LABELS}]},
    ]}
    matched, mismatched, unreproduced = red(payload).investigate_all(policy)
    assert type(matched.cwe) is str
    assert matched.cwe == matched.evidence[0].check.cwe == "CWE-20"
    assert matched.endpoint == matched.evidence[0].check.endpoint == STATUS
    assert mismatched.reproduced and mismatched.endpoint == LABELS
    assert mismatched.evidence[0].reproduced
    assert mismatched.evidence[0].check.endpoint == STATUS
    assert unreproduced.reproduced is False

    client = BlueClient()
    blue = BlueAgent(client, scope_policy=policy)
    with pytest.raises(ValueError, match="must match the finding"):
        blue.propose_patch(mismatched, SOURCE, PRIMARY)
    with pytest.raises(ValueError, match="must be reproduced"):
        blue.propose_patch(unreproduced, SOURCE, PRIMARY)
    assert client.calls == []

    candidate = blue.propose_patch(matched, SOURCE, PRIMARY)
    assert candidate.target_file == PRIMARY
    assert candidate.patched_content == RESPONSE["patched_content"]
    [(system, context)] = client.calls
    assert "Repair guidance for" not in system
    assert context["finding"]["cwe"] == "CWE-20"
    assert context["evidence"][0]["check"]["endpoint"] == STATUS


@pytest.mark.parametrize("legacy", [False, True])
def test_multi_file_contract(handoff, single_finding, legacy):
    _, policy = handoff
    targets = [PRIMARY] if legacy else [PRIMARY, SECONDARY]
    response = RESPONSE if legacy else {
        "rationale": RESPONSE["rationale"],
        "patches": [{"target_file": target, **RESPONSE} for target in targets],
    }
    client = BlueClient(f"```json\n{json.dumps(response)}\n```")
    sources = {f"./{PRIMARY}": SOURCE, SECONDARY: "# labels\n"}
    result = BlueAgent(client, scope_policy=policy).propose_patches(
        single_finding, sources, attempt=3, error_feedback="Retain both routes."
    )
    assert result.attempt_number == 3
    assert result.rationale == RESPONSE["rationale"]
    assert [patch.target_file for patch in result.patches] == targets
    assert all(
        patch.attempt_number == 3 and patch.patched_content == RESPONSE["patched_content"]
        for patch in result.patches
    )
    [(system, context)] = client.calls
    assert system.count("Return only a JSON object") == 1
    assert '"patches" is a non-empty list' in system
    assert '"target_file"' in system
    assert context["primary_file"] == PRIMARY
    assert context["sources"] == {PRIMARY: SOURCE, SECONDARY: "# labels\n"}
    assert context["attempt"] == 3
    assert context["error_feedback"] == "Retain both routes."


def test_duplicate_normalized_sources_rejected_before_model_call(handoff, single_finding):
    _, policy = handoff
    client = BlueClient()
    blue = BlueAgent(client, scope_policy=policy)
    with pytest.raises(ValueError, match="Duplicate normalized source path"):
        blue.propose_patches(single_finding, {PRIMARY: SOURCE, f"./{PRIMARY}": "# alias"})
    assert client.calls == []


@pytest.mark.parametrize("targets", [(SECONDARY,), (PRIMARY, f"./{PRIMARY}")])
def test_invalid_multi_file_targets_rejected(handoff, single_finding, targets):
    _, policy = handoff
    client = BlueClient(json.dumps({
        "rationale": RESPONSE["rationale"],
        "patches": [{"target_file": target, **RESPONSE} for target in targets],
    }))
    with pytest.raises(ValueError, match="Invalid or duplicate patch target_file"):
        BlueAgent(client, scope_policy=policy).propose_patches(single_finding, {PRIMARY: SOURCE})
    assert len(client.calls) == 1


@pytest.mark.parametrize(
    ("response", "error", "message"),
    [(RuntimeError("provider error"), RuntimeError, "provider error"),
     ("invalid JSON", ValueError, "must be valid JSON")],
)
def test_handoff_surfaces_provider_and_parser_failures(
    handoff, single_finding, response, error, message
):
    _, policy = handoff
    client = BlueClient(response)
    with pytest.raises(error, match=message):
        BlueAgent(client, scope_policy=policy).propose_patch(single_finding, SOURCE, PRIMARY)
    assert len(client.calls) == 1
