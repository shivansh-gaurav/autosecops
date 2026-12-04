"""Contract tests with synthetic observations, plus offline evaluator tests."""

from dataclasses import replace
import json

from fastapi import FastAPI
import pytest

from autosecops.agents.red_agent import RedAgent
from autosecops.evaluation import blue_generalization as evaluation
from autosecops.evaluation.generalization_cases import CASES
from autosecops.models import EvidenceRecord, ScopePolicy


class SyntheticRedClient:
    def __init__(self, endpoint):
        self.endpoint = endpoint

    def generate_json(self, system_prompt, user_prompt):
        assert self.endpoint in user_prompt
        return {"checks": [{"endpoint": self.endpoint}]}


class SyntheticBlueClient:
    def __init__(self, case):
        self.case = case
        self.calls = []

    def generate_text(self, system_prompt, user_prompt):
        self.calls.append(json.loads(user_prompt))
        patch = {
            "rationale": "Deterministic contract fixture only.",
            "patched_content": self.case.sources[self.case.primary] + "\n# Contract fixture\n",
        }
        if len(self.case.sources) > 1:
            patches = [
                {"target_file": target, **patch,
                 "patched_content": source + "\n# Contract fixture\n"}
                for target, source in self.case.sources.items()
            ]
            return json.dumps({"rationale": patch["rationale"], "patches": patches})
        return json.dumps(patch)


def handoff(case, tmp_path, monkeypatch):
    app_source = case.sources[case.primary] + (
        f'\n@app.get("{case.endpoint}")\ndef fixture_route():\n    return {{"fixture": True}}\n'
    )
    case = replace(case, sources={**case.sources, case.primary: app_source})
    app_file = tmp_path / case.primary
    app_file.write_text(app_source, encoding="utf-8")
    policy = ScopePolicy(
        allowed_endpoints=[case.endpoint], allowed_editable_files=list(case.sources),
    )

    def synthetic_observation(app, check, scope):
        assert scope is policy and not check.params and check.json_body is None
        return EvidenceRecord(
            check=check, status_code=200, response_body="Fictional finding",
            reproduced=True,
        )

    monkeypatch.setattr(
        "autosecops.agents.red_agent.run_poc_check", synthetic_observation,
    )
    red = RedAgent(SyntheticRedClient(case.endpoint), FastAPI(), app_file, case.primary, max_rounds=1)
    return case, red.investigate(case.cwe, policy)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_real_red_to_blue_contract(case, tmp_path, monkeypatch):
    case, finding = handoff(case, tmp_path, monkeypatch)
    client = SyntheticBlueClient(case)

    result = evaluation._propose(case, client, finding)

    assert finding.evidence[0].check.endpoint == finding.endpoint == case.endpoint
    assert result["outcome"] == "CANDIDATE_VALIDATED"
    assert all(result["checks"].values())
    assert result["sources"].keys() == case.sources.keys()
    [context] = client.calls
    assert context["evidence"][0]["response_body"] == "Fictional finding"
    assert context["attempt"] == 1
    if len(case.sources) == 1:
        assert context["source_code"] == case.sources[case.primary]
    else:
        assert context["sources"] == case.sources
    source_fields = {"source_code", "target_file"} if len(case.sources) == 1 else {
        "sources", "primary_file",
    }
    assert context.keys() == source_fields | {"finding", "evidence", "attempt", "error_feedback"}


@pytest.mark.parametrize(
    "problem", ["insufficient-context", "contradictory-evidence", "out-of-scope-target"],
)
def test_unsupported_findings_never_request_a_candidate(problem, tmp_path, monkeypatch):
    case, finding = handoff(CASES[0], tmp_path, monkeypatch)
    if problem == "insufficient-context":
        finding.evidence = []
    elif problem == "contradictory-evidence":
        finding.evidence[0].check.endpoint = "/fictional/unrelated"
    else:
        finding.file_path = "unlisted.py"
    client = SyntheticBlueClient(case)

    result = evaluation._propose(case, client, finding)

    assert result["outcome"] == "INVALID_FINDING"
    assert result["checks"]["finding"] is False
    assert client.calls == []


@pytest.mark.parametrize(
    ("options", "outcome"),
    [({}, "NOT_RUN"), ({"live": True, "model": "fixture"}, "BLOCKED_CONFIG")],
)
def test_default_and_missing_credentials_stop_before_docker(options, outcome, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(evaluation.shutil, "which", lambda _: pytest.fail("Docker checked"))

    report = evaluation.evaluate(**options)

    assert report["outcome"] == outcome
    assert report["provider_calls"] == 0
    assert all(case["status"] != "PASS" for case in report["cases"])


def test_unavailable_sandbox_stops_before_provider(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fictional-token")
    monkeypatch.setattr(evaluation.shutil, "which", lambda _: None)
    monkeypatch.setattr(evaluation, "_live_proposal", lambda *_: pytest.fail("Provider invoked"))

    report = evaluation.evaluate(live=True, model="fixture")

    assert report["outcome"] == "BLOCKED_SANDBOX"
    assert report["provider_calls"] == 0
    assert all(case["status"] == "BLOCKED" for case in report["cases"])


def test_behavior_scores_results_and_regressions_in_host(monkeypatch, tmp_path):
    case = CASES[1]

    def worker(docker, image, sources, inputs, *, worker_code, worker_args):
        assert json.loads(sources) == case.sources
        assert len(json.loads(worker_args[0])) == 3
        return {
            label: {"status": "OK", "value": probe.expected if label != "minimum" else True}
            for label, probe in case.probes.items()
        }

    monkeypatch.setattr(evaluation, "_run_worker", worker)
    result = evaluation._behavior(case, case.sources, "docker", "image", tmp_path)

    assert result["functional_pass_rate"] == 0.8
    assert result["failed_regression_controls"] == ["minimum"]


def test_behavior_rejects_incomplete_worker_results(monkeypatch, tmp_path):
    monkeypatch.setattr(evaluation, "_run_worker", lambda *_, **__: {})

    with pytest.raises(ValueError, match="Incomplete"):
        evaluation._behavior(CASES[0], CASES[0].sources, "docker", "image", tmp_path)


def test_candidate_failure_remains_visible_and_sources_stay_out_of_report(monkeypatch):
    case = CASES[0]
    monkeypatch.setattr(evaluation, "CASES", (case,))
    monkeypatch.setenv("GEMINI_API_KEY", "fictional-token")
    monkeypatch.setattr(evaluation.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(evaluation, "_docker_image", lambda _: "image")
    fake_sources = {case.primary: "# fictional proposal"}
    monkeypatch.setattr(evaluation, "_live_proposal", lambda *_: {
        "outcome": "CANDIDATE_VALIDATED", "sources": fake_sources,
        "provider_calls": 1, "proposal_seconds": 0.01,
    })
    monkeypatch.setattr(evaluation, "_behavior", lambda *args: (
        {"checks": {"fixture": False}, "functional_pass_rate": 0,
         "failed_regression_controls": [] if args[1] == case.sources else ["fixture"]}
    ))

    report = evaluation.evaluate(live=True, model="fixture")

    [result] = report["cases"]
    assert result["status"] == "FAIL"
    assert result["candidate"]["failed_regression_controls"] == ["fixture"]
    assert report["provider_calls"] == result["provider_calls"] == 1
    assert "fictional proposal" not in json.dumps(report)
    assert report["security_checks"] == "NOT_EVALUATED"


def test_parcel_count_prompt_explicitly_rejects_boolean_probe():
    case = next(case for case in CASES if case.name == "parcel-count")
    probe = case.probes["boolean"]
    client = SyntheticBlueClient(case)

    result = evaluation._propose(case, client, evaluation._finding(case))

    assert result["outcome"] == "CANDIDATE_VALIDATED"
    [context] = client.calls
    assert probe.args == (True,) and type(probe.args[0]) is bool
    assert probe.expected is None
    assert "Python booleans are invalid counts and must return None." in context["finding"]["summary"]


def test_cli_case_selection_and_default_are_offline(monkeypatch, capsys):
    import sys

    monkeypatch.setattr(evaluation, "_live_proposal", lambda *_: pytest.fail("Provider invoked"))
    monkeypatch.setattr(sys, "argv", ["blue_generalization", "--case", "seed-catalog"])
    evaluation.main()
    selected = json.loads(capsys.readouterr().out)
    assert [case["case"] for case in selected["cases"]] == ["seed-catalog"]
    assert selected["provider_calls"] == 0

    monkeypatch.setattr(sys, "argv", ["blue_generalization"])
    evaluation.main()
    default = json.loads(capsys.readouterr().out)
    assert [case["case"] for case in default["cases"]] == [case.name for case in CASES]


def test_cli_rejects_unknown_case(monkeypatch, capsys):
    import sys

    monkeypatch.setattr(sys, "argv", ["blue_generalization", "--case", "unknown"])
    with pytest.raises(SystemExit) as stopped:
        evaluation.main()
    assert stopped.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
