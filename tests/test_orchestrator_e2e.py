"""End-to-end integration tests for the AutoSecOps Orchestrator."""

import json
from pathlib import Path
import shutil

from autosecops.agents.blue_agent import BlueAgent
from autosecops.agents.red_agent import RedAgent
from autosecops.llm.base import LLMClient
from autosecops.llm.mock_client import MockLLMClient
from autosecops.models import (
    CandidatePatch,
    CWEClass,
    DecisionOutcome,
    EvidenceRecord,
    Finding,
    PoCCheck,
    ScopePolicy,
    WorkflowStage,
)
from autosecops.orchestrator import Orchestrator
from benchmark_app.main import app


def _make_fixed_sqli_main(original: str) -> str:
    old = """        query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
        rows = conn.execute(query).fetchall()"""
    new = """        query = "SELECT id, username, role FROM users WHERE username = ?"
        rows = conn.execute(query, (username,)).fetchall()"""
    assert old in original
    return original.replace(old, new)


class _ScriptedBlueLLM(LLMClient):
    """Returns a sequence of JSON strings for BlueAgent calls."""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        self.prompts.append(user_prompt)
        return self._responses.pop(0)


class _FakeRedAgent:
    def __init__(self, reproduced: bool = True) -> None:
        self.reproduced = reproduced

    def investigate(self, target_cwe: CWEClass | str, policy: ScopePolicy) -> Finding:
        check = PoCCheck(
            cwe=CWEClass.SQLI,
            method="GET",
            endpoint="/users/search",
            params={"username": "' OR '1'='1"},
            rationale="SQLi tautology",
            indicator_description="Dumps all users",
        )
        return Finding(
            cwe=CWEClass.SQLI,
            endpoint="/users/search",
            file_path="benchmark_app/main.py",
            summary="SQLi in /users/search",
            reproduced=self.reproduced,
            evidence=[
                EvidenceRecord(
                    check=check,
                    status_code=200,
                    response_body="{}",
                    reproduced=self.reproduced,
                    notes="Simulated finding",
                )
            ],
        )


def _setup_temp_project(tmp_path: Path) -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    proj = tmp_path / "proj"
    proj.mkdir()
    for folder in ("benchmark_app", "tests"):
        shutil.copytree(
            repo_root / folder,
            proj / folder,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"),
        )
    return proj


def test_orchestrator_e2e_pass_and_export_rollback(tmp_path: Path) -> None:
    proj = _setup_temp_project(tmp_path)
    original_main = (proj / "benchmark_app" / "main.py").read_text(encoding="utf-8")
    fixed_main = _make_fixed_sqli_main(original_main)

    red = RedAgent(MockLLMClient(), app, proj / "benchmark_app" / "main.py")
    blue_llm = _ScriptedBlueLLM(
        [
            json.dumps(
                {
                    "rationale": "Use parameterized SQLite query.",
                    "patched_content": fixed_main,
                }
            )
        ]
    )
    orch = Orchestrator(
        project_root=proj,
        red_agent=red,
        blue_agent=BlueAgent(blue_llm),
        runs_dir=tmp_path / "runs",
    )
    report = orch.run(CWEClass.SQLI)

    assert report.decision == DecisionOutcome.PASS
    assert report.attempts == 1
    assert report.verification is not None
    assert report.verification.pytest_passed is True
    assert report.verification.reattack_blocked is True
    assert report.patch is not None and "WHERE username = ?" in report.patch.unified_diff
    assert (tmp_path / "runs" / report.run_id / "report.json").exists()

    # Original file is still untouched until human approval
    assert (proj / "benchmark_app" / "main.py").read_text(encoding="utf-8") == original_main

    # Approve & export, then rollback
    backup_path = orch.approve_and_export(report)
    assert backup_path.exists()
    assert (proj / "benchmark_app" / "main.py").read_text(encoding="utf-8") == fixed_main

    orch.rollback(report.run_id)
    assert (proj / "benchmark_app" / "main.py").read_text(encoding="utf-8") == original_main


def test_orchestrator_retry_then_pass(tmp_path: Path) -> None:
    proj = _setup_temp_project(tmp_path)
    original_main = (proj / "benchmark_app" / "main.py").read_text(encoding="utf-8")
    fixed_main = _make_fixed_sqli_main(original_main)

    # Attempt 1: still vulnerable (reattack fails); Attempt 2: fixed
    blue_llm = _ScriptedBlueLLM(
        [
            json.dumps(
                {
                    "rationale": "Ineffective comment change",
                    "patched_content": original_main + "\n# noop\n",
                }
            ),
            json.dumps(
                {
                    "rationale": "Parameterized query after feedback",
                    "patched_content": fixed_main,
                }
            ),
        ]
    )
    orch = Orchestrator(
        project_root=proj,
        red_agent=_FakeRedAgent(reproduced=True),
        blue_agent=BlueAgent(blue_llm),
        policy=ScopePolicy(max_retries=2),
        runs_dir=tmp_path / "runs",
    )
    report = orch.run(CWEClass.SQLI)

    assert report.decision == DecisionOutcome.PASS
    assert report.attempts == 2
    assert "Re-attack failed" in json.loads(blue_llm.prompts[1])["error_feedback"]


def test_orchestrator_fails_when_retries_exhausted(tmp_path: Path) -> None:
    proj = _setup_temp_project(tmp_path)
    original_main = (proj / "benchmark_app" / "main.py").read_text(encoding="utf-8")

    blue_llm = _ScriptedBlueLLM(
        [
            json.dumps({"rationale": "Bad syntax", "patched_content": "def broken(:\n"}),
            json.dumps({"rationale": "Still broken", "patched_content": "def broken2(:\n"}),
        ]
    )
    orch = Orchestrator(
        project_root=proj,
        red_agent=_FakeRedAgent(reproduced=True),
        blue_agent=BlueAgent(blue_llm),
        policy=ScopePolicy(max_retries=2),
        runs_dir=tmp_path / "runs",
    )
    report = orch.run(CWEClass.SQLI)
    assert report.decision == DecisionOutcome.FAIL
    assert report.attempts == 2


def test_orchestrator_aborts_on_scope_violation(tmp_path: Path) -> None:
    proj = _setup_temp_project(tmp_path)

    class _OutOfScopeBlueAgent:
        def propose_patch(self, **kwargs) -> CandidatePatch:
            return CandidatePatch(
                target_file="tests/test_benchmark_functional.py",
                patched_content="assert True\n",
                rationale="Trying to edit tests",
                attempt_number=1,
            )

    orch = Orchestrator(
        project_root=proj,
        red_agent=_FakeRedAgent(reproduced=True),
        blue_agent=_OutOfScopeBlueAgent(),  # type: ignore[arg-type]
        runs_dir=tmp_path / "runs",
    )
    report = orch.run(CWEClass.SQLI)
    assert report.stage == WorkflowStage.ABORTED
    assert report.decision == DecisionOutcome.FAIL


def test_orchestrator_inconclusive_when_not_reproduced(tmp_path: Path) -> None:
    proj = _setup_temp_project(tmp_path)
    blue_llm = _ScriptedBlueLLM([])
    orch = Orchestrator(
        project_root=proj,
        red_agent=_FakeRedAgent(reproduced=False),
        blue_agent=BlueAgent(blue_llm),
        runs_dir=tmp_path / "runs",
    )
    report = orch.run(CWEClass.SQLI)
    assert report.decision == DecisionOutcome.INCONCLUSIVE
    assert report.attempts == 0
    assert blue_llm.prompts == []
