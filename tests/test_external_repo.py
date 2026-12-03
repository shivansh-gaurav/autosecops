"""Tests for pointing AutoSecOps at any external local FastAPI repository."""

import json
from pathlib import Path

from autosecops.agents.blue_agent import BlueAgent
from autosecops.agents.red_agent import RedAgent
from autosecops.llm.base import LLMClient
from autosecops.models import DecisionOutcome
from autosecops.orchestrator import Orchestrator
from autosecops.tools.target_loader import (
    build_scope_policy,
    discover_app_file,
    load_fastapi_app,
)


class _ExternalRepoLLM(LLMClient):
    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        if "autonomous red agent" in system_prompt.lower():
            return json.dumps(
                {
                    "findings": [
                        {
                            "cwe": "CWE-78",
                            "endpoint": "/status",
                            "summary": "Command injection via shell=True in /status.",
                            "checks": [
                                {
                                    "method": "GET",
                                    "endpoint": "/status",
                                    "params": {"target": "ok; echo PWNED"},
                                    "rationale": "Test semicolon command injection",
                                    "indicator_description": "Extra command output",
                                }
                            ],
                        }
                    ]
                }
            )
        # Blue Agent patch for service/api.py
        fixed = '''from fastapi import FastAPI
import subprocess

app = FastAPI()

@app.get("/status")
def status(target: str) -> dict:
    out = subprocess.run(["echo", target], shell=False, capture_output=True, text=True).stdout.strip()
    return {"output": out}
'''
        return json.dumps(
            {
                "rationale": "Use shell=False with argument list in subprocess.run.",
                "patched_content": fixed,
            }
        )


def test_external_fastapi_repo_full_e2e(tmp_path: Path) -> None:
    ext = tmp_path / "external_fastapi_service"
    (ext / "service").mkdir(parents=True)
    (ext / "tests").mkdir(parents=True)
    (ext / "service" / "__init__.py").write_text("", encoding="utf-8")

    vulnerable_api = '''from fastapi import FastAPI
import subprocess

app = FastAPI()

@app.get("/status")
def status(target: str) -> dict:
    out = subprocess.run(f"echo {target}", shell=True, capture_output=True, text=True).stdout.strip()
    return {"output": out}
'''
    (ext / "service" / "api.py").write_text(vulnerable_api, encoding="utf-8")

    ext_tests = '''from fastapi.testclient import TestClient
from service.api import app

def test_status_ok() -> None:
    resp = TestClient(app).get("/status", params={"target": "healthy"})
    assert resp.status_code == 200
    assert resp.json() == {"output": "healthy"}
'''
    (ext / "tests" / "test_api.py").write_text(ext_tests, encoding="utf-8")

    # 1. Auto-discover app & build ScopePolicy
    app_file = discover_app_file(ext)
    assert app_file == (ext / "service" / "api.py")
    ext_app = load_fastapi_app(ext, app_file)
    policy = build_scope_policy(ext, app_file)
    assert policy.allowed_endpoints == ["/status"]
    assert "service/api.py" in policy.allowed_editable_files

    # 2. Autonomous Red Agent discovery + Blue Agent + Orchestrator verify
    llm = _ExternalRepoLLM()
    red = RedAgent(llm, ext_app, app_file, rel_app_path="service/api.py")
    findings = red.investigate_all(policy)
    assert len(findings) == 1 and findings[0].reproduced is True

    blue = BlueAgent(llm, allowed_files=set(policy.allowed_editable_files))
    orch = Orchestrator(
        project_root=ext,
        red_agent=red,
        blue_agent=blue,
        policy=policy,
        runs_dir=tmp_path / "runs",
    )
    report = orch.patch_and_verify_finding(findings[0])

    assert report.decision == DecisionOutcome.PASS
    assert report.verification is not None
    assert report.verification.pytest_passed is True
    assert report.verification.reattack_blocked is True

    # 3. Approve & export, then rollback
    orch.approve_and_export(report)
    assert "shell=False" in (ext / "service" / "api.py").read_text(encoding="utf-8")
    orch.rollback(report.run_id)
    assert (ext / "service" / "api.py").read_text(encoding="utf-8") == vulnerable_api
