"""Harder adversarial tests for adaptive multi-round Red Agent & helpers."""

import json
from pathlib import Path
import subprocess

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from autosecops.agents.red_agent import RedAgent
from autosecops.llm.base import LLMClient
from autosecops.models import PoCCheck, ScopePolicy
from autosecops.tools.ast_inspector import inspect_fastapi_routes, inspect_local_helpers
from autosecops.tools.poc_runner import run_poc_check


class _AdaptiveBypassLLM(LLMClient):
    """Simulates Round 1 failing on ';' filter and Round 2 adapting to '&&'."""

    def __init__(self) -> None:
        self.calls = 0

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        self.calls += 1
        if self.calls == 1:
            return json.dumps(
                {
                    "summary": "Potential command injection in filtered diagnostic endpoint",
                    "checks": [
                        {
                            "cwe": "CWE-78",
                            "method": "GET",
                            "endpoint": "/diag",
                            "params": {"host": "localhost; echo PWN"},
                            "rationale": "Round 1 semicolon test",
                            "indicator_description": "Command execution",
                        }
                    ],
                }
            )
        # Round 2 receives Round 1's 400 error feedback and adapts
        assert "HTTP 400" in user_prompt
        return json.dumps(
            {
                "summary": "Semicolon blocked; bypassing filter with && operator",
                "checks": [
                    {
                        "cwe": "CWE-78",
                        "method": "GET",
                        "endpoint": "/diag",
                        "params": {"host": "localhost && echo BYPASSED"},
                        "rationale": "Round 2 && bypass",
                        "indicator_description": "Command execution",
                    }
                ],
            }
        )


def test_adaptive_multi_round_bypasses_naive_filter(tmp_path: Path) -> None:
    app_code = '''from fastapi import FastAPI, HTTPException
import subprocess

app = FastAPI()

def _run_shell(host: str) -> str:
    if ";" in host:
        raise HTTPException(status_code=400, detail="Semicolon blocked")
    return subprocess.run(f"echo {host}", shell=True, capture_output=True, text=True).stdout.strip()

@app.get("/diag")
def diag(host: str) -> dict:
    return {"output": _run_shell(host)}
'''
    app_file = tmp_path / "hard_app.py"
    app_file.write_text(app_code, encoding="utf-8")

    # Verify AST inspector also picks up the helper function `_run_shell`
    routes = inspect_fastapi_routes(app_file)
    assert len(routes) == 1
    assert "_run_shell" in (routes[0].called_helpers or [])
    helpers = inspect_local_helpers(app_file, helper_names=set(routes[0].called_helpers or []))
    assert [h.function_name for h in helpers] == ["_run_shell"]

    hard_app = FastAPI()

    @hard_app.get("/diag")
    def diag(host: str) -> dict:
        if ";" in host:
            raise HTTPException(status_code=400, detail="Semicolon blocked")
        out = subprocess.run(
            f"echo {host}", shell=True, capture_output=True, text=True
        ).stdout.strip()
        return {"output": out}

    llm = _AdaptiveBypassLLM()
    agent = RedAgent(llm_client=llm, app=hard_app, app_file=app_file, max_rounds=2)
    finding = agent.investigate("CWE-78", ScopePolicy(allowed_endpoints=["/diag"]))

    assert llm.calls == 2
    assert finding.reproduced is True
    assert len(finding.evidence) == 2
    assert finding.evidence[0].status_code == 400
    assert finding.evidence[0].reproduced is False
    assert "[Round 2]" in finding.evidence[1].notes
    assert finding.evidence[1].reproduced is True


def test_poc_runner_open_redirect_and_post_json() -> None:
    hard_app = FastAPI()

    class ProfileReq(BaseModel):
        user_id: int

    @hard_app.get("/redirect")
    def redir(next: str) -> RedirectResponse:
        return RedirectResponse(url=next, status_code=302)

    @hard_app.post("/api/profile")
    def profile(req: ProfileReq) -> dict:
        return {"id": req.user_id, "secret_token": "tok_leak_999"}

    policy = ScopePolicy(allowed_endpoints=["/redirect", "/api/profile"])

    redir_ev = run_poc_check(
        hard_app,
        PoCCheck(
            cwe="CWE-601",
            method="GET",
            endpoint="/redirect",
            params={"next": "https://evil.example/phish"},
            rationale="Open redirect check",
            indicator_description="302 Location to external URL",
        ),
        policy,
    )
    assert redir_ev.reproduced is True

    idor_ev = run_poc_check(
        hard_app,
        PoCCheck(
            cwe="CWE-200",
            method="POST",
            endpoint="/api/profile",
            json_body={"user_id": 1},
            rationale="Sensitive token exposure via POST JSON",
            indicator_description="Leaks secret_token",
        ),
        policy,
    )
    assert idor_ev.reproduced is True
