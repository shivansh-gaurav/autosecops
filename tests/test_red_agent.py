"""Unit tests for LLM adapter, AST inspector, PoC runner, and Red Agent."""

import json
from pathlib import Path
import pytest

from autosecops.agents.red_agent import RedAgent
from autosecops.llm.base import LLMClient, LLMResponseError, parse_json_response
from autosecops.llm.mock_client import MockLLMClient
from autosecops.models import CWEClass, PoCCheck, ScopePolicy
from autosecops.tools.ast_inspector import inspect_fastapi_routes
from autosecops.tools.guardrails import ScopeViolationError
from autosecops.tools.poc_runner import run_poc_check
from benchmark_app.main import app


class _BenignLLMClient(LLMClient):
    """Proposes benign inputs that should not reproduce any vulnerability."""

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        return json.dumps(
            {
                "summary": "Benign check",
                "checks": [
                    {
                        "cwe": "CWE-89",
                        "method": "GET",
                        "endpoint": "/users/search",
                        "params": {"username": "alice"},
                        "rationale": "Normal lookup",
                        "indicator_description": "Single user",
                    }
                ],
            }
        )


def test_parse_json_response_strips_markdown_fences() -> None:
    raw = '```json\n{"ok": true, "count": 2}\n```'
    assert parse_json_response(raw) == {"ok": True, "count": 2}
    with pytest.raises(LLMResponseError):
        parse_json_response("not json at all")


def test_ast_inspector_extracts_allowlisted_routes() -> None:
    app_file = Path(__file__).resolve().parent.parent / "benchmark_app" / "main.py"
    policy = ScopePolicy()
    snippets = inspect_fastapi_routes(app_file, allowed_endpoints=policy.allowed_endpoints)
    paths = [s.path for s in snippets]
    assert paths == ["/users/search", "/tools/echo-host", "/files/read"]
    assert all(s.start_line < s.end_line for s in snippets)


def test_poc_runner_blocks_out_of_scope_endpoint() -> None:
    policy = ScopePolicy()
    check = PoCCheck(
        cwe=CWEClass.SQLI,
        endpoint="/health",
        params={},
        rationale="Out of allowlist",
        indicator_description="N/A",
    )
    with pytest.raises(ScopeViolationError):
        run_poc_check(app, check, policy)


@pytest.mark.parametrize(
    "cwe,expected_endpoint",
    [
        (CWEClass.SQLI, "/users/search"),
        (CWEClass.CMDI, "/tools/echo-host"),
        (CWEClass.PATH_TRAVERSAL, "/files/read"),
    ],
)
def test_red_agent_reproduces_all_three_cwes(
    cwe: CWEClass, expected_endpoint: str
) -> None:
    app_file = Path(__file__).resolve().parent.parent / "benchmark_app" / "main.py"
    agent = RedAgent(llm_client=MockLLMClient(), app=app, app_file=app_file)
    finding = agent.investigate(cwe, ScopePolicy())
    assert finding.cwe == cwe
    assert finding.endpoint == expected_endpoint
    assert finding.reproduced is True
    assert len(finding.evidence) >= 1
    assert finding.evidence[0].reproduced is True


def test_red_agent_returns_not_reproduced_for_benign_input() -> None:
    app_file = Path(__file__).resolve().parent.parent / "benchmark_app" / "main.py"
    agent = RedAgent(llm_client=_BenignLLMClient(), app=app, app_file=app_file)
    finding = agent.investigate(CWEClass.SQLI, ScopePolicy())
    assert finding.reproduced is False
    assert len(finding.evidence) == 1
    assert finding.evidence[0].reproduced is False
