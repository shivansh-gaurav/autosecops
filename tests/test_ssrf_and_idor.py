"""Tests for SSRF (CWE-918) and IDOR (CWE-639) PoC detection and Orchestrator E2E repair."""

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query

from autosecops.agents.blue_agent import BlueAgent
from autosecops.models import (
    CWEClass,
    DecisionOutcome,
    EvidenceRecord,
    Finding,
    PoCCheck,
    ScopePolicy,
)
from autosecops.orchestrator import Orchestrator
from autosecops.tools.poc_runner import run_poc_check


class _FixedLLM:
    def __init__(self, response: str) -> None:
        self._response = response
        self.calls: list[tuple[str, str]] = []

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append((system_prompt, user_prompt))
        return self._response


class _StubRedAgent:
    def __init__(self, finding: Finding) -> None:
        self._finding = finding

    def investigate(self, target_cwe: CWEClass | str, policy: ScopePolicy) -> Finding:
        return self._finding


def test_poc_runner_detects_and_blocks_ssrf():
    app = FastAPI()

    @app.get("/fetch")
    def fetch(url: str = Query(...)):
        return {"fetched": url}

    @app.get("/fetch-safe")
    def fetch_safe(url: str = Query(...)):
        if "169.254.169.254" in url or "127.0.0.1" in url:
            raise HTTPException(status_code=400, detail="Private or metadata URL blocked")
        return {"fetched": url}

    policy = ScopePolicy(allowed_endpoints=["/fetch", "/fetch-safe"], allowed_editable_files=["app.py"])
    vuln_check = PoCCheck(
        cwe=CWEClass.SSRF,
        endpoint="/fetch",
        params={"url": "http://169.254.169.254/latest/meta-data/"},
        rationale="Probe metadata SSRF",
        indicator_description="Metadata URL fetched",
    )
    assert run_poc_check(app, vuln_check, policy).reproduced is True

    safe_check = vuln_check.model_copy(update={"endpoint": "/fetch-safe"})
    assert run_poc_check(app, safe_check, policy).reproduced is False


def test_orchestrator_fixes_idor_e2e(tmp_path: Path):
    (tmp_path / "tests").mkdir()
    orig_app = (
        "from fastapi import FastAPI, Header, HTTPException\n\n"
        "app = FastAPI()\n"
        "_INVOICES = {'1': {'owner': 'alice', 'amount': 100}, '2': {'owner': 'bob', 'amount': 250}}\n\n"
        "@app.get('/invoices')\n"
        "def get_invoice(invoice_id: str, x_user: str = Header(default='alice')):\n"
        "    inv = _INVOICES.get(invoice_id)\n"
        "    if not inv:\n"
        "        raise HTTPException(status_code=404)\n"
        "    return inv\n"
    )
    (tmp_path / "main.py").write_text(orig_app, encoding="utf-8")
    (tmp_path / "tests" / "test_invoices.py").write_text(
        "from fastapi.testclient import TestClient\n"
        "from main import app\n\n"
        "def test_owner_can_read_own_invoice():\n"
        "    res = TestClient(app).get('/invoices', params={'invoice_id': '1'}, headers={'x-user': 'alice'})\n"
        "    assert res.status_code == 200\n"
        "    assert res.json()['owner'] == 'alice'\n",
        encoding="utf-8",
    )

    fixed_app = (
        "from fastapi import FastAPI, Header, HTTPException\n\n"
        "app = FastAPI()\n"
        "_INVOICES = {'1': {'owner': 'alice', 'amount': 100}, '2': {'owner': 'bob', 'amount': 250}}\n\n"
        "@app.get('/invoices')\n"
        "def get_invoice(invoice_id: str, x_user: str = Header(default='alice')):\n"
        "    inv = _INVOICES.get(invoice_id)\n"
        "    if not inv:\n"
        "        raise HTTPException(status_code=404)\n"
        "    if inv['owner'] != x_user:\n"
        "        raise HTTPException(status_code=403, detail='Forbidden')\n"
        "    return inv\n"
    )
    policy = ScopePolicy(allowed_endpoints=["/invoices"], allowed_editable_files=["main.py"])
    check = PoCCheck(
        cwe=CWEClass.IDOR,
        endpoint="/invoices",
        params={"invoice_id": "2"},
        headers={"x-user": "alice"},
        rationale="Cross-user invoice access",
        indicator_description="Bob invoice returned to Alice",
    )
    finding = Finding(
        cwe=CWEClass.IDOR,
        endpoint="/invoices",
        file_path="main.py",
        summary="Missing ownership check on /invoices",
        reproduced=True,
        evidence=[EvidenceRecord(check=check, status_code=200, response_body='{"owner":"bob"}', reproduced=True)],
    )
    llm = _FixedLLM(json.dumps({"rationale": "Enforce invoice ownership check.", "patched_content": fixed_app}))
    orch = Orchestrator(
        project_root=tmp_path,
        red_agent=_StubRedAgent(finding),
        blue_agent=BlueAgent(llm, scope_policy=policy),
        policy=policy,
    )
    report = orch.run(CWEClass.IDOR)
    assert report.decision == DecisionOutcome.PASS
    assert report.verification is not None and report.verification.reattack_blocked is True
    assert "ownership checks" in llm.calls[0][0]
