"""Tests for multi-file PatchSet generation, guardrails, and orchestrator E2E."""

import json
from pathlib import Path

import pytest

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
from autosecops.tools.guardrails import PatchValidationError, validate_and_diff_patch_set


class _MultiFileLLM:
    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append((system_prompt, user_prompt))
        return self._responses.pop(0)


class _StubRedAgent:
    def __init__(self, finding: Finding) -> None:
        self._finding = finding

    def investigate(self, target_cwe: CWEClass | str, policy: ScopePolicy) -> Finding:
        return self._finding


def _sqli_finding(file_path: str = "app/main.py") -> Finding:
    check = PoCCheck(
        cwe=CWEClass.SQLI,
        method="GET",
        endpoint="/users/search",
        params={"username": "' OR '1'='1"},
        rationale="SQLi probe",
        indicator_description="Multiple rows returned",
    )
    return Finding(
        cwe=CWEClass.SQLI,
        endpoint="/users/search",
        file_path=file_path,
        summary="SQLi across route and repo",
        reproduced=True,
        evidence=[
            EvidenceRecord(
                check=check,
                status_code=200,
                response_body='{"users": ["alice", "bob"]}',
                reproduced=True,
            )
        ],
    )


def test_blue_agent_propose_patches_and_guardrails():
    finding = _sqli_finding("app/main.py")
    policy = ScopePolicy(
        allowed_endpoints=["/users/search"],
        allowed_editable_files=["app/main.py", "app/db.py"],
        max_diff_lines=50,
    )
    llm_payload = json.dumps(
        {
            "rationale": "Parameterize query in db.py and pass clean arg from main.py.",
            "patches": [
                {
                    "target_file": "app/db.py",
                    "rationale": "Use parameterized query.",
                    "patched_content": "def fetch_user(conn, name):\n    return conn.execute('SELECT ? ', (name,)).fetchall()\n",
                },
                {
                    "target_file": "app/main.py",
                    "rationale": "Strip whitespace before query.",
                    "patched_content": "from app.db import fetch_user\n\ndef search(conn, name: str):\n    return fetch_user(conn, name.strip())\n",
                },
            ],
        }
    )
    agent = BlueAgent(_MultiFileLLM([llm_payload]), scope_policy=policy)
    originals = {
        "app/main.py": "from app.db import fetch_user\n\ndef search(conn, name: str):\n    return fetch_user(conn, name)\n",
        "app/db.py": "def fetch_user(conn, name):\n    return conn.execute(f'SELECT {name}').fetchall()\n",
    }
    patch_set = agent.propose_patches(finding, originals)
    assert len(patch_set.patches) == 2
    diffs = validate_and_diff_patch_set(patch_set.patches, originals, policy)
    assert len(diffs) == 2
    assert "--- a/app/db.py" in diffs[0]
    assert "--- a/app/main.py" in diffs[1]

    tight_policy = policy.model_copy(update={"max_diff_lines": 2})
    with pytest.raises(PatchValidationError, match="max diff size"):
        validate_and_diff_patch_set(patch_set.patches, originals, tight_policy)


def test_orchestrator_multi_file_e2e_export_and_rollback(tmp_path: Path):
    app_dir = tmp_path / "app"
    tests_dir = tmp_path / "tests"
    app_dir.mkdir()
    tests_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    orig_db = (
        "import sqlite3\n\n"
        "def find_users(username: str) -> list[str]:\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('CREATE TABLE users (name TEXT)')\n"
        "    conn.execute(\"INSERT INTO users VALUES ('alice'), ('bob')\")\n"
        "    q = f\"SELECT name FROM users WHERE name = '{username}'\"\n"
        "    return [r[0] for r in conn.execute(q).fetchall()]\n"
    )
    orig_main = (
        "from fastapi import FastAPI\n"
        "from app.db import find_users\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/users/search')\n"
        "def search(username: str):\n"
        "    return {'users': find_users(username)}\n"
    )
    (app_dir / "db.py").write_text(orig_db, encoding="utf-8")
    (app_dir / "main.py").write_text(orig_main, encoding="utf-8")
    (tests_dir / "test_app.py").write_text(
        "from fastapi.testclient import TestClient\n"
        "from app.main import app\n\n"
        "def test_valid_search():\n"
        "    res = TestClient(app).get('/users/search', params={'username': 'alice'})\n"
        "    assert res.status_code == 200\n"
        "    assert res.json()['users'] == ['alice']\n",
        encoding="utf-8",
    )

    fixed_db = (
        "import sqlite3\n\n"
        "def find_users(username: str) -> list[str]:\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('CREATE TABLE users (name TEXT)')\n"
        "    conn.execute(\"INSERT INTO users VALUES ('alice'), ('bob')\")\n"
        "    return [r[0] for r in conn.execute('SELECT name FROM users WHERE name = ?', (username,)).fetchall()]\n"
    )
    fixed_main = (
        "from fastapi import FastAPI\n"
        "from app.db import find_users\n\n"
        "app = FastAPI()\n\n"
        "@app.get('/users/search')\n"
        "def search(username: str):\n"
        "    return {'users': find_users(username.strip())}\n"
    )
    llm_resp = json.dumps(
        {
            "rationale": "Fix SQLi in db.py and normalize input in main.py.",
            "patches": [
                {"target_file": "app/db.py", "rationale": "Parameterized SQL", "patched_content": fixed_db},
                {"target_file": "app/main.py", "rationale": "Strip username", "patched_content": fixed_main},
            ],
        }
    )

    policy = ScopePolicy(
        allowed_endpoints=["/users/search"],
        allowed_editable_files=["app/main.py", "app/db.py"],
        max_diff_lines=100,
    )
    finding = _sqli_finding("app/main.py")
    orch = Orchestrator(
        project_root=tmp_path,
        red_agent=_StubRedAgent(finding),
        blue_agent=BlueAgent(_MultiFileLLM([llm_resp]), scope_policy=policy),
        policy=policy,
        multi_file=True,
    )
    report = orch.run(CWEClass.SQLI)
    assert report.decision == DecisionOutcome.PASS
    assert len(report.patches) == 2

    orch.approve_and_export(report)
    assert "SELECT name FROM users WHERE name = ?" in (app_dir / "db.py").read_text(encoding="utf-8")
    assert "username.strip()" in (app_dir / "main.py").read_text(encoding="utf-8")

    orch.rollback(report.run_id)
    assert (app_dir / "db.py").read_text(encoding="utf-8") == orig_db
    assert (app_dir / "main.py").read_text(encoding="utf-8") == orig_main
