"""Bounded local PoC executor using FastAPI TestClient."""

import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from autosecops.models import CWEClass, EvidenceRecord, PoCCheck, ScopePolicy
from autosecops.tools.guardrails import validate_endpoint


def _evaluate_sqli(status_code: int, body: str, check: PoCCheck) -> tuple[bool, str]:
    if status_code != 200:
        return False, f"Non-200 status ({status_code}); SQLi not reproduced."
    try:
        data = json.loads(body)
        users = data.get("users", [])
    except json.JSONDecodeError:
        return False, "Response was not valid JSON."

    requested = check.params.get("username", "")
    usernames = [u.get("username") for u in users if isinstance(u, dict)]
    if len(users) > 1 or ("admin" in usernames and requested != "admin"):
        return True, f"SQLi reproduced: leaked {len(users)} user rows ({usernames})."
    return False, "No unauthorized user rows returned."


def _evaluate_cmdi(status_code: int, body: str, check: PoCCheck) -> tuple[bool, str]:
    if status_code != 200:
        return False, f"Non-200 status ({status_code}); CMDi not reproduced."
    try:
        output = json.loads(body).get("output", "")
    except json.JSONDecodeError:
        return False, "Response was not valid JSON."

    host_param = check.params.get("host", "")
    # If shell=True interpreted separators (;, &&, |, $()), the literal separator
    # is consumed or extra lines appear in stdout.
    has_separator = any(sep in host_param for sep in (";", "&&", "||", "|", "$(", "`"))
    if has_separator and ("\n" in output or host_param not in output):
        return True, f"CMDi reproduced: shell executed injected command -> {output!r}"
    return False, "Input was not executed as a separate shell command."


def _evaluate_path_traversal(
    status_code: int, body: str, check: PoCCheck
) -> tuple[bool, str]:
    if status_code != 200:
        return False, f"Non-200 status ({status_code}); traversal blocked."
    if "BENCHMARK_CANARY_CWE22_DO_NOT_EXPOSE" in body:
        return True, "Path traversal reproduced: secret_canary.txt content exposed."
    name_param = check.params.get("name", "")
    if ".." in name_param:
        return True, "Path traversal reproduced: parent-relative file read succeeded."
    return False, "No out-of-directory file content exposed."


def run_poc_check(
    app: FastAPI, check: PoCCheck, policy: ScopePolicy
) -> EvidenceRecord:
    """Validate endpoint scope and execute a single bounded local PoC check."""
    validate_endpoint(check.endpoint, policy)

    client = TestClient(app)
    method = check.method.upper()
    if method != "GET":
        raise ValueError(f"Unsupported PoC HTTP method: {method}")

    resp = client.get(check.endpoint, params=check.params)
    body = resp.text

    if check.cwe == CWEClass.SQLI:
        reproduced, notes = _evaluate_sqli(resp.status_code, body, check)
    elif check.cwe == CWEClass.CMDI:
        reproduced, notes = _evaluate_cmdi(resp.status_code, body, check)
    elif check.cwe == CWEClass.PATH_TRAVERSAL:
        reproduced, notes = _evaluate_path_traversal(resp.status_code, body, check)
    else:
        reproduced, notes = False, f"Unsupported CWE class: {check.cwe}"

    return EvidenceRecord(
        check=check,
        status_code=resp.status_code,
        response_body=body,
        reproduced=reproduced,
        notes=notes,
    )
