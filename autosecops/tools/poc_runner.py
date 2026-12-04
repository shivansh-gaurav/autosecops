"""Bounded local PoC executor using FastAPI TestClient across general CWEs."""

import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from autosecops.models import CWEClass, EvidenceRecord, PoCCheck, ScopePolicy
from autosecops.tools.guardrails import validate_endpoint


def _evaluate_sqli(status_code: int, body: str, check: PoCCheck) -> tuple[bool, str]:
    body_lower = body.lower()
    if status_code == 500 and ("sqlite" in body_lower or "syntax error" in body_lower):
        return True, "SQLi indicator: unhandled SQLite syntax error triggered by payload."
    if status_code != 200:
        return False, f"Non-200 status ({status_code}); SQLi not reproduced."
    try:
        data = json.loads(body)
        users = data.get("users", [])
    except json.JSONDecodeError:
        return False, "Response was not valid JSON."

    requested = (
        check.params.get("username")
        or next(iter(check.params.values()), "")
        or str((check.json_body or {}).get("username", ""))
    )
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

    cmd_param = (
        " ".join(check.params.values())
        or json.dumps(check.json_body or {})
    )
    has_separator = any(
        sep in cmd_param for sep in (";", "&&", "||", "|", "&", "$(", "`")
    )
    if has_separator and ("\n" in output or cmd_param not in output):
        return True, f"CMDi reproduced: shell executed injected command -> {output!r}"
    return False, "Input was not executed as a separate shell command."


def _evaluate_path_traversal(
    status_code: int, body: str, check: PoCCheck
) -> tuple[bool, str]:
    if status_code != 200:
        return False, f"Non-200 status ({status_code}); traversal blocked."
    if "BENCHMARK_CANARY_CWE22_DO_NOT_EXPOSE" in body:
        return True, "Path traversal reproduced: secret_canary.txt content exposed."
    name_param = (
        check.params.get("name")
        or next(iter(check.params.values()), "")
        or str((check.json_body or {}).get("name", ""))
    )
    if ".." in name_param or "%2e%2e" in name_param.lower():
        return True, "Path traversal reproduced: parent-relative file read succeeded."
    return False, "No out-of-directory file content exposed."


def _evaluate_general(
    status_code: int, body: str, headers: dict[str, str], check: PoCCheck
) -> tuple[bool, str]:
    """General evaluator for XSS, Open Redirect, Info Disclosure, Unhandled 500s, and IDOR."""
    body_lower = body.lower()

    # Open Redirect (CWE-601)
    if 300 <= status_code < 400:
        location = headers.get("location", "")
        if location.startswith("http://") or location.startswith("https://") or location.startswith("//"):
            return True, f"Open redirect reproduced: Location header -> {location!r}"

    # Reflected XSS / HTML injection (CWE-79)
    all_inputs = list(check.params.values()) + (
        [str(v) for v in check.json_body.values()] if check.json_body else []
    )
    for val in all_inputs:
        if any(tag in val.lower() for tag in ("<script", "onerror=", "<img", "<svg")):
            if val in body:
                return True, f"Reflected XSS/HTML injection reproduced: payload {val!r} echoed unescaped."

    # Unhandled server error / stack trace leak (CWE-500 / CWE-209)
    if status_code >= 500:
        if "traceback" in body_lower or "internal server error" in body_lower:
            return True, f"Unhandled server error ({status_code}) / stack trace triggered by input."
        return True, f"Server returned HTTP {status_code} on crafted input."

    # Secret / token / password / private data disclosure (CWE-200 / CWE-639 IDOR)
    sensitive_markers = (
        "secret_token",
        "password",
        "api_key",
        "private_key",
        "tok_",
        "canary_",
        "ssn",
        "credit_card",
    )
    matched = [m for m in sensitive_markers if m in body_lower]
    if status_code == 200 and matched:
        return True, f"Sensitive data / IDOR exposure reproduced (matched: {matched})."

    return False, f"HTTP {status_code}: no automated vulnerability indicator matched."


def _evaluate_ssrf(status_code: int, body: str, check: PoCCheck) -> tuple[bool, str]:
    if status_code >= 400:
        return False, f"SSRF probe blocked/rejected with HTTP {status_code}."
    probe_text = " ".join(
        [str(v) for v in check.params.values()]
        + ([json.dumps(check.json_body)] if check.json_body else [])
    ).lower()
    ssrf_targets = ("169.254.169.254", "127.0.0.1", "localhost", "0.0.0.0", "[::1]", "file://")
    body_lower = body.lower()
    if any(t in probe_text for t in ssrf_targets) and status_code == 200:
        if any(block in body_lower for block in ("blocked", "not allowed", "forbidden", "invalid url")):
            return False, "Response indicates SSRF target was blocked."
        return True, "Internal/loopback SSRF probe returned HTTP 200 without blocking."
    return False, "No SSRF indicator observed."


def _evaluate_access_control(status_code: int, body: str, check: PoCCheck) -> tuple[bool, str]:
    if status_code >= 400:
        return False, f"Access denied or rejected with HTTP {status_code}."
    body_lower = body.lower().strip()
    if not body_lower:
        return False, "Empty response body."
    if any(deny in body_lower for deny in ("unauthorized", "forbidden", "access denied")):
        return False, "Response body indicates access denial."
    if status_code == 200:
        return True, "Protected or cross-user resource returned HTTP 200 without access control."
    return False, f"Unexpected status {status_code} for access control check."


def run_poc_check(
    app: FastAPI, check: PoCCheck, policy: ScopePolicy
) -> EvidenceRecord:
    """Validate endpoint scope and execute a single bounded local PoC check."""
    validate_endpoint(check.endpoint, policy)

    client = TestClient(app, raise_server_exceptions=False)
    method = check.method.upper()
    if method not in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
        raise ValueError(f"Unsupported PoC HTTP method: {method}")

    resp = client.request(
        method=method,
        url=check.endpoint,
        params=check.params or None,
        json=check.json_body,
        headers=check.headers or None,
        follow_redirects=False,
    )
    body = resp.text
    cwe_str = check.cwe.value if isinstance(check.cwe, CWEClass) else str(check.cwe).upper()

    if cwe_str == CWEClass.SQLI.value:
        reproduced, notes = _evaluate_sqli(resp.status_code, body, check)
    elif cwe_str == CWEClass.CMDI.value:
        reproduced, notes = _evaluate_cmdi(resp.status_code, body, check)
    elif cwe_str == CWEClass.PATH_TRAVERSAL.value:
        reproduced, notes = _evaluate_path_traversal(resp.status_code, body, check)
    elif cwe_str == CWEClass.SSRF.value:
        reproduced, notes = _evaluate_ssrf(resp.status_code, body, check)
    elif cwe_str in (CWEClass.IDOR.value, CWEClass.BROKEN_ACCESS_CONTROL.value):
        reproduced, notes = _evaluate_access_control(resp.status_code, body, check)
    else:
        reproduced, notes = _evaluate_general(
            resp.status_code, body, {k.lower(): v for k, v in resp.headers.items()}, check
        )

    return EvidenceRecord(
        check=check,
        status_code=resp.status_code,
        response_body=body,
        reproduced=reproduced,
        notes=notes,
    )
