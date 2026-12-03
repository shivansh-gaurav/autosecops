"""Red Agent: AST-guided autonomous vulnerability discovery and PoC execution."""

from pathlib import Path

from fastapi import FastAPI

from autosecops.llm.base import LLMClient
from autosecops.models import (
    CWEClass,
    EvidenceRecord,
    Finding,
    PoCCheck,
    ScopePolicy,
)
from autosecops.tools.ast_inspector import EndpointSnippet, inspect_fastapi_routes
from autosecops.tools.guardrails import ScopeViolationError
from autosecops.tools.poc_runner import run_poc_check

RED_SYSTEM_PROMPT = """You are the AutoSecOps Red Agent.
Your job is to inspect allowlisted local FastAPI endpoint snippets and propose 1 to 3
bounded, safe proof-of-concept (PoC) HTTP checks to test for the requested CWE.
Never propose destructive payloads, external URLs, or endpoints not in the snippet list.
For path traversal (CWE-22), try multiple relative targets (such as reading a sibling
app file like ../main.py or multi-level traversals) within the 3-check budget.

Respond ONLY with a JSON object of the form:
{
  "summary": "Brief description of the suspected vulnerability",
  "checks": [
    {
      "cwe": "CWE-89 | CWE-78 | CWE-22 | CWE-...",
      "method": "GET",
      "endpoint": "/allowlisted/path",
      "params": {"param_name": "payload"},
      "json_body": null,
      "rationale": "Why this payload tests the vulnerability",
      "indicator_description": "What response proves reproduction"
    }
  ]
}"""

DISCOVERY_SYSTEM_PROMPT = """You are the AutoSecOps Autonomous Red Agent.
You are given FastAPI endpoint code snippets from a local application.
You do NOT know in advance which vulnerabilities exist. Inspect every endpoint
carefully for ANY security flaws (e.g., SQL Injection CWE-89, OS Command Injection CWE-78,
Path Traversal CWE-22, Reflected XSS CWE-79, Sensitive Data Exposure CWE-200,
Broken Access Control CWE-284, Unhandled Exceptions CWE-500, etc.).

Propose 1 to 2 safe, bounded local PoC HTTP checks for each vulnerability you find.
For path traversal, consider sibling files (e.g., ../main.py) as well as deeper paths.
Never propose destructive payloads or external URLs.

Respond ONLY with a JSON object:
{
  "findings": [
    {
      "cwe": "CWE-89",
      "endpoint": "/allowlisted/path",
      "summary": "Concise root-cause summary",
      "checks": [
        {
          "method": "GET",
          "endpoint": "/allowlisted/path",
          "params": {"param_name": "payload"},
          "json_body": null,
          "rationale": "Why this tests the flaw",
          "indicator_description": "Expected reproduction signal"
        }
      ]
    }
  ]
}"""


def _format_snippets(snippets: list[EndpointSnippet]) -> str:
    blocks: list[str] = []
    for s in snippets:
        blocks.append(
            f"Endpoint: {s.http_method} {s.path} (lines {s.start_line}-{s.end_line})\n"
            f"```python\n{s.source}\n```"
        )
    return "\n\n".join(blocks)


class RedAgent:
    """Inspects local FastAPI routes and executes bounded PoCs to produce Findings."""

    def __init__(
        self,
        llm_client: LLMClient,
        app: FastAPI,
        app_file: Path,
        rel_app_path: str = "benchmark_app/main.py",
    ) -> None:
        self.llm_client = llm_client
        self.app = app
        self.app_file = app_file
        self.rel_app_path = rel_app_path

    def _execute_check(self, check: PoCCheck, policy: ScopePolicy) -> EvidenceRecord:
        try:
            return run_poc_check(self.app, check, policy)
        except ScopeViolationError as exc:
            return EvidenceRecord(
                check=check,
                status_code=0,
                response_body="",
                reproduced=False,
                notes=f"Blocked by guardrail: {exc}",
            )

    def investigate(self, target_cwe: CWEClass | str, policy: ScopePolicy) -> Finding:
        """Investigate a specific CWE across allowlisted endpoints."""
        cwe_label = (
            target_cwe.value if isinstance(target_cwe, CWEClass) else str(target_cwe)
        )
        snippets = inspect_fastapi_routes(
            self.app_file, allowed_endpoints=policy.allowed_endpoints
        )
        user_prompt = (
            f"Target CWE: {cwe_label}\n"
            f"Allowed endpoints: {policy.allowed_endpoints}\n\n"
            f"Code snippets:\n{_format_snippets(snippets)}"
        )

        payload = self.llm_client.generate_json(RED_SYSTEM_PROMPT, user_prompt)
        summary = str(payload.get("summary", f"Investigation for {cwe_label}"))
        raw_checks = payload.get("checks", [])[:3]

        evidence: list[EvidenceRecord] = []
        primary_endpoint = policy.allowed_endpoints[0] if policy.allowed_endpoints else ""

        for item in raw_checks:
            check = PoCCheck(
                cwe=target_cwe,
                method=str(item.get("method", "GET")).upper(),
                endpoint=str(item.get("endpoint", "")),
                params={str(k): str(v) for k, v in dict(item.get("params") or {}).items()},
                json_body=item.get("json_body"),
                rationale=str(item.get("rationale", "")),
                indicator_description=str(item.get("indicator_description", "")),
            )
            primary_endpoint = check.endpoint or primary_endpoint
            evidence.append(self._execute_check(check, policy))

        return Finding(
            cwe=target_cwe,
            endpoint=primary_endpoint,
            file_path=self.rel_app_path,
            summary=summary,
            reproduced=any(rec.reproduced for rec in evidence),
            evidence=evidence,
        )

    def investigate_all(self, policy: ScopePolicy | None = None) -> list[Finding]:
        """Autonomously discover and validate ANY vulnerabilities in the target app."""
        all_snippets = inspect_fastapi_routes(self.app_file, allowed_endpoints=None)
        if policy is None:
            discovered_paths = [s.path for s in all_snippets]
            effective_policy = ScopePolicy(allowed_endpoints=discovered_paths)
            snippets = all_snippets
        else:
            effective_policy = policy
            snippets = [
                s for s in all_snippets if s.path in effective_policy.allowed_endpoints
            ]

        user_prompt = (
            f"Allowed endpoints: {effective_policy.allowed_endpoints}\n\n"
            f"Endpoint code snippets:\n{_format_snippets(snippets)}"
        )
        payload = self.llm_client.generate_json(DISCOVERY_SYSTEM_PROMPT, user_prompt)
        raw_findings = payload.get("findings", [])

        findings: list[Finding] = []
        for item in raw_findings:
            cwe_val = str(item.get("cwe", "CWE-UNKNOWN"))
            endpoint = str(item.get("endpoint", ""))
            summary = str(item.get("summary", f"Potential {cwe_val} issue"))
            raw_checks = item.get("checks", [])[:2]

            evidence: list[EvidenceRecord] = []
            for chk in raw_checks:
                check = PoCCheck(
                    cwe=cwe_val,
                    method=str(chk.get("method", "GET")).upper(),
                    endpoint=str(chk.get("endpoint", endpoint)),
                    params={
                        str(k): str(v) for k, v in dict(chk.get("params") or {}).items()
                    },
                    json_body=chk.get("json_body"),
                    rationale=str(chk.get("rationale", "")),
                    indicator_description=str(chk.get("indicator_description", "")),
                )
                evidence.append(self._execute_check(check, effective_policy))

            findings.append(
                Finding(
                    cwe=cwe_val,
                    endpoint=endpoint or (evidence[0].check.endpoint if evidence else ""),
                    file_path=self.rel_app_path,
                    summary=summary,
                    reproduced=any(rec.reproduced for rec in evidence),
                    evidence=evidence,
                )
            )
        return findings
