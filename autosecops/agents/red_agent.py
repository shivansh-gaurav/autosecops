"""Red Agent: AST-guided autonomous vulnerability discovery with adaptive retries."""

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
from autosecops.tools.ast_inspector import (
    EndpointSnippet,
    HelperSnippet,
    inspect_fastapi_routes,
    inspect_local_helpers,
)
from autosecops.tools.guardrails import ScopeViolationError
from autosecops.tools.poc_runner import run_poc_check

RED_SYSTEM_PROMPT = """You are the AutoSecOps Red Agent.
Your job is to inspect allowlisted local FastAPI endpoint snippets (and any called helper
functions) and propose 1 to 3 bounded, safe proof-of-concept (PoC) HTTP checks to test
for the requested CWE.
Never propose destructive payloads, external URLs, or endpoints not in the snippet list.
If previous attempt feedback is provided, analyze why the earlier payload failed
(e.g., 404, input filter, wrong parameter/JSON body, wrong traversal depth) and adapt.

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
You are given FastAPI endpoint code snippets (and any local helper functions) from a
local application. You do NOT know in advance which vulnerabilities exist. Inspect every
endpoint carefully for ANY security flaws (e.g., SQL Injection CWE-89, OS Command
Injection CWE-78, Path Traversal CWE-22, Reflected XSS CWE-79, Open Redirect CWE-601,
Sensitive Data Exposure / IDOR CWE-200/CWE-639, Unhandled Exceptions CWE-500, etc.).

Propose 1 to 2 safe, bounded local PoC HTTP checks for each vulnerability you find.
If previous round feedback is provided for unresolved endpoints, adapt your payloads
(e.g., filter bypasses, different HTTP methods/JSON bodies, sibling relative paths).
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


def _format_code_context(
    snippets: list[EndpointSnippet], helpers: list[HelperSnippet]
) -> str:
    blocks: list[str] = []
    for s in snippets:
        blocks.append(
            f"Endpoint: {s.http_method} {s.path} (lines {s.start_line}-{s.end_line})\n"
            f"```python\n{s.source}\n```"
        )
    for h in helpers:
        blocks.append(
            f"Helper function `{h.function_name}` (lines {h.start_line}-{h.end_line})\n"
            f"```python\n{h.source}\n```"
        )
    return "\n\n".join(blocks)


def _format_round_feedback(records: list[EvidenceRecord]) -> str:
    if not records:
        return ""
    lines = ["Previous round observations (adapt your payloads to bypass/fix):"]
    for rec in records:
        lines.append(
            f"- {rec.check.method} {rec.check.endpoint} params={rec.check.params} "
            f"json={rec.check.json_body} -> HTTP {rec.status_code} | "
            f"reproduced={rec.reproduced} | {rec.notes} | body={rec.response_body[:200]!r}"
        )
    return "\n".join(lines)


class RedAgent:
    """Inspects local FastAPI routes and executes adaptive bounded PoCs."""

    def __init__(
        self,
        llm_client: LLMClient,
        app: FastAPI,
        app_file: Path,
        rel_app_path: str = "benchmark_app/main.py",
        max_rounds: int = 2,
    ) -> None:
        self.llm_client = llm_client
        self.app = app
        self.app_file = app_file
        self.rel_app_path = rel_app_path
        self.max_rounds = max(1, max_rounds)

    def _get_helpers(self, snippets: list[EndpointSnippet]) -> list[HelperSnippet]:
        called: set[str] = set()
        for s in snippets:
            for name in s.called_helpers or []:
                called.add(name)
        return inspect_local_helpers(self.app_file, helper_names=called)

    def _execute_check(
        self, check: PoCCheck, policy: ScopePolicy, round_num: int
    ) -> EvidenceRecord:
        try:
            rec = run_poc_check(self.app, check, policy)
            rec.notes = f"[Round {round_num}] {rec.notes}"
            return rec
        except ScopeViolationError as exc:
            return EvidenceRecord(
                check=check,
                status_code=0,
                response_body="",
                reproduced=False,
                notes=f"[Round {round_num}] Blocked by guardrail: {exc}",
            )

    def investigate(self, target_cwe: CWEClass | str, policy: ScopePolicy) -> Finding:
        """Investigate a specific CWE with adaptive multi-round PoC refinement."""
        cwe_label = (
            target_cwe.value if isinstance(target_cwe, CWEClass) else str(target_cwe)
        )
        snippets = inspect_fastapi_routes(
            self.app_file, allowed_endpoints=policy.allowed_endpoints
        )
        helpers = self._get_helpers(snippets)
        code_ctx = _format_code_context(snippets, helpers)

        evidence: list[EvidenceRecord] = []
        summary = f"Investigation for {cwe_label}"
        primary_endpoint = policy.allowed_endpoints[0] if policy.allowed_endpoints else ""

        for round_num in range(1, self.max_rounds + 1):
            feedback = _format_round_feedback(evidence)
            user_prompt = (
                f"Target CWE: {cwe_label}\n"
                f"Round: {round_num}/{self.max_rounds}\n"
                f"Allowed endpoints: {policy.allowed_endpoints}\n\n"
                f"{code_ctx}"
            )
            if feedback:
                user_prompt += f"\n\n{feedback}"

            payload = self.llm_client.generate_json(RED_SYSTEM_PROMPT, user_prompt)
            summary = str(payload.get("summary", summary))
            raw_checks = payload.get("checks", [])[:3]

            round_records: list[EvidenceRecord] = []
            for item in raw_checks:
                check = PoCCheck(
                    cwe=target_cwe,
                    method=str(item.get("method", "GET")).upper(),
                    endpoint=str(item.get("endpoint", "")),
                    params={
                        str(k): str(v) for k, v in dict(item.get("params") or {}).items()
                    },
                    json_body=item.get("json_body"),
                    rationale=str(item.get("rationale", "")),
                    indicator_description=str(item.get("indicator_description", "")),
                )
                primary_endpoint = check.endpoint or primary_endpoint
                round_records.append(self._execute_check(check, policy, round_num))

            evidence.extend(round_records)
            if any(rec.reproduced for rec in round_records):
                break

        return Finding(
            cwe=target_cwe,
            endpoint=primary_endpoint,
            file_path=self.rel_app_path,
            summary=summary,
            reproduced=any(rec.reproduced for rec in evidence),
            evidence=evidence,
        )

    def investigate_all(self, policy: ScopePolicy | None = None) -> list[Finding]:
        """Autonomously discover and validate ANY vulnerabilities with adaptive retries."""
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

        helpers = self._get_helpers(snippets)
        code_ctx = _format_code_context(snippets, helpers)

        findings_by_key: dict[tuple[str, str], Finding] = {}
        failed_history: list[EvidenceRecord] = []

        for round_num in range(1, self.max_rounds + 1):
            unresolved_eps = [
                s.path
                for s in snippets
                if not any(
                    f.endpoint == s.path and f.reproduced
                    for f in findings_by_key.values()
                )
            ]
            if not unresolved_eps:
                break

            target_snippets = [s for s in snippets if s.path in unresolved_eps]
            round_ctx = _format_code_context(target_snippets, helpers) if round_num > 1 else code_ctx
            user_prompt = (
                f"Round: {round_num}/{self.max_rounds}\n"
                f"Allowed endpoints to inspect: {unresolved_eps}\n\n"
                f"{round_ctx}"
            )
            if failed_history:
                user_prompt += f"\n\n{_format_round_feedback(failed_history)}"

            payload = self.llm_client.generate_json(DISCOVERY_SYSTEM_PROMPT, user_prompt)
            raw_findings = payload.get("findings", [])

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
                            str(k): str(v)
                            for k, v in dict(chk.get("params") or {}).items()
                        },
                        json_body=chk.get("json_body"),
                        rationale=str(chk.get("rationale", "")),
                        indicator_description=str(
                            chk.get("indicator_description", "")
                        ),
                    )
                    rec = self._execute_check(check, effective_policy, round_num)
                    evidence.append(rec)
                    if not rec.reproduced:
                        failed_history.append(rec)

                ep_final = endpoint or (evidence[0].check.endpoint if evidence else "")
                key = (ep_final, cwe_val)
                if key in findings_by_key:
                    existing = findings_by_key[key]
                    existing.evidence.extend(evidence)
                    existing.reproduced = existing.reproduced or any(
                        r.reproduced for r in evidence
                    )
                else:
                    findings_by_key[key] = Finding(
                        cwe=cwe_val,
                        endpoint=ep_final,
                        file_path=self.rel_app_path,
                        summary=summary,
                        reproduced=any(r.reproduced for r in evidence),
                        evidence=evidence,
                    )

        return list(findings_by_key.values())
