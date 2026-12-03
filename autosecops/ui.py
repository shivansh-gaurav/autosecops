"""Streamlit visual dashboard for AutoSecOps (Full E2E: Investigate -> Fix -> Verify -> Review)."""

import json
import os
from pathlib import Path

import streamlit as st

from autosecops.agents.blue_agent import BlueAgent
from autosecops.agents.red_agent import RedAgent
from autosecops.llm.gemini_client import GeminiClient
from autosecops.llm.mock_client import MockLLMClient
from autosecops.models import DecisionOutcome, Finding, RunReport, ScopePolicy
from autosecops.orchestrator import Orchestrator
from autosecops.tools.ast_inspector import inspect_fastapi_routes
from benchmark_app.main import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent
APP_FILE = PROJECT_ROOT / "benchmark_app" / "main.py"


def _load_dotenv_if_present() -> None:
    env_file = PROJECT_ROOT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip())


def _build_llm_client(mode: str):
    if mode == "Live Gemini (gemini-3.5-flash-lite)":
        _load_dotenv_if_present()
        return GeminiClient()
    return MockLLMClient()


def _build_orchestrator(mode: str, policy: ScopePolicy) -> Orchestrator:
    client = _build_llm_client(mode)
    red = RedAgent(llm_client=client, app=app, app_file=APP_FILE, max_rounds=3)
    blue = BlueAgent(llm_client=client)
    return Orchestrator(
        project_root=PROJECT_ROOT,
        red_agent=red,
        blue_agent=blue,
        policy=policy,
    )


def _render_report_section(report: RunReport, mode: str, policy: ScopePolicy) -> None:
    st.markdown("### 3. Blue Agent Patch & Independent Verification")
    dec = report.decision.value if report.decision else "UNKNOWN"
    if report.decision == DecisionOutcome.PASS:
        st.success(
            f"DECISION: PASS (Attempts: {report.attempts}) — Functional tests passed & re-attack blocked!"
        )
    elif report.decision == DecisionOutcome.FAIL:
        st.error(f"DECISION: FAIL (Attempts: {report.attempts})")
    else:
        st.warning(f"DECISION: {dec}")

    if report.patch:
        st.markdown(f"**Blue Agent Rationale:** {report.patch.rationale}")
        if report.patch.unified_diff:
            st.caption("Proposed Unified Diff:")
            st.code(report.patch.unified_diff, language="diff")

    if report.verification:
        v1, v2, v3 = st.columns(3)
        v1.metric("Syntax & Scope OK", str(report.verification.syntax_ok and report.verification.scope_ok))
        v2.metric("Functional pytest", "PASS" if report.verification.pytest_passed else "FAIL")
        v3.metric("Re-attack Blocked", "YES" if report.verification.reattack_blocked else "NO")
        if report.verification.reattack_details:
            st.caption(f"Re-attack check: {report.verification.reattack_details}")

    with st.expander("Audit Log", expanded=False):
        for entry in report.audit_log:
            st.text(entry)

    # Human Review Gate (Touchpoint #2)
    if report.decision == DecisionOutcome.PASS:
        st.markdown("### 4. Human Review Gate")
        c1, c2, c3 = st.columns(3)
        if c1.button("Approve & Export Patch", key=f"approve_{report.run_id}", type="primary"):
            orch = _build_orchestrator(mode, policy)
            backup = orch.approve_and_export(report)
            st.session_state["last_exported_run"] = report.run_id
            st.success(f"Exported! Backup saved at `{backup.name}`.")
        if c2.button("Reject Patch", key=f"reject_{report.run_id}"):
            orch = _build_orchestrator(mode, policy)
            orch.reject_patch(report)
            st.info("Patch rejected. Repository left untouched.")
        if c3.button("Rollback Export", key=f"rollback_{report.run_id}"):
            try:
                orch = _build_orchestrator(mode, policy)
                restored = orch.rollback(report.run_id)
                st.warning(f"Rolled back `{restored.name}` to pre-patch backup.")
            except Exception as exc:
                st.error(f"Rollback failed: {exc}")


def _render_finding(
    idx: int, finding: Finding, snippets_by_path: dict, mode: str, policy: ScopePolicy
) -> None:
    st.divider()
    cwe_label = finding.cwe.value if hasattr(finding.cwe, "value") else str(finding.cwe)
    col_status, col_ep, col_ev = st.columns(3)
    with col_status:
        if finding.reproduced:
            st.error(f"STATUS: REPRODUCED ({cwe_label})")
        else:
            st.info(f"STATUS: NOT REPRODUCED ({cwe_label})")
    with col_ep:
        st.metric("Target Endpoint", finding.endpoint)
    with col_ev:
        st.metric("PoC Checks Executed", len(finding.evidence))

    st.markdown(f"**Red Agent Diagnosis:** {finding.summary}")

    left, right = st.columns([1, 1])

    with left:
        st.subheader("1. AST-Extracted Target Code")
        snippet = snippets_by_path.get(finding.endpoint)
        if snippet:
            st.caption(
                f"`{finding.file_path}` • `{snippet.function_name}()` • lines {snippet.start_line}–{snippet.end_line}"
            )
            st.code(snippet.source, language="python")
        else:
            st.warning("No matching AST snippet found for this endpoint.")

    with right:
        st.subheader("2. PoC Payloads & Live Evidence")
        for c_idx, ev in enumerate(finding.evidence, start=1):
            badge = "REPRODUCED" if ev.reproduced else "BLOCKED / NOT REPRODUCED"
            with st.expander(
                f"Check #{c_idx}: {ev.check.method} {ev.check.endpoint} — {badge}",
                expanded=True,
            ):
                st.markdown(f"**Params:** `{json.dumps(ev.check.params)}`")
                if ev.check.json_body:
                    st.markdown(f"**JSON Body:** `{json.dumps(ev.check.json_body)}`")
                st.markdown(f"**Rationale:** {ev.check.rationale}")
                st.markdown(f"**HTTP Status:** `{ev.status_code}`")
                st.markdown(f"**Guardrail & Verifier Notes:** {ev.notes}")
                st.caption("Observed Response Body:")
                st.code(ev.response_body[:1000], language="json")

    if finding.reproduced:
        reports = st.session_state.setdefault("reports", {})
        if st.button(
            f"Fix & Verify ({cwe_label} @ {finding.endpoint})",
            key=f"fix_{idx}_{cwe_label}_{finding.endpoint}",
            type="primary",
        ):
            with st.spinner("Blue Agent generating patch & Orchestrator verifying in disposable workspace..."):
                try:
                    orch = _build_orchestrator(mode, policy)
                    reports[idx] = orch.patch_and_verify_finding(finding)
                except Exception as exc:
                    st.error(f"Fix & verify failed: {exc}")

        if idx in reports:
            _render_report_section(reports[idx], mode, policy)


def main() -> None:
    st.set_page_config(
        page_title="AutoSecOps — Autonomous Security & Patching",
        page_icon="🛡️",
        layout="wide",
    )
    st.title("AutoSecOps — Autonomous Vulnerability Validation & Patching")
    st.caption(
        "Evidence-driven Red/Blue Agent pipeline for local FastAPI applications"
    )

    policy = ScopePolicy()
    snippets = inspect_fastapi_routes(APP_FILE, allowed_endpoints=policy.allowed_endpoints)
    snippets_by_path = {s.path: s for s in snippets}

    with st.sidebar:
        st.header("Run Configuration")
        mode = st.radio(
            "LLM Backend",
            ["Live Gemini (gemini-3.5-flash-lite)", "Offline Mock Mode"],
            index=0,
        )

        run_audit = st.button(
            "Run Autonomous Security Audit",
            type="primary",
            use_container_width=True,
        )

        with st.expander("Targeted Mode (Optional)", expanded=False):
            custom_cwe = st.text_input(
                "Target CWE / Weakness",
                placeholder="e.g. CWE-89, XSS, SSRF, Broken Auth",
            )
            run_one = st.button("Run Targeted Check", use_container_width=True)

        with st.expander("ScopePolicy (Safety Boundaries)", expanded=False):
            st.markdown("**Allowed Endpoints:**")
            for ep in policy.allowed_endpoints:
                st.code(ep, language=None)
            st.markdown("**Allowed Editable Files:**")
            for fp in policy.allowed_editable_files:
                st.code(fp, language=None)

    if run_audit:
        st.session_state["reports"] = {}
        with st.spinner("Red Agent autonomously auditing all endpoints..."):
            try:
                client = _build_llm_client(mode)
                agent = RedAgent(
                    llm_client=client,
                    app=app,
                    app_file=APP_FILE,
                    max_rounds=3,
                )
                st.session_state["findings"] = agent.investigate_all(policy)
            except Exception as exc:
                st.error(f"Run failed: {exc}")

    if run_one:
        target = custom_cwe.strip()
        if not target:
            st.warning("Enter a CWE or weakness name in Targeted Mode first.")
        else:
            st.session_state["reports"] = {}
            with st.spinner(f"Red Agent investigating {target}..."):
                try:
                    client = _build_llm_client(mode)
                    agent = RedAgent(
                        llm_client=client,
                        app=app,
                        app_file=APP_FILE,
                        max_rounds=3,
                    )
                    finding = agent.investigate(target, policy)
                    st.session_state["findings"] = [finding]
                except Exception as exc:
                    st.error(f"Run failed: {exc}")

    if "findings" in st.session_state:
        for idx, f in enumerate(st.session_state["findings"]):
            _render_finding(idx, f, snippets_by_path, mode, policy)
    else:
        st.info(
            "Click **Run Autonomous Security Audit** in the sidebar to discover vulnerabilities, generate minimal patches, verify them in a disposable workspace, and review the diff."
        )
        st.subheader("Allowlisted Benchmark Endpoints")
        for s in snippets:
            with st.expander(f"{s.http_method} {s.path} — `{s.function_name}()`"):
                st.code(s.source, language="python")


if __name__ == "__main__":
    main()
