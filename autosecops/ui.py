"""Streamlit visual dashboard for AutoSecOps (Red Agent + Benchmark Inspector)."""

import json
import os
from pathlib import Path

import streamlit as st

from autosecops.agents.red_agent import RedAgent
from autosecops.llm.gemini_client import GeminiClient
from autosecops.llm.mock_client import MockLLMClient
from autosecops.models import CWEClass, Finding, ScopePolicy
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


def _render_finding(finding: Finding, snippets_by_path: dict) -> None:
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
        for idx, ev in enumerate(finding.evidence, start=1):
            badge = "REPRODUCED" if ev.reproduced else "BLOCKED / NOT REPRODUCED"
            with st.expander(
                f"Check #{idx}: {ev.check.method} {ev.check.endpoint} — {badge}",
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


def main() -> None:
    st.set_page_config(
        page_title="AutoSecOps — Red Agent Visualizer",
        page_icon="🛡️",
        layout="wide",
    )
    st.title("AutoSecOps — Autonomous Vulnerability Validation")
    st.caption(
        "Evidence-driven autonomous security auditor for local FastAPI applications"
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
        max_rounds = st.slider("Adaptive Red Agent Rounds", min_value=1, max_value=3, value=2)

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

        st.divider()
        st.subheader("Enforced ScopePolicy")
        st.markdown("**Allowed Endpoints:**")
        for ep in policy.allowed_endpoints:
            st.code(ep, language=None)
        st.markdown("**Allowed Editable Files:**")
        for fp in policy.allowed_editable_files:
            st.code(fp, language=None)

    if run_audit:
        with st.spinner("Red Agent autonomously auditing all endpoints..."):
            try:
                client = _build_llm_client(mode)
                agent = RedAgent(
                    llm_client=client,
                    app=app,
                    app_file=APP_FILE,
                    max_rounds=max_rounds,
                )
                st.session_state["findings"] = agent.investigate_all(policy)
            except Exception as exc:
                st.error(f"Run failed: {exc}")

    if run_one:
        target = custom_cwe.strip()
        if not target:
            st.warning("Enter a CWE or weakness name in Targeted Mode first.")
        else:
            with st.spinner(f"Red Agent investigating {target}..."):
                try:
                    client = _build_llm_client(mode)
                    agent = RedAgent(
                        llm_client=client,
                        app=app,
                        app_file=APP_FILE,
                        max_rounds=max_rounds,
                    )
                    finding = agent.investigate(target, policy)
                    st.session_state["findings"] = [finding]
                except Exception as exc:
                    st.error(f"Run failed: {exc}")

    if "findings" in st.session_state:
        for f in st.session_state["findings"]:
            _render_finding(f, snippets_by_path)
    else:
        st.info(
            "Select an LLM backend and click **Run Red Agent** (or **Run All 3 CWEs**) in the sidebar to see the live AST inspection, generated PoC payloads, and HTTP evidence."
        )
        st.subheader("Allowlisted Benchmark Endpoints")
        for s in snippets:
            with st.expander(f"{s.http_method} {s.path} — `{s.function_name}()`"):
                st.code(s.source, language="python")


if __name__ == "__main__":
    main()
