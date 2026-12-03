"""AutoSecOps — Clean, product-grade Streamlit UI for autonomous security & patching."""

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
from autosecops.tools.target_loader import (
    build_scope_policy,
    discover_app_file,
    load_fastapi_app,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SHOP_ROOT = PROJECT_ROOT.parent.parent / "2026-12-04" / "sample_shop_api"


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
    if mode == "Gemini AI (Live)":
        _load_dotenv_if_present()
        return GeminiClient()
    return MockLLMClient()


def _build_orchestrator(
    mode: str,
    policy: ScopePolicy,
    target_root: Path,
    target_app,
    app_file: Path,
) -> Orchestrator:
    client = _build_llm_client(mode)
    rel_app_path = app_file.resolve().relative_to(target_root.resolve()).as_posix()
    red = RedAgent(
        llm_client=client,
        app=target_app,
        app_file=app_file,
        rel_app_path=rel_app_path,
        max_rounds=3,
    )
    blue = BlueAgent(llm_client=client, allowed_files=set(policy.allowed_editable_files))
    return Orchestrator(
        project_root=target_root,
        red_agent=red,
        blue_agent=blue,
        policy=policy,
    )


def _cwe_str(finding: Finding) -> str:
    return finding.cwe.value if hasattr(finding.cwe, "value") else str(finding.cwe)


def _render_patch_review(
    report: RunReport,
    mode: str,
    policy: ScopePolicy,
    target_root: Path,
    target_app,
    app_file: Path,
) -> None:
    if report.decision == DecisionOutcome.PASS:
        st.success(
            f"Verified Fix Ready (Attempt {report.attempts}) — Functional tests pass & attack is blocked."
        )
    elif report.decision == DecisionOutcome.FAIL:
        st.error(f"Auto-Fix Failed after {report.attempts} attempt(s).")
    else:
        st.warning(f"Status: {report.decision.value if report.decision else 'INCONCLUSIVE'}")

    if report.patch:
        st.markdown(f"**Fix Summary:** {report.patch.rationale}")
        if report.patch.unified_diff:
            st.code(report.patch.unified_diff, language="diff")

    if report.verification:
        m1, m2, m3 = st.columns(3)
        m1.metric("Syntax & Scope", "OK" if (report.verification.syntax_ok and report.verification.scope_ok) else "FAIL")
        m2.metric("App Tests (pytest)", "PASS" if report.verification.pytest_passed else "FAIL")
        m3.metric("Re-attack Blocked", "YES" if report.verification.reattack_blocked else "NO")

    if report.decision == DecisionOutcome.PASS:
        b1, b2, b3 = st.columns(3)
        if b1.button("Approve & Apply Fix", key=f"approve_{report.run_id}", type="primary", use_container_width=True):
            orch = _build_orchestrator(mode, policy, target_root, target_app, app_file)
            backup = orch.approve_and_export(report)
            st.success(f"Applied to codebase! Backup saved: `{backup.name}`")
        if b2.button("Reject", key=f"reject_{report.run_id}", use_container_width=True):
            orch = _build_orchestrator(mode, policy, target_root, target_app, app_file)
            orch.reject_patch(report)
            st.info("Rejected. Code left unchanged.")
        if b3.button("Undo / Rollback", key=f"rollback_{report.run_id}", use_container_width=True):
            try:
                orch = _build_orchestrator(mode, policy, target_root, target_app, app_file)
                restored = orch.rollback(report.run_id)
                st.warning(f"Restored `{restored.name}` to original version.")
            except Exception as exc:
                st.error(f"Rollback unavailable: {exc}")


def _render_issue_card(
    idx: int,
    finding: Finding,
    snippets_by_path: dict,
    mode: str,
    policy: ScopePolicy,
    target_root: Path,
    target_app,
    app_file: Path,
) -> None:
    cwe = _cwe_str(finding)
    status_icon = "🔴 CONFIRMED" if finding.reproduced else "⚪ NOT REPRODUCED"
    reports = st.session_state.setdefault("reports", {})
    has_pass = (
        str(idx) in reports
        and (
            reports[str(idx)].decision
            if isinstance(reports[str(idx)], RunReport)
            else reports[str(idx)].get("decision")
        )
        == DecisionOutcome.PASS.value
    )
    header_suffix = "  |  ✅ VERIFIED FIX READY" if has_pass else ""

    with st.expander(
        f"{status_icon}  •  {cwe} on `{finding.endpoint}`{header_suffix}",
        expanded=finding.reproduced,
    ):
        st.markdown(f"**What's wrong:** {finding.summary}")

        tab_proof, tab_code, tab_fix = st.tabs(
            ["Attack Proof", "Source Code", "Auto-Fix & Verify"]
        )

        with tab_proof:
            reproduced_evs = [e for e in finding.evidence if e.reproduced]
            shown_evs = reproduced_evs or finding.evidence
            for c_idx, ev in enumerate(shown_evs, start=1):
                payload_str = json.dumps(ev.check.params or ev.check.json_body or {})
                st.markdown(
                    f"**Test #{c_idx}:** `{ev.check.method} {ev.check.endpoint}` with `{payload_str}` → **HTTP {ev.status_code}**"
                )
                st.caption(ev.notes)
                st.code(ev.response_body[:600], language="json")

        with tab_code:
            snippet = snippets_by_path.get(finding.endpoint)
            if snippet:
                st.caption(
                    f"`{finding.file_path}` • `{snippet.function_name}()` • lines {snippet.start_line}–{snippet.end_line}"
                )
                st.code(snippet.source, language="python")
            else:
                st.info("Source snippet unavailable.")

        with tab_fix:
            if not finding.reproduced:
                st.info("Auto-fix only runs on confirmed (reproduced) vulnerabilities.")
            else:
                if st.button(
                    "Generate Fix & Verify in Sandbox",
                    key=f"fix_{idx}_{cwe}_{finding.endpoint}",
                    type="primary",
                ):
                    with st.spinner("Blue Agent writing minimal fix & Orchestrator running pytest + re-attack..."):
                        try:
                            orch = _build_orchestrator(
                                mode, policy, target_root, target_app, app_file
                            )
                            rep = orch.patch_and_verify_finding(finding)
                            reports[str(idx)] = rep.model_dump(mode="json")
                        except Exception as exc:
                            st.error(f"Verification failed: {exc}")

                if str(idx) in reports:
                    rep_obj = RunReport.model_validate(reports[str(idx)])
                    _render_patch_review(
                        rep_obj, mode, policy, target_root, target_app, app_file
                    )


def main() -> None:
    st.set_page_config(
        page_title="AutoSecOps",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("AutoSecOps")
    st.caption("Autonomous Vulnerability Discovery, Patching & Verification for FastAPI")

    with st.sidebar:
        st.header("1. Choose Project")
        presets = {"Built-in Benchmark": str(PROJECT_ROOT)}
        if SAMPLE_SHOP_ROOT.exists():
            presets["Sample Shop API (External Demo)"] = str(SAMPLE_SHOP_ROOT)
        presets["Custom Local Folder..."] = "custom"

        choice = st.selectbox("Target FastAPI App", list(presets.keys()))
        if presets[choice] == "custom":
            target_dir_input = st.text_input(
                "Folder Path",
                value=str(PROJECT_ROOT),
            )
        else:
            target_dir_input = presets[choice]

        mode = st.radio(
            "AI Engine",
            ["Gemini AI (Live)", "Offline Demo Mode"],
            index=0,
        )

        scan_clicked = st.button(
            "Scan & Find Vulnerabilities",
            type="primary",
            use_container_width=True,
        )

    target_root = Path(target_dir_input).expanduser().resolve()
    try:
        app_file = discover_app_file(target_root)
        target_app = load_fastapi_app(target_root, app_file)
        policy = build_scope_policy(target_root, app_file)
        snippets = inspect_fastapi_routes(app_file, allowed_endpoints=policy.allowed_endpoints)
        snippets_by_path = {s.path: s for s in snippets}
    except Exception as exc:
        st.error(f"Could not load FastAPI project at `{target_root}`: {exc}")
        return

    with st.sidebar:
        st.divider()
        st.caption(f"**App:** `{app_file.relative_to(target_root).as_posix()}`")
        st.caption(f"**Routes:** {len(snippets)} discovered")
        with st.expander("Safety Policy (Scope)", expanded=False):
            st.write("Allowed endpoints:", policy.allowed_endpoints)
            st.write("Editable files:", policy.allowed_editable_files)

    if scan_clicked:
        st.session_state["reports"] = {}
        st.session_state["scanned_root"] = str(target_root)
        with st.spinner("Red Agent scanning endpoints and running live proof-of-concept checks..."):
            try:
                client = _build_llm_client(mode)
                agent = RedAgent(
                    llm_client=client,
                    app=target_app,
                    app_file=app_file,
                    rel_app_path=app_file.relative_to(target_root).as_posix(),
                    max_rounds=3,
                )
                raw_findings = agent.investigate_all(policy)
                st.session_state["findings"] = [
                    f.model_dump(mode="json") for f in raw_findings
                ]
            except Exception as exc:
                st.error(f"Scan failed: {exc}")

    # Top KPI summary bar
    raw_findings_state = st.session_state.get("findings", [])
    findings: list[Finding] = [
        f if isinstance(f, Finding) else Finding.model_validate(f)
        for f in raw_findings_state
    ]
    reports_state: dict = st.session_state.get("reports", {})
    confirmed = sum(1 for f in findings if f.reproduced)
    verified_fixes = sum(
        1
        for r in reports_state.values()
        if (r.decision if isinstance(r, RunReport) else r.get("decision")) == DecisionOutcome.PASS.value
    )

    k1, k2, k3 = st.columns(3)
    k1.metric("Endpoints Scanned", len(snippets))
    k2.metric("Confirmed Bugs", confirmed)
    k3.metric("Verified Fixes Ready", verified_fixes)

    tab_issues, tab_routes = st.tabs(["Security Findings & Fixes", "Discovered Endpoints"])

    with tab_issues:
        if not findings:
            st.info(
                "Select a FastAPI project in the sidebar and click **Scan & Find Vulnerabilities** to start."
            )
        else:
            for idx, f in enumerate(findings):
                _render_issue_card(
                    idx, f, snippets_by_path, mode, policy, target_root, target_app, app_file
                )

    with tab_routes:
        route_rows = [
            {
                "Method": s.http_method,
                "Endpoint": s.path,
                "Function": f"{s.function_name}()",
                "Lines": f"{s.start_line}–{s.end_line}",
            }
            for s in snippets
        ]
        st.table(route_rows)


if __name__ == "__main__":
    main()
