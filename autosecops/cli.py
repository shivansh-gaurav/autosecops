"""CLI entry point for AutoSecOps workflow execution, review, and rollback."""

import argparse
import os
from pathlib import Path
import sys

from autosecops.agents.blue_agent import BlueAgent
from autosecops.agents.red_agent import RedAgent
from autosecops.llm.gemini_client import GeminiClient
from autosecops.llm.mock_client import MockLLMClient
from autosecops.models import CWEClass, DecisionOutcome
from autosecops.orchestrator import Orchestrator
from autosecops.tools.target_loader import (
    build_scope_policy,
    discover_app_file,
    load_fastapi_app,
)


def _load_dotenv(project_root: Path) -> None:
    env_file = project_root / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="autosecops", description="AutoSecOps CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run investigate -> patch -> verify workflow")
    run_cmd.add_argument(
        "--cwe",
        choices=[c.value for c in CWEClass],
        default=CWEClass.SQLI.value,
        help="Target CWE class",
    )
    run_cmd.add_argument(
        "--target-dir",
        default=None,
        help="Path to target FastAPI repository (defaults to current AutoSecOps benchmark)",
    )
    run_cmd.add_argument(
        "--app-file",
        default=None,
        help="Relative path to FastAPI app file inside target-dir (auto-discovered if omitted)",
    )
    run_cmd.add_argument("--mock", action="store_true", help="Use MockLLMClient")
    run_cmd.add_argument(
        "--non-interactive",
        action="store_true",
        help="Skip approval prompt (leave repo untouched)",
    )

    rb_cmd = sub.add_parser("rollback", help="Rollback an exported patch by run_id")
    rb_cmd.add_argument("--run-id", required=True, help="Run ID to roll back")
    rb_cmd.add_argument("--target-dir", default=None, help="Target FastAPI repository path")

    args = parser.parse_args(argv)
    autosecops_root = Path(__file__).resolve().parent.parent
    _load_dotenv(autosecops_root)
    target_root = Path(args.target_dir).resolve() if args.target_dir else autosecops_root

    if args.command == "rollback":
        app_file = discover_app_file(target_root)
        target_app = load_fastapi_app(target_root, app_file)
        orch = Orchestrator(
            project_root=target_root,
            red_agent=RedAgent(MockLLMClient(), target_app, app_file),
            blue_agent=BlueAgent(MockLLMClient()),
        )
        restored = orch.rollback(args.run_id)
        print(f"Rolled back: {restored}")
        return 0

    app_file = (
        (target_root / args.app_file).resolve()
        if args.app_file
        else discover_app_file(target_root)
    )
    rel_app_path = app_file.relative_to(target_root).as_posix()
    target_app = load_fastapi_app(target_root, app_file)
    policy = build_scope_policy(target_root, app_file)

    llm = MockLLMClient() if args.mock else GeminiClient()
    red = RedAgent(llm, target_app, app_file, rel_app_path=rel_app_path)
    blue = BlueAgent(llm, allowed_files=set(policy.allowed_editable_files))
    orch = Orchestrator(
        project_root=target_root, red_agent=red, blue_agent=blue, policy=policy
    )

    report = orch.run(CWEClass(args.cwe))
    print(f"\n=== AutoSecOps Run: {report.run_id} ===")
    print(f"Decision: {report.decision.value if report.decision else 'NONE'} | Attempts: {report.attempts}")
    if report.finding:
        print(f"Finding: {report.finding.cwe} @ {report.finding.endpoint} (reproduced={report.finding.reproduced})")
        print(f"Summary: {report.finding.summary}")
    if report.patch and report.patch.unified_diff:
        print("\n--- Candidate Unified Diff ---")
        print(report.patch.unified_diff)
    if report.verification:
        print(
            f"Verification: pytest_passed={report.verification.pytest_passed}, "
            f"reattack_blocked={report.verification.reattack_blocked}"
        )
        if report.verification.reattack_details:
            print(f"Re-attack: {report.verification.reattack_details}")

    if report.decision == DecisionOutcome.PASS and not args.non_interactive:
        choice = input("\nApprove & export patch? [a]pprove / [r]eject: ").strip().lower()
        if choice in {"a", "approve", "y", "yes"}:
            backup = orch.approve_and_export(report)
            print(f"Patch exported! Backup saved at: {backup}")
            print(f"To undo: python -m autosecops.cli rollback --run-id {report.run_id}")
        else:
            orch.reject_patch(report)
            print("Patch rejected. Repository left untouched.")

    return 0 if report.decision == DecisionOutcome.PASS else 1


if __name__ == "__main__":
    sys.exit(main())
