"""Phase D evaluation runner for AutoSecOps across CWE-89, CWE-78, and CWE-22."""

import argparse
import json
import os
from pathlib import Path
import time

from autosecops.agents.blue_agent import BlueAgent
from autosecops.agents.red_agent import RedAgent
from autosecops.llm.gemini_client import GeminiClient
from autosecops.llm.mock_client import MockLLMClient
from autosecops.models import CWEClass, DecisionOutcome
from autosecops.orchestrator import Orchestrator
from benchmark_app.main import app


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


def run_evaluation(use_mock: bool = False) -> dict:
    project_root = Path(__file__).resolve().parent.parent
    _load_dotenv(project_root)

    llm = MockLLMClient() if use_mock else GeminiClient()
    red = RedAgent(llm, app, project_root / "benchmark_app" / "main.py", max_rounds=3)
    blue = BlueAgent(llm)
    orch = Orchestrator(project_root=project_root, red_agent=red, blue_agent=blue)

    rows: list[dict] = []
    for cwe in (CWEClass.SQLI, CWEClass.CMDI, CWEClass.PATH_TRAVERSAL):
        t0 = time.perf_counter()
        report = orch.run(cwe)
        elapsed = round(time.perf_counter() - t0, 2)
        rows.append(
            {
                "cwe": cwe.value,
                "reproduced": bool(report.finding and report.finding.reproduced),
                "decision": report.decision.value if report.decision else "NONE",
                "attempts": report.attempts,
                "pytest_passed": bool(
                    report.verification and report.verification.pytest_passed
                ),
                "reattack_blocked": bool(
                    report.verification and report.verification.reattack_blocked
                ),
                "elapsed_sec": elapsed,
                "run_id": report.run_id,
            }
        )

    reproduced_count = sum(1 for r in rows if r["reproduced"])
    pass_count = sum(1 for r in rows if r["decision"] == DecisionOutcome.PASS.value)
    summary = {
        "mode": "mock" if use_mock else "gemini",
        "total_cases": len(rows),
        "reproduced_count": reproduced_count,
        "pass_count": pass_count,
        "human_touchpoints_per_run": 2,
        "results": rows,
    }

    out_path = project_root / "runs" / "eval_summary.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _print_markdown_table(summary: dict) -> None:
    print(f"\n### AutoSecOps Evaluation ({summary['mode']} mode)\n")
    print("| CWE | Reproduced | Decision | Attempts | Pytest | Re-attack Blocked | Time (s) |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
    for r in summary["results"]:
        print(
            f"| {r['cwe']} | {r['reproduced']} | {r['decision']} | "
            f"{r['attempts']} | {r['pytest_passed']} | {r['reattack_blocked']} | {r['elapsed_sec']} |"
        )
    print(
        f"\nSummary: {summary['reproduced_count']}/{summary['total_cases']} reproduced, "
        f"{summary['pass_count']}/{summary['total_cases']} PASS, "
        f"human touchpoints/run = {summary['human_touchpoints_per_run']}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 3-CWE evaluation for AutoSecOps")
    parser.add_argument("--mock", action="store_true", help="Use MockLLMClient")
    args = parser.parse_args()
    summary = run_evaluation(use_mock=args.mock)
    _print_markdown_table(summary)


if __name__ == "__main__":
    main()
