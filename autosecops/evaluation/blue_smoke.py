"""Run one opt-in Blue candidate check using fictional inputs."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from time import monotonic

from autosecops.agents.blue_agent import BlueAgent, LLMClient
from autosecops.models import CWEClass, EvidenceRecord, Finding, PoCCheck, ScopePolicy
from autosecops.tools.guardrails import (
    PatchValidationError,
    ScopeViolationError,
    validate_and_diff_patch,
)


_TIMEOUT_SECONDS = 60
_SELECTED_CASE = CWEClass.SQLI
_FIXTURE_LABELS = {
    CWEClass.SQLI: "synthetic-sqli",
    CWEClass.CMDI: "synthetic-cmdi",
    CWEClass.PATH_TRAVERSAL: "synthetic-path-traversal",
    CWEClass.SSRF: "synthetic-ssrf",
    CWEClass.IDOR: "synthetic-idor",
    CWEClass.BROKEN_ACCESS_CONTROL: "synthetic-broken-access-control",
    CWEClass.DEPENDENCY_CVE: "synthetic-dependency-cve",
}
# Fictional observations, not evidence from Red or an executed application.
_FIXTURES = {
    CWEClass.SQLI: (
        "/synthetic/directory",
        "synthetic/directory.py",
        "def lookup(db, name):\n"
        "    query = f\"SELECT name FROM directory WHERE name = '{name}'\"\n"
        "    return db.execute(query).fetchall()\n",
        "A fictional directory lookup returned more rows than expected.",
    ),
    CWEClass.CMDI: (
        "/synthetic/labels",
        "synthetic/labels.py",
        "import subprocess\n\n"
        "def display(label):\n"
        "    return subprocess.getoutput(f'echo {label}')\n",
        "A fictional label formatter treated label text as shell syntax.",
    ),
    CWEClass.PATH_TRAVERSAL: (
        "/synthetic/catalog",
        "synthetic/catalog.py",
        "def read_entry(root, name):\n"
        "    return (root / name).read_text(encoding='utf-8')\n",
        "A fictional catalog returned an entry outside its assigned directory.",
    ),
    CWEClass.SSRF: (
        "/synthetic/preview",
        "synthetic/preview.py",
        "import urllib.request\n\n"
        "def fetch_preview(url):\n"
        "    return urllib.request.urlopen(url).read().decode('utf-8')\n",
        "A fictional preview endpoint fetched an internal metadata address.",
    ),
    CWEClass.IDOR: (
        "/synthetic/invoices",
        "synthetic/invoices.py",
        "def get_invoice(store, invoice_id, current_user):\n"
        "    return store.get(invoice_id)\n",
        "A fictional invoice endpoint returned another user's record.",
    ),
    CWEClass.BROKEN_ACCESS_CONTROL: (
        "/synthetic/admin",
        "synthetic/admin.py",
        "def list_audit_events(events, current_user):\n"
        "    return list(events)\n",
        "A fictional admin endpoint exposed audit events without an admin role check.",
    ),
    CWEClass.DEPENDENCY_CVE: (
        "/synthetic/deps",
        "synthetic/deps.py",
        "def parse_config(raw_yaml):\n"
        "    import yaml\n"
        "    return yaml.load(raw_yaml, Loader=yaml.Loader)\n",
        "A fictional config loader used an unsafe YAML loader pattern.",
    ),
}


def _fixture(cwe: CWEClass) -> tuple[Finding, str, ScopePolicy]:
    endpoint, target, source, observation = _FIXTURES[cwe]
    finding = Finding(
        cwe=cwe,
        endpoint=endpoint,
        file_path=target,
        summary=observation,
        reproduced=True,
        evidence=[
            EvidenceRecord(
                check=PoCCheck(
                    cwe=cwe,
                    endpoint=endpoint,
                    rationale="Synthetic fixture for candidate generation.",
                    indicator_description=observation,
                ),
                status_code=200,
                response_body=observation,
                reproduced=True,
                notes="Fictional observation. No Red run or request was executed.",
            )
        ],
    )
    return finding, source, ScopePolicy(
        allowed_endpoints=[endpoint], allowed_editable_files=[target], max_diff_lines=40
    )


def _evaluate(client: LLMClient, cwe: CWEClass = _SELECTED_CASE) -> dict:
    finding, source, policy = _fixture(cwe)
    checks = {"syntax": None, "scope": None, "diff": None}
    result = {"outcome": "PATCH_VALIDATION_FAILED", "checks": checks}
    agent = BlueAgent(client, scope_policy=policy)
    try:
        candidate = agent.propose_patch(finding, source, finding.file_path)
    except ValueError:
        return {**result, "stage": "candidate_response"}
    except Exception:
        return {**result, "outcome": "PROVIDER_ERROR", "stage": "generation"}

    result["candidate"] = candidate.model_dump(mode="json")
    try:
        diff = validate_and_diff_patch(
            candidate.target_file, source, candidate.patched_content, policy
        )
    except ScopeViolationError:
        checks["scope"] = False
    except PatchValidationError as exc:
        checks["scope"] = True
        checks["syntax"] = not isinstance(exc.__cause__, SyntaxError)
        if checks["syntax"]:
            checks["diff"] = False
    else:
        checks.update(syntax=True, scope=True, diff=True)
        return {**result, "outcome": "CANDIDATE_VALIDATED", "diff": diff}
    return {**result, "stage": "guardrails"}


def _live_worker(model: str, cwe_value: str = _SELECTED_CASE.value) -> None:
    # Import the provider only in the explicitly enabled live worker.
    from autosecops.llm.gemini_client import GeminiClient

    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key or not model.strip() or key in model:
        print(json.dumps({"outcome": "BLOCKED_CONFIG"}))
        return
    try:
        client = GeminiClient(api_key=key, model=model)
    except Exception:
        print(json.dumps({"outcome": "PROVIDER_ERROR", "stage": "client_setup"}))
        return
    result = _evaluate(client, CWEClass(cwe_value))
    print(json.dumps(result))


def _run_live(model: str, cwe: CWEClass = _SELECTED_CASE) -> dict:
    try:
        worker = subprocess.run(
            [
                sys.executable, "-c",
                "import sys; from autosecops.evaluation.blue_smoke import _live_worker; "
                "_live_worker(sys.argv[2], sys.argv[1])",
                cwe.value,
                model,
            ],
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        return json.loads(worker.stdout)
    except subprocess.TimeoutExpired:
        return {"outcome": "TIMEOUT"}
    except (OSError, subprocess.CalledProcessError, ValueError):
        return {"outcome": "PROVIDER_ERROR", "stage": "worker"}


def _save_result(report: dict, candidate: dict | None, diff: str | None) -> Path:
    temp_root = Path(tempfile.gettempdir()).resolve()
    if any((parent / ".git").exists() for parent in (temp_root, *temp_root.parents)):
        raise ValueError("Evaluation output requires a temporary directory outside the checkout.")
    output = Path(tempfile.mkdtemp(prefix="autosecops-blue-smoke-", dir=temp_root))
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if candidate is not None:
        (output / "candidate.json").write_text(
            json.dumps(candidate, indent=2) + "\n", encoding="utf-8"
        )
    if diff is not None:
        (output / "candidate.diff").write_text(diff, encoding="utf-8")
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Request one Gemini candidate.")
    parser.add_argument("--model", help="Explicit Gemini model identifier for live mode.")
    parser.add_argument(
        "--cwe",
        choices=[c.value for c in CWEClass],
        default=_SELECTED_CASE.value,
        help="Synthetic CWE fixture to evaluate (default: CWE-89).",
    )
    args = parser.parse_args(argv)
    if not args.live:
        print(json.dumps({"outcome": "SKIPPED", "reason": "Live mode requires --live."}))
        return 0

    cwe = CWEClass(args.cwe)
    model = (args.model or "").strip()
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    missing = [name for name, value in (("--model", model), ("GEMINI_API_KEY", key)) if not value]
    if missing or key in model:
        print(json.dumps({"outcome": "BLOCKED_CONFIG", "missing": missing}))
        return 2

    start = monotonic()
    result = _run_live(model) if cwe == _SELECTED_CASE else _run_live(model, cwe)
    candidate = result.pop("candidate", None)
    diff = result.pop("diff", None)
    # Discard artifacts that unexpectedly contain the active credential.
    if key in json.dumps(candidate, ensure_ascii=False) or (diff and key in diff):
        candidate = diff = None
        result["artifacts_withheld"] = True
    report = {
        "fixture": _FIXTURE_LABELS[cwe],
        "model": model,
        "elapsed_seconds": round(monotonic() - start, 3),
        "checks": {"syntax": None, "scope": None, "diff": None},
        **result,
    }
    try:
        output = _save_result(report, candidate, diff)
    except (OSError, ValueError):
        print(json.dumps({**report, "outcome": "OUTPUT_ERROR", "evaluation_outcome": report["outcome"]}))
        return 1
    print(json.dumps({**report, "output_directory": str(output)}))
    return 0 if report["outcome"] == "CANDIDATE_VALIDATED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
