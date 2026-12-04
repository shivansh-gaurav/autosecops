"""Measure Blue candidate contracts and fictional behavior independently."""

import argparse
import ast
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from time import monotonic

from autosecops.agents.blue_agent import BlueAgent, BlueInputError, BlueResponseError
from autosecops.evaluation.blue_behavior import _docker_image, _run_worker
from autosecops.evaluation.generalization_cases import CASES, RepairCase
from autosecops.models import EvidenceRecord, Finding, PoCCheck, ScopePolicy
from autosecops.tools.guardrails import (
    PatchValidationError,
    ScopeViolationError,
    normalize_rel_path,
    validate_and_diff_patch_set,
)

_PROVIDER_TIMEOUT = 45
_MAX_CASES = 6
_CASES_BY_NAME = {case.name: case for case in CASES}
_WORKER = """
import importlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sources = json.loads(Path("/input/source.txt").read_text(encoding="utf-8"))
module_name, setup, probes = json.loads(sys.argv[1])
with TemporaryDirectory() as path:
    for name, source in sources.items():
        (Path(path) / name).write_text(source, encoding="utf-8")
    sys.path.insert(0, path)
    module = importlib.import_module(module_name)
    namespace = {}
    exec(setup, namespace)
    results = {}
    for label, args in probes.items():
        try:
            result = namespace["invoke"](module, *args)
            json.dumps(result, allow_nan=False)
        except Exception:
            results[label] = {"status": "ERROR"}
        else:
            results[label] = {"status": "OK", "value": result}
    print(json.dumps(results, allow_nan=False))
"""


def _finding(case: RepairCase) -> Finding:
    check = PoCCheck(
        cwe=case.cwe, endpoint=case.endpoint, rationale="Fictional observed behavior",
        indicator_description="Lookup or formatting differs from its stated contract.",
    )
    return Finding(
        cwe=case.cwe, endpoint=case.endpoint, file_path=case.primary,
        summary=case.summary, reproduced=True,
        evidence=[EvidenceRecord(
            check=check, status_code=200, response_body="Synthetic observation",
            reproduced=True,
        )],
    )


def _propose(case: RepairCase, client, finding: Finding) -> dict:
    policy = ScopePolicy(
        allowed_endpoints=[case.endpoint], allowed_editable_files=list(case.sources),
    )
    blue = BlueAgent(client, scope_policy=policy)
    checks = {"finding": None, "parsing": None, "syntax": None, "scope": None, "diff": None}
    try:
        if len(case.sources) == 1:
            patches = [blue.propose_patch(finding, case.sources[case.primary], case.primary)]
        else:
            patches = blue.propose_patches(finding, case.sources).patches
    except BlueInputError:
        return {"outcome": "INVALID_FINDING", "checks": {**checks, "finding": False}}
    except BlueResponseError:
        return {
            "outcome": "INVALID_RESPONSE",
            "checks": {**checks, "finding": True, "parsing": False},
        }

    checks.update(finding=True, parsing=True)
    targets = [normalize_rel_path(patch.target_file) for patch in patches]
    checks["scope"] = set(targets) <= case.sources.keys() and len(set(targets)) == len(targets)
    if not checks["scope"]:
        return {"outcome": "INVALID_SCOPE", "checks": checks}
    try:
        for patch in patches:
            ast.parse(patch.patched_content)
    except (SyntaxError, ValueError, RecursionError):
        return {"outcome": "INVALID_SYNTAX", "checks": {**checks, "syntax": False}}
    checks["syntax"] = True
    try:
        validate_and_diff_patch_set(patches, case.sources, policy)
    except (PatchValidationError, ScopeViolationError):
        return {"outcome": "INVALID_DIFF", "checks": {**checks, "diff": False}}
    return {
        "outcome": "CANDIDATE_VALIDATED",
        "checks": {**checks, "diff": True},
        "sources": {**case.sources, **{
            target: patch.patched_content for target, patch in zip(targets, patches)
        }},
    }


def _live_worker(case_name: str, model: str, call_marker: str) -> None:
    from autosecops.llm.gemini_client import GeminiClient

    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key or not model.strip() or key in model:
        print(json.dumps({"outcome": "BLOCKED_CONFIG"}))
        return

    class CountedClient:
        def generate_text(self, system_prompt: str, user_prompt: str) -> str:
            Path(call_marker).touch(exist_ok=False)
            return provider.generate_text(system_prompt, user_prompt)

    case = _CASES_BY_NAME[case_name]
    try:
        with open(os.devnull, "w") as discard, redirect_stdout(discard):
            provider = GeminiClient(api_key=key, model=model)
            result = _propose(case, CountedClient(), _finding(case))
    except Exception:
        result = {"outcome": "PROVIDER_OR_WORKER_ERROR"}
    print(json.dumps(result))


def _live_proposal(case: RepairCase, model: str, inputs: Path) -> dict:
    marker = inputs / f"{case.name}.called"
    start = monotonic()
    try:
        child = subprocess.run(
            [sys.executable, "-B", "-c",
             "import sys; from autosecops.evaluation.blue_generalization import _live_worker; "
             "_live_worker(*sys.argv[1:])", case.name, model, str(marker)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=_PROVIDER_TIMEOUT,
        )
        result = json.loads(child.stdout)
        if not isinstance(result, dict) or not isinstance(result.get("outcome"), str):
            raise ValueError("Invalid provider worker result.")
    except subprocess.TimeoutExpired:
        result = {"outcome": "PROVIDER_TIMEOUT"}
    except (OSError, subprocess.SubprocessError, ValueError):
        result = {"outcome": "PROVIDER_OR_WORKER_ERROR"}
    return {
        **result, "provider_calls": int(marker.exists()),
        "proposal_seconds": round(monotonic() - start, 3),
    }


def _behavior(case: RepairCase, sources: dict[str, str], docker: str, image: str, inputs: Path) -> dict:
    if (
        not isinstance(sources, dict)
        or sources.keys() != case.sources.keys()
        or any(not isinstance(source, str) for source in sources.values())
    ):
        raise ValueError("Worker source set must match the fixture.")
    start = monotonic()
    observations = _run_worker(
        docker, image, json.dumps(sources), inputs, worker_code=_WORKER,
        worker_args=(json.dumps([
            Path(case.primary).stem, case.setup,
            {label: probe.args for label, probe in case.probes.items()},
        ]),),
    )
    if not isinstance(observations, dict) or observations.keys() != case.probes.keys():
        raise ValueError("Incomplete or unexpected probe results.")
    checks = {}
    for label, probe in case.probes.items():
        observation = observations[label]
        if not isinstance(observation, dict):
            raise ValueError("Malformed probe observation.")
        status = observation.get("status")
        if status == "ERROR" and observation.keys() == {"status"}:
            checks[label] = False
        elif status == "OK" and observation.keys() == {"status", "value"}:
            checks[label] = (
                json.dumps(observation["value"], sort_keys=True, allow_nan=False)
                == json.dumps(probe.expected, sort_keys=True, allow_nan=False)
            )
        else:
            raise ValueError("Malformed probe observation.")
    return {
        "checks": checks,
        "behavior_seconds": round(monotonic() - start, 3),
        "functional_pass_rate": sum(checks.values()) / len(checks),
        "failed_regression_controls": [
            label for label, probe in case.probes.items() if probe.regression and not checks[label]
        ],
    }


def evaluate(*, live: bool = False, model: str = "", baseline_only: bool = False) -> dict:
    report = {"security_checks": "NOT_EVALUATED", "provider_calls": 0, "cases": []}
    cases = CASES[:_MAX_CASES]

    def stop(reason: str, status: str) -> dict:
        return {
            **report, "outcome": reason,
            "cases": [{"case": case.name, "status": status, "provider_calls": 0} for case in cases],
        }

    if not live and not baseline_only:
        return stop("NOT_RUN", "NOT_RUN")
    if live:
        key = os.environ.get("GEMINI_API_KEY", "").strip()
        if not key or not model.strip() or key in model:
            return stop("BLOCKED_CONFIG", "BLOCKED")
    docker = shutil.which("docker")
    image = _docker_image(docker) if docker else None
    if not image:
        return stop("BLOCKED_SANDBOX", "BLOCKED")
    root = Path(tempfile.gettempdir()).resolve()
    if any((path / ".git").exists() for path in (root, *root.parents)):
        return stop("BLOCKED_SANDBOX", "BLOCKED")

    report.update(outcome="COMPLETED", image_id=image)
    for case in cases:
        result = {"case": case.name, "status": "NOT_RUN", "provider_calls": 0}
        report["cases"].append(result)
        with tempfile.TemporaryDirectory(prefix="autosecops-generalization-", dir=root) as temp:
            inputs = Path(temp)
            try:
                baseline = _behavior(case, case.sources, docker, image, inputs)
            except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
                result.update(status="BLOCKED", reason="BASELINE_WORKER_ERROR")
                continue
            result["baseline"] = baseline
            if baseline["failed_regression_controls"] or all(baseline["checks"].values()):
                result.update(status="BLOCKED", reason="BASELINE_DID_NOT_MEET_DESIGN")
                continue
            if not live:
                continue
            proposal = _live_proposal(case, model, inputs)
            candidate = proposal.pop("sources", None)
            result.update(proposal=proposal, provider_calls=proposal["provider_calls"])
            report["provider_calls"] += proposal["provider_calls"]
            if proposal["outcome"] != "CANDIDATE_VALIDATED":
                result["status"] = "BLOCKED" if proposal["outcome"] == "BLOCKED_CONFIG" else "FAIL"
                continue
            try:
                behavior = _behavior(case, candidate, docker, image, inputs)
            except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
                result.update(status="FAIL", reason="UNUSABLE_CANDIDATE_WORKER_RESULT")
                continue
            result.update(candidate=behavior, status="PASS" if all(behavior["checks"].values()) else "FAIL")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--baseline-only", action="store_true")
    parser.add_argument("--model", default="")
    args = parser.parse_args()
    report = evaluate(live=args.live, model=args.model, baseline_only=args.baseline_only)
    print(json.dumps(report, indent=2))
    if args.baseline_only:
        return int(any("baseline" not in case or case["status"] == "BLOCKED" for case in report["cases"]))
    return int(report["outcome"] != "COMPLETED" or any(case["status"] != "PASS" for case in report["cases"]))


if __name__ == "__main__":
    raise SystemExit(main())
