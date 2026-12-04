"""Measure Blue candidate contracts and fictional behavior independently."""

import argparse
import ast
from contextlib import redirect_stdout
from difflib import unified_diff
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from time import monotonic

from autosecops.agents.blue_agent import BlueAgent, BlueInputError, BlueResponseError
from autosecops.evaluation.blue_behavior import _docker_image, _run_worker
from autosecops.evaluation.generalization_artifacts import RunArtifacts, source_hashes, write_private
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
_API_ERROR_CODES = frozenset({
    "ABORTED", "ALREADY_EXISTS", "CANCELLED", "DATA_LOSS", "DEADLINE_EXCEEDED",
    "FAILED_PRECONDITION", "INTERNAL", "INVALID_ARGUMENT", "NOT_FOUND", "OUT_OF_RANGE",
    "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "UNAUTHENTICATED", "UNAVAILABLE",
    "UNIMPLEMENTED", "UNKNOWN",
})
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


def _propose(
    case: RepairCase, client, finding: Finding, evidence: dict | None = None,
) -> dict:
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
    if evidence is not None:
        evidence["parsed_candidate"] = [
            {
                "target": target,
                "source": patch.patched_content,
                "diff": "".join(unified_diff(
                    case.sources[target].splitlines(keepends=True),
                    patch.patched_content.splitlines(keepends=True),
                    fromfile=f"a/{target}", tofile=f"b/{target}",
                )),
            }
            for target, patch in zip(targets, patches)
        ]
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


def _provider_diagnostic(exc: Exception, stage: str, start: float, credential: str) -> dict:
    name = type(exc).__name__
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) or (
        credential and credential in name
    ):
        name = "Exception"
    diagnostic = {
        "exception_class": name,
        "stage": stage,
        "elapsed_seconds": round(monotonic() - start, 3),
    }
    response = getattr(exc, "response", None)
    api_code = getattr(exc, "code", None)
    for code in (getattr(exc, "status_code", None), getattr(response, "status_code", None), api_code):
        if type(code) is int and 100 <= code <= 599:
            diagnostic["status_code"] = code
            return diagnostic
    for code in (api_code, getattr(exc, "status", None)):
        if type(code) is str and code in _API_ERROR_CODES and code != credential:
            diagnostic["status_code"] = code
            break
    return diagnostic


def _live_worker(
    case_name: str, model: str, call_marker: str, artifact_dir: str = "",
) -> None:
    from autosecops.llm.gemini_client import GeminiClient

    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key or not model.strip() or key in model:
        print(json.dumps({"outcome": "BLOCKED_CONFIG"}))
        return

    evidence = {} if artifact_dir else None

    class ProviderCallError(Exception):
        """Carry only allowlisted diagnostic fields out of the provider boundary."""

        def __init__(self, diagnostic: dict):
            self.diagnostic = diagnostic

    class CountedClient:
        def generate_text(self, system_prompt: str, user_prompt: str) -> str:
            if artifact_dir:
                write_private(
                    Path(artifact_dir) / f"{case_name}.prompt.json",
                    {"system_prompt": system_prompt, "user_prompt": user_prompt}, key,
                )
            Path(call_marker).touch(exist_ok=False)
            start = monotonic()
            try:
                return provider.generate_text(system_prompt, user_prompt)
            except Exception as exc:
                raise ProviderCallError(_provider_diagnostic(exc, "invocation", start, key)) from None

    case = _CASES_BY_NAME[case_name]
    try:
        with open(os.devnull, "w") as discard, redirect_stdout(discard):
            start = monotonic()
            try:
                provider = GeminiClient(api_key=key, model=model)
            except Exception as exc:
                raise ProviderCallError(_provider_diagnostic(exc, "setup", start, key)) from None
            result = _propose(case, CountedClient(), _finding(case), evidence)
    except ProviderCallError as exc:
        result = {"outcome": "PROVIDER_ERROR", "provider_error": exc.diagnostic}
    except Exception:
        result = {"outcome": "WORKER_ERROR"}
    if evidence is not None:
        result["evidence"] = evidence
    print(json.dumps(result))


def _live_proposal(
    case: RepairCase, model: str, inputs: Path, artifacts: RunArtifacts | None = None,
) -> dict:
    marker = inputs / f"{case.name}.called"
    start = monotonic()
    try:
        child = subprocess.run(
            [sys.executable, "-B", "-c",
             "import sys; from autosecops.evaluation.blue_generalization import _live_worker; "
             "_live_worker(*sys.argv[1:])", case.name, model, str(marker),
             str(artifacts.directory) if artifacts else ""],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=_PROVIDER_TIMEOUT,
        )
        result = json.loads(child.stdout)
        if not isinstance(result, dict) or not isinstance(result.get("outcome"), str):
            raise ValueError("Invalid provider worker result.")
    except subprocess.TimeoutExpired as exc:
        result = {
            "outcome": "PROVIDER_TIMEOUT",
            "provider_error": _provider_diagnostic(exc, "worker_deadline", start, ""),
        }
    except (OSError, subprocess.SubprocessError, ValueError):
        result = {"outcome": "WORKER_ERROR"}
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
    diagnostics = {}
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
        diagnostics[label] = {
            "expected": probe.expected,
            "actual": observation,
            "outcome": "EXCEPTION" if status == "ERROR" else "PASS" if checks[label] else "WRONG_RESULT",
        }
    return {
        "checks": checks,
        "diagnostics": diagnostics,
        "behavior_seconds": round(monotonic() - start, 3),
        "functional_pass_rate": sum(checks.values()) / len(checks),
        "failed_regression_controls": [
            label for label, probe in case.probes.items() if probe.regression and not checks[label]
        ],
    }


def evaluate(
    *, live: bool = False, model: str = "", baseline_only: bool = False,
    output_dir: Path | None = None, case_name: str | None = None,
) -> dict:
    cases = tuple(case for case in CASES if case_name is None or case.name == case_name)[:_MAX_CASES]
    if case_name is not None and not cases:
        raise ValueError("Unknown evaluation case.")
    artifacts = None
    if output_dir is not None:
        mode = "live" if live else "baseline-only" if baseline_only else "not-run"
        artifacts = RunArtifacts(output_dir, model, [case.name for case in cases], mode=mode)
    report = _evaluate(live, model, baseline_only, artifacts, cases)
    if artifacts is not None:
        report["artifact_directory"] = str(artifacts.directory)
        artifacts.finish(report)
    return report


def _evaluate(
    live: bool, model: str, baseline_only: bool, artifacts: RunArtifacts | None,
    cases: tuple[RepairCase, ...],
) -> dict:
    report = {"security_checks": "NOT_EVALUATED", "provider_calls": 0, "cases": []}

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
        evidence = {
            "fixture_source_sha256": source_hashes(case.sources, artifacts.credential),
            "expected": {label: probe.expected for label, probe in case.probes.items()},
        } if artifacts else {}
        try:
            with tempfile.TemporaryDirectory(prefix="autosecops-generalization-", dir=root) as temp:
                _evaluate_case(case, live, model, docker, image, Path(temp), result, evidence, artifacts)
            report["provider_calls"] += result["provider_calls"]
        finally:
            if artifacts:
                artifacts.write(f"{case.name}.json", {**result, "evidence": evidence})
    return report


def _evaluate_case(
    case: RepairCase, live: bool, model: str, docker: str, image: str, inputs: Path,
    result: dict, evidence: dict, artifacts: RunArtifacts | None,
) -> None:
    start = monotonic()
    try:
        baseline = _behavior(case, case.sources, docker, image, inputs)
    except subprocess.TimeoutExpired:
        result.update(status="BLOCKED", reason="BASELINE_TIMEOUT")
        return
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        result.update(status="BLOCKED", reason="BASELINE_WORKER_ERROR")
        return
    finally:
        if artifacts:
            evidence["baseline_elapsed_seconds"] = round(monotonic() - start, 3)
    baseline_diagnostics = baseline.pop("diagnostics", None)
    if artifacts:
        evidence["baseline_checks"] = baseline_diagnostics
    result["baseline"] = baseline
    if baseline["failed_regression_controls"] or all(baseline["checks"].values()):
        result.update(status="BLOCKED", reason="BASELINE_DID_NOT_MEET_DESIGN")
        return
    if not live:
        return

    proposal = _live_proposal(case, model, inputs, artifacts) if artifacts else _live_proposal(
        case, model, inputs,
    )
    candidate = proposal.pop("sources", None)
    proposal_evidence = proposal.pop("evidence", {})
    if artifacts:
        evidence.update(proposal_evidence)
        parsed = evidence.get("parsed_candidate", [])
        sources = candidate if isinstance(candidate, dict) else {
            patch["target"]: patch["source"] for patch in parsed
        }
        if sources:
            evidence["candidate_source_sha256"] = source_hashes(sources, artifacts.credential)
    result.update(proposal=proposal, provider_calls=proposal["provider_calls"])
    if proposal["outcome"] != "CANDIDATE_VALIDATED":
        result["status"] = "BLOCKED" if proposal["outcome"] == "BLOCKED_CONFIG" else "FAIL"
        return
    start = monotonic()
    try:
        behavior = _behavior(case, candidate, docker, image, inputs)
    except subprocess.TimeoutExpired:
        result.update(status="FAIL", reason="CANDIDATE_TIMEOUT")
        return
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        result.update(status="FAIL", reason="UNUSABLE_CANDIDATE_WORKER_RESULT")
        return
    finally:
        if artifacts:
            evidence["candidate_elapsed_seconds"] = round(monotonic() - start, 3)
    candidate_diagnostics = behavior.pop("diagnostics", None)
    if artifacts:
        evidence["candidate_checks"] = candidate_diagnostics
    result.update(candidate=behavior, status="PASS" if all(behavior["checks"].values()) else "FAIL")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--baseline-only", action="store_true")
    parser.add_argument("--model", default="")
    parser.add_argument("--case", choices=tuple(_CASES_BY_NAME), help="Evaluate only this case")
    parser.add_argument("--output-dir", type=Path, help="Existing directory outside all checkouts")
    args = parser.parse_args()
    try:
        report = evaluate(
            live=args.live, model=args.model, baseline_only=args.baseline_only,
            output_dir=args.output_dir, case_name=args.case,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        if args.output_dir is None:
            raise
        parser.error("Could not retain evidence in the supplied output directory.")
    print(json.dumps(report, indent=2))
    if args.baseline_only:
        return int(any("baseline" not in case or case["status"] == "BLOCKED" for case in report["cases"]))
    return int(report["outcome"] != "COMPLETED" or any(case["status"] != "PASS" for case in report["cases"]))


if __name__ == "__main__":
    raise SystemExit(main())
