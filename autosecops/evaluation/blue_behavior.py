"""Compare fictional lookup behavior in a restricted local Docker worker."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
from time import monotonic
from uuid import uuid4

from autosecops.evaluation.blue_smoke import _fixture
from autosecops.models import CWEClass


IMAGE = "python:3.13-slim"
TIMEOUT = 20
_OUTPUT_LIMIT = 16_384
_NAMES = {
    "matching": "Ada",
    "unknown": "Missing",
    "apostrophe": "O'Brien",
    "unknown_apostrophe": "D'Arcy",
}
_EXPECTED = {
    "matching": [["Ada"]],
    "unknown": [],
    "apostrophe": [["O'Brien"]],
    "unknown_apostrophe": [],
}
_BASELINE_CONTROLS = ("matching", "unknown")
_LITERAL_CASES = ("apostrophe", "unknown_apostrophe")
_LITERAL_VERIFIED = "LITERAL_LOOKUP_VERIFIED_ON_SYNTHETIC_CASE"
_WORKER = r"""
import json
import sqlite3
import sys
from pathlib import Path

namespace = {"__name__": "synthetic_lookup"}
source = Path("/input/source.txt").read_text(encoding="utf-8")
exec(compile(source, "/input/source.txt", "exec"), namespace)
observations = {}
for label, name in json.loads(sys.argv[1]).items():
    try:
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE directory (name TEXT NOT NULL)")
            db.executemany("INSERT INTO directory VALUES (?)", [("Ada",), ("O'Brien",)])
            rows = namespace["lookup"](db, name)
            if type(rows) is not list or any(
                type(row) is not tuple or len(row) != 1 or type(row[0]) is not str
                for row in rows
            ):
                observations[label] = {"status": "INVALID_STRUCTURE"}
            else:
                observations[label] = {"status": "OK", "rows": rows}
    except Exception:
        observations[label] = {"status": "LOOKUP_ERROR"}
print(json.dumps(observations))
"""


def _read_artifact(directory: Path) -> tuple[str, dict]:
    report_path = directory / "report.json"
    report_bytes = report_path.read_bytes()
    candidate_bytes = (directory / "candidate.json").read_bytes()
    report = json.loads(report_bytes)
    candidate = json.loads(candidate_bytes)
    finding, _, _ = _fixture(CWEClass.SQLI)
    if (
        report.get("fixture") != "synthetic-sqli"
        or report.get("outcome") != "CANDIDATE_VALIDATED"
        or report.get("checks") != {"syntax": True, "scope": True, "diff": True}
        or not isinstance(report.get("model"), str)
        or not report["model"].strip()
        or candidate.get("target_file") != finding.file_path
        or not isinstance(candidate.get("patched_content"), str)
        or not candidate["patched_content"].strip()
    ):
        raise ValueError("Unexpected smoke artifact.")
    return candidate["patched_content"], {
        "model": report["model"],
        "smoke_report_sha256": sha256(report_bytes).hexdigest(),
        "candidate_artifact_sha256": sha256(candidate_bytes).hexdigest(),
        "report_modified_utc": datetime.fromtimestamp(
            report_path.stat().st_mtime, tz=timezone.utc
        ).isoformat(),
    }


def _unique_worker_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate worker output field.")
    return fields


def _validate_observations(observations: object) -> None:
    if not isinstance(observations, dict) or observations.keys() != _EXPECTED.keys():
        raise ValueError("Worker output must contain exactly the required lookup cases.")
    for label, case in observations.items():
        if isinstance(case, dict):
            status = case.get("status")
            if status in ("LOOKUP_ERROR", "INVALID_STRUCTURE") and case.keys() == {"status"}:
                continue
            rows = case.get("rows")
            if (
                status == "OK" and case.keys() == {"status", "rows"}
                and isinstance(rows, list)
                and all(
                    isinstance(row, list) and len(row) == 1 and isinstance(row[0], str)
                    for row in rows
                )
            ):
                continue
        raise ValueError(f"Malformed worker result for {label}.")


def _summarize(observations: dict) -> dict:
    _validate_observations(observations)
    checks = {
        label: observations[label] == {"status": "OK", "rows": rows}
        for label, rows in _EXPECTED.items()
    }
    return {"observations": observations, "checks": checks}


def _aggregate(baseline: dict, candidate: dict) -> dict:
    controls_passed = all(baseline["checks"][label] for label in _BASELINE_CONTROLS)
    literal_failure_reproduced = controls_passed and all(
        baseline["observations"][label] == {"status": "LOOKUP_ERROR"}
        for label in _LITERAL_CASES
    )
    candidate_passed = all(candidate["checks"].values())

    if not controls_passed:
        outcome, reason = "INCONCLUSIVE", "Baseline controls failed."
    elif not candidate_passed:
        outcome, reason = "BEHAVIOR_FAILED", "One or more candidate lookup cases failed."
    elif not literal_failure_reproduced:
        outcome, reason = "INCONCLUSIVE", "Expected baseline quoted-name failures were not reproduced."
    else:
        outcome = _LITERAL_VERIFIED
        reason = "Baseline rejected quoted names and the candidate passed all lookup cases."

    return {
        "outcome": outcome,
        "reason": reason,
        "baseline": baseline,
        "candidate": candidate,
        "functional_checks_passed": controls_passed and candidate_passed,
        "baseline_literal_failure_reproduced": literal_failure_reproduced,
    }


def _docker_image(docker: str) -> str | None:
    try:
        context = subprocess.run(
            [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            capture_output=True, text=True, timeout=5, check=True,
        )
        endpoint = os.environ.get("DOCKER_HOST") or context.stdout.strip()
        if not endpoint.startswith("unix:///"):
            return None
        image = subprocess.run(
            [docker, "image", "inspect", "--format", "{{.Id}}", IMAGE],
            capture_output=True, text=True, timeout=5, check=True,
        )
        image_id = image.stdout.strip()
        if image_id.startswith("sha256:") and len(image_id) == 71:
            return image_id
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _bounded_stdout(command: list[str]) -> bytes:
    deadline = monotonic() + TIMEOUT
    output = bytearray()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise subprocess.TimeoutExpired(command, TIMEOUT)
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > _OUTPUT_LIMIT:
                        raise ValueError("Worker output exceeded the size limit.")
            if proc.wait(timeout=max(0, deadline - monotonic())):
                raise ValueError("Worker exited unsuccessfully.")
        finally:
            if proc.poll() is None:
                proc.kill()
    return bytes(output)


def _run_worker(
    docker: str, image: str, source: str, inputs: Path, *,
    worker_code: str = _WORKER, worker_args: tuple[str, ...] | None = None,
) -> dict:
    name = f"autosecops-blue-behavior-{uuid4().hex}"
    worker = inputs / "worker.py"
    source_file = inputs / "lookup.txt"
    worker.write_text(worker_code, encoding="utf-8")
    source_file.write_text(source, encoding="utf-8")
    command = [
        docker, "run", "--rm", "--name", name, "--pull=never",
        "--network=none", "--user=65534:65534", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--memory=128m", "--memory-swap=128m", "--cpus=0.5", "--pids-limit=32",
        "--log-driver=none", "--ulimit", "nofile=64:64",
        "--mount", f"type=bind,source={worker},target=/worker.py,readonly",
        "--mount", f"type=bind,source={source_file},target=/input/source.txt,readonly",
        "--entrypoint", "python",
    ]
    if worker_args is not None:
        command.extend(["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777"])
    for name_part in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY"):
        command.extend(["--env", f"{name_part}=", "--env", f"{name_part.lower()}="])
    args = (json.dumps(_NAMES),) if worker_args is None else worker_args
    command.extend([image, "-I", "-B", "/worker.py", *args])
    try:
        return json.loads(_bounded_stdout(command), object_pairs_hook=_unique_worker_fields)
    finally:
        subprocess.run(
            [docker, "rm", "-f", name], capture_output=True, timeout=5, check=False
        )


def evaluate(artifact_directory: Path, inputs: Path) -> dict:
    start = monotonic()
    report = {
        "outcome": "INCONCLUSIVE",
        "security_checks": "NOT_EVALUATED",
        "limitations": "Results apply only to the evaluated fictional lookup cases.",
        "functional_checks_passed": False,
    }
    phase = "Artifact"
    try:
        candidate, metadata = _read_artifact(artifact_directory)
        _, baseline, _ = _fixture(CWEClass.SQLI)
        report.update(
            **metadata, image=IMAGE,
            candidate_sha256=sha256(candidate.encode()).hexdigest(),
            baseline_sha256=sha256(baseline.encode()).hexdigest(),
        )
        docker = shutil.which("docker")
        image = _docker_image(docker) if docker else None
        if image is None:
            report.update(
                outcome="BLOCKED_SANDBOX",
                reason=f"A reachable local Docker daemon and a local {IMAGE} image are required.",
            )
        else:
            report["image_id"] = image
            phase = "Baseline"
            report["baseline"] = _summarize(_run_worker(docker, image, baseline, inputs))
            phase = "Candidate"
            report["candidate"] = _summarize(_run_worker(docker, image, candidate, inputs))
            report.update(_aggregate(report["baseline"], report["candidate"]))
    except subprocess.TimeoutExpired:
        report["reason"] = f"{phase} Docker execution or cleanup timed out."
    except (AttributeError, OSError, UnicodeError, ValueError, subprocess.SubprocessError, RecursionError):
        report["reason"] = (
            "Artifact unavailable or invalid." if phase == "Artifact"
            else f"{phase} Docker worker failed or returned unusable results."
        )
    return {**report, "elapsed_seconds": round(monotonic() - start, 3)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_directory", type=Path)
    args = parser.parse_args()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if any((path / ".git").exists() for path in (temp_root, *temp_root.parents)):
        parser.error("Evaluation files require a temporary directory outside the checkout.")
    with tempfile.TemporaryDirectory(prefix="autosecops-blue-inputs-", dir=temp_root) as inputs:
        # Docker's unprivileged worker needs read access to the mounted files.
        report = evaluate(args.artifact_directory, Path(inputs))
    output = Path(tempfile.mkdtemp(prefix="autosecops-blue-behavior-", dir=temp_root)) / "report.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"outcome": report["outcome"], "report": str(output)}))
    return 0 if report["outcome"] == _LITERAL_VERIFIED else 1


if __name__ == "__main__":
    raise SystemExit(main())
