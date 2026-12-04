"""Dependency CVE scanning (pip-audit) and safe requirements upgrade helpers."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from pydantic import BaseModel, Field


_REQ_LINE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?(.*)$")


class DependencyVulnerability(BaseModel):
    """A known vulnerability reported for an installed or pinned dependency."""

    package: str
    installed_version: str
    vuln_id: str
    fix_versions: list[str] = Field(default_factory=list)
    description: str = ""


class DependencyScanResult(BaseModel):
    """Structured result from dependency scanning."""

    status: str  # "OK", "SKIPPED", "UNAVAILABLE", "ERROR"
    vulnerabilities: list[DependencyVulnerability] = Field(default_factory=list)
    message: str = ""


def parse_pip_audit_json(raw_json: str) -> list[DependencyVulnerability]:
    """Parse `pip-audit --format json` output into typed vulnerability records."""
    payload = json.loads(raw_json)
    deps = payload.get("dependencies", []) if isinstance(payload, dict) else []
    findings: list[DependencyVulnerability] = []
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        name = str(dep.get("name", "")).strip()
        version = str(dep.get("version", "")).strip()
        for vuln in dep.get("vulns", []) or []:
            if not isinstance(vuln, dict):
                continue
            findings.append(
                DependencyVulnerability(
                    package=name,
                    installed_version=version,
                    vuln_id=str(vuln.get("id", "")).strip(),
                    fix_versions=[str(v) for v in (vuln.get("fix_versions") or [])],
                    description=str(vuln.get("description", "")).strip(),
                )
            )
    return findings


def scan_dependencies(
    requirements_path: Path,
    *,
    live: bool = False,
    audit_json: str | None = None,
    timeout_sec: int = 30,
) -> DependencyScanResult:
    """Scan a requirements file for known CVEs (offline-safe by default)."""
    if audit_json is not None:
        try:
            return DependencyScanResult(
                status="OK",
                vulnerabilities=parse_pip_audit_json(audit_json),
            )
        except (ValueError, TypeError) as exc:
            return DependencyScanResult(status="ERROR", message=f"Invalid audit JSON: {exc}")

    if not live:
        return DependencyScanResult(
            status="SKIPPED",
            message="Offline mode: pass live=True or --live to run pip-audit.",
        )

    if not requirements_path.is_file():
        return DependencyScanResult(
            status="ERROR", message=f"Requirements file not found: {requirements_path}"
        )

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pip_audit", "-r", str(requirements_path), "--format", "json"],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return DependencyScanResult(status="UNAVAILABLE", message=f"pip-audit failed to run: {exc}")

    if "No module named pip_audit" in proc.stderr:
        return DependencyScanResult(status="UNAVAILABLE", message="pip-audit is not installed.")
    if not proc.stdout.strip():
        return DependencyScanResult(
            status="ERROR",
            message=proc.stderr.strip() or f"pip-audit exited with {proc.returncode}.",
        )
    try:
        return DependencyScanResult(status="OK", vulnerabilities=parse_pip_audit_json(proc.stdout))
    except (ValueError, TypeError) as exc:
        return DependencyScanResult(status="ERROR", message=f"Failed to parse pip-audit output: {exc}")


def propose_requirements_upgrade(
    requirements_text: str, vulns: list[DependencyVulnerability]
) -> str:
    """Upgrade vulnerable pinned packages in requirements.txt to their first fix version."""
    targets = {
        v.package.lower(): v.fix_versions[0]
        for v in vulns
        if v.fix_versions
    }
    if not targets:
        return requirements_text

    updated_lines: list[str] = []
    for line in requirements_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            updated_lines.append(line)
            continue
        match = _REQ_LINE.match(stripped)
        if match and match.group(1).lower() in targets:
            pkg = match.group(1)
            suffix = match.group(4) or ""
            fixed_ver = targets[pkg.lower()]
            updated_lines.append(f"{pkg}=={fixed_ver}{suffix}")
        else:
            updated_lines.append(line)
    trailing = "\n" if requirements_text.endswith("\n") else ""
    return "\n".join(updated_lines) + trailing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requirements", default="requirements.txt", help="Path to requirements.txt")
    parser.add_argument("--live", action="store_true", help="Run live pip-audit subprocess")
    args = parser.parse_args(argv)
    result = scan_dependencies(Path(args.requirements), live=args.live)
    print(result.model_dump_json(indent=2))
    return 0 if result.status in {"OK", "SKIPPED"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
