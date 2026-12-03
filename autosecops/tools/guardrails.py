"""Safety guardrails: scope allowlists, AST syntax checks, and diff bounds."""

import ast
import difflib
from pathlib import PurePosixPath

from autosecops.models import ScopePolicy


class ScopeViolationError(Exception):
    """Raised when an agent attempts an out-of-scope target or file modification."""


class PatchValidationError(Exception):
    """Raised when a candidate patch fails syntax or diff-size checks."""


def validate_endpoint(endpoint: str, policy: ScopePolicy) -> None:
    """Ensure the requested endpoint is explicitly allowlisted."""
    if endpoint not in policy.allowed_endpoints:
        raise ScopeViolationError(
            f"Endpoint '{endpoint}' is outside allowed scope: {policy.allowed_endpoints}"
        )


def normalize_rel_path(rel_path: str) -> str:
    """Normalize a relative POSIX path and reject traversal or absolute paths."""
    clean = PurePosixPath(rel_path.replace("\\", "/"))
    if clean.is_absolute() or ".." in clean.parts:
        raise ScopeViolationError(f"Unsafe file path rejected: {rel_path}")
    return clean.as_posix()


def validate_and_diff_patch(
    target_file: str,
    original_content: str,
    patched_content: str,
    policy: ScopePolicy,
) -> str:
    """Validate file scope, Python AST syntax, and diff bounds; return unified diff."""
    normalized = normalize_rel_path(target_file)
    if normalized not in policy.allowed_editable_files:
        raise ScopeViolationError(
            f"File '{normalized}' is not in allowed editable files: {policy.allowed_editable_files}"
        )

    try:
        ast.parse(patched_content)
    except SyntaxError as exc:
        raise PatchValidationError(
            f"Patched code has Python syntax error at line {exc.lineno}: {exc.msg}"
        ) from exc

    diff_lines = list(
        difflib.unified_diff(
            original_content.splitlines(keepends=True),
            patched_content.splitlines(keepends=True),
            fromfile=f"a/{normalized}",
            tofile=f"b/{normalized}",
        )
    )
    if not diff_lines:
        raise PatchValidationError("Candidate patch produced an empty diff.")

    changed_lines = [
        line
        for line in diff_lines
        if (line.startswith("+") or line.startswith("-"))
        and not line.startswith("+++")
        and not line.startswith("---")
    ]
    if len(changed_lines) > policy.max_diff_lines:
        raise PatchValidationError(
            f"Patch exceeds max diff size ({len(changed_lines)} > {policy.max_diff_lines} lines)."
        )

    return "".join(diff_lines)
