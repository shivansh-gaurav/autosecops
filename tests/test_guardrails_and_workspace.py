"""Unit tests for AutoSecOps guardrails and disposable workspace tools."""

from pathlib import Path
import pytest

from autosecops.models import ScopePolicy
from autosecops.tools.guardrails import (
    PatchValidationError,
    ScopeViolationError,
    validate_and_diff_patch,
    validate_endpoint,
)
from autosecops.tools.workspace import (
    apply_patch_in_workspace,
    create_disposable_workspace,
    run_pytest_in_workspace,
)


def test_validate_endpoint_allows_and_blocks() -> None:
    policy = ScopePolicy()
    validate_endpoint("/users/search", policy)
    with pytest.raises(ScopeViolationError):
        validate_endpoint("/admin/nuke", policy)


def test_validate_patch_rejects_out_of_scope_file() -> None:
    policy = ScopePolicy()
    with pytest.raises(ScopeViolationError):
        validate_and_diff_patch("tests/test_benchmark_functional.py", "a=1\n", "a=2\n", policy)


def test_validate_patch_rejects_traversal() -> None:
    policy = ScopePolicy()
    with pytest.raises(ScopeViolationError):
        validate_and_diff_patch("../secret.py", "a=1\n", "a=2\n", policy)


def test_validate_patch_rejects_syntax_error() -> None:
    policy = ScopePolicy()
    with pytest.raises(PatchValidationError):
        validate_and_diff_patch("benchmark_app/main.py", "a = 1\n", "def broken(:\n", policy)


def test_disposable_workspace_runs_pytest(tmp_path: Path) -> None:
    project_root = Path(__file__).resolve().parent.parent
    ws = create_disposable_workspace(project_root, tmp_path / "ws")
    apply_patch_in_workspace(ws, "benchmark_app/db.py", (project_root / "benchmark_app/db.py").read_text())
    passed, output = run_pytest_in_workspace(ws)
    assert passed, output
