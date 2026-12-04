"""Disposable workspace management, pytest execution, and rollback."""

from pathlib import Path
import shutil
import subprocess
import sys

from autosecops.tools.guardrails import normalize_rel_path


_WS_IGNORE = shutil.ignore_patterns(
    "__pycache__", "*.pyc", "*.db", ".venv", "venv", ".git", "runs", ".pytest_cache"
)


def create_disposable_workspace(project_root: Path, workspace_dir: Path) -> Path:
    """Copy the target project into an isolated disposable workspace."""
    if workspace_dir.exists():
        shutil.rmtree(workspace_dir)
    workspace_dir.mkdir(parents=True, exist_ok=True)

    for entry in project_root.iterdir():
        if entry.name in {"__pycache__", ".venv", "venv", ".git", "runs", ".pytest_cache", "autosecops"}:
            continue
        dst = workspace_dir / entry.name
        if entry.is_dir():
            shutil.copytree(entry, dst, ignore=_WS_IGNORE)
        elif entry.is_file() and not entry.name.endswith(".db"):
            shutil.copy2(entry, dst)
    return workspace_dir


def apply_patch_in_workspace(
    workspace_dir: Path, target_rel_path: str, patched_content: str
) -> Path:
    """Write patched file content inside the disposable workspace."""
    norm = normalize_rel_path(target_rel_path)
    target = (workspace_dir / norm).resolve()
    if not target.is_relative_to(workspace_dir.resolve()):
        raise ValueError(f"Resolved path escapes workspace: {target}")
    target.write_text(patched_content, encoding="utf-8")
    return target


def run_pytest_in_workspace(
    workspace_dir: Path,
    timeout_sec: int = 15,
    test_target: str | None = None,
) -> tuple[bool, str]:
    """Execute pytest inside the disposable workspace using the current Python."""
    if test_target is None:
        bench_test = workspace_dir / "tests" / "test_benchmark_functional.py"
        if bench_test.exists():
            test_target = "tests/test_benchmark_functional.py"
        elif (workspace_dir / "tests").exists():
            test_target = "tests"
        else:
            return True, "No tests/ directory in target repo; functional pytest skipped."

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", test_target],
        cwd=str(workspace_dir),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output


def export_with_backup(
    project_root: Path,
    target_rel_path: str,
    patched_content: str,
    backup_dir: Path,
    *,
    preserve_tree: bool = False,
) -> Path:
    """Back up the original file and write the approved patch to project_root."""
    norm = normalize_rel_path(target_rel_path)
    src = project_root / norm
    backup_path = (backup_dir / norm) if preserve_tree else (backup_dir / Path(norm).name)
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, backup_path)
    src.write_text(patched_content, encoding="utf-8")
    return backup_path


def rollback_from_backup(
    project_root: Path, target_rel_path: str, backup_path: Path
) -> None:
    """Restore the original file from backup."""
    norm = normalize_rel_path(target_rel_path)
    dst = project_root / norm
    shutil.copy2(backup_path, dst)
