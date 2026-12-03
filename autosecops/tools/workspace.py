"""Disposable workspace management, pytest execution, and rollback."""

from pathlib import Path
import shutil
import subprocess
import sys

from autosecops.tools.guardrails import normalize_rel_path


def create_disposable_workspace(project_root: Path, workspace_dir: Path) -> Path:
    """Copy benchmark_app and tests into an isolated disposable workspace."""
    if workspace_dir.exists():
        shutil.rmtree(workspace_dir)
    workspace_dir.mkdir(parents=True, exist_ok=True)

    for folder in ("benchmark_app", "tests"):
        src = project_root / folder
        dst = workspace_dir / folder
        shutil.copytree(
            src,
            dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"),
        )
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
    test_target: str = "tests/test_benchmark_functional.py",
) -> tuple[bool, str]:
    """Execute pytest inside the disposable workspace using the current Python."""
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
) -> Path:
    """Back up the original file and write the approved patch to project_root."""
    norm = normalize_rel_path(target_rel_path)
    src = project_root / norm
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_path = backup_dir / Path(norm).name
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
