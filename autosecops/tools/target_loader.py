"""Dynamic loader and auto-discovery for any local FastAPI repository."""

import importlib.util
from pathlib import Path
import sys

from fastapi import FastAPI

from autosecops.models import ScopePolicy
from autosecops.tools.ast_inspector import inspect_fastapi_routes

_IGNORED_DIRS = {".venv", "venv", ".git", "__pycache__", "runs", "tests", ".pytest_cache"}


def discover_app_file(target_root: Path) -> Path:
    """Find the first Python file in target_root containing a FastAPI() app and routes."""
    candidates: list[Path] = []
    for py_file in sorted(target_root.rglob("*.py")):
        if any(part in _IGNORED_DIRS for part in py_file.relative_to(target_root).parts):
            continue
        text = py_file.read_text(encoding="utf-8", errors="ignore")
        if "FastAPI(" in text and inspect_fastapi_routes(py_file):
            candidates.append(py_file)
    if not candidates:
        raise FileNotFoundError(f"No FastAPI route file found under {target_root}")
    # Prefer benchmark_app/main.py or app/main.py or main.py if multiple exist
    for preferred in ("benchmark_app/main.py", "app/main.py", "main.py"):
        for cand in candidates:
            if cand.relative_to(target_root).as_posix() == preferred:
                return cand
    return candidates[0]


def path_to_module(target_root: Path, app_file: Path) -> str:
    """Convert a file path relative to target_root into a Python dotted module path."""
    rel = app_file.resolve().relative_to(target_root.resolve())
    parts = list(rel.parts)
    parts[-1] = rel.stem
    return ".".join(parts)


def load_fastapi_app(target_root: Path, app_file: Path) -> FastAPI:
    """Dynamically load the `app` FastAPI instance from an external local repo."""
    root_str = str(target_root.resolve())
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    module_name = f"_autosecops_target_{abs(hash(app_file.resolve()))}"
    spec = importlib.util.spec_from_file_location(module_name, str(app_file.resolve()))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module spec from {app_file}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    app_obj = getattr(module, "app", None)
    if not isinstance(app_obj, FastAPI):
        raise TypeError(f"No FastAPI `app` instance found in {app_file}")
    return app_obj


def build_scope_policy(target_root: Path, app_file: Path) -> ScopePolicy:
    """Build a bounded ScopePolicy from discovered routes and editable Python files."""
    snippets = inspect_fastapi_routes(app_file, allowed_endpoints=None)
    endpoints = [s.path for s in snippets]

    editable_files: list[str] = []
    for py_file in sorted(target_root.rglob("*.py")):
        rel = py_file.relative_to(target_root)
        if any(part in _IGNORED_DIRS for part in rel.parts):
            continue
        rel_posix = rel.as_posix()
        # Exclude autosecops itself when running on the current repo
        if rel_posix.startswith("autosecops/"):
            continue
        editable_files.append(rel_posix)

    return ScopePolicy(
        allowed_endpoints=endpoints,
        allowed_editable_files=editable_files,
    )
