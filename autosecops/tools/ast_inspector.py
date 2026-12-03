"""Bounded Python AST inspector for FastAPI route handlers and local helpers."""

import ast
from dataclasses import dataclass
from pathlib import Path


@dataclass
class EndpointSnippet:
    """Bounded AST-extracted summary of a FastAPI endpoint handler."""

    http_method: str
    path: str
    function_name: str
    parameters: list[str]
    start_line: int
    end_line: int
    source: str
    called_helpers: list[str] | None = None


@dataclass
class HelperSnippet:
    """Bounded AST-extracted summary of a non-route helper function."""

    function_name: str
    start_line: int
    end_line: int
    source: str


def _extract_route_decorator(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[str, str] | None:
    """Return (HTTP_METHOD, route_path) if function has an @app.<method>(path) decorator."""
    for dec in node.decorator_list:
        if (
            isinstance(dec, ast.Call)
            and isinstance(dec.func, ast.Attribute)
            and dec.func.attr.lower() in {"get", "post", "put", "delete", "patch"}
            and dec.args
            and isinstance(dec.args[0], ast.Constant)
            and isinstance(dec.args[0].value, str)
        ):
            return dec.func.attr.upper(), dec.args[0].value
    return None


def _collect_called_names(node: ast.AST) -> list[str]:
    names: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
            if child.func.id not in names:
                names.append(child.func.id)
    return names


def inspect_fastapi_routes(
    file_path: Path, allowed_endpoints: list[str] | None = None
) -> list[EndpointSnippet]:
    """Parse a Python file with AST and return bounded snippets for FastAPI routes."""
    source_text = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source_text)
    lines = source_text.splitlines()

    snippets: list[EndpointSnippet] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = _extract_route_decorator(node)
        if not route:
            continue
        method, route_path = route
        if allowed_endpoints is not None and route_path not in allowed_endpoints:
            continue

        start = node.lineno
        end = node.end_lineno or node.lineno
        func_source = "\n".join(lines[start - 1 : end])
        params = [arg.arg for arg in node.args.args]
        snippets.append(
            EndpointSnippet(
                http_method=method,
                path=route_path,
                function_name=node.name,
                parameters=params,
                start_line=start,
                end_line=end,
                source=func_source,
                called_helpers=_collect_called_names(node),
            )
        )

    snippets.sort(key=lambda s: s.start_line)
    return snippets


def inspect_local_helpers(
    file_path: Path, helper_names: set[str] | None = None
) -> list[HelperSnippet]:
    """Extract non-route helper functions from file_path for deeper dataflow context."""
    source_text = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source_text)
    lines = source_text.splitlines()

    helpers: list[HelperSnippet] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if _extract_route_decorator(node) is not None:
            continue
        if helper_names is not None and node.name not in helper_names:
            continue

        start = node.lineno
        end = node.end_lineno or node.lineno
        helpers.append(
            HelperSnippet(
                function_name=node.name,
                start_line=start,
                end_line=end,
                source="\n".join(lines[start - 1 : end]),
            )
        )

    helpers.sort(key=lambda h: h.start_line)
    return helpers
