"""Deliberately vulnerable FastAPI benchmark app (CWE-89, CWE-78, CWE-22).

WARNING: This application is intentionally insecure for local academic evaluation
of the AutoSecOps prototype. Never deploy it to a public network.
"""

from pathlib import Path
import os
import subprocess

from fastapi import FastAPI, HTTPException, Query

from benchmark_app.db import get_connection

BASE_FILES_DIR = Path(__file__).resolve().parent / "sample_files"

app = FastAPI(title="AutoSecOps Benchmark App", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    """Basic health check endpoint."""
    return {"status": "ok"}


@app.get("/users/search")
def search_users(username: str = Query(..., min_length=1)) -> dict:
    """Search for a user by username.

    Intentional vulnerability: CWE-89 (SQL Injection) via string formatting.
    """
    conn = get_connection()
    try:
        query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
        rows = conn.execute(query).fetchall()
        return {"users": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/tools/echo-host")
def echo_host(host: str = Query(..., min_length=1)) -> dict:
    """Format a diagnostic host status line.

    Intentional vulnerability: CWE-78 (OS Command Injection) via shell=True.
    """
    cmd = f"echo Checking host {host}"
    result = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        timeout=3,
    )
    if result.returncode != 0:
        raise HTTPException(status_code=400, detail="Command failed")
    return {"output": result.stdout.strip()}


@app.get("/files/read")
def read_sample_file(name: str = Query(..., min_length=1)) -> dict:
    """Read a text file from the sample_files directory.

    Intentional vulnerability: CWE-22 (Path Traversal) via unvalidated join.
    """
    target_path = os.path.join(str(BASE_FILES_DIR), name)
    if not os.path.isfile(target_path):
        raise HTTPException(status_code=404, detail="File not found")
    with open(target_path, "r", encoding="utf-8") as fh:
        content = fh.read()
    return {"name": name, "content": content}
