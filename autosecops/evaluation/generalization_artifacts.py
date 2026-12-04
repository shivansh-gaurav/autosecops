"""Opt-in, private diagnostic files for the Blue generalization evaluator."""

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile


def _git(*args: str) -> bytes:
    checkout = Path(__file__).resolve().parents[2]
    return subprocess.check_output(
        ["git", "-C", str(checkout), *args], stderr=subprocess.DEVNULL, timeout=5,
    )


def redact(value, credential: str):
    """Remove the configured provider credential before writing diagnostic text."""
    if isinstance(value, str):
        return value.replace(credential, "[REDACTED]") if credential else value
    if isinstance(value, dict):
        return {redact(key, credential): redact(item, credential) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(item, credential) for item in value]
    return value


def write_private(path: Path, value, credential: str) -> None:
    data = json.dumps(redact(value, credential), indent=2, ensure_ascii=True, allow_nan=False)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                   encoding="utf-8") as file:
        file.write(data + "\n")


class RunArtifacts:
    def __init__(self, output_dir: Path, model: str, case_ids: list[str], *, mode: str):
        root = output_dir.resolve(strict=True)
        worktrees = [
            Path(os.fsdecode(field.removeprefix(b"worktree "))).resolve()
            for field in _git("worktree", "list", "--porcelain", "-z").split(b"\0")
            if field.startswith(b"worktree ")
        ]
        if (
            not root.is_dir()
            or any(root.is_relative_to(tree) for tree in worktrees)
            or any((ancestor / ".git").exists() for ancestor in (root, *root.parents))
        ):
            raise ValueError("Use an existing output directory outside every checkout.")
        commit = _git("rev-parse", "HEAD").decode("ascii").strip()
        self.credential = os.environ.get("GEMINI_API_KEY", "").strip()
        self.directory = Path(tempfile.mkdtemp(prefix="blue-evidence-", dir=root))
        self.metadata = {
            "run_id": self.directory.name,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "code_commit": commit,
            "model": model or None,
            "mode": mode,
            "case_ids": case_ids,
        }
        self.write("run.json", self.metadata)

    def write(self, name: str, value) -> None:
        write_private(self.directory / name, value, self.credential)

    def finish(self, report: dict) -> None:
        self.write("report.json", report)
        self.write("sha256.json", {
            path.name: sha256(path.read_bytes()).hexdigest()
            for path in sorted(self.directory.iterdir())
        })


def source_hashes(sources: dict[str, str], credential: str) -> dict[str, str]:
    return {
        name: sha256(redact(source, credential).encode("utf-8", errors="surrogatepass")).hexdigest()
        for name, source in sources.items()
    }
