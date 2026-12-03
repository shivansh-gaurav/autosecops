"""SQLite database setup for the AutoSecOps benchmark application."""

import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "benchmark.db"


def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Return a SQLite connection, initializing schema and seed data if needed."""
    target = str(db_path or DEFAULT_DB_PATH)
    conn = sqlite3.connect(target, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create tables and seed deterministic benchmark rows."""
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL,
            secret_token TEXT NOT NULL
        )
        """
    )
    seed_users = [
        ("alice", "developer", "tok_alice_123"),
        ("bob", "analyst", "tok_bob_456"),
        ("admin", "admin", "CANARY_ADMIN_SECRET_89"),
    ]
    cur.executemany(
        "INSERT OR IGNORE INTO users (username, role, secret_token) VALUES (?, ?, ?)",
        seed_users,
    )
    conn.commit()
