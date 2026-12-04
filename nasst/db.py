"""SQLite storage (optionally SQLCipher-encrypted) and schema management."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import current_app, g

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT,
    password_changed_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE,
    ip TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'password',
    success INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_lookup ON login_attempts(created_at, username, ip);

CREATE TABLE IF NOT EXISTS two_factor (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    last_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_user ON backup_codes(user_id);

CREATE TABLE IF NOT EXISTS tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('network', 'port', 'vulnerability')),
    target TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    progress INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    summary TEXT,
    result TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id, created_at);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    scan_type TEXT NOT NULL,
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_user ON reports(user_id, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(created_at);

CREATE TABLE IF NOT EXISTS cve_cache (
    cpe TEXT PRIMARY KEY,
    fetched_at TEXT NOT NULL,
    data TEXT NOT NULL
);
"""

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def now_str() -> str:
    return utcnow().strftime(TIME_FORMAT)


def future_str(**delta) -> str:
    return (utcnow() + timedelta(**delta)).strftime(TIME_FORMAT)


def past_str(**delta) -> str:
    return (utcnow() - timedelta(**delta)).strftime(TIME_FORMAT)


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def connect(config) -> sqlite3.Connection:
    """Open a new connection. Used directly by background scan threads."""
    key = config.get("DB_ENCRYPTION_KEY")
    if key:
        try:
            from sqlcipher3 import dbapi2 as driver  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "DB_ENCRYPTION_KEY is set but SQLCipher is not installed. "
                "Run 'pip install sqlcipher3-binary' or remove DB_ENCRYPTION_KEY from .env."
            ) from exc
        conn = driver.connect(str(config["DATABASE"]), timeout=15, check_same_thread=False)
        # PRAGMA cannot be parameterised, so the key is quoted by hand.
        conn.execute("PRAGMA key = '%s'" % key.replace("'", "''"))
        conn.row_factory = driver.Row
    else:
        conn = sqlite3.connect(str(config["DATABASE"]), timeout=15, check_same_thread=False)
        conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config)
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(config) -> None:
    conn = connect(config)
    try:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.DatabaseError as exc:
            raise RuntimeError(
                f"Cannot open the database at {config['DATABASE']}: {exc}. "
                "If it was created with a different DB_ENCRYPTION_KEY, restore that key."
            ) from exc
        conn.executescript(SCHEMA)
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        # Scans that were running when the server stopped can never finish.
        conn.execute(
            "UPDATE scans SET status = 'failed', error = 'Interrupted by a server restart', "
            "finished_at = ? WHERE status IN ('queued', 'running')",
            (now_str(),),
        )
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_str(),))
        conn.execute("DELETE FROM tokens WHERE expires_at < ?", (now_str(),))
        conn.execute("DELETE FROM login_attempts WHERE created_at < ?", (past_str(days=30),))
        conn.commit()
    finally:
        conn.close()
    try:
        config["DATABASE"].chmod(0o600)
    except OSError:
        pass


def loads(value: str | None, default=None):
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def init_app(app) -> None:
    init_db(app.config)
    app.teardown_appcontext(close_db)
