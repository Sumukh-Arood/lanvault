"""SQLite database connection management, schema initialization, and migrations."""

from __future__ import annotations

import datetime as dt
import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Iterator

if TYPE_CHECKING:
    from .config import Config

PBKDF2_ITERATIONS = 310_000

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    display TEXT NOT NULL,
    ph TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    active INTEGER NOT NULL DEFAULT 1,
    must_change_pw INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip TEXT,
    agent TEXT,
    nick TEXT DEFAULT '',
    login TEXT NOT NULL,
    seen TEXT NOT NULL,
    logout TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    time TEXT NOT NULL,
    user_id INTEGER,
    username TEXT DEFAULT '',
    sid TEXT,
    action TEXT NOT NULL,
    path TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    ip TEXT,
    detail TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    sid TEXT NOT NULL,
    name TEXT NOT NULL,
    dir TEXT NOT NULL,
    total INTEGER NOT NULL,
    received INTEGER NOT NULL DEFAULT 0,
    temp TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS shares (
    token TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    is_dir INTEGER NOT NULL DEFAULT 0,
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    max_downloads INTEGER,
    downloads INTEGER NOT NULL DEFAULT 0,
    pin_ph TEXT,
    pin_salt TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit(id DESC);
CREATE INDEX IF NOT EXISTS idx_shares_path ON shares(path);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return dt.datetime.now(dt.timezone.utc).isoformat()


def hash_secret(secret_text: str, salt_hex: str) -> str:
    """Derive a PBKDF2-HMAC-SHA256 digest hex string."""
    return hashlib.pbkdf2_hmac(
        'sha256',
        secret_text.encode('utf-8'),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    ).hex()


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection and close it cleanly on exit."""
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA foreign_keys=ON')
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    """Add a column to an existing table if upgrading from an older schema."""
    existing = {row['name'] for row in conn.execute(f'PRAGMA table_info({table})').fetchall()}
    if column not in existing:
        conn.execute(f'ALTER TABLE {table} ADD COLUMN {column} {definition}')


def init_db(cfg: 'Config') -> None:
    """Create schema tables, run additive migrations, and seed default accounts if empty."""
    with get_connection(cfg.db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        _ensure_column(conn, 'users', 'must_change_pw', 'INTEGER NOT NULL DEFAULT 0')
        _ensure_column(conn, 'users', 'created_at', "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, 'audit', 'username', "TEXT DEFAULT ''")
        _ensure_column(conn, 'audit', 'detail', "TEXT DEFAULT ''")
        _ensure_column(conn, 'uploads', 'created_at', "TEXT NOT NULL DEFAULT ''")

        count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
        if count == 0:
            now = utc_now_iso()
            defaults = [
                ('admin', 'Administrator', cfg.default_admin_password, 'admin', 1),
                ('guest', 'Guest Viewer', cfg.default_guest_password, 'viewer', 0),
            ]
            for username, display, password, role, must_change in defaults:
                salt = secrets.token_hex(16)
                conn.execute(
                    '''
                    INSERT INTO users(username, display, ph, salt, role, active, must_change_pw, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    ''',
                    (username, display, hash_secret(password, salt), salt, role, must_change, now),
                )
        conn.commit()
