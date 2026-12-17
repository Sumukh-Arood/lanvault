"""Authentication, RBAC, CSRF protection, rate limiting, and audit logging."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps
from typing import Callable

from flask import current_app, g, jsonify, redirect, request, session, url_for

from .db import get_connection, hash_secret, utc_now_iso

VALID_ROLES = ('viewer', 'member', 'admin')


class RateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client IP."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, bucket: deque[float], now: float, window: int) -> None:
        cutoff = now - window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def is_limited(self, key: str, max_attempts: int, window_sec: int) -> bool:
        """Return True if the key has reached or exceeded max_attempts within window_sec."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            self._prune(bucket, now, window_sec)
            return len(bucket) >= max_attempts

    def record_failure(self, key: str, window_sec: int) -> None:
        """Record a failed authentication attempt for the given key."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            self._prune(bucket, now, window_sec)
            bucket.append(now)

    def clear(self, key: str) -> None:
        """Clear recorded failures after a successful authentication."""
        with self._lock:
            self._hits.pop(key, None)


def verify_secret(plain_text: str, salt_hex: str, stored_hash: str) -> bool:
    """Verify a plaintext secret against a stored PBKDF2-HMAC-SHA256 hash."""
    if not salt_hex or not stored_hash:
        return False
    return hmac.compare_digest(hash_secret(plain_text, salt_hex), stored_hash)


def client_ip() -> str:
    """Return the client IP address observed by the WSGI server."""
    return request.remote_addr or '0.0.0.0'


def get_csrf_token() -> str:
    """Return or create the per-session CSRF token."""
    token = session.get('_csrf')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf'] = token
    return token


def validate_csrf() -> bool:
    """Validate the submitted CSRF token from headers or form payload."""
    expected = session.get('_csrf')
    if not expected:
        return False
    submitted = request.headers.get('X-CSRF-Token') or request.form.get('_csrf') or ''
    return bool(submitted) and hmac.compare_digest(submitted, expected)


def _wants_json() -> bool:
    """Determine whether the caller expects a JSON/API error instead of an HTML redirect."""
    if request.is_json or request.path.startswith(('/api/', '/upload/')):
        return True
    accept = request.headers.get('Accept', '')
    return 'application/json' in accept and 'text/html' not in accept


def current_user():
    """Return the authenticated active user row for the current session, or None."""
    if hasattr(g, '_current_user'):
        return g._current_user

    sid = session.get('sid')
    if not sid:
        g._current_user = None
        return None

    cfg = current_app.config['LANVAULT']
    with get_connection(cfg.db_path) as conn:
        user = conn.execute(
            '''
            SELECT u.*
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.id = ?
              AND s.revoked = 0
              AND s.logout IS NULL
              AND u.active = 1
            ''',
            (sid,),
        ).fetchone()
    g._current_user = user
    return user


def is_admin(user) -> bool:
    """Return True if the user holds the admin role."""
    return bool(user and user['role'] == 'admin')


def can_write(user) -> bool:
    """Return True if the user can upload, create folders, rename, move, or delete."""
    return bool(user and user['role'] in ('admin', 'member'))


def record_audit(
    action: str,
    path: str = '',
    size: int = 0,
    detail: str = '',
    user=None,
) -> None:
    """Write an immutable audit log entry for authentication or file activity."""
    cfg = current_app.config['LANVAULT']
    actor = user if user is not None else current_user()
    with get_connection(cfg.db_path) as conn:
        conn.execute(
            '''
            INSERT INTO audit(time, user_id, username, sid, action, path, size, ip, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (
                utc_now_iso(),
                actor['id'] if actor else None,
                actor['username'] if actor else '',
                session.get('sid'),
                action,
                path,
                int(size or 0),
                client_ip(),
                detail[:300],
            ),
        )
        conn.commit()


def login_required(fn: Callable):
    """Require an authenticated active session."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            if _wants_json():
                return jsonify(error='Authentication required'), 401
            return redirect(url_for('auth.login', next=request.full_path if request.args else request.path))
        return fn(*args, **kwargs)

    return wrapper


def write_required(fn: Callable):
    """Require an authenticated user with write permissions (member or admin)."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            if _wants_json():
                return jsonify(error='Authentication required'), 401
            return redirect(url_for('auth.login'))
        if not can_write(user):
            if _wants_json():
                return jsonify(error='Write permission required (read-only viewer account)'), 403
            return jsonify(error='Forbidden'), 403
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable):
    """Require an authenticated administrator."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            if _wants_json():
                return jsonify(error='Authentication required'), 401
            return redirect(url_for('auth.login'))
        if not is_admin(user):
            return ('Forbidden', 403) if not _wants_json() else (jsonify(error='Admin role required'), 403)
        return fn(*args, **kwargs)

    return wrapper


def csrf_required(fn: Callable):
    """Validate CSRF token on state-changing requests."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not validate_csrf():
            if _wants_json():
                return jsonify(error='Invalid or missing CSRF token'), 403
            return 'Invalid or missing CSRF token', 403
        return fn(*args, **kwargs)

    return wrapper
