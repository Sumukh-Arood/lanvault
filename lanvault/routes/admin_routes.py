"""Administrator control panel routes for users, sessions, shares, and audit logs."""

from __future__ import annotations

import csv
import io
import secrets
import sqlite3

from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from ..auth import VALID_ROLES, admin_required, csrf_required, current_user, record_audit
from ..db import get_connection, hash_secret, utc_now_iso
from ..storage import cleanup_stale_uploads, storage_stats

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')


@admin_bp.get('')
@admin_required
def dashboard():
    """Render the administrator dashboard."""
    cfg = current_app.config['LANVAULT']
    me = current_user()
    action_filter = (request.args.get('action') or '').strip()
    user_filter = (request.args.get('user') or '').strip().lower()

    with get_connection(cfg.db_path) as conn:
        users = conn.execute(
            'SELECT id, username, display, role, active, must_change_pw, created_at FROM users ORDER BY username'
        ).fetchall()
        sessions_list = conn.execute(
            '''
            SELECT s.*, u.username,
                   CAST((julianday(COALESCE(s.logout, ?)) - julianday(s.login)) * 86400 AS INTEGER) AS duration
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            ORDER BY s.login DESC
            LIMIT 100
            ''',
            (utc_now_iso(),),
        ).fetchall()
        shares_list = conn.execute(
            '''
            SELECT sh.*, u.username AS creator
            FROM shares sh
            JOIN users u ON u.id = sh.created_by
            WHERE sh.revoked = 0
            ORDER BY sh.created_at DESC
            LIMIT 100
            '''
        ).fetchall()

        query = '''
            SELECT a.*, COALESCE(u.username, a.username) AS actor
            FROM audit a
            LEFT JOIN users u ON u.id = a.user_id
            WHERE 1=1
        '''
        params: list[str] = []
        if action_filter:
            query += ' AND a.action = ?'
            params.append(action_filter)
        if user_filter:
            query += ' AND LOWER(COALESCE(u.username, a.username)) LIKE ?'
            params.append(f'%{user_filter}%')
        query += ' ORDER BY a.id DESC LIMIT 250'
        audit_logs = conn.execute(query, params).fetchall()

        distinct_actions = [
            row['action']
            for row in conn.execute('SELECT DISTINCT action FROM audit ORDER BY action').fetchall()
        ]

    stats = storage_stats(cfg.files_dir, cfg.tmp_dir, cfg.db_path)
    return render_template(
        'admin.html',
        me=me,
        users=users,
        sessions=sessions_list,
        shares=shares_list,
        logs=audit_logs,
        stats=stats,
        valid_roles=VALID_ROLES,
        action_filter=action_filter,
        user_filter=user_filter,
        distinct_actions=distinct_actions,
    )


@admin_bp.post('/users/create')
@admin_required
@csrf_required
def create_user():
    """Create a new user account."""
    cfg = current_app.config['LANVAULT']
    username = (request.form.get('username') or '').lower().strip()
    display = (request.form.get('display') or '').strip()[:80]
    password = request.form.get('password') or ''
    role = (request.form.get('role') or 'viewer').strip()

    if not username or not username.replace('_', '').replace('-', '').replace('.', '').isalnum():
        flash('Username must contain only letters, numbers, dots, underscores, or hyphens.', 'error')
        return redirect(url_for('admin.dashboard'))
    if not display:
        flash('Display name is required.', 'error')
        return redirect(url_for('admin.dashboard'))
    if len(password) < 8:
        flash('Password must be at least 8 characters.', 'error')
        return redirect(url_for('admin.dashboard'))
    if role not in VALID_ROLES:
        flash('Invalid role selected.', 'error')
        return redirect(url_for('admin.dashboard'))

    salt = secrets.token_hex(16)
    try:
        with get_connection(cfg.db_path) as conn:
            conn.execute(
                '''
                INSERT INTO users(username, display, ph, salt, role, active, must_change_pw, created_at)
                VALUES (?, ?, ?, ?, ?, 1, 0, ?)
                ''',
                (username, display, hash_secret(password, salt), salt, role, utc_now_iso()),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        flash(f'Username "{username}" already exists.', 'error')
        return redirect(url_for('admin.dashboard'))

    record_audit('admin_create_user', username, detail=f'role={role}')
    flash(f'Created account @{username} ({role}).', 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.post('/users/<int:user_id>/role')
@admin_required
@csrf_required
def change_role(user_id: int):
    """Change another user's role."""
    cfg = current_app.config['LANVAULT']
    me = current_user()
    new_role = (request.form.get('role') or '').strip()

    if user_id == me['id']:
        flash('You cannot change your own role while signed in.', 'error')
        return redirect(url_for('admin.dashboard'))
    if new_role not in VALID_ROLES:
        flash('Invalid role.', 'error')
        return redirect(url_for('admin.dashboard'))

    with get_connection(cfg.db_path) as conn:
        target = conn.execute('SELECT username FROM users WHERE id = ?', (user_id,)).fetchone()
        if not target:
            flash('User not found.', 'error')
            return redirect(url_for('admin.dashboard'))
        conn.execute('UPDATE users SET role = ? WHERE id = ?', (new_role, user_id))
        conn.commit()

    record_audit('admin_change_role', target['username'], detail=f'role={new_role}')
    flash(f"Updated @{target['username']} role to {new_role}.", 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.post('/users/<int:user_id>/toggle')
@admin_required
@csrf_required
def toggle_user(user_id: int):
    """Enable or disable a user account and revoke active sessions if disabled."""
    cfg = current_app.config['LANVAULT']
    me = current_user()
    if user_id == me['id']:
        flash('You cannot disable your own account.', 'error')
        return redirect(url_for('admin.dashboard'))

    with get_connection(cfg.db_path) as conn:
        target = conn.execute('SELECT username, active FROM users WHERE id = ?', (user_id,)).fetchone()
        if not target:
            flash('User not found.', 'error')
            return redirect(url_for('admin.dashboard'))
        new_state = 0 if target['active'] else 1
        conn.execute('UPDATE users SET active = ? WHERE id = ?', (new_state, user_id))
        if new_state == 0:
            conn.execute('UPDATE sessions SET revoked = 1 WHERE user_id = ?', (user_id,))
        conn.commit()

    state_label = 'enabled' if new_state else 'disabled'
    record_audit('admin_toggle_user', target['username'], detail=state_label)
    flash(f"Account @{target['username']} {state_label}.", 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.post('/users/<int:user_id>/reset-password')
@admin_required
@csrf_required
def reset_password(user_id: int):
    """Reset a user's password and revoke their active sessions."""
    cfg = current_app.config['LANVAULT']
    new_pw = request.form.get('new_password') or ''
    if len(new_pw) < 8:
        flash('Replacement password must be at least 8 characters.', 'error')
        return redirect(url_for('admin.dashboard'))

    salt = secrets.token_hex(16)
    with get_connection(cfg.db_path) as conn:
        target = conn.execute('SELECT username FROM users WHERE id = ?', (user_id,)).fetchone()
        if not target:
            flash('User not found.', 'error')
            return redirect(url_for('admin.dashboard'))
        conn.execute(
            'UPDATE users SET ph = ?, salt = ?, must_change_pw = 1 WHERE id = ?',
            (hash_secret(new_pw, salt), salt, user_id),
        )
        conn.execute('UPDATE sessions SET revoked = 1 WHERE user_id = ?', (user_id,))
        conn.commit()

    record_audit('admin_reset_password', target['username'])
    flash(f"Reset password for @{target['username']} and revoked active sessions.", 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.post('/sessions/<sid>/nick')
@admin_required
@csrf_required
def set_session_nick(sid: str):
    """Assign a friendly device/host nickname to a session."""
    cfg = current_app.config['LANVAULT']
    nick = (request.form.get('nick') or '').strip()[:80]
    with get_connection(cfg.db_path) as conn:
        conn.execute('UPDATE sessions SET nick = ? WHERE id = ?', (nick, sid))
        conn.commit()
    flash('Session nickname saved.', 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.post('/sessions/<sid>/revoke')
@admin_required
@csrf_required
def revoke_session(sid: str):
    """Revoke an active session."""
    cfg = current_app.config['LANVAULT']
    with get_connection(cfg.db_path) as conn:
        conn.execute('UPDATE sessions SET revoked = 1 WHERE id = ?', (sid,))
        conn.commit()
    record_audit('admin_revoke_session', detail=f'sid={sid[:8]}')
    flash('Session revoked.', 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.post('/cleanup')
@admin_required
@csrf_required
def cleanup_temp():
    """Remove stale temporary uploads and orphaned temp files."""
    cfg = current_app.config['LANVAULT']
    removed = cleanup_stale_uploads(cfg.db_path, cfg.tmp_dir, max_age_hours=0)
    record_audit('admin_cleanup', detail=f'removed={removed}')
    flash(f'Cleaned up {removed} temporary item(s).', 'success')
    return redirect(url_for('admin.dashboard'))


@admin_bp.get('/audit/export')
@admin_required
def export_audit_csv():
    """Export the audit log as a CSV file."""
    cfg = current_app.config['LANVAULT']
    with get_connection(cfg.db_path) as conn:
        rows = conn.execute(
            '''
            SELECT a.id, a.time, COALESCE(u.username, a.username) AS actor,
                   a.action, a.path, a.size, a.ip, a.detail
            FROM audit a
            LEFT JOIN users u ON u.id = a.user_id
            ORDER BY a.id DESC
            '''
        ).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(['id', 'time_utc', 'username', 'action', 'path', 'bytes', 'ip', 'detail'])
    for r in rows:
        writer.writerow([r['id'], r['time'], r['actor'], r['action'], r['path'], r['size'], r['ip'], r['detail']])

    record_audit('admin_export_audit')
    return Response(
        buf.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename="lanvault_audit.csv"'},
    )
