"""Authentication and user account routes."""

from __future__ import annotations

import secrets

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from ..auth import (
    client_ip,
    csrf_required,
    current_user,
    get_csrf_token,
    login_required,
    record_audit,
    verify_secret,
)
from ..db import get_connection, hash_secret, utc_now_iso

auth_bp = Blueprint('auth', __name__)


def _safe_next_url(raw_next: str | None) -> str:
    """Allow only relative redirect targets within this application."""
    target = (raw_next or '').strip()
    if target.startswith('/') and not target.startswith('//'):
        return target
    return url_for('drive.home')


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Render login form and authenticate user credentials."""
    if current_user():
        return redirect(url_for('drive.home'))

    cfg = current_app.config['LANVAULT']
    limiter = current_app.extensions['rate_limiter']
    ip = client_ip()
    rate_key = f'login:{ip}'
    next_url = request.values.get('next', '')
    error = ''

    if request.method == 'POST':
        if limiter.is_limited(rate_key, cfg.login_max_attempts, cfg.login_window_sec):
            error = 'Too many failed login attempts. Please wait a few minutes before retrying.'
            return render_template('login.html', error=error, next_url=next_url), 429

        username = (request.form.get('username') or '').lower().strip()
        password = request.form.get('password') or ''

        with get_connection(cfg.db_path) as conn:
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
            if user and user['active'] and verify_secret(password, user['salt'], user['ph']):
                limiter.clear(rate_key)
                sid = secrets.token_hex(20)
                now = utc_now_iso()
                agent = (request.user_agent.string or '')[:500]
                conn.execute(
                    '''
                    INSERT INTO sessions(id, user_id, ip, agent, login, seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ''',
                    (sid, user['id'], ip, agent, now, now),
                )
                conn.commit()
                session.clear()
                session['sid'] = sid
                get_csrf_token()
                record_audit('login', user=user)
                return redirect(_safe_next_url(next_url))

        limiter.record_failure(rate_key, cfg.login_window_sec)
        record_audit('login_failed', detail=f'username={username[:64]}')
        error = 'Incorrect username or password.'

    return render_template('login.html', error=error, next_url=next_url)


@auth_bp.post('/logout')
@csrf_required
def logout():
    """End the current authenticated session."""
    cfg = current_app.config['LANVAULT']
    user = current_user()
    sid = session.get('sid')
    if sid:
        with get_connection(cfg.db_path) as conn:
            conn.execute('UPDATE sessions SET logout = ? WHERE id = ?', (utc_now_iso(), sid))
            conn.commit()
        if user:
            record_audit('logout', user=user)
    session.clear()
    return redirect(url_for('auth.login'))


@auth_bp.route('/account', methods=['GET', 'POST'])
@login_required
def account():
    """Allow logged-in users to update their display name or password."""
    cfg = current_app.config['LANVAULT']
    user = current_user()

    if request.method == 'POST':
        if not request.form.get('_csrf'):
            return 'Invalid or missing CSRF token', 403
        # Validate CSRF manually for combined GET/POST route
        from ..auth import validate_csrf
        if not validate_csrf():
            return 'Invalid or missing CSRF token', 403

        action = request.form.get('action', 'profile')
        if action == 'profile':
            display = (request.form.get('display') or '').strip()[:80]
            if not display:
                flash('Display name cannot be empty.', 'error')
            else:
                with get_connection(cfg.db_path) as conn:
                    conn.execute('UPDATE users SET display = ? WHERE id = ?', (display, user['id']))
                    conn.commit()
                record_audit('account_update', detail='updated display name')
                flash('Profile updated.', 'success')
            return redirect(url_for('auth.account'))

        if action == 'password':
            current_pw = request.form.get('current_password') or ''
            new_pw = request.form.get('new_password') or ''
            confirm_pw = request.form.get('confirm_password') or ''

            if not verify_secret(current_pw, user['salt'], user['ph']):
                flash('Current password is incorrect.', 'error')
            elif len(new_pw) < 8:
                flash('New password must be at least 8 characters.', 'error')
            elif new_pw != confirm_pw:
                flash('New password and confirmation do not match.', 'error')
            else:
                salt = secrets.token_hex(16)
                with get_connection(cfg.db_path) as conn:
                    conn.execute(
                        'UPDATE users SET ph = ?, salt = ?, must_change_pw = 0 WHERE id = ?',
                        (hash_secret(new_pw, salt), salt, user['id']),
                    )
                    conn.commit()
                record_audit('password_change')
                flash('Password updated successfully.', 'success')
            return redirect(url_for('auth.account'))

    return render_template('account.html', user=user)
