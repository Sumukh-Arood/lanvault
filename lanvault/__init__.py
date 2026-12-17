"""LanVault Flask application factory."""

from __future__ import annotations

from flask import Flask, render_template, session

from .auth import RateLimiter, current_user, get_csrf_token, is_admin, verify_secret
from .config import Config
from .db import get_connection, init_db, utc_now_iso
from .routes.admin_routes import admin_bp
from .routes.auth_routes import auth_bp
from .routes.drive_routes import drive_bp
from .storage import cleanup_stale_uploads, human_size


def create_app(overrides: dict | None = None) -> Flask:
    """Create and configure a LanVault Flask application instance."""
    cfg = Config.from_env(overrides)
    init_db(cfg)
    cleanup_stale_uploads(cfg.db_path, cfg.tmp_dir, cfg.stale_upload_hours)

    app = Flask(
        __name__,
        template_folder=str(cfg.base_dir / 'templates'),
        static_folder=str(cfg.base_dir / 'static'),
    )
    app.config['LANVAULT'] = cfg
    app.config['SECRET_KEY'] = cfg.secret_key
    app.config['MAX_CONTENT_LENGTH'] = None
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_SECURE'] = cfg.cookie_secure

    app.extensions['rate_limiter'] = RateLimiter()

    @app.before_request
    def _update_heartbeat() -> None:
        sid = session.get('sid')
        if sid:
            with get_connection(cfg.db_path) as conn:
                conn.execute('UPDATE sessions SET seen = ? WHERE id = ?', (utc_now_iso(), sid))
                conn.commit()

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
        response.headers.setdefault('Referrer-Policy', 'same-origin')
        return response

    @app.context_processor
    def _inject_globals():
        user = current_user()
        default_pw_warn = False
        if is_admin(user):
            default_pw_warn = bool(
                user['must_change_pw']
                or verify_secret(cfg.default_admin_password, user['salt'], user['ph'])
            )
        return {
            'app_name': cfg.app_name,
            'csrf_token': get_csrf_token,
            'human_size': human_size,
            'nav_user': user,
            'default_admin_warning': default_pw_warn,
        }

    @app.errorhandler(400)
    def _bad_request(_err):
        return render_template('error.html', code=400, message='Invalid request or path.'), 400

    @app.errorhandler(403)
    def _forbidden(_err):
        return render_template('error.html', code=403, message='You do not have permission to perform this action.'), 403

    @app.errorhandler(404)
    def _not_found(_err):
        return render_template('error.html', code=404, message='The requested folder or page was not found.'), 404

    @app.errorhandler(500)
    def _server_error(_err):
        return render_template('error.html', code=500, message='An unexpected server error occurred.'), 500

    app.register_blueprint(auth_bp)
    app.register_blueprint(drive_bp)
    app.register_blueprint(admin_bp)

    return app
