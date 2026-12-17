"""Centralized configuration for LanVault."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without overriding existing env vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding='utf-8').splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, _, val = line.partition('=')
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def _resolve_secret(data_dir: Path) -> str:
    """Return configured secret key or persist an auto-generated secret in data/.secret."""
    env_secret = os.getenv('LANVAULT_SECRET') or os.getenv('APP_SECRET')
    if env_secret and len(env_secret) >= 16:
        return env_secret

    secret_file = data_dir / '.secret'
    if secret_file.is_file():
        stored = secret_file.read_text(encoding='utf-8').strip()
        if len(stored) >= 32:
            return stored

    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding='utf-8')
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return generated


@dataclass(frozen=True)
class Config:
    """Immutable runtime configuration for LanVault."""

    app_name: str
    base_dir: Path
    data_dir: Path
    files_dir: Path
    tmp_dir: Path
    db_path: Path
    secret_key: str
    host: str
    port: int
    threads: int
    chunk_size: int
    max_upload_bytes: int
    max_zip_bytes: int
    max_text_preview_bytes: int
    login_window_sec: int
    login_max_attempts: int
    stale_upload_hours: int
    default_admin_password: str
    default_guest_password: str
    cookie_secure: bool

    @classmethod
    def from_env(cls, overrides: dict | None = None) -> 'Config':
        """Build configuration from environment variables and optional test overrides."""
        overrides = overrides or {}
        base_dir = Path(__file__).resolve().parent.parent
        _load_dotenv(base_dir / '.env')

        data_dir = Path(
            overrides.get('DATA_DIR') or os.getenv('LANVAULT_DATA_DIR') or (base_dir / 'data')
        ).resolve()
        files_dir = (data_dir / 'files').resolve()
        tmp_dir = (data_dir / 'tmp').resolve()
        for folder in (data_dir, files_dir, tmp_dir):
            folder.mkdir(parents=True, exist_ok=True)

        secret_key = str(overrides.get('SECRET_KEY') or _resolve_secret(data_dir))
        max_upload_mb = int(os.getenv('LANVAULT_MAX_UPLOAD_MB', '0') or '0')
        max_zip_mb = int(os.getenv('LANVAULT_MAX_ZIP_MB', '2048') or '2048')

        return cls(
            app_name=str(overrides.get('APP_NAME') or os.getenv('LANVAULT_NAME', 'LanVault')),
            base_dir=base_dir,
            data_dir=data_dir,
            files_dir=files_dir,
            tmp_dir=tmp_dir,
            db_path=data_dir / 'drive.db',
            secret_key=secret_key,
            host=os.getenv('LANVAULT_HOST', '0.0.0.0'),
            port=int(os.getenv('LANVAULT_PORT', '8080')),
            threads=int(os.getenv('LANVAULT_THREADS', '8')),
            chunk_size=int(os.getenv('LANVAULT_CHUNK_BYTES', str(4 * 1024 * 1024))),
            max_upload_bytes=max(0, max_upload_mb) * 1024 * 1024,
            max_zip_bytes=max(1, max_zip_mb) * 1024 * 1024,
            max_text_preview_bytes=1024 * 1024,
            login_window_sec=300,
            login_max_attempts=int(overrides.get('LOGIN_MAX_ATTEMPTS', '8')),
            stale_upload_hours=24,
            default_admin_password=os.getenv('LANVAULT_ADMIN_PASSWORD', 'ChangeMe123!'),
            default_guest_password=os.getenv('LANVAULT_GUEST_PASSWORD', 'LanGuest123!'),
            cookie_secure=os.getenv('LANVAULT_COOKIE_SECURE', '').lower() in ('1', 'true', 'yes'),
        )
