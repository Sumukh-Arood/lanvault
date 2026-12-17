# LanVault

A lightweight, self-hosted private file drive and transfer server for local networks (LAN). Built with Python, Flask, Waitress, and SQLite — zero external database or Node build pipeline required.

## Highlights

- **Chunked File & Folder Transfers**: Upload single files, multiple files, or entire nested folders (via picker or drag-and-drop) in 4 MB chunks with automatic retry, live progress, and cancel support.
- **Role-Based Access Control (RBAC)**:
  - `admin`: Full file access + Host Control Panel (users, roles, active sessions, share links, storage cleanup, audit CSV export).
  - `member`: Upload, create folders, rename, move, delete, preview, download, and create share links.
  - `viewer`: Read-only access (browse, search, preview, download, and ZIP bundle download).
- **In-Browser Previews**: Safe modal previews for images, PDFs, MP4/WebM/MOV video, MP3/WAV/OGG audio, and source/text/code/CSV/JSON files (with 1 MB safe truncation and copy button).
- **Bulk Actions & ZIP Bundling**: Select multiple files or folders to download as a single `.zip` archive, move across folders, or bulk delete.
- **Temporary & PIN-Protected Share Links**: Generate `/s/<token>` links with optional expiration (1h / 24h / 7d / never), max download caps, and optional PBKDF2-hashed PIN protection.
- **Security Hardening**:
  - PBKDF2-HMAC-SHA256 password hashing (310,000 iterations + per-user random salt)
  - Per-session CSRF tokens on all state-changing actions
  - Sliding-window rate limiting on login and share-link PIN attempts
  - Path-traversal protection (`safe_path`) and filename sanitization
  - Auto-generated persistent secret key (`data/.secret`) if `LANVAULT_SECRET` is not set
  - Immutable audit log of logins and file actions with CSV export
- **Modern UI**: Responsive layout, light/dark mode toggle, list/grid view switch, client-side filtering & sorting, and keyboard shortcuts (`/` to search, `Esc` to close modals).

## Quick Start

### Windows
1. Install **Python 3.11+**.
2. Double-click `start_windows.bat` (or run it from Command Prompt / PowerShell).
3. Open the printed **Local URL** (`http://localhost:8080`) or **Network URL** (`http://<your-lan-ip>:8080`) from another device on the same network.

### macOS / Linux
```bash
chmod +x start_unix.sh
./start_unix.sh
```

### Manual Setup
```bash
git clone https://github.com/Sumukh-Arood/local-lan-drive.git
cd local-lan-drive
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

## Default Accounts (First Run Only)

When `data/drive.db` is created for the first time, two starter accounts are seeded:

| Username | Default Password | Role | Notes |
| --- | --- | --- | --- |
| `admin` | `ChangeMe123!` | `admin` | Prompted to change password immediately |
| `guest` | `LanGuest123!` | `viewer` | Read-only account (disable or change password in `/admin`) |

> **Important:** Sign in as `admin`, visit **Account** (`/account`) to change the administrator password, and review or disable `guest` in **Admin** (`/admin`) before sharing real files.

## Project Structure

```text
lanvault/
├── __init__.py          # Flask app factory, security headers, heartbeat
├── config.py            # Environment & .env configuration
├── db.py                # SQLite schema (WAL mode) and initialization
├── auth.py              # PBKDF2 hashing, CSRF, RBAC decorators, rate limiter, audit
├── storage.py           # Safe path resolution, directory listing, ZIP bundling
└── routes/
    ├── auth_routes.py   # /login, /logout, /account
    ├── drive_routes.py  # /, /upload/*, /download*, /preview/*, /share/*, /s/*
    └── admin_routes.py  # /admin/* (users, sessions, cleanup, audit CSV)
templates/               # Jinja2 HTML templates
static/                  # CSS (light/dark themes) and vanilla JS
tests/                   # Automated unittest suite
docs/TECHNICAL_GUIDE.md  # Full technical architecture & setup manual
run.py                   # Waitress server launcher & LAN IP detector
start_windows.bat        # Windows one-click launcher
start_unix.sh            # Linux/macOS launcher
```

## Documentation

For complete architectural details, database schema, API endpoints, security model, TLS reverse proxy deployment, and step-by-step setup instructions, read **[docs/TECHNICAL_GUIDE.md](docs/TECHNICAL_GUIDE.md)**.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
