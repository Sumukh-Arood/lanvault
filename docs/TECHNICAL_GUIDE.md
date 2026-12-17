# LanVault Technical & Setup Guide

This document explains **LanVault** from foundational concepts to production-level internal deployment, security architecture, database design, API endpoints, and a step-by-step setup procedure so anyone can recreate, extend, or audit the project from scratch.

---

## Table of Contents

1. [Core Concepts (Beginner Friendly)](#1-core-concepts-beginner-friendly)
2. [System Architecture](#2-system-architecture)
3. [Repository Layout](#3-repository-layout)
4. [Database Schema (SQLite)](#4-database-schema-sqlite)
5. [Chunked Upload & Folder Preservation Protocol](#5-chunked-upload--folder-preservation-protocol)
6. [Security Architecture](#6-security-architecture)
7. [HTTP Routes & API Reference](#7-http-routes--api-reference)
8. [Configuration Reference](#8-configuration-reference)
9. [Step-by-Step Recreation & Setup Procedure](#9-step-by-step-recreation--setup-procedure)
10. [Production / HTTPS Reverse Proxy Setup](#10-production--https-reverse-proxy-setup)
11. [Testing & Verification](#11-testing--verification)

---

## 1. Core Concepts (Beginner Friendly)

If you are new to self-hosted web applications, here is how the pieces fit together:

- **Local Area Network (LAN) Hosting**: When your computer connects to Wi-Fi or Ethernet, your router gives it a private IP address (for example `192.168.1.42`). By binding the server to `0.0.0.0:8080`, the host PC listens on all network interfaces so any authorized device on the same network can open `http://192.168.1.42:8080` in a browser.
- **Flask (Web Framework)**: Handles incoming HTTP requests (login, file listing, uploads, downloads) and renders HTML pages via Jinja2 templates or returns JSON responses.
- **Waitress (WSGI Server)**: Flask's built-in development server is single-threaded and not meant for real file transfers. Waitress is a pure-Python, multi-threaded production WSGI server (`threads=8` by default) that runs reliably on Windows, macOS, and Linux.
- **SQLite (Embedded Database)**: Stores structured metadata (users, sessions, active uploads, share links, and audit logs) in a single file (`data/drive.db`) without needing PostgreSQL or MySQL.
- **Filesystem Storage (`data/files/`)**: Uploaded files are saved directly as normal files and folders on disk rather than binary blobs inside the database. This keeps transfers fast, avoids database bloat, and lets administrators inspect or back up files directly.

---

## 2. System Architecture

```text
+-----------------------+         HTTP / HTTPS          +-------------------------------+
|  Browser Clients      | <---------------------------> |  Waitress WSGI Server         |
|  (PC / Phone / LAN)   |    4 MB Chunks / Downloads    |  host=0.0.0.0 port=8080       |
+-----------------------+                               +---------------+---------------+
                                                                        |
                                                                        v
                                                        +-------------------------------+
                                                        |  Flask Application Factory    |
                                                        |  lanvault/__init__.py         |
                                                        +---+---+-------------------+---+
                                                            |   |                   |
                             +------------------------------+   |                   +---------------------------+
                             v                                  v                                               v
               +---------------------------+      +---------------------------+                   +---------------------------+
               |  auth_routes.py           |      |  drive_routes.py          |                   |  admin_routes.py          |
               |  /login, /logout,         |      |  /, /upload/*, /download, |                   |  /admin, /users/*,        |
               |  /account                 |      |  /preview/*, /share/*     |                   |  /sessions/*, /audit      |
               +-------------+-------------+      +-------------+-------------+                   +-------------+-------------+
                             |                                  |                                               |
                             +----------------------------------+-----------------------------------------------+
                                                                |
                                       +------------------------+------------------------+
                                       v                                                 v
                         +---------------------------+                     +---------------------------+
                         |  SQLite (data/drive.db)   |                     |  Disk Storage             |
                         |  WAL mode + Foreign Keys  |                     |  data/files/ & data/tmp/  |
                         +---------------------------+                     +---------------------------+
```

---

## 3. Repository Layout

| Path | Responsibility |
| --- | --- |
| `lanvault/__init__.py` | `create_app()` factory, session heartbeat, security response headers, template context, error handlers |
| `lanvault/config.py` | Loads `.env` and environment variables, resolves `data/.secret`, initializes storage directories |
| `lanvault/db.py` | Opens SQLite connections (WAL + foreign keys), creates tables, runs additive migrations, seeds initial accounts |
| `lanvault/auth.py` | PBKDF2-HMAC-SHA256 verification, CSRF protection, sliding-window `RateLimiter`, RBAC decorators, audit logger |
| `lanvault/storage.py` | `safe_path()` traversal defense, filename sanitization, directory listings, ZIP bundling, disk stats, stale cleanup |
| `lanvault/routes/auth_routes.py` | Login, logout, and self-service profile/password management |
| `lanvault/routes/drive_routes.py` | File manager UI, JSON file API, chunked uploads, rename/move/delete, previews, ZIP downloads, share links |
| `lanvault/routes/admin_routes.py` | Admin dashboard, user creation/role/toggle/password reset, session nickname/revocation, temp cleanup, CSV audit export |
| `templates/` | Jinja2 HTML views (`base.html`, `login.html`, `drive.html`, `share.html`, `account.html`, `admin.html`, `error.html`) |
| `static/css/style.css` | Responsive styles with light/dark theme tokens and list/grid views |
| `static/js/drive.js` | Drag-and-drop directory traversal, chunked upload queue with retry/cancel, modals, sorting, selection |
| `tests/` | Automated unit and integration tests using Flask's test client |
| `run.py` | Server entrypoint that detects local LAN IPv4 addresses and starts Waitress |
| `start_windows.bat` / `start_unix.sh` | Automated virtual environment bootstrapper and launcher scripts |

---

## 4. Database Schema (SQLite)

SQLite runs with `PRAGMA journal_mode=WAL` (allowing concurrent reads while a write occurs across Waitress worker threads) and `PRAGMA foreign_keys=ON`.

### `users`
Stores user identities, PBKDF2 credentials, and authorization roles.
- `id` (INTEGER PRIMARY KEY)
- `username` (TEXT UNIQUE NOT NULL)
- `display` (TEXT NOT NULL)
- `ph` (TEXT NOT NULL) — PBKDF2-HMAC-SHA256 hex digest (310,000 iterations)
- `salt` (TEXT NOT NULL) — 16-byte random hex salt
- `role` (TEXT NOT NULL) — `viewer`, `member`, or `admin`
- `active` (INTEGER NOT NULL DEFAULT 1) — `0` disables sign-in and revokes sessions
- `must_change_pw` (INTEGER NOT NULL DEFAULT 0)
- `created_at` (TEXT NOT NULL)

### `sessions`
Server-side session table referenced by the signed Flask cookie `sid`. Storing session state server-side enables immediate remote revocation from `/admin`.
- `id` (TEXT PRIMARY KEY) — 40-char random hex token
- `user_id` (INTEGER NOT NULL, FK -> `users.id`)
- `ip`, `agent`, `nick`
- `login`, `seen`, `logout` (ISO-8601 UTC timestamps)
- `revoked` (INTEGER NOT NULL DEFAULT 0)

### `uploads`
Tracks active chunked uploads until finalized.
- `id` (TEXT PRIMARY KEY)
- `user_id`, `sid`
- `name` (sanitized filename), `dir` (sanitized relative target folder)
- `total` (expected byte count), `received` (bytes written so far)
- `temp` (path inside `data/tmp/`), `created_at`

### `shares`
Stores temporary or PIN-protected share links (`/s/<token>`).
- `token` (TEXT PRIMARY KEY) — URL-safe random token
- `path` (relative path inside `data/files/`), `is_dir`
- `created_by` (FK -> `users.id`), `created_at`, `expires_at`
- `max_downloads`, `downloads`
- `pin_ph`, `pin_salt` (optional PBKDF2-hashed PIN)
- `revoked` (INTEGER NOT NULL DEFAULT 0)

### `audit`
Immutable append-only history of logins and file actions.
- `id`, `time`, `user_id`, `username` (snapshot), `sid`, `action`, `path`, `size`, `ip`, `detail`

---

## 5. Chunked Upload & Folder Preservation Protocol

Large files (hundreds of MBs or multiple GBs) cannot reliably be sent in one monolithic HTTP POST due to browser memory limits and proxy timeouts. LanVault uses a 3-step sequential chunk protocol:

1. **Initialize (`POST /upload/start`)**:
   - Client sends JSON `{ name, size, dir }`.
   - Server validates filename and target directory, enforces `LANVAULT_MAX_UPLOAD_MB` (if > 0), creates `data/tmp/up_<uid>.part`, inserts a row in `uploads`, and returns `{ id, chunk_size }`.
2. **Stream Chunks (`POST /upload/chunk/<uid>?off=<byte_offset>`)**:
   - Client slices the `File` object into `4 MB` (`4,194,304` byte) blobs using `file.slice(offset, offset + chunkSize)`.
   - Server verifies `off == received`, appends bytes to the `.part` file, and updates `received`.
   - If a transient network hiccup occurs, `static/js/drive.js` retries each chunk up to 3 times with backoff.
   - If the user clicks **Cancel**, `POST /upload/cancel/<uid>` deletes the `.part` file and DB row.
3. **Finalize (`POST /upload/finish/<uid>`)**:
   - Server verifies `received == total`, creates any nested destination folders inside `data/files/`, resolves filename collisions by appending `_YYYYMMDD_HHMMSS` if needed, atomically moves the completed file via `os.replace()`, deletes the `uploads` row, and logs `upload` in `audit`.

**Folder Drag-and-Drop**:
- Using the folder picker (`<input webkitdirectory>`) or dragging folders directly onto the drop zone (`webkitGetAsEntry()`), the client preserves relative subfolder paths (e.g., `ProjectA/docs/spec.pdf`) and passes the subfolder portion in `dir` during `/upload/start`.

---

## 6. Security Architecture

1. **Password & PIN Hashing**:
   - Uses `hashlib.pbkdf2_hmac('sha256', ..., 310_000)` with a unique 16-byte `secrets.token_hex(16)` salt per credential and constant-time comparison via `hmac.compare_digest()`.
2. **Role-Based Access Control (RBAC)**:
   - `viewer`: Read-only (`GET /`, `/api/files`, `/download`, `/download-zip`, `/preview/*`). Blocked from upload, create folder, rename, move, delete, and share creation (`403`).
   - `member`: Standard contributor (all read actions + write/share actions).
   - `admin`: Full access + `/admin/*`.
3. **CSRF Protection**:
   - Every session holds a cryptographic `_csrf` token (`secrets.token_urlsafe(32)`).
   - All state-changing endpoints require `POST` and validate either the `X-CSRF-Token` header (for `fetch`) or `_csrf` hidden form field.
   - No state-changing action (delete, toggle user, revoke session, logout) uses `GET`.
4. **Path Traversal & Filename Sanitization**:
   - `sanitize_name()` rejects empty names, `.` / `..`, control characters, and Windows-illegal characters (`<>:"/\|?*`).
   - `safe_path()` resolves every user-supplied path against `data/files/` and rejects any path that escapes the root directory.
5. **Safe In-Browser Previews (XSS Prevention)**:
   - Text/code/HTML files are served via `/preview/text` as JSON and rendered into a `<pre>` element using `.textContent` (never executed as live DOM).
   - Images (including `.svg`) are rendered via `<img>` with `Content-Security-Policy: default-src 'none'; img-src 'self' data:;` on `/preview/raw`.
6. **Brute-Force Rate Limiting**:
   - Thread-safe sliding-window `RateLimiter` caps failed `/login` and `/s/<token>` PIN attempts (`8` attempts per `300` seconds per client IP), returning HTTP `429`.
7. **Secret Key Persistence**:
   - If `LANVAULT_SECRET` (or `APP_SECRET`) is not provided, `config.py` generates a 256-bit random key once and stores it in `data/.secret` (gitignored).
8. **HTTP Security Headers & Cookie Flags**:
   - Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin`, `HttpOnly`, and `SameSite=Lax` cookies (`Secure` toggleable via `LANVAULT_COOKIE_SECURE=true`).

---

## 7. HTTP Routes & API Reference

### Authentication & Account
- `GET, POST /login` — Sign in form and session creation
- `POST /logout` — Revoke current session cookie
- `GET, POST /account` — Update display name or change own password

### Drive & Transfers
- `GET /` — File manager HTML view (`?p=<relative_folder>`)
- `GET /api/files` — JSON folder listing (`entries`, `breadcrumbs`, `summary`)
- `POST /folder` — Create subfolder
- `POST /rename` — Rename file or folder
- `POST /move` — Move selected files/folders into `dest_dir`
- `POST /delete` — Delete one or more items
- `POST /upload/start`, `POST /upload/chunk/<uid>`, `POST /upload/finish/<uid>`, `POST /upload/cancel/<uid>` — Chunked upload lifecycle
- `GET /download?p=...` — Download file (or folder as ZIP)
- `POST /download-zip` — Bundle multiple selected paths into a ZIP download
- `GET /preview/text?p=...` — JSON text preview (up to 1 MB)
- `GET /preview/raw?p=...` — Inline media/PDF stream

### Share Links
- `POST /share/create` — Create a share link (`path`, `expires_hours`, `max_downloads`, optional `pin`)
- `POST /share/revoke/<token>` — Revoke a share link (creator or admin)
- `GET, POST /s/<token>` — Share landing page (and PIN unlock form)
- `GET /s/<token>/download` — Download shared file or zipped folder

### Admin Panel (`/admin`)
- `GET /admin` — Dashboard (storage stats, users, active shares, sessions, filtered audit log)
- `POST /admin/users/create` — Create user account
- `POST /admin/users/<id>/role` — Change user role (`viewer`, `member`, `admin`)
- `POST /admin/users/<id>/toggle` — Enable/disable account and revoke sessions
- `POST /admin/users/<id>/reset-password` — Reset user password and force change
- `POST /admin/sessions/<sid>/nick` — Set device nickname
- `POST /admin/sessions/<sid>/revoke` — Terminate session immediately
- `POST /admin/cleanup` — Remove orphaned temp files and stale uploads
- `GET /admin/audit/export` — Download full audit trail as `lanvault_audit.csv`

---

## 8. Configuration Reference

Create a `.env` file in the project root (copy `.env.example`) or set OS environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `LANVAULT_NAME` | `LanVault` | Application title shown in UI and banner |
| `LANVAULT_HOST` | `0.0.0.0` | Listen address (`0.0.0.0` for all LAN interfaces) |
| `LANVAULT_PORT` | `8080` | TCP port |
| `LANVAULT_THREADS` | `8` | Waitress worker thread count |
| `LANVAULT_SECRET` | Auto (`data/.secret`) | Flask session signing key |
| `LANVAULT_DATA_DIR` | `./data` | Root directory for `drive.db`, `files/`, and `tmp/` |
| `LANVAULT_CHUNK_BYTES` | `4194304` | Upload chunk size in bytes (4 MB) |
| `LANVAULT_MAX_UPLOAD_MB` | `0` | Max single-file size in MB (`0` = unlimited) |
| `LANVAULT_MAX_ZIP_MB` | `2048` | Max uncompressed size allowed for ZIP downloads |
| `LANVAULT_COOKIE_SECURE` | `false` | Set `true` when behind an HTTPS reverse proxy |
| `LANVAULT_ADMIN_PASSWORD` | `ChangeMe123!` | Initial `admin` password (first DB creation only) |
| `LANVAULT_GUEST_PASSWORD` | `LanGuest123!` | Initial `guest` viewer password (first DB creation only) |

---

## 9. Step-by-Step Recreation & Setup Procedure

Anyone can recreate and run this project from scratch by following these steps:

### Prerequisites
- Python **3.11 or newer** (`python --version`)
- Standard network connectivity on the LAN (port `8080` or custom `LANVAULT_PORT` allowed through local firewall for your private subnet)

### Option A: Automated Launcher
1. Clone the repository:
   ```bash
   git clone https://github.com/Sumukh-Arood/local-lan-drive.git
   cd local-lan-drive
   ```
2. (Optional) Copy `.env.example` to `.env` and adjust port, secret, or limits.
3. Run:
   - **Windows**: `start_windows.bat`
   - **Linux / macOS**: `chmod +x start_unix.sh && ./start_unix.sh`
4. On first launch, sign in at `http://localhost:8080` with `admin` / `ChangeMe123!`.
5. Immediately open **Account** (`/account`) to change the admin password, and open **Admin** (`/admin`) to create team member accounts or disable `guest`.

### Option B: Manual Setup (Step-by-Step)
```bash
# 1. Create and enter virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1

# 2. Install minimal dependencies (Flask + Waitress)
pip install -r requirements.txt

# 3. Optional: configure environment
cp .env.example .env

# 4. Run tests to verify everything works
python -m unittest discover -s tests -v

# 5. Start server
python run.py
```

### Firewall Note (Windows)
If other PCs on your network cannot reach `http://<host-ip>:8080`:
1. Open **Windows Defender Firewall with Advanced Security** -> **Inbound Rules** -> **New Rule**.
2. Choose **Port** -> **TCP** -> `8080`.
3. Scope it to your **Private** / **Domain** profile (or specific local subnet) — never expose plain HTTP port `8080` to the public internet.

---

## 10. Production / HTTPS Reverse Proxy Setup

Plain HTTP does not encrypt passwords or file payloads in transit. For sensitive internal networks, put LanVault behind a TLS reverse proxy (such as **Caddy** or **Nginx**) on the same host:

1. Bind LanVault to localhost only in `.env`:
   ```env
   LANVAULT_HOST=127.0.0.1
   LANVAULT_PORT=8080
   LANVAULT_COOKIE_SECURE=true
   ```
2. Example **Caddyfile** for internal HTTPS:
   ```caddyfile
   files.internal.local {
       tls internal
       reverse_proxy 127.0.0.1:8080
   }
   ```
3. Keep `data/` backed up regularly — backing up `data/files/` and `data/drive.db` preserves all files, user accounts, share links, and audit history.

---

## 11. Testing & Verification

The `tests/` directory uses Python's built-in `unittest` and Flask's `test_client()` against isolated temporary directories (leaving your real `data/` directory untouched).

Run the entire suite:
```bash
python -m unittest discover -s tests -v
```
