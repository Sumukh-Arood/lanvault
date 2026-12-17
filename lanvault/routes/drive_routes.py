"""File browser, chunked upload, preview, ZIP download, and share-link routes."""

from __future__ import annotations

import datetime as dt
import mimetypes
import os
import secrets
import shutil
from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from ..auth import (
    can_write,
    client_ip,
    csrf_required,
    current_user,
    is_admin,
    login_required,
    record_audit,
    validate_csrf,
    verify_secret,
    write_required,
)
from ..db import get_connection, hash_secret, utc_now_iso
from ..storage import (
    create_zip_bundle,
    human_size,
    list_directory,
    preview_kind,
    resolve_collision,
    safe_path,
    safe_relative,
    sanitize_name,
)

drive_bp = Blueprint('drive', __name__)


def _send_temp_zip(zip_path: Path, download_name: str):
    """Send a temporary ZIP file and remove it once the response closes."""
    response = send_file(
        zip_path,
        mimetype='application/zip',
        as_attachment=True,
        download_name=download_name,
    )

    @response.call_on_close
    def _cleanup() -> None:
        zip_path.unlink(missing_ok=True)

    return response


def _sanitize_rel_dir(raw_dir: str) -> str:
    """Validate each folder segment in a relative upload directory path."""
    cleaned = (raw_dir or '').replace('\\', '/').strip('/')
    if not cleaned:
        return ''
    parts = [sanitize_name(seg) for seg in cleaned.split('/') if seg]
    return '/'.join(parts)


def _share_status(share_row) -> tuple[bool, str]:
    """Validate whether a share link is still active, unexpired, and under limits."""
    if not share_row or share_row['revoked']:
        return False, 'This share link is invalid or has been revoked.'
    if share_row['expires_at']:
        try:
            expires = dt.datetime.fromisoformat(share_row['expires_at'])
            if dt.datetime.now(dt.timezone.utc) >= expires:
                return False, 'This share link has expired.'
        except ValueError:
            return False, 'This share link is invalid.'
    max_dl = share_row['max_downloads']
    if max_dl is not None and share_row['downloads'] >= max_dl:
        return False, 'This share link has reached its maximum download limit.'
    return True, ''


@drive_bp.get('/')
@login_required
def home():
    """Render the main file manager page for the requested folder."""
    cfg = current_app.config['LANVAULT']
    user = current_user()
    rel = request.args.get('p', '')
    try:
        entries, breadcrumbs, summary = list_directory(cfg.files_dir, rel)
    except ValueError:
        abort(400)
    except FileNotFoundError:
        abort(404)

    current_rel = breadcrumbs[-1]['path']
    parent_rel = breadcrumbs[-2]['path'] if len(breadcrumbs) > 1 else ''
    with get_connection(cfg.db_path) as conn:
        user_shares = conn.execute(
            '''
            SELECT token, path, is_dir, expires_at, max_downloads, downloads, pin_ph
            FROM shares
            WHERE created_by = ? AND revoked = 0
            ORDER BY created_at DESC
            LIMIT 25
            ''',
            (user['id'],),
        ).fetchall()

    return render_template(
        'drive.html',
        user=user,
        entries=entries,
        breadcrumbs=breadcrumbs,
        summary=summary,
        current_path=current_rel,
        parent_path=parent_rel,
        can_write=can_write(user),
        is_admin=is_admin(user),
        chunk_size=cfg.chunk_size,
        shares=user_shares,
    )


@drive_bp.get('/api/files')
@login_required
def api_files():
    """Return JSON directory listing for the requested folder."""
    cfg = current_app.config['LANVAULT']
    rel = request.args.get('p', '')
    try:
        entries, breadcrumbs, summary = list_directory(cfg.files_dir, rel)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except FileNotFoundError:
        return jsonify(error='Folder not found'), 404
    return jsonify(entries=entries, breadcrumbs=breadcrumbs, summary=summary)


@drive_bp.post('/folder')
@write_required
@csrf_required
def create_folder():
    """Create a new folder inside the current directory."""
    cfg = current_app.config['LANVAULT']
    parent_rel = request.form.get('p', '')
    raw_name = request.form.get('name', '')
    try:
        folder_name = sanitize_name(raw_name)
        parent_dir = safe_path(cfg.files_dir, parent_rel)
        if not parent_dir.is_dir():
            raise FileNotFoundError('Parent directory does not exist')
        dest = safe_path(cfg.files_dir, f'{safe_relative(cfg.files_dir, parent_dir)}/{folder_name}')
        dest.mkdir(exist_ok=False)
    except FileExistsError:
        if request.is_json or request.headers.get('X-Requested-With') == 'fetch':
            return jsonify(error='A folder with that name already exists'), 409
        flash('A folder with that name already exists.', 'error')
        return redirect(url_for('drive.home', p=parent_rel))
    except (ValueError, FileNotFoundError) as exc:
        if request.is_json or request.headers.get('X-Requested-With') == 'fetch':
            return jsonify(error=str(exc)), 400
        flash(str(exc), 'error')
        return redirect(url_for('drive.home', p=parent_rel))

    rel_created = safe_relative(cfg.files_dir, dest)
    record_audit('create_folder', rel_created)
    if request.headers.get('X-Requested-With') == 'fetch':
        return jsonify(ok=True, path=rel_created)
    return redirect(url_for('drive.home', p=parent_rel))


@drive_bp.post('/rename')
@write_required
@csrf_required
def rename_item():
    """Rename a file or folder within the same directory."""
    cfg = current_app.config['LANVAULT']
    data = request.get_json(silent=True) or request.form
    rel = data.get('path', '')
    new_raw = data.get('new_name', '')

    try:
        src = safe_path(cfg.files_dir, rel)
        if src == cfg.files_dir or not src.exists():
            return jsonify(error='Item not found'), 404
        new_name = sanitize_name(new_raw)
        dest = src.with_name(new_name)
        if dest == src:
            return jsonify(ok=True, path=rel)
        if dest.exists():
            return jsonify(error='An item with that name already exists'), 409
        src.rename(dest)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    new_rel = safe_relative(cfg.files_dir, dest)
    record_audit('rename', new_rel, detail=f'from={rel}')
    return jsonify(ok=True, path=new_rel)


@drive_bp.post('/move')
@write_required
@csrf_required
def move_items():
    """Move one or more files/folders into a target directory."""
    cfg = current_app.config['LANVAULT']
    data = request.get_json(silent=True) or {}
    paths = data.get('paths') or []
    dest_dir_rel = data.get('dest_dir', '')

    if not isinstance(paths, list) or not paths:
        return jsonify(error='No items specified'), 400

    try:
        dest_dir = safe_path(cfg.files_dir, dest_dir_rel)
        if not dest_dir.is_dir():
            return jsonify(error='Destination folder does not exist'), 404

        moved: list[str] = []
        for rel in paths:
            src = safe_path(cfg.files_dir, str(rel))
            if src == cfg.files_dir or not src.exists():
                continue
            if src.is_dir() and (dest_dir == src or src in dest_dir.parents):
                return jsonify(error=f'Cannot move folder "{src.name}" into itself'), 400
            target = resolve_collision(dest_dir / src.name)
            shutil.move(str(src), str(target))
            new_rel = safe_relative(cfg.files_dir, target)
            moved.append(new_rel)
            record_audit('move', new_rel, detail=f'from={rel}')
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    return jsonify(ok=True, moved=moved)


@drive_bp.post('/delete')
@write_required
@csrf_required
def delete_items():
    """Delete one or more files or folders."""
    cfg = current_app.config['LANVAULT']
    data = request.get_json(silent=True)
    if data and isinstance(data.get('paths'), list):
        raw_paths = data['paths']
    else:
        single = request.form.get('path', '')
        raw_paths = [single] if single else request.form.getlist('paths')

    if not raw_paths:
        return jsonify(error='No items specified'), 400

    deleted = 0
    for rel in raw_paths:
        try:
            target = safe_path(cfg.files_dir, str(rel))
        except ValueError:
            return jsonify(error='Invalid path'), 400
        if target == cfg.files_dir or not target.exists():
            continue
        size = target.stat().st_size if target.is_file() else 0
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        deleted += 1
        record_audit('delete', str(rel), size)

    if request.is_json or request.headers.get('X-Requested-With') == 'fetch':
        return jsonify(ok=True, deleted=deleted)
    return redirect(url_for('drive.home', p=request.form.get('current_path', '')))


@drive_bp.post('/upload/start')
@write_required
@csrf_required
def upload_start():
    """Initialize a chunked upload session."""
    cfg = current_app.config['LANVAULT']
    user = current_user()
    data = request.get_json(silent=True) or {}

    try:
        filename = sanitize_name(data.get('name', ''))
        rel_dir = _sanitize_rel_dir(data.get('dir', ''))
        safe_path(cfg.files_dir, rel_dir)
        total = int(data.get('size', -1))
        if total < 0:
            raise ValueError('Invalid file size')
    except (ValueError, TypeError) as exc:
        return jsonify(error=str(exc)), 400

    if cfg.max_upload_bytes > 0 and total > cfg.max_upload_bytes:
        return jsonify(
            error=f'File exceeds maximum upload limit ({human_size(cfg.max_upload_bytes)})'
        ), 413

    uid = secrets.token_hex(16)
    temp_file = cfg.tmp_dir / f'up_{uid}.part'
    temp_file.touch()

    with get_connection(cfg.db_path) as conn:
        conn.execute(
            '''
            INSERT INTO uploads(id, user_id, sid, name, dir, total, received, temp, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
            ''',
            (uid, user['id'], session['sid'], filename, rel_dir, total, str(temp_file), utc_now_iso()),
        )
        conn.commit()

    return jsonify(id=uid, chunk_size=cfg.chunk_size)


@drive_bp.post('/upload/chunk/<uid>')
@write_required
@csrf_required
def upload_chunk(uid: str):
    """Receive and append one sequential upload chunk."""
    cfg = current_app.config['LANVAULT']
    try:
        offset = int(request.args.get('off', '-1'))
    except ValueError:
        return jsonify(error='Invalid offset'), 400

    chunk_file = request.files.get('chunk')
    if chunk_file is None:
        return jsonify(error='Missing chunk data'), 400
    payload = chunk_file.read()

    with get_connection(cfg.db_path) as conn:
        row = conn.execute(
            'SELECT * FROM uploads WHERE id = ? AND sid = ?',
            (uid, session.get('sid')),
        ).fetchone()
        if not row:
            return jsonify(error='Upload session not found'), 404
        if offset != row['received']:
            return jsonify(error='Offset mismatch', expected=row['received']), 409
        if row['received'] + len(payload) > row['total']:
            return jsonify(error='Chunk exceeds declared file size'), 400

        with open(row['temp'], 'ab') as handle:
            handle.write(payload)
        conn.execute(
            'UPDATE uploads SET received = received + ? WHERE id = ?',
            (len(payload), uid),
        )
        conn.commit()

    return jsonify(ok=True, received=row['received'] + len(payload))


@drive_bp.post('/upload/finish/<uid>')
@write_required
@csrf_required
def upload_finish(uid: str):
    """Verify completed chunked upload and move file atomically into storage."""
    cfg = current_app.config['LANVAULT']
    with get_connection(cfg.db_path) as conn:
        row = conn.execute(
            'SELECT * FROM uploads WHERE id = ? AND sid = ?',
            (uid, session.get('sid')),
        ).fetchone()
        if not row:
            return jsonify(error='Upload session not found'), 404
        if row['received'] != row['total']:
            return jsonify(error='Upload is incomplete'), 409

        try:
            dest_dir = safe_path(cfg.files_dir, row['dir'])
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = resolve_collision(safe_path(cfg.files_dir, f"{row['dir']}/{row['name']}" if row['dir'] else row['name']))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

        os.replace(row['temp'], dest)
        conn.execute('DELETE FROM uploads WHERE id = ?', (uid,))
        conn.commit()

    rel_uploaded = safe_relative(cfg.files_dir, dest)
    record_audit('upload', rel_uploaded, row['total'])
    return jsonify(ok=True, path=rel_uploaded)


@drive_bp.post('/upload/cancel/<uid>')
@write_required
@csrf_required
def upload_cancel(uid: str):
    """Cancel an in-progress upload and remove its temporary file."""
    cfg = current_app.config['LANVAULT']
    with get_connection(cfg.db_path) as conn:
        row = conn.execute(
            'SELECT * FROM uploads WHERE id = ? AND sid = ?',
            (uid, session.get('sid')),
        ).fetchone()
        if row:
            Path(row['temp']).unlink(missing_ok=True)
            conn.execute('DELETE FROM uploads WHERE id = ?', (uid,))
            conn.commit()
    return jsonify(ok=True)


@drive_bp.get('/download')
@login_required
def download():
    """Download a single file directly or a folder as a ZIP archive."""
    cfg = current_app.config['LANVAULT']
    rel = request.args.get('p', '')
    try:
        target = safe_path(cfg.files_dir, rel)
    except ValueError:
        abort(400)
    if not target.exists():
        abort(404)

    if target.is_dir():
        try:
            zip_path, zip_name, raw_size = create_zip_bundle(
                cfg.files_dir, cfg.tmp_dir, [rel], cfg.max_zip_bytes
            )
        except ValueError as exc:
            return str(exc), 413
        record_audit('download_zip', rel, raw_size)
        return _send_temp_zip(zip_path, zip_name)

    record_audit('download', rel, target.stat().st_size)
    return send_file(target, as_attachment=True, download_name=target.name)


@drive_bp.post('/download-zip')
@login_required
@csrf_required
def download_zip():
    """Bundle multiple selected files or folders into a single ZIP download."""
    cfg = current_app.config['LANVAULT']
    data = request.get_json(silent=True) or {}
    paths = data.get('paths') or request.form.getlist('paths')
    try:
        zip_path, zip_name, raw_size = create_zip_bundle(
            cfg.files_dir, cfg.tmp_dir, [str(p) for p in paths], cfg.max_zip_bytes
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except FileNotFoundError as exc:
        return jsonify(error=str(exc)), 404

    record_audit('download_zip', ','.join(str(p) for p in paths[:5]), raw_size, detail=f'items={len(paths)}')
    return _send_temp_zip(zip_path, zip_name)


@drive_bp.get('/preview/text')
@login_required
def preview_text():
    """Return UTF-8 text content safely as JSON for code/log/text previews."""
    cfg = current_app.config['LANVAULT']
    rel = request.args.get('p', '')
    try:
        target = safe_path(cfg.files_dir, rel)
    except ValueError:
        return jsonify(error='Invalid path'), 400
    if not target.is_file() or preview_kind(target) != 'text':
        return jsonify(error='Text preview unavailable'), 415

    size = target.stat().st_size
    limit = cfg.max_text_preview_bytes
    with open(target, 'rb') as handle:
        raw = handle.read(limit)
    content = raw.decode('utf-8', errors='replace')
    record_audit('preview', rel, size)
    return jsonify(
        name=target.name,
        size=size,
        size_label=human_size(size),
        truncated=size > limit,
        content=content,
    )


@drive_bp.get('/preview/raw')
@login_required
def preview_raw():
    """Serve media or PDF files for inline browser preview."""
    cfg = current_app.config['LANVAULT']
    rel = request.args.get('p', '')
    try:
        target = safe_path(cfg.files_dir, rel)
    except ValueError:
        abort(400)
    kind = preview_kind(target)
    if not target.is_file() or kind not in ('image', 'pdf', 'video', 'audio'):
        return 'Preview unavailable', 415

    record_audit('preview', rel, target.stat().st_size)
    mime = mimetypes.guess_type(target.name)[0] or 'application/octet-stream'
    response = send_file(target, mimetype=mime, as_attachment=False, conditional=True)
    if kind == 'image':
        response.headers['Content-Security-Policy'] = "default-src 'none'; img-src 'self' data:;"
    return response


@drive_bp.post('/share/create')
@write_required
@csrf_required
def share_create():
    """Create a temporary or PIN-protected share link for a file or folder."""
    cfg = current_app.config['LANVAULT']
    user = current_user()
    data = request.get_json(silent=True) or request.form
    rel = str(data.get('path', '')).strip()

    try:
        target = safe_path(cfg.files_dir, rel)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    if not target.exists() or target == cfg.files_dir:
        return jsonify(error='Target file or folder not found'), 404

    try:
        hours = int(data.get('expires_hours') or 24)
    except (TypeError, ValueError):
        return jsonify(error='Invalid expiration value'), 400

    expires_at = None
    if hours > 0:
        expires_at = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)).isoformat()

    raw_max = data.get('max_downloads')
    max_downloads = None
    if raw_max not in (None, '', 0, '0'):
        try:
            max_downloads = int(raw_max)
            if max_downloads < 1:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify(error='Max downloads must be a positive number'), 400

    pin = str(data.get('pin') or '').strip()
    pin_salt = None
    pin_ph = None
    if pin:
        pin_salt = secrets.token_hex(16)
        pin_ph = hash_secret(pin, pin_salt)

    token = secrets.token_urlsafe(16)
    rel_clean = safe_relative(cfg.files_dir, target)
    with get_connection(cfg.db_path) as conn:
        conn.execute(
            '''
            INSERT INTO shares(token, path, is_dir, created_by, created_at, expires_at, max_downloads, pin_ph, pin_salt)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (
                token,
                rel_clean,
                1 if target.is_dir() else 0,
                user['id'],
                utc_now_iso(),
                expires_at,
                max_downloads,
                pin_ph,
                pin_salt,
            ),
        )
        conn.commit()

    record_audit('share_create', rel_clean, detail=f'hours={hours}')
    share_url = url_for('drive.share_view', token=token, _external=True)
    return jsonify(ok=True, token=token, url=share_url)


@drive_bp.post('/share/revoke/<token>')
@login_required
@csrf_required
def share_revoke(token: str):
    """Revoke an existing share link (creator or admin only)."""
    cfg = current_app.config['LANVAULT']
    user = current_user()
    with get_connection(cfg.db_path) as conn:
        row = conn.execute('SELECT * FROM shares WHERE token = ?', (token,)).fetchone()
        if not row:
            return jsonify(error='Share not found'), 404
        if row['created_by'] != user['id'] and not is_admin(user):
            return jsonify(error='Forbidden'), 403
        conn.execute('UPDATE shares SET revoked = 1 WHERE token = ?', (token,))
        conn.commit()

    record_audit('share_revoke', row['path'], detail=f'token={token[:8]}')
    if request.is_json or request.headers.get('X-Requested-With') == 'fetch':
        return jsonify(ok=True)
    return redirect(request.referrer or url_for('drive.home'))


@drive_bp.route('/s/<token>', methods=['GET', 'POST'])
def share_view(token: str):
    """Render a shared file/folder download page (optionally PIN-protected)."""
    cfg = current_app.config['LANVAULT']
    limiter = current_app.extensions['rate_limiter']
    ip = client_ip()

    with get_connection(cfg.db_path) as conn:
        share_row = conn.execute('SELECT * FROM shares WHERE token = ?', (token,)).fetchone()

    valid, reason = _share_status(share_row)
    if not valid:
        return render_template('share.html', share=None, error=reason), 404

    try:
        target = safe_path(cfg.files_dir, share_row['path'])
    except ValueError:
        return render_template('share.html', share=None, error='Invalid shared path.'), 404
    if not target.exists():
        return render_template('share.html', share=None, error='The shared file no longer exists.'), 404

    unlocked_tokens = set(session.get('unlocked_shares', []))
    needs_pin = bool(share_row['pin_ph']) and token not in unlocked_tokens
    pin_error = ''

    if request.method == 'POST' and needs_pin:
        if not validate_csrf():
            return 'Invalid or missing CSRF token', 403
        rate_key = f'share:{token}:{ip}'
        if limiter.is_limited(rate_key, cfg.login_max_attempts, cfg.login_window_sec):
            pin_error = 'Too many incorrect PIN attempts. Please wait a few minutes.'
            return render_template(
                'share.html',
                share=share_row,
                target_name=target.name,
                needs_pin=True,
                pin_error=pin_error,
            ), 429

        submitted_pin = (request.form.get('pin') or '').strip()
        if verify_secret(submitted_pin, share_row['pin_salt'], share_row['pin_ph']):
            limiter.clear(rate_key)
            unlocked_tokens.add(token)
            session['unlocked_shares'] = list(unlocked_tokens)
            needs_pin = False
        else:
            limiter.record_failure(rate_key, cfg.login_window_sec)
            pin_error = 'Incorrect PIN.'

    size_label = 'Folder (ZIP)' if target.is_dir() else human_size(target.stat().st_size)
    return render_template(
        'share.html',
        share=share_row,
        target_name=target.name,
        size_label=size_label,
        needs_pin=needs_pin,
        pin_error=pin_error,
        error='',
    )


@drive_bp.get('/s/<token>/download')
def share_download(token: str):
    """Download a shared file or zipped folder after validating limits and PIN."""
    cfg = current_app.config['LANVAULT']
    with get_connection(cfg.db_path) as conn:
        share_row = conn.execute('SELECT * FROM shares WHERE token = ?', (token,)).fetchone()
        valid, reason = _share_status(share_row)
        if not valid:
            return reason, 404
        if share_row['pin_ph'] and token not in set(session.get('unlocked_shares', [])):
            return redirect(url_for('drive.share_view', token=token))

        try:
            target = safe_path(cfg.files_dir, share_row['path'])
        except ValueError:
            abort(400)
        if not target.exists():
            return 'Shared file not found', 404

        conn.execute('UPDATE shares SET downloads = downloads + 1 WHERE token = ?', (token,))
        conn.commit()

    if target.is_dir():
        zip_path, zip_name, raw_size = create_zip_bundle(
            cfg.files_dir, cfg.tmp_dir, [share_row['path']], cfg.max_zip_bytes
        )
        record_audit('share_download', share_row['path'], raw_size, detail=f'token={token[:8]}')
        return _send_temp_zip(zip_path, zip_name)

    size = target.stat().st_size
    record_audit('share_download', share_row['path'], size, detail=f'token={token[:8]}')
    return send_file(target, as_attachment=True, download_name=target.name)
