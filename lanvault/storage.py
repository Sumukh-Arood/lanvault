"""Safe filesystem operations, previews, ZIP bundling, and storage metrics."""

from __future__ import annotations

import datetime as dt
import os
import secrets
import shutil
import zipfile
from pathlib import Path

from .db import get_connection

PREVIEW_TYPES: dict[str, set[str]] = {
    'image': {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.svg', '.ico'},
    'pdf': {'.pdf'},
    'video': {'.mp4', '.webm', '.mov'},
    'audio': {'.mp3', '.wav', '.ogg', '.m4a'},
    'text': {
        '.txt', '.log', '.md', '.csv', '.json', '.xml', '.yaml', '.yml',
        '.ini', '.conf', '.env', '.py', '.js', '.ts', '.css', '.html',
        '.htm', '.sql', '.sh', '.bat', '.ps1', '.c', '.cpp', '.h', '.java',
        '.go', '.rs',
    },
}

CATEGORY_EXTENSIONS: dict[str, set[str]] = {
    'image': PREVIEW_TYPES['image'],
    'pdf': {'.pdf'},
    'video': PREVIEW_TYPES['video'] | {'.mkv', '.avi'},
    'audio': PREVIEW_TYPES['audio'] | {'.flac'},
    'code': {'.py', '.js', '.ts', '.css', '.html', '.htm', '.json', '.xml', '.yaml', '.yml', '.sql', '.sh', '.bat', '.ps1', '.c', '.cpp', '.h', '.java', '.go', '.rs'},
    'text': {'.txt', '.log', '.md', '.csv', '.ini', '.conf', '.env'},
    'archive': {'.zip', '.tar', '.gz', '.7z', '.rar'},
    'doc': {'.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.odt', '.ods'},
}

INVALID_NAME_CHARS = set('<>:"/\\|?*')


def sanitize_name(raw_name: str) -> str:
    """Validate and normalize a single file or folder name."""
    name = (raw_name or '').strip()
    if not name or name in ('.', '..'):
        raise ValueError('Name cannot be empty or relative')
    if any(ord(ch) < 32 or ch in INVALID_NAME_CHARS for ch in name):
        raise ValueError('Name contains invalid characters')
    return name


def safe_path(files_dir: Path, rel_path: str = '') -> Path:
    """Resolve a relative path inside files_dir and block directory traversal."""
    cleaned = (rel_path or '').replace('\\', '/').strip('/')
    if not cleaned:
        return files_dir.resolve()
    rel = Path(cleaned)
    if rel.is_absolute() or '..' in rel.parts:
        raise ValueError('Invalid path')
    resolved = (files_dir / rel).resolve()
    root = files_dir.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError('Path escapes storage root')
    return resolved


def safe_relative(files_dir: Path, target: Path) -> str:
    """Return a forward-slash relative path from files_dir to target."""
    rel = target.resolve().relative_to(files_dir.resolve())
    return '' if str(rel) == '.' else rel.as_posix()


def human_size(num_bytes: int | float) -> str:
    """Format byte counts into human-readable units."""
    value = float(max(0, num_bytes))
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if value < 1024.0 or unit == 'TB':
            return f'{int(value)} B' if unit == 'B' else f'{value:.1f} {unit}'
        value /= 1024.0
    return f'{int(num_bytes)} B'


def preview_kind(path: Path) -> str | None:
    """Return preview mode ('image', 'pdf', 'video', 'audio', 'text') or None."""
    ext = path.suffix.lower()
    for kind, extensions in PREVIEW_TYPES.items():
        if ext in extensions:
            return kind
    return None


def file_category(path: Path) -> str:
    """Return a display category key for file icons and filtering."""
    if path.is_dir():
        return 'folder'
    ext = path.suffix.lower()
    for category, extensions in CATEGORY_EXTENSIONS.items():
        if ext in extensions:
            return category
    return 'file'


def resolve_collision(dest: Path) -> Path:
    """Append a timestamp (and counter if needed) if dest already exists."""
    if not dest.exists():
        return dest
    stamp = dt.datetime.now().strftime('%Y%m%d_%H%M%S')
    candidate = dest.with_name(f'{dest.stem}_{stamp}{dest.suffix}')
    counter = 1
    while candidate.exists():
        candidate = dest.with_name(f'{dest.stem}_{stamp}_{counter}{dest.suffix}')
        counter += 1
    return candidate


def build_breadcrumbs(rel_path: str) -> list[dict[str, str]]:
    """Build breadcrumb segments for navigation."""
    crumbs = [{'name': 'Home', 'path': ''}]
    parts = [part for part in (rel_path or '').replace('\\', '/').split('/') if part]
    running: list[str] = []
    for part in parts:
        running.append(part)
        crumbs.append({'name': part, 'path': '/'.join(running)})
    return crumbs


def list_directory(files_dir: Path, rel_path: str = '') -> tuple[list[dict], list[dict[str, str]], dict]:
    """List folder contents with metadata, breadcrumbs, and folder summary."""
    folder = safe_path(files_dir, rel_path)
    if not folder.exists() or not folder.is_dir():
        raise FileNotFoundError('Folder not found')

    entries: list[dict] = []
    folder_count = 0
    file_count = 0
    total_bytes = 0

    for item in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        stat = item.stat()
        is_dir = item.is_dir()
        rel = safe_relative(files_dir, item)
        modified_dt = dt.datetime.fromtimestamp(stat.st_mtime)
        if is_dir:
            folder_count += 1
            try:
                child_count = sum(1 for _ in item.iterdir())
            except OSError:
                child_count = 0
            size_bytes = 0
            size_label = f'{child_count} item' + ('' if child_count == 1 else 's')
            p_kind = None
        else:
            file_count += 1
            size_bytes = stat.st_size
            total_bytes += size_bytes
            size_label = human_size(size_bytes)
            p_kind = preview_kind(item)

        entries.append(
            {
                'name': item.name,
                'rel': rel,
                'is_dir': is_dir,
                'category': file_category(item),
                'preview_kind': p_kind,
                'size_bytes': size_bytes,
                'size_label': size_label,
                'modified_iso': modified_dt.isoformat(),
                'modified_label': modified_dt.strftime('%Y-%m-%d %H:%M'),
                'mtime': stat.st_mtime,
                'ext': item.suffix.lower().lstrip('.'),
            }
        )

    summary = {
        'folders': folder_count,
        'files': file_count,
        'total_bytes': total_bytes,
        'total_label': human_size(total_bytes),
    }
    return entries, build_breadcrumbs(safe_relative(files_dir, folder)), summary


def create_zip_bundle(
    files_dir: Path,
    tmp_dir: Path,
    rel_paths: list[str],
    max_bytes: int,
) -> tuple[Path, str, int]:
    """Bundle one or more files/folders into a temporary ZIP archive safely."""
    if not rel_paths:
        raise ValueError('No items selected')

    targets: list[Path] = []
    for rel in rel_paths:
        target = safe_path(files_dir, rel)
        if not target.exists():
            raise FileNotFoundError(f'Missing path: {rel}')
        targets.append(target)

    zip_path = tmp_dir / f'bundle_{secrets.token_hex(12)}.zip'
    total_raw_bytes = 0

    try:
        with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for target in targets:
                if target.is_file():
                    size = target.stat().st_size
                    total_raw_bytes += size
                    if total_raw_bytes > max_bytes:
                        raise ValueError('Selected items exceed maximum ZIP bundle limit')
                    zf.write(target, arcname=target.name)
                elif target.is_dir():
                    base_parent = target.parent
                    has_entries = False
                    for root, dirs, files in os.walk(target):
                        root_path = Path(root)
                        for dname in dirs:
                            dir_path = root_path / dname
                            arc = dir_path.relative_to(base_parent).as_posix() + '/'
                            zf.writestr(arc, '')
                            has_entries = True
                        for fname in files:
                            file_path = root_path / fname
                            total_raw_bytes += file_path.stat().st_size
                            if total_raw_bytes > max_bytes:
                                raise ValueError('Selected items exceed maximum ZIP bundle limit')
                            arc = file_path.relative_to(base_parent).as_posix()
                            zf.write(file_path, arcname=arc)
                            has_entries = True
                    if not has_entries:
                        zf.writestr(target.name + '/', '')
    except Exception:
        zip_path.unlink(missing_ok=True)
        raise

    if len(targets) == 1:
        download_name = f'{targets[0].name}.zip'
    else:
        download_name = f'lanvault_bundle_{dt.datetime.now().strftime("%Y%m%d_%H%M%S")}.zip'
    return zip_path, download_name, total_raw_bytes


def storage_stats(files_dir: Path, tmp_dir: Path, db_path: Path) -> dict:
    """Compute file count, folder count, used bytes, disk free space, and temp usage."""
    file_count = 0
    folder_count = 0
    used_bytes = 0

    for _, dirs, files in os.walk(files_dir):
        folder_count += len(dirs)
        file_count += len(files)
        for fname in files:
            try:
                used_bytes += (Path(_) / fname).stat().st_size
            except OSError:
                pass

    temp_files = 0
    temp_bytes = 0
    for item in tmp_dir.iterdir():
        if item.is_file():
            temp_files += 1
            try:
                temp_bytes += item.stat().st_size
            except OSError:
                pass

    usage = shutil.disk_usage(files_dir)
    db_bytes = db_path.stat().st_size if db_path.exists() else 0

    return {
        'file_count': file_count,
        'folder_count': folder_count,
        'used_bytes': used_bytes,
        'used_label': human_size(used_bytes),
        'free_bytes': usage.free,
        'free_label': human_size(usage.free),
        'total_disk_bytes': usage.total,
        'total_disk_label': human_size(usage.total),
        'temp_files': temp_files,
        'temp_bytes': temp_bytes,
        'temp_label': human_size(temp_bytes),
        'db_label': human_size(db_bytes),
    }


def cleanup_stale_uploads(db_path: Path, tmp_dir: Path, max_age_hours: int = 24) -> int:
    """Delete abandoned upload records and orphaned temp files older than max_age_hours."""
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=max_age_hours)
    removed = 0

    with get_connection(db_path) as conn:
        rows = conn.execute('SELECT id, temp, created_at FROM uploads').fetchall()
        for row in rows:
            is_stale = False
            if row['created_at']:
                try:
                    created = dt.datetime.fromisoformat(row['created_at'])
                    if created < cutoff:
                        is_stale = True
                except ValueError:
                    is_stale = True
            else:
                is_stale = True
            if is_stale:
                Path(row['temp']).unlink(missing_ok=True)
                conn.execute('DELETE FROM uploads WHERE id = ?', (row['id'],))
                removed += 1
        conn.commit()

        active_temps = {
            Path(r['temp']).resolve()
            for r in conn.execute('SELECT temp FROM uploads').fetchall()
        }

    for item in tmp_dir.iterdir():
        if not item.is_file():
            continue
        if item.resolve() in active_temps:
            continue
        mtime = dt.datetime.fromtimestamp(item.stat().st_mtime, tz=dt.timezone.utc)
        if mtime < cutoff or item.name.startswith('bundle_'):
            try:
                item.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass
    return removed
