(function () {
  const ctx = window.LANVAULT_CTX || { currentPath: '', chunkSize: 4194304, canWrite: false };
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';

  const toastEl = document.getElementById('toast');
  let toastTimer = null;
  function showToast(message) {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('show'), 2800);
  }

  function csrfHeaders(extra = {}) {
    return Object.assign({ 'X-CSRF-Token': csrfToken, 'X-Requested-With': 'fetch' }, extra);
  }

  function joinPath(base, sub) {
    return [base, sub].filter(Boolean).join('/');
  }

  function formatMB(bytes) {
    return (bytes / 1048576).toFixed(1) + ' MB';
  }

  // Modal helpers
  window.closeModal = function (id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.hidden = true;
    if (id === 'previewModal') {
      document.getElementById('previewBody').innerHTML = '';
    }
  };

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.hidden = false;
  }

  document.querySelectorAll('.modal').forEach((m) => {
    m.addEventListener('click', (e) => {
      if (e.target === m) window.closeModal(m.id);
    });
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal:not([hidden])').forEach((m) => window.closeModal(m.id));
    } else if (e.key === '/' && document.activeElement?.tagName !== 'INPUT') {
      const search = document.getElementById('searchInput');
      if (search) {
        e.preventDefault();
        search.focus();
      }
    }
  });

  // Search filter
  const searchInput = document.getElementById('searchInput');
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      const q = searchInput.value.trim().toLowerCase();
      document.querySelectorAll('.item-row').forEach((row) => {
        row.hidden = q ? !row.dataset.name.includes(q) : false;
      });
    });
  }

  // Sort items (keeps folders before files)
  const sortSelect = document.getElementById('sortSelect');
  const itemsList = document.getElementById('itemsList');
  if (sortSelect && itemsList) {
    sortSelect.addEventListener('change', () => {
      const rows = Array.from(itemsList.querySelectorAll('.item-row'));
      const mode = sortSelect.value;
      rows.sort((a, b) => {
        const dirA = Number(a.dataset.dir);
        const dirB = Number(b.dataset.dir);
        if (dirA !== dirB) return dirB - dirA;
        if (mode === 'name-asc') return a.dataset.name.localeCompare(b.dataset.name);
        if (mode === 'name-desc') return b.dataset.name.localeCompare(a.dataset.name);
        if (mode === 'size-desc') return Number(b.dataset.size) - Number(a.dataset.size);
        if (mode === 'mtime-desc') return Number(b.dataset.mtime) - Number(a.dataset.mtime);
        return 0;
      });
      rows.forEach((r) => itemsList.appendChild(r));
    });
  }

  // Grid vs List view toggle
  const filesContainer = document.getElementById('filesContainer');
  const viewToggle = document.getElementById('viewToggle');
  function applyViewMode(mode) {
    if (!filesContainer || !viewToggle) return;
    const isGrid = mode === 'grid';
    filesContainer.classList.toggle('grid-view', isGrid);
    viewToggle.textContent = isGrid ? '☰ List' : '⊞ Grid';
  }
  if (viewToggle) {
    applyViewMode(localStorage.getItem('lanvault_view') || 'list');
    viewToggle.addEventListener('click', () => {
      const next = filesContainer.classList.contains('grid-view') ? 'list' : 'grid';
      localStorage.setItem('lanvault_view', next);
      applyViewMode(next);
    });
  }

  // Selection & Bulk Actions
  const selectAll = document.getElementById('selectAll');
  const bulkBar = document.getElementById('bulkBar');
  const selectedCountEl = document.getElementById('selectedCount');

  function selectedPaths() {
    return Array.from(document.querySelectorAll('.item-check:checked')).map((c) => c.value);
  }

  function refreshBulkBar() {
    const count = selectedPaths().length;
    if (selectedCountEl) selectedCountEl.textContent = String(count);
    if (bulkBar) bulkBar.hidden = count === 0;
  }

  document.querySelectorAll('.item-check').forEach((cb) => {
    cb.addEventListener('change', refreshBulkBar);
  });

  if (selectAll) {
    selectAll.addEventListener('change', () => {
      document.querySelectorAll('.item-row:not([hidden]) .item-check').forEach((cb) => {
        cb.checked = selectAll.checked;
      });
      refreshBulkBar();
    });
  }

  document.getElementById('bulkClearBtn')?.addEventListener('click', () => {
    document.querySelectorAll('.item-check').forEach((cb) => { cb.checked = false; });
    if (selectAll) selectAll.checked = false;
    refreshBulkBar();
  });

  document.getElementById('bulkZipBtn')?.addEventListener('click', async () => {
    const paths = selectedPaths();
    if (!paths.length) return;
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = '/download-zip';
    const csrfInput = document.createElement('input');
    csrfInput.type = 'hidden';
    csrfInput.name = '_csrf';
    csrfInput.value = csrfToken;
    form.appendChild(csrfInput);
    paths.forEach((p) => {
      const inp = document.createElement('input');
      inp.type = 'hidden';
      inp.name = 'paths';
      inp.value = p;
      form.appendChild(inp);
    });
    document.body.appendChild(form);
    form.submit();
    form.remove();
  });

  document.getElementById('bulkDeleteBtn')?.addEventListener('click', async () => {
    const paths = selectedPaths();
    if (!paths.length) return;
    if (!confirm(`Delete ${paths.length} selected item(s)? This cannot be undone.`)) return;
    const res = await fetch('/delete', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ paths }),
    });
    if (res.ok) {
      location.reload();
    } else {
      const data = await res.json().catch(() => ({}));
      showToast(data.error || 'Delete failed');
    }
  });

  document.getElementById('bulkMoveBtn')?.addEventListener('click', () => {
    if (!selectedPaths().length) return;
    document.getElementById('moveDestInput').value = ctx.currentPath;
    openModal('moveModal');
  });

  document.getElementById('moveForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const paths = selectedPaths();
    const destDir = document.getElementById('moveDestInput').value.trim();
    const res = await fetch('/move', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ paths, dest_dir: destDir }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      location.reload();
    } else {
      showToast(data.error || 'Move failed');
    }
  });

  // Single-item delete, rename, share
  window.deleteSingle = async function (relPath, name) {
    if (!confirm(`Delete "${name}"?`)) return;
    const res = await fetch('/delete', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ paths: [relPath] }),
    });
    if (res.ok) {
      location.reload();
    } else {
      const data = await res.json().catch(() => ({}));
      showToast(data.error || 'Delete failed');
    }
  };

  window.openRenameModal = function (relPath, currentName) {
    document.getElementById('renamePath').value = relPath;
    const input = document.getElementById('renameInput');
    input.value = currentName;
    openModal('renameModal');
    input.focus();
    input.select();
  };

  document.getElementById('renameForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const path = document.getElementById('renamePath').value;
    const newName = document.getElementById('renameInput').value.trim();
    const res = await fetch('/rename', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ path, new_name: newName }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      location.reload();
    } else {
      showToast(data.error || 'Rename failed');
    }
  });

  window.openShareModal = function (relPath, name) {
    document.getElementById('sharePath').value = relPath;
    document.getElementById('shareTargetLabel').textContent = name;
    document.getElementById('shareResult').hidden = true;
    document.getElementById('sharePin').value = '';
    document.getElementById('shareMaxDownloads').value = '';
    openModal('shareModal');
  };

  document.getElementById('shareForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      path: document.getElementById('sharePath').value,
      expires_hours: document.getElementById('shareExpires').value,
      max_downloads: document.getElementById('shareMaxDownloads').value || null,
      pin: document.getElementById('sharePin').value,
    };
    const res = await fetch('/share/create', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.url) {
      document.getElementById('shareUrlOutput').value = data.url;
      document.getElementById('shareResult').hidden = false;
      showToast('Share link created');
    } else {
      showToast(data.error || 'Could not create share link');
    }
  });

  window.copyShareUrl = async function (url) {
    try {
      await navigator.clipboard.writeText(url);
      showToast('Share link copied');
    } catch {
      showToast('Copy failed — please copy manually');
    }
  };

  document.getElementById('copyGeneratedShareBtn')?.addEventListener('click', () => {
    window.copyShareUrl(document.getElementById('shareUrlOutput').value);
  });

  // Preview Modal
  let lastPreviewText = '';
  const copyPreviewBtn = document.getElementById('copyPreviewBtn');
  copyPreviewBtn?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(lastPreviewText);
      showToast('Copied text preview');
    } catch {
      showToast('Copy failed');
    }
  });

  window.openPreview = async function (relPath, name, kind) {
    const body = document.getElementById('previewBody');
    const title = document.getElementById('previewTitle');
    const meta = document.getElementById('previewMeta');
    const dlLink = document.getElementById('previewDownloadLink');

    title.textContent = name;
    meta.textContent = '';
    copyPreviewBtn.hidden = true;
    dlLink.href = '/download?p=' + encodeURIComponent(relPath);
    body.innerHTML = '<div class="muted">Loading preview...</div>';
    openModal('previewModal');

    if (kind === 'text') {
      const res = await fetch('/preview/text?p=' + encodeURIComponent(relPath));
      if (!res.ok) {
        body.innerHTML = '<div class="muted">Unable to load text preview.</div>';
        return;
      }
      const data = await res.json();
      lastPreviewText = data.content || '';
      meta.textContent = data.size_label + (data.truncated ? ' (showing first 1 MB)' : '');
      copyPreviewBtn.hidden = false;
      const pre = document.createElement('pre');
      pre.className = 'viewer-pre';
      pre.textContent = lastPreviewText;
      body.innerHTML = '';
      body.appendChild(pre);
      return;
    }

    const rawUrl = '/preview/raw?p=' + encodeURIComponent(relPath);
    body.innerHTML = '';
    if (kind === 'image') {
      const img = document.createElement('img');
      img.src = rawUrl;
      img.alt = name;
      body.appendChild(img);
    } else if (kind === 'video') {
      const video = document.createElement('video');
      video.src = rawUrl;
      video.controls = true;
      body.appendChild(video);
    } else if (kind === 'audio') {
      const audio = document.createElement('audio');
      audio.src = rawUrl;
      audio.controls = true;
      body.appendChild(audio);
    } else if (kind === 'pdf') {
      const iframe = document.createElement('iframe');
      iframe.src = rawUrl;
      body.appendChild(iframe);
    }
  };

  // Chunked Uploads with Retry + Cancel + Recursive Folder Drop
  if (!ctx.canWrite) return;

  const queueEl = document.getElementById('uploadQueue');
  const dropZone = document.getElementById('dropZone');
  const filePick = document.getElementById('filePick');
  const folderPick = document.getElementById('folderPick');

  let activeUploads = 0;
  let pendingReloadTimer = null;

  function scheduleRefresh() {
    clearTimeout(pendingReloadTimer);
    if (activeUploads === 0) {
      pendingReloadTimer = setTimeout(() => location.reload(), 650);
    }
  }

  async function uploadFile(file, relativePath = '') {
    activeUploads += 1;
    const relFolder = relativePath ? relativePath.split('/').slice(0, -1).join('/') : '';
    const targetDir = joinPath(ctx.currentPath, relFolder);

    const card = document.createElement('div');
    card.className = 'card up-card';
    card.innerHTML = `
      <div>
        <strong class="up-name"></strong>
        <div class="bar"><i></i></div>
        <small class="up-status muted">Initializing...</small>
      </div>
      <div class="up-right">
        <strong class="up-pct">0%</strong>
        <button type="button" class="act-btn danger up-cancel">Cancel</button>
      </div>
    `;
    card.querySelector('.up-name').textContent = relativePath || file.name;
    const barFill = card.querySelector('i');
    const statusEl = card.querySelector('.up-status');
    const pctEl = card.querySelector('.up-pct');
    const cancelBtn = card.querySelector('.up-cancel');
    queueEl.prepend(card);

    let cancelled = false;
    let uploadId = null;

    cancelBtn.addEventListener('click', async () => {
      cancelled = true;
      cancelBtn.disabled = true;
      statusEl.textContent = 'Cancelled';
      if (uploadId) {
        await fetch('/upload/cancel/' + uploadId, { method: 'POST', headers: csrfHeaders() }).catch(() => {});
      }
    });

    try {
      const startRes = await fetch('/upload/start', {
        method: 'POST',
        headers: csrfHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ name: file.name, size: file.size, dir: targetDir }),
      });
      if (!startRes.ok) {
        const err = await startRes.json().catch(() => ({}));
        throw new Error(err.error || 'Could not start upload');
      }
      const startData = await startRes.json();
      uploadId = startData.id;
      const chunkSize = startData.chunk_size || ctx.chunkSize;
      let offset = 0;

      while (offset < file.size) {
        if (cancelled) return;
        const slice = file.slice(offset, offset + chunkSize);
        let sent = false;
        let lastErr = 'Chunk failed';

        for (let attempt = 1; attempt <= 3 && !sent && !cancelled; attempt++) {
          const fd = new FormData();
          fd.append('chunk', slice);
          try {
            const chunkRes = await fetch(`/upload/chunk/${uploadId}?off=${offset}`, {
              method: 'POST',
              headers: csrfHeaders(),
              body: fd,
            });
            if (chunkRes.ok) {
              sent = true;
            } else {
              const errData = await chunkRes.json().catch(() => ({}));
              lastErr = errData.error || `HTTP ${chunkRes.status}`;
            }
          } catch {
            lastErr = 'Network error';
          }
          if (!sent && attempt < 3) {
            await new Promise((r) => setTimeout(r, attempt * 600));
          }
        }

        if (!sent) throw new Error(lastErr);
        offset += slice.size;
        const pct = file.size === 0 ? 100 : Math.round((offset / file.size) * 100);
        barFill.style.width = pct + '%';
        pctEl.textContent = pct + '%';
        statusEl.textContent = `${formatMB(offset)} / ${formatMB(file.size)}`;
      }

      if (cancelled) return;
      const finRes = await fetch('/upload/finish/' + uploadId, {
        method: 'POST',
        headers: csrfHeaders(),
      });
      if (!finRes.ok) throw new Error('Failed to finalize upload');

      barFill.style.width = '100%';
      pctEl.textContent = '100%';
      statusEl.textContent = 'Complete';
      cancelBtn.remove();
    } catch (err) {
      statusEl.textContent = 'Failed: ' + (err.message || 'Unknown error');
      cancelBtn.remove();
    } finally {
      activeUploads -= 1;
      scheduleRefresh();
    }
  }

  filePick?.addEventListener('change', () => {
    [...filePick.files].forEach((f) => uploadFile(f));
    filePick.value = '';
  });

  folderPick?.addEventListener('change', () => {
    [...folderPick.files].forEach((f) => uploadFile(f, f.webkitRelativePath || f.name));
    folderPick.value = '';
  });

  async function traverseEntry(entry, prefix = '') {
    if (entry.isFile) {
      await new Promise((resolve) => {
        entry.file((file) => {
          uploadFile(file, prefix ? `${prefix}/${file.name}` : file.name);
          resolve();
        }, resolve);
      });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      const readAll = () =>
        new Promise((resolve) => {
          reader.readEntries(async (batch) => {
            if (!batch.length) return resolve();
            for (const child of batch) {
              await traverseEntry(child, nextPrefix);
            }
            await readAll();
            resolve();
          }, resolve);
        });
      await readAll();
    }
  }

  if (dropZone) {
    dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropZone.classList.add('over');
    });
    dropZone.addEventListener('dragleave', () => dropZone.classList.remove('over'));
    dropZone.addEventListener('drop', async (e) => {
      e.preventDefault();
      dropZone.classList.remove('over');
      const items = e.dataTransfer?.items;
      if (items && items.length && typeof items[0].webkitGetAsEntry === 'function') {
        const entries = [...items].map((i) => i.webkitGetAsEntry()).filter(Boolean);
        for (const entry of entries) {
          await traverseEntry(entry);
        }
      } else {
        [...(e.dataTransfer?.files || [])].forEach((f) => uploadFile(f));
      }
    });
  }
})();
