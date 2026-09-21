'use strict';

function evidenceFileSize(bytes) {
    return `${(Number(bytes || 0) / 1024 / 1024).toFixed(2)} MB`;
}

function renderEvidenceCards(items, title = 'Evidence') {
    if (!Array.isArray(items) || !items.length) return '';
    return `<div class="vs-card" style="margin-top:16px">
        <div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-file-shield"></i> ${escapeHtml(title)}</div><span class="badge">${items.length}</span></div>
        <div class="evidence-results-table-wrap"><table class="evidence-results-table"><thead><tr><th>Preview</th><th>Reason</th><th>File</th><th>Uploaded</th><th></th></tr></thead><tbody>
            ${items.map(item => { const firstImage = item.images?.[0]; return `<tr><td><button type="button" class="evidence-table-thumb" data-evidence-view="${escapeHtml(firstImage?.url || '')}" data-evidence-name="${escapeHtml(firstImage?.original_name || 'Evidence image')}"><img src="${escapeHtml(firstImage?.url || '')}" alt="Evidence" loading="lazy"></button></td><td><div class="evidence-table-reason">${escapeHtml(item.reason)}</div></td><td><span class="evidence-table-file">${item.image_count} image${item.image_count === 1 ? '' : 's'}</span><span class="text-muted text-sm">${escapeHtml(item.uploaded_by_name || 'Unknown uploader')}</span></td><td class="text-muted text-sm">${escapeHtml(fmtDate(item.created_at))}</td><td><button type="button" class="btn btn-ghost btn-sm evidence-read-btn" data-evidence-read="${escapeHtml(String(item.id))}"><i class="fas fa-book-open"></i> Read</button></td></tr>`; }).join('')}
        </tbody></table></div>
    </div>`;
}
window.renderEvidenceCards = renderEvidenceCards;

function openEvidenceRecord(item) {
    showModal(`Evidence · ${item.discord_id}`, `<div class="evidence-record-modal"><div class="evidence-record-details"><div class="evidence-record-label">Reason</div><div class="evidence-record-reason">${escapeHtml(item.reason)}</div><div class="evidence-record-meta"><span><i class="fas fa-user-shield"></i> Added by ${escapeHtml(item.uploaded_by_name || 'Unknown uploader')}</span><span><i class="fas fa-images"></i> ${item.image_count} image${item.image_count === 1 ? '' : 's'}</span><span><i class="fas fa-clock"></i> ${escapeHtml(fmtDate(item.created_at))}</span></div></div><div class="evidence-record-image-grid">${(item.images || []).map(image => `<button type="button" class="evidence-record-image-button" data-evidence-view="${escapeHtml(image.url)}" data-evidence-name="${escapeHtml(image.original_name || 'Evidence image')}"><img src="${escapeHtml(image.url)}" alt="${escapeHtml(image.original_name || 'Evidence image')}"><span><i class="fas fa-expand"></i> Open image viewer</span></button>`).join('')}</div></div>`, [{ label: 'Close', type: 'ghost', action: closeModal }]);
}
window.openEvidenceRecord = openEvidenceRecord;

let evidenceViewerScale = 1;
let evidenceViewerX = 0;
let evidenceViewerY = 0;

function openEvidenceViewer(url, name = 'Evidence image') {
    document.getElementById('evidence-lightbox')?.remove();
    evidenceViewerScale = 1;
    evidenceViewerX = 0;
    evidenceViewerY = 0;
    const viewer = document.createElement('div');
    viewer.id = 'evidence-lightbox';
    viewer.innerHTML = `<div class="evidence-lightbox-backdrop"></div><div class="evidence-lightbox-panel"><div class="evidence-lightbox-toolbar"><div><strong>${escapeHtml(name)}</strong><span>Scroll to zoom · drag to pan</span></div><div class="evidence-lightbox-actions"><button type="button" data-evidence-zoom="out" aria-label="Zoom out"><i class="fas fa-minus"></i></button><button type="button" data-evidence-zoom="reset" aria-label="Reset zoom">100%</button><button type="button" data-evidence-zoom="in" aria-label="Zoom in"><i class="fas fa-plus"></i></button><button type="button" data-evidence-view-close aria-label="Close"><i class="fas fa-xmark"></i></button></div></div><div class="evidence-lightbox-stage"><img src="${escapeHtml(url)}" alt="${escapeHtml(name)}" draggable="false"></div></div>`;
    document.body.appendChild(viewer);
    const stage = viewer.querySelector('.evidence-lightbox-stage');
    const image = viewer.querySelector('img');
    const close = () => { viewer.remove(); document.removeEventListener('keydown', closeOnEscape); };
    const reset = () => { evidenceViewerScale = 1; evidenceViewerX = 0; evidenceViewerY = 0; image.style.transform = 'translate(0px, 0px) scale(1)'; viewer.querySelector('[data-evidence-zoom="reset"]').textContent = '100%'; };
    const draw = () => { image.style.transform = `translate(${evidenceViewerX}px, ${evidenceViewerY}px) scale(${evidenceViewerScale})`; viewer.querySelector('[data-evidence-zoom="reset"]').textContent = `${Math.round(evidenceViewerScale * 100)}%`; };
    viewer.querySelector('[data-evidence-view-close]').onclick = close;
    viewer.querySelector('.evidence-lightbox-backdrop').onclick = close;
    viewer.querySelector('[data-evidence-zoom="reset"]').onclick = reset;
    viewer.querySelector('[data-evidence-zoom="in"]').onclick = () => { evidenceViewerScale = Math.min(5, evidenceViewerScale + .25); draw(); };
    viewer.querySelector('[data-evidence-zoom="out"]').onclick = () => { evidenceViewerScale = Math.max(.25, evidenceViewerScale - .25); draw(); };
    stage.addEventListener('wheel', event => { event.preventDefault(); evidenceViewerScale = Math.max(.25, Math.min(5, evidenceViewerScale + (event.deltaY < 0 ? .15 : -.15))); draw(); }, { passive: false });
    let dragging = false; let startX = 0; let startY = 0;
    stage.addEventListener('pointerdown', event => { dragging = true; startX = event.clientX - evidenceViewerX; startY = event.clientY - evidenceViewerY; stage.setPointerCapture(event.pointerId); stage.classList.add('is-dragging'); });
    stage.addEventListener('pointermove', event => { if (!dragging) return; evidenceViewerX = event.clientX - startX; evidenceViewerY = event.clientY - startY; draw(); });
    stage.addEventListener('pointerup', event => { dragging = false; stage.releasePointerCapture?.(event.pointerId); stage.classList.remove('is-dragging'); });
    function closeOnEscape(event) { if (event.key === 'Escape') close(); }
    document.addEventListener('keydown', closeOnEscape);
}
window.openEvidenceViewer = openEvidenceViewer;

document.addEventListener('click', event => {
    const read = event.target.closest('[data-evidence-read]');
    if (read) {
        const evidenceId = Number(read.dataset.evidenceRead);
        const source = window.__searchEvidenceItems?.find(item => String(item.id) === String(read.dataset.evidenceRead));
        if (source) openEvidenceRecord(source);
        return;
    }
    const card = event.target.closest('[data-evidence-view]');
    if (card) openEvidenceViewer(card.dataset.evidenceView, card.dataset.evidenceName);
});

async function submitEvidenceForm() {
    const did = document.getElementById('evidence-discord-id')?.value.trim();
    const reason = document.getElementById('evidence-reason')?.value.trim();
    const input = document.getElementById('evidence-files');
    const files = [...(input?.files || [])];
    if (!/^\d{2,32}$/.test(did || '') || !reason) return toast('Discord ID and reason are required.', 'error');
    if (files.length > 10) return toast('You can upload at most 10 images.', 'error');
    if (files.some(file => !['image/png', 'image/jpeg'].includes(file.type) || file.size > 8 * 1024 * 1024)) {
        return toast('Only PNG/JPEG images up to 8 MB each are allowed.', 'error');
    }

    const form = new FormData();
    form.append('discord_id', did);
    form.append('reason', reason);
    files.forEach(file => form.append('evidence', file, file.name));
    const button = document.getElementById('evidence-save');
    if (button) { button.disabled = true; button.innerHTML = '<i class="fas fa-circle-notch fa-spin"></i> Saving…'; }
    try {
        const response = await fetch('/api/evidence', { method: 'POST', body: form, credentials: 'same-origin', headers: { Accept: 'application/json' } });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
        closeModal();
        toast(`${data.length || files.length} evidence file(s) saved.`, 'success');
        await loadEvidence(document.getElementById('page-content'));
    } catch (err) {
        toast(err.message, 'error');
    } finally {
        if (button) { button.disabled = false; button.innerHTML = '<i class="fas fa-save"></i> Save evidence'; }
    }
}

function openEvidenceModal(discordId = '') {
    showModal('Add Evidence', `
        <form id="evidence-form" class="evidence-upload-form">
            <div class="evidence-form-intro"><div class="evidence-form-icon"><i class="fas fa-shield-halved"></i></div><div><div class="evidence-form-title">Secure evidence intake</div><div class="evidence-form-subtitle">Attach screenshots or images to a Discord investigation.</div></div></div>
            <div class="evidence-field"><label class="form-label" for="evidence-discord-id">Discord ID <span class="evidence-required">Required</span></label><div class="evidence-input-wrap"><i class="fab fa-discord"></i><input id="evidence-discord-id" class="form-input" inputmode="numeric" maxlength="32" value="${escapeHtml(discordId)}" placeholder="e.g. 281802393446776833" required></div><div class="form-hint">Use the numeric Discord user ID.</div></div>
            <div class="evidence-field"><label class="form-label" for="evidence-reason">Reason <span class="evidence-required">Required</span></label><textarea id="evidence-reason" class="form-input evidence-reason" maxlength="2000" rows="4" placeholder="Describe what this evidence shows and why it matters…" required></textarea><div class="evidence-character-count">0 / 2,000</div></div>
            <div class="evidence-field"><div class="evidence-upload-label"><label class="form-label">Evidence files <span class="evidence-optional">Optional</span></label><span id="evidence-file-count" class="evidence-file-count">0 / 10</span></div><label id="evidence-dropzone" class="evidence-dropzone" for="evidence-files"><input id="evidence-files" type="file" accept="image/png,image/jpeg,.png,.jpg,.jpeg" multiple><span class="evidence-drop-icon"><i class="fas fa-cloud-arrow-up"></i></span><span class="evidence-drop-title">Drop images here or <u>browse files</u></span><span class="evidence-drop-help">PNG, JPG or JPEG · up to 8 MB per image · 10 files maximum</span></label><div id="evidence-file-list" class="evidence-file-list"></div></div>
            
        </form>`, [
        { label: 'Cancel', type: 'ghost', action: closeModal },
        { label: 'Save evidence', type: 'primary', id: 'evidence-save', action: submitEvidenceForm }
    ]);

    const input = document.getElementById('evidence-files');
    const dropzone = document.getElementById('evidence-dropzone');
    const list = document.getElementById('evidence-file-list');
    const count = document.getElementById('evidence-file-count');
    const reason = document.getElementById('evidence-reason');
    const selected = [];

    function syncFiles() {
        const transfer = new DataTransfer();
        selected.forEach(file => transfer.items.add(file));
        input.files = transfer.files;
        count.textContent = `${selected.length} / 10`;
        list.innerHTML = selected.map((file, index) => {
            const preview = URL.createObjectURL(file);
            return `<div class="evidence-file-row"><img src="${preview}" alt=""><div class="evidence-file-info"><div class="evidence-file-name">${escapeHtml(file.name)}</div><div class="evidence-file-meta">${evidenceFileSize(file.size)} · ${file.type === 'image/png' ? 'PNG' : 'JPEG'}</div></div><button type="button" class="evidence-file-remove" data-evidence-remove="${index}" aria-label="Remove ${escapeHtml(file.name)}"><i class="fas fa-xmark"></i></button></div>`;
        }).join('');
        list.querySelectorAll('[data-evidence-remove]').forEach(button => button.onclick = () => { selected.splice(Number(button.dataset.evidenceRemove), 1); syncFiles(); });
        list.querySelectorAll('img').forEach((image, index) => image.onclick = event => { event.preventDefault(); event.stopPropagation(); openEvidenceViewer(image.src, selected[index]?.name || 'Evidence preview'); });
    }
    function addFiles(files) {
        for (const file of files) {
            if (selected.length >= 10) break;
            if (!['image/png', 'image/jpeg'].includes(file.type) || file.size > 8 * 1024 * 1024) { toast(`${file.name}: PNG/JPEG images must be 8 MB or smaller.`, 'error'); continue; }
            if (!selected.some(existing => existing.name === file.name && existing.size === file.size && existing.lastModified === file.lastModified)) selected.push(file);
        }
        syncFiles();
    }
    input.addEventListener('change', () => { addFiles(input.files); });
    ['dragenter', 'dragover'].forEach(type => dropzone.addEventListener(type, event => { event.preventDefault(); dropzone.classList.add('is-dragging'); }));
    ['dragleave', 'drop'].forEach(type => dropzone.addEventListener(type, event => { event.preventDefault(); dropzone.classList.remove('is-dragging'); }));
    dropzone.addEventListener('drop', event => addFiles(event.dataTransfer.files));
    reason.addEventListener('input', () => { document.querySelector('.evidence-character-count').textContent = `${reason.value.length.toLocaleString()} / 2,000`; });
}
window.openEvidenceModal = openEvidenceModal;

async function loadEvidence(container) {
    if (!State.user?.isMasterAdmin && !State.user?.permissions.includes('view_evidence')) {
        container.innerHTML = '<div class="empty-state"><i class="fas fa-lock"></i><p>Evidence permission required.</p></div>';
        return;
    }
    container.innerHTML = `
        <div class="vs-card evidence-page-hero"><div class="evidence-page-mark"><i class="fas fa-file-shield"></i></div><div class="evidence-page-copy"><div class="vs-card-title">Evidence intake</div><p>Add screenshots or images to a Discord investigation. To view evidence, search for the Discord ID from the Search page.</p></div><button id="add-evidence" class="btn btn-primary"><i class="fas fa-plus"></i> Add evidence</button></div>
        <div class="vs-card evidence-page-guide"><div class="vs-card-head"><div class="vs-card-title"><i class="fas fa-circle-info"></i> How evidence works</div></div><div class="evidence-guide-grid"><div><span>01</span><strong>Open Add evidence</strong><p>Enter the Discord ID and a clear reason.</p></div><div><span>02</span><strong>Attach images</strong><p>PNG or JPEG files, up to 10 images and 8 MB each.</p></div><div><span>03</span><strong>Find it in Search</strong><p>Search by Discord ID to see all matching evidence.</p></div></div></div>`;
    document.getElementById('add-evidence').onclick = () => openEvidenceModal();
}
window.loadEvidence = loadEvidence;
