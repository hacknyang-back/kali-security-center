// KSC client: preferences, CSRF-aware fetch, copy buttons, live job output, command preview.
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const CSRF = document.querySelector('meta[name=csrf]')?.content || '';

function setCookie(k, v) { document.cookie = `${k}=${encodeURIComponent(v)}; path=/; max-age=31536000; samesite=strict`; }

const L = k => document.body.dataset['l' + k[0].toUpperCase() + k.slice(1)] || k;
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

// --- toasts: short, polite notifications (copy done, network/server errors) ---
const ICON = n => `<svg class="icon sm" aria-hidden="true"><use href="/static/icons.svg#${n}"/></svg>`;
function toast(msg, kind = 'info', ms = 4500) {
  const box = $('[data-toasts]'); if (!box) return;
  const t = document.createElement('div');
  t.className = `toast ${kind}`;
  t.innerHTML = `${ICON(kind === 'error' ? 'alert' : kind === 'ok' ? 'check' : 'info')}<span>${esc(msg)}</span><button type="button" aria-label="${esc(L('close'))}">×</button>`;
  const close = () => { t.classList.add('out'); setTimeout(() => t.remove(), 180); };
  t.querySelector('button').addEventListener('click', close);
  box.append(t); while (box.children.length > 3) box.firstElementChild.remove();
  setTimeout(close, ms);
}

// Every JSON call goes through here. A network failure or a non-JSON server error becomes a normal
// {error, message} result (so the form shows it in place) and a toast — never an unhandled rejection.
async function api(url, body) {
  let r;
  try {
    r = await fetch(url, { method: body === undefined ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
      body: body === undefined ? undefined : JSON.stringify(body) });
  } catch { toast(L('neterr'), 'error'); return { error: 'network', message: L('neterr') }; }
  if (r.status === 401) { location.href = '/login'; throw new Error('auth'); }
  try { return await r.json(); } catch { toast(`${L('srverr')} (HTTP ${r.status})`, 'error'); return { error: 'server', message: `${L('srverr')} (HTTP ${r.status})` }; }
}
async function postForm(url, fd) {
  try { return await (await fetch(url, { method: 'POST', headers: { 'X-CSRF-Token': CSRF }, body: fd })).json(); }
  catch { toast(L('neterr'), 'error'); return { error: 'network', message: L('neterr') }; }
}
const busy = (btn, on) => { if (btn) { btn.disabled = on; on ? btn.setAttribute('aria-busy', 'true') : btn.removeAttribute('aria-busy'); } };

// --- preferences (cookies, read server-side) ---
$$('[data-pref]').forEach(b => b.addEventListener('click', () => { setCookie(b.dataset.pref, b.dataset.value); location.reload(); }));
$('#project-switch')?.addEventListener('change', e => { setCookie('project', e.target.value); location.reload(); });
// --- navigation: off-canvas on small screens, collapsible icon rail on desktop (remembered in a cookie) ---
const menuBtn = $('.menu-btn');
const setNav = open => { document.body.classList.toggle('nav-open', open); menuBtn?.setAttribute('aria-expanded', open); if (open) $('.nav a.active, .nav a')?.focus(); };
menuBtn?.addEventListener('click', () => setNav(!document.body.classList.contains('nav-open')));
document.addEventListener('click', e => { if (document.body.classList.contains('nav-open') && !e.target.closest('.sidebar, .menu-btn')) setNav(false); });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && document.body.classList.contains('nav-open')) { setNav(false); menuBtn?.focus(); } });
$('[data-rail-toggle]')?.addEventListener('click', e => {
  const mini = document.documentElement.classList.toggle('nav-mini');
  setCookie('nav', mini ? 'mini' : 'full'); e.currentTarget.setAttribute('aria-pressed', mini);
});

// --- copy buttons ---
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-copy]');
  if (!b) return;
  const src = b.dataset.copy ? $(b.dataset.copy) : b.closest('.cmd')?.querySelector('code');
  const text = src?.innerText ?? '';
  try { await navigator.clipboard.writeText(text); } catch {
    const ta = Object.assign(document.createElement('textarea'), { value: text }); document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove();
  }
  const old = b.innerHTML; b.innerHTML = '✓'; setTimeout(() => b.innerHTML = old, 1200);
  toast(L('copied'), 'ok', 1800);
});

// --- confirm forms: an accessible <dialog> instead of window.confirm(); plain POST forms show a busy button ---
const dlg = $('[data-confirm-dialog]');
document.addEventListener('submit', e => {
  const f = e.target, m = f.dataset.confirm;
  if (m && !f.dataset.confirmed) {
    e.preventDefault();
    if (!dlg?.showModal) { if (confirm(m)) { f.dataset.confirmed = '1'; f.requestSubmit(); } return; }
    $('[data-confirm-text]', dlg).textContent = m;
    dlg.returnValue = '';
    dlg.showModal(); $('.btn.ghost', dlg).focus();
    dlg.addEventListener('close', () => { if (dlg.returnValue === 'ok') { f.dataset.confirmed = '1'; f.requestSubmit(); } }, { once: true });
    return;
  }
  delete f.dataset.confirmed;
  // forms handled in JS call preventDefault first (their listeners run before this bubbling one)
  if (!e.defaultPrevented && f.method === 'post') setTimeout(() => busy(e.submitter || $('button:not([type=button])', f), true));
});
window.addEventListener('pageshow', e => { if (e.persisted) $$('[aria-busy=true]').forEach(b => busy(b, false)); });

// --- quiz ---
$$('.quiz').forEach(q => $$('.choice', q).forEach((c, i) => c.addEventListener('click', () => {
  if (q.classList.contains('answered')) return;
  q.classList.add('answered');
  const ans = +q.dataset.answer;
  c.classList.add(i === ans ? 'right' : 'wrong');
  $$('.choice', q)[ans].classList.add('right');
})));

// --- live job viewer: any element with data-job polls /api/jobs/<id> ---
function watchJob(root) {
  const id = root.dataset.job; let offset = 0; const out = $('.term', root);
  const status = $('[data-job-status]', root), elapsed = $('[data-job-elapsed]', root), cancel = $('[data-job-cancel]', root);
  cancel?.addEventListener('click', async () => { cancel.disabled = true; await api(`/api/jobs/${id}/cancel`, {}); });
  async function tick() {
    const j = await api(`/api/jobs/${id}?offset=${offset}`);
    if (j.error) { setTimeout(tick, 3000); return; }  // connection lost: keep the last output and try again
    if (j.output) { const stick = out.scrollTop + out.clientHeight >= out.scrollHeight - 30; out.textContent += j.output; if (stick) out.scrollTop = out.scrollHeight; }
    offset = j.offset;
    if (status) { status.className = `badge st-${j.status}`; status.textContent = root.dataset['l' + j.status[0].toUpperCase() + j.status.slice(1)] || j.status; }
    if (elapsed) elapsed.textContent = j.elapsed;
    if (['queued', 'running'].includes(j.status)) setTimeout(tick, 1000);
    else {
      if (cancel) cancel.hidden = true;
      if (j.error) out.textContent += `\n[KSC] ${j.error}\n`;
      if (j.exit_code !== null && j.exit_code !== undefined) out.textContent += `\n[KSC] exit code ${j.exit_code}\n`;
      root.dispatchEvent(new CustomEvent('jobdone', { detail: j, bubbles: true }));
    }
  }
  tick();
}
$$('[data-job]').forEach(watchJob);
document.addEventListener('jobdone', e => { if (e.target.dataset.reloadOnDone !== undefined) setTimeout(() => location.reload(), 600); });

// --- tool form: preview command from the SAME server-side builder that executes ---
const goJob = (form, id) => { location.href = form.dataset.return ? form.dataset.return + id : `/jobs/${id}`; };
function toolForm(form) {
  const kind = form.dataset.toolForm;
  const cmdEl = $('[data-cmd-preview]', form), exEl = $('[data-cmd-explain]', form), errEl = $('[data-cmd-error]', form), runBtn = $('[data-run]', form);
  function payload() {
    const opts = {};
    for (const el of form.elements) {
      if (!el.name || el.name === 'target') continue;
      if (el.type === 'checkbox') opts[el.name] = el.checked;
      else if (el.type === 'radio') { if (el.checked) opts[el.name] = el.value; }
      else opts[el.name] = el.value;
    }
    return { target: form.elements.target.value.trim(), options: opts };
  }
  let t, seq = 0;
  async function update() {
    const p = payload(), mine = ++seq;
    if (!p.target) { cmdEl.classList.remove('pending'); cmdEl.textContent = form.dataset.placeholder; exEl.innerHTML = ''; errEl.hidden = true; runBtn.disabled = true; return; }
    cmdEl.classList.add('pending');
    const r = await api(`/api/${kind}/preview`, p);
    if (mine !== seq) return;  // a newer keystroke already asked again; drop this stale answer
    cmdEl.classList.remove('pending');
    if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; runBtn.disabled = true; cmdEl.textContent = '—'; exEl.innerHTML = ''; return; }
    errEl.hidden = true; runBtn.disabled = !!r.demo || 'busy' in form.dataset;  // demo preview (no project) can never run; busy = this step's job is still running
    cmdEl.textContent = r.display;
    exEl.innerHTML = r.explain.map(x => `<li><code>${esc(x.token)}</code><span>${esc(x.text)}</span></li>`).join('');
  }
  form.addEventListener('input', () => { clearTimeout(t); t = setTimeout(update, 250); });
  form.addEventListener('submit', async e => {
    e.preventDefault(); busy(runBtn, true);
    const r = await api(`/api/${kind}/run`, payload());
    if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; busy(runBtn, false); return; }
    goJob(form, r.job);
  });
  update();
}
$$('[data-tool-form]').forEach(toolForm);

// --- target quick-fill ---
$$('[data-fill-target]').forEach(b => b.addEventListener('click', () => {
  const i = (b.closest('form') || document).querySelector('input[name=target]'); i.value = b.dataset.fillTarget; i.dispatchEvent(new Event('input', { bubbles: true })); i.focus();
}));

// --- step-through visualizations: [data-steps] with children [data-step] ---
$$('[data-steps]').forEach(v => {
  const steps = $$('[data-step]', v), ctrl = v.parentElement, cap = $('[data-step-caption]', ctrl), cnt = $('[data-step-count]', ctrl),
    caps = JSON.parse(v.dataset.captions || '[]'), play = $('[data-step-play]', ctrl), playTxt = play?.querySelector('span');
  const labels = playTxt ? [playTxt.textContent, play.dataset.pause] : [];
  let i = -1, timer = null;
  const show = n => { i = n; steps.forEach(s => s.style.opacity = +s.dataset.step <= i ? 1 : 0.08); if (cap) cap.textContent = caps[i] || ''; if (cnt) cnt.textContent = `${i + 1} / ${caps.length}`; };
  const stop = () => { clearInterval(timer); timer = null; if (playTxt) playTxt.textContent = labels[0]; play?.setAttribute('aria-pressed', 'false'); };
  const start = () => { if (i >= caps.length - 1) show(0); timer = setInterval(() => i >= caps.length - 1 ? stop() : show(i + 1), 1600); if (playTxt) playTxt.textContent = labels[1]; play?.setAttribute('aria-pressed', 'true'); };
  $('[data-step-next]', ctrl)?.addEventListener('click', () => { stop(); show(Math.min(i + 1, caps.length - 1)); });
  $('[data-step-prev]', ctrl)?.addEventListener('click', () => { stop(); show(Math.max(i - 1, 0)); });
  $('[data-step-replay]', ctrl)?.addEventListener('click', () => { stop(); show(0); start(); });
  play?.addEventListener('click', () => timer ? stop() : start());
  // arrow keys step through the diagram while focus is anywhere inside its box
  ctrl.addEventListener('keydown', e => {
    if (e.target.matches('input, textarea, select') || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    e.preventDefault(); stop(); show(e.key === 'ArrowRight' ? Math.min(i + 1, caps.length - 1) : Math.max(i - 1, 0));
  });
  show(0);
});
$('[data-print]')?.addEventListener('click', () => print());

// Auth & Crypto labs: results are computed locally by the KSC server and never stored
$$('form[data-crypto]').forEach(form => form.addEventListener('submit', async e => {
  e.preventDefault();
  const kind = form.dataset.crypto, out = $('[data-out]', form), errEl = $('[data-err]', form);
  let r;
  const btn = e.submitter || $('button.primary', form);
  busy(btn, true);
  if (kind === 'file') r = await postForm('/api/crypto/file', new FormData(form));
  else r = await api(`/api/crypto/${kind}`, kind === 'hash' ? { text: form.elements.text.value } : { pem: form.elements.pem.value });
  busy(btn, false);
  if (errEl) errEl.hidden = !r.error;
  if (r.error) { if (errEl) errEl.querySelector('span').textContent = r.message; out.hidden = true; return; }
  for (const el of $$('[data-k]', form)) el.textContent = r[el.dataset.k] ?? '';
  const tb = $('[data-scrypt]', form);
  if (tb) tb.innerHTML = r.scrypt.map(x => `<tr><td>${esc(x.salt)}</td><td style="overflow-wrap:anywhere">${esc(x.hash)}</td></tr>`).join('');
  out.hidden = false;
}));

// Evidence upload / result import (multipart) and local tool runs; both open the resulting job
$$('form[data-upload]').forEach(form => form.addEventListener('submit', async e => {
  e.preventDefault();
  const btn = $('button.primary', form), errEl = $('[data-err]', form), fd = new FormData(form);
  fd.append('kind', form.dataset.upload);
  busy(btn, true);
  const r = await postForm('/api/evidence', fd);
  if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; busy(btn, false); return; }
  goJob(form, r.job);
}));
$$('form[data-run-local]').forEach(form => form.addEventListener('submit', async e => {
  e.preventDefault();
  const btn = e.submitter || $('button', form); busy(btn, true);
  const r = await api(form.dataset.runLocal, {}), errEl = $('[data-err]', form);
  if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; busy(btn, false); return; }
  goJob(form, r.job);
}));

// --- Kali host monitor (dashboard): polls /api/system, keeps 60 samples, pauses when hidden or on request ---
(function sysmon() {
  const root = $('[data-sysmon]');
  if (!root) return;
  const N = 60, hist = { cpu: [], rx: [], tx: [] };
  const fb = n => { n = +n || 0; for (const u of ['B', 'KiB', 'MiB', 'GiB', 'TiB']) { if (n < 1024 || u === 'TiB') return u === 'B' ? `${n.toFixed(0)} ${u}` : `${n.toFixed(1)} ${u}`; n /= 1024; } };
  const up = s => `${Math.floor(s / 86400)}d ${Math.floor(s % 86400 / 3600)}h ${Math.floor(s % 3600 / 60)}m`;
  const set = (k, v) => $$(`[data-s="${k}"]`, root).forEach(e => e.textContent = v);
  const bar = (sel, pct) => { const e = $(sel, root); if (e) { e.style.width = `${pct}%`; e.parentElement.setAttribute('aria-valuenow', pct); e.parentElement.dataset.level = pct >= 90 ? 'crit' : pct >= 75 ? 'warn' : ''; } };
  function path(arr, max, area) {
    if (arr.length < 2) return '';
    const step = 120 / (N - 1), x0 = 120 - (arr.length - 1) * step;
    const pts = arr.map((v, i) => `${(x0 + i * step).toFixed(1)},${(35 - 33 * Math.min(v / max, 1)).toFixed(1)}`);
    return 'M' + pts.join('L') + (area ? `L120,36L${x0.toFixed(1)},36Z` : '');
  }
  function draw(key, max) {
    const a = $(`[data-spark="${key}"]`, root), l = $(`[data-spark-line="${key}"]`, root);
    if (a) a.setAttribute('d', path(hist[key], max, true));
    if (l) l.setAttribute('d', path(hist[key], max, false));
  }
  let paused = false, timer;
  async function tick() {
    clearTimeout(timer);
    if (paused || document.hidden) return;
    let s;
    try { s = await api('/api/system'); } catch { s = { error: 'network' }; }
    if (s.error) { timer = setTimeout(tick, 5000); return; }
    for (const [k, v] of [['cpu', s.cpu], ['rx', s.net.rx], ['tx', s.net.tx]]) { hist[k].push(v); if (hist[k].length > N) hist[k].shift(); }
    if (hist.cpu.length > 1) root.dataset.ready = '';
    set('cpu', `${s.cpu}%`); set('load', s.load.join(' · ')); draw('cpu', 100);
    set('mem.pct', `${s.mem.pct}%`); set('mem.used', fb(s.mem.used)); set('swap', `${fb(s.mem.swap_used)} / ${fb(s.mem.swap_total)}`); bar('[data-bar="mem"]', s.mem.pct);
    s.disks.forEach((d, i) => { bar(`[data-bar="disk${i}"]`, d.pct); set(`disk${i}`, `${fb(d.used)} / ${fb(d.total)}`); });
    if (s.disks[0]) set('disk.pct', `${s.disks[0].pct}%`);
    const nmax = Math.max(1024, ...hist.rx, ...hist.tx) * 1.15;
    set('net.rx', `${fb(s.net.rx)}/s`); set('net.tx', `${fb(s.net.tx)}/s`); draw('rx', nmax); draw('tx', nmax);
    set('uptime', up(s.uptime)); set('procs', s.procs);
    s.cores.forEach((c, i) => { bar(`[data-core="${i}"]`, c); const v = $(`[data-core-v="${i}"]`, root); if (v) v.textContent = `${c}%`; });
    s.ifaces.forEach(i => { const rx = $(`[data-if-rx="${i.name}"]`, root), tx = $(`[data-if-tx="${i.name}"]`, root); if (rx) rx.textContent = fb(i.rx); if (tx) tx.textContent = fb(i.tx); });
    set('jobs.n', s.jobs.length);
    const box = $('[data-active-jobs]', root);
    box.innerHTML = s.jobs.length ? s.jobs.map(j => `<a class="job-line" href="/jobs/${j.id}"><span class="badge st-${esc(j.status)}">${esc(box.dataset[j.status === "running" ? "lRunning" : "lQueued"])}</span><b>${esc(j.tool)}</b><span class="mono grow ellipsis">${esc(j.target)}</span><span class="help">${esc(j.project || '')}</span></a>`).join('')
      : `<p class="help">${esc(box.dataset.empty)}</p>`;
    timer = setTimeout(tick, 2000);
  }
  const pb = $('[data-sys-pause]', root), live = $('[data-live]', root);
  pb?.addEventListener('click', () => {
    paused = !paused; pb.setAttribute('aria-pressed', paused);
    $('span', pb).textContent = paused ? pb.dataset.lResume : pb.dataset.lPause;
    live.classList.toggle('off', paused); const lt = $('[data-live-text]', live); lt.textContent = paused ? lt.dataset.off : lt.dataset.on;
    if (!paused) tick();
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
  tick();
})();

// --- data grids: [data-grid] tables get column sort, a quick filter and paging. The server still renders every row
// and its own filters (GET forms) stay authoritative; this only rearranges what is already on the page. ---
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
function cellKey(td) {
  if (!td) return '';
  const sev = td.querySelector('.badge[class*="sev-"]');
  if (sev) { const m = sev.className.match(/sev-(\w+)/); if (m && m[1] in SEV_RANK) return SEV_RANK[m[1]]; }
  const t = (td.dataset.v ?? td.textContent).trim();
  const ip = t.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)/);
  if (ip) return ip.slice(1).map(o => o.padStart(3, '0')).join('.');  // 10.0.0.9 before 10.0.0.10
  const n = t.replace(/^#/, '').replace(/[,%\s]|(KiB|MiB|GiB|B)$/g, '');
  return t !== '' && t !== '-' && !isNaN(n) && !/^\d+\.\d+\.\d+/.test(t) ? +n : t.toLowerCase();
}
function dataGrid(wrap) {
  const table = $('table', wrap), tbody = table?.tBodies[0];
  if (!tbody || !table.tHead) return;
  const rows = [...tbody.rows], ths = [...table.tHead.rows[0].cells], size0 = +wrap.dataset.gridPage || 25;
  rows.forEach(r => [...r.cells].forEach((td, i) => { if (ths[i]) td.dataset.label = ths[i].textContent.trim(); }));
  wrap.classList.add('is-grid');
  if (rows.length < 2) return;
  let size = size0, pageNo = 0, q = '', shown = rows;
  const cols = ths.length;
  let bar, count, pager, info, prev, next;
  if (rows.length > 8) {
    bar = document.createElement('div'); bar.className = 'grid-bar';
    // a card that already has the server-side search keeps that one search box; the grid only adds the count
    const serverSearch = wrap.closest('.card, section')?.querySelector('form[method=get] input[type=search]');
    bar.innerHTML = (serverSearch ? '' : `<input type="search" aria-label="${esc(L('filter'))}" placeholder="${esc(L('filter'))}">`) + '<span class="grid-count" aria-live="polite"></span>';
    wrap.before(bar); count = $('.grid-count', bar);
    $('input', bar)?.addEventListener('input', e => { q = e.target.value.trim().toLowerCase(); pageNo = 0; render(); });
  }
  if (rows.length > size0) {
    pager = document.createElement('div'); pager.className = 'grid-pager';
    pager.innerHTML = `<label class="help" style="margin:0">${esc(L('perpage'))} <select>${[25, 50, 100].map(n => `<option ${n === size0 ? 'selected' : ''}>${n}</option>`).join('')}</select></label>
      <button type="button" class="btn sm" data-pg="-1">‹ ${esc(L('prev'))}</button><span class="pg-info"></span><button type="button" class="btn sm" data-pg="1">${esc(L('next'))} ›</button>`;
    wrap.after(pager); info = $('.pg-info', pager); [prev, next] = $$('[data-pg]', pager);
    $('select', pager).addEventListener('change', e => { size = +e.target.value; pageNo = 0; render(); });
    pager.addEventListener('click', e => { const b = e.target.closest('[data-pg]'); if (b) { pageNo += +b.dataset.pg; render(); wrap.scrollIntoView({ block: 'nearest' }); } });
  }
  const empty = Object.assign(document.createElement('tr'), { className: 'grid-empty', hidden: true });
  empty.innerHTML = `<td colspan="${cols}">${esc(L('nomatch'))}</td>`; tbody.append(empty);
  function render() {
    shown = q ? rows.filter(r => r.textContent.toLowerCase().includes(q)) : rows;
    const pages = Math.max(1, Math.ceil(shown.length / size));
    pageNo = Math.min(Math.max(pageNo, 0), pages - 1);
    const from = pager ? pageNo * size : 0, to = pager ? from + size : shown.length;
    const vis = new Set(shown.slice(from, to));
    rows.forEach(r => { r.hidden = !vis.has(r); });
    empty.hidden = shown.length > 0;
    if (count) count.textContent = q ? `${shown.length} / ${rows.length} ${L('rows')}` : `${rows.length} ${L('rows')}`;
    if (pager) { info.textContent = `${shown.length ? from + 1 : 0}–${Math.min(to, shown.length)} / ${shown.length}`; prev.disabled = pageNo === 0; next.disabled = pageNo >= pages - 1; }
  }
  ths.forEach((th, i) => {
    if (th.hasAttribute('data-nosort') || !th.textContent.trim()) return;
    th.dataset.sort = ''; th.tabIndex = 0; th.setAttribute('role', 'columnheader');
    const go = () => {
      const dir = th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
      ths.forEach(h => h.removeAttribute('aria-sort')); th.setAttribute('aria-sort', dir);
      const k = r => cellKey(r.cells[i]);
      rows.sort((a, b) => { const x = k(a), y = k(b); const c = typeof x === typeof y ? (x < y ? -1 : x > y ? 1 : 0) : (typeof x === 'number' ? -1 : 1); return dir === 'ascending' ? c : -c; });
      rows.forEach(r => tbody.insertBefore(r, empty)); pageNo = 0; render();
    };
    th.addEventListener('click', go);
    th.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
  });
  render();
}
$$('[data-grid]').forEach(dataGrid);
