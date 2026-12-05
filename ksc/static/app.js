// KSC client: preferences, CSRF-aware fetch, copy buttons, live job output, command preview.
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const CSRF = document.querySelector('meta[name=csrf]')?.content || '';

function setCookie(k, v) { document.cookie = `${k}=${encodeURIComponent(v)}; path=/; max-age=31536000; samesite=strict`; }

async function api(url, body) {
  const r = await fetch(url, { method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 401) { location.href = '/login'; throw new Error('auth'); }
  return r.json();
}

function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

// --- preferences (cookies, read server-side) ---
$$('[data-pref]').forEach(b => b.addEventListener('click', () => { setCookie(b.dataset.pref, b.dataset.value); location.reload(); }));
$('#project-switch')?.addEventListener('change', e => { setCookie('project', e.target.value); location.reload(); });
$('.menu-btn')?.addEventListener('click', () => document.body.classList.toggle('nav-open'));
document.addEventListener('click', e => { if (document.body.classList.contains('nav-open') && !e.target.closest('.sidebar, .menu-btn')) document.body.classList.remove('nav-open'); });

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
});

// --- confirm forms ---
document.addEventListener('submit', e => { const m = e.target.dataset.confirm; if (m && !confirm(m)) e.preventDefault(); });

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
  let t;
  async function update() {
    const p = payload();
    if (!p.target) { cmdEl.textContent = form.dataset.placeholder; exEl.innerHTML = ''; errEl.hidden = true; runBtn.disabled = true; return; }
    const r = await api(`/api/${kind}/preview`, p);
    if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; runBtn.disabled = true; cmdEl.textContent = '—'; exEl.innerHTML = ''; return; }
    errEl.hidden = true; runBtn.disabled = !!r.demo || 'busy' in form.dataset;  // demo preview (no project) can never run; busy = this step's job is still running
    cmdEl.textContent = r.display;
    exEl.innerHTML = r.explain.map(x => `<li><code>${esc(x.token)}</code><span>${esc(x.text)}</span></li>`).join('');
  }
  form.addEventListener('input', () => { clearTimeout(t); t = setTimeout(update, 250); });
  form.addEventListener('submit', async e => {
    e.preventDefault(); runBtn.disabled = true;
    const r = await api(`/api/${kind}/run`, payload());
    if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; runBtn.disabled = false; return; }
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
  show(0);
});
$('[data-print]')?.addEventListener('click', () => print());

// Auth & Crypto labs: results are computed locally by the KSC server and never stored
$$('form[data-crypto]').forEach(form => form.addEventListener('submit', async e => {
  e.preventDefault();
  const kind = form.dataset.crypto, out = $('[data-out]', form), errEl = $('[data-err]', form);
  let r;
  if (kind === 'file') {
    const fd = new FormData(form);
    r = await (await fetch('/api/crypto/file', { method: 'POST', headers: { 'X-CSRF-Token': CSRF }, body: fd })).json();
  } else {
    r = await api(`/api/crypto/${kind}`, kind === 'hash' ? { text: form.elements.text.value } : { pem: form.elements.pem.value });
  }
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
  btn.disabled = true;
  const r = await (await fetch('/api/evidence', { method: 'POST', headers: { 'X-CSRF-Token': CSRF }, body: fd })).json();
  if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; btn.disabled = false; return; }
  goJob(form, r.job);
}));
$$('form[data-run-local]').forEach(form => form.addEventListener('submit', async e => {
  e.preventDefault();
  const r = await api(form.dataset.runLocal, {}), errEl = $('[data-err]', form);
  if (r.error) { errEl.hidden = false; errEl.querySelector('span').textContent = r.message; return; }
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
    try { s = await api('/api/system'); } catch { timer = setTimeout(tick, 5000); return; }
    for (const [k, v] of [['cpu', s.cpu], ['rx', s.net.rx], ['tx', s.net.tx]]) { hist[k].push(v); if (hist[k].length > N) hist[k].shift(); }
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
