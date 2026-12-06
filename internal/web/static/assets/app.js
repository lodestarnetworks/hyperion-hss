'use strict';
/* Hyperion HSS operator console. Dependency-free; every node is built with
   h() so server data is always rendered as text, never parsed as HTML. */

// ---------------------------------------------------------------- toolkit
const SVGNS = 'http://www.w3.org/2000/svg';
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}
const ICONS = { menu: 'M4 7h16M4 12h16M4 17h16', close: 'M6 6l12 12M18 6 6 18' };
function icon(name, size = 18) {
  const svg = document.createElementNS(SVGNS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: size, height: size, 'aria-hidden': 'true', class: 'icon', fill: 'none',
    stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round' })) svg.setAttribute(k, v);
  const path = document.createElementNS(SVGNS, 'path'); path.setAttribute('d', ICONS[name]); svg.append(path);
  return svg;
}
function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}
// The Hyperion mark, shared with Hyperion MME: a planet in a tilted orbit,
// drawn in currentColor so it follows the text colour around it.
function brand(attrs = {}) {
  const mark = svgEl('svg', { viewBox: '0 0 32 32', 'aria-hidden': 'true' },
    svgEl('circle', { cx: 16, cy: 16, r: 7, fill: 'currentColor' }),
    svgEl('ellipse', { cx: 16, cy: 16, rx: 14, ry: 5, fill: 'none', stroke: 'currentColor', 'stroke-width': 2.2, opacity: '.8', transform: 'rotate(-20 16 16)' }));
  return h(attrs.href ? 'a' : 'div', { class: 'brand', 'aria-label': 'Hyperion HSS', ...attrs }, mark, h('span', { class: 'word' }, 'HYPERION', h('span', null, 'HSS')));
}
const none = () => h('span', { class: 'muted' }, 'None');
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const fmt = {
  n: (v) => (v ?? 0).toLocaleString('en-GB'),
  time: (t) => t ? new Date(t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : 'Never',
  ago: (t) => {
    if (!t) return 'never';
    const s = (Date.now() - new Date(t).getTime()) / 1000;
    if (s < 60) return `${Math.max(0, Math.round(s))}s ago`;
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  },
  mbps: (bps) => bps ? `${(bps / 1e6).toLocaleString('en-GB', { maximumFractionDigits: 1 })} Mbps` : 'Not set',
  plmn: (p) => p ? `${p.mcc}-${p.mnc}` : '',
  dur: (s) => { const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : `${m}m`; },
};
const RAT = { 0: 'WLAN', 1000: 'UTRAN', 1001: 'GERAN', 1002: 'GAN', 1003: 'HSPA Evolution', 1004: 'E-UTRAN', 1005: 'NB-IoT', 1006: 'NG-RAN', 1007: 'LTE-M' };
const SERVICES = [['eps', 'LTE data'], ['legacy_2g3g', '2G/3G'], ['ims', 'IMS voice'], ['sms', 'SMS'], ['non_3gpp', 'Wi-Fi (non-3GPP)'],
  ['roaming', 'Federation roaming'], ['lcs', 'Location'], ['gba', 'GBA'], ['5g', '5G interworking']];
const statusPill = (s) => h('span', { class: 'pill ' + ({ active: 'ok', registered: 'ok', attached: 'ok', healthy: 'ok', open: 'ok', whitelisted: 'ok', allowed: 'ok',
  onboarding: 'info', proposed: 'info', syncing: 'info', bootstrapping: 'info', unregistered: 'info',
  testing: 'warn', barred: 'warn', greylisted: 'warn', suspect: 'warn', degraded: 'warn', 'wait-cer': 'warn',
  suspended: 'bad', blacklisted: 'bad', closed: 'bad', denied: 'bad' }[s] || '') }, s || 'unknown');

// ---------------------------------------------------------------- API
const state = { me: null, system: null, members: [], timers: [] };
const api = {
  async req(method, path, body, contentType) {
    const opt = { method, credentials: 'same-origin', headers: { 'X-HSS-CSRF': '1' } };
    if (body !== undefined) {
      opt.headers['Content-Type'] = contentType || 'application/json';
      opt.body = contentType ? body : JSON.stringify(body);
    }
    const r = await fetch(path, opt);
    let data = null;
    try { data = await r.json(); } catch { /* empty body */ }
    if (r.status === 401 && !path.endsWith('/auth/login')) { state.me = null; renderLogin(); throw new Error('Your session has ended. Please sign in again.'); }
    if (!r.ok) { const e = new Error(data?.error || r.statusText); e.problems = data?.problems; e.status = r.status; throw e; }
    return data;
  },
  get: (p) => api.req('GET', p), post: (p, b) => api.req('POST', p, b ?? {}), put: (p, b) => api.req('PUT', p, b), del: (p) => api.req('DELETE', p),
};
const enc = encodeURIComponent;

function toast(msg, kind = 'ok', problems) {
  const t = h('div', { class: 'toast ' + kind }, msg, problems?.length ? h('ul', { class: 'problems' }, problems.map((p) => h('li', null, p))) : null);
  $('#toasts').append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 9000 : 4000);
}
const fail = (e) => toast(e.message, 'err', e.problems);
async function act(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; } catch (e) { fail(e); throw e; }
}

// ---------------------------------------------------------------- components
function phead({ eyebrow, title, lead, actions, announce, ribbon, aside }) {
  return h('section', { class: 'phead' }, ribbon && h('div', { class: 'ribbon' }),
    h('div', { class: 'shell phead-grid' },
      h('div', null, eyebrow && h('p', { class: 'eyebrow' }, [eyebrow].flat().filter(Boolean).map((e) => h('span', null, e))), h('h1', null, title), lead && h('p', { class: 'lead' }, lead),
        announce && h('div', { class: 'announce' }, announce)),
      aside || (actions && h('div', { class: 'phead-actions' }, actions))));
}
function localNav(items, current, onPick) {
  return h('nav', { class: 'local-nav', 'aria-label': 'Section' }, h('div', { class: 'shell' },
    items.map(([id, label]) => h('a', { href: '#', 'aria-current': id === current ? 'true' : null, onclick: (e) => { e.preventDefault(); onPick(id); } }, label))));
}
function btn(label, cls, onclick, attrs) { return h('button', { type: 'button', class: 'btn ' + (cls || 'btn-ghost'), onclick, ...attrs }, label); }
function card(title, ...body) { return h('div', { class: 'card' }, title && h('h3', null, title), ...body); }
function kv(pairs) { return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v ?? none())])); }
function table(cols, rows, opts = {}) {
  if (!rows?.length) return h('div', { class: 'table-wrap' }, h('div', { class: 'empty' }, opts.empty || 'Nothing here yet.'));
  return h('div', { class: 'table-wrap' }, h('table', null,
    h('thead', null, h('tr', null, cols.map((c) => h('th', { class: c.cls }, c.label)))),
    h('tbody', null, rows.map((r) => h('tr', { class: opts.onRow ? 'clickable' : null, onclick: opts.onRow ? () => opts.onRow(r) : null },
      cols.map((c) => h('td', { class: c.cls }, c.render ? c.render(r) : (r[c.key] ?? none()))))))));
}
function field(label, input, hint) { return h('label', { class: 'field' }, h('span', null, label), input, hint && h('small', null, hint)); }
function inp(name, value, attrs = {}) { return h('input', { type: 'text', name, value: value ?? '', ...attrs }); }
function num(name, value, attrs = {}) { return h('input', { type: 'number', name, value: value ?? '', ...attrs }); }
function sel(name, value, options, attrs = {}) {
  return h('select', { name, ...attrs }, options.map((o) => { const [v, l] = Array.isArray(o) ? o : [o, o]; return h('option', { value: v, selected: String(v) === String(value ?? '') }, l); }));
}
function chk(name, checked, label, attrs = {}) { return h('label', { class: 'check' }, h('input', { type: 'checkbox', name, checked, ...attrs }), label); }
const val = (root, name) => { const e = root.querySelector(`[name="${name}"]`); return e ? (e.type === 'checkbox' ? e.checked : e.value.trim()) : undefined; };
const checkedValues = (root, name) => $$(`input[name="${name}"]:checked`, root).map((e) => e.value);
function modal(title, body, actions) {
  const close = () => back.remove();
  const back = h('div', { class: 'modal-backdrop', onclick: (e) => { if (e.target === back) close(); } },
    h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'modal-head' }, h('h3', null, title), h('button', { class: 'x', 'aria-label': 'Close', onclick: close }, icon('close'))),
      h('div', { class: 'modal-body' }, body), actions && h('div', { class: 'modal-foot' }, actions(close))));
  document.addEventListener('keydown', function esc(e) { if (e.key === 'Escape') { close(); document.removeEventListener('keydown', esc); } });
  document.body.append(back);
  setTimeout(() => back.querySelector('input,select,textarea')?.focus(), 30);
  return close;
}
function confirmBox(title, text, okLabel, onOk) {
  modal(title, h('p', null, text), (close) => [btn('Cancel', 'btn-ghost', close), btn(okLabel, 'btn-danger', async () => { await onOk(); close(); })]);
}
function spark(values, color = '#168eb3') {
  const w = 240, ht = 44, n = values.length, max = Math.max(1, ...values);
  const pts = values.map((v, i) => [(i / (n - 1)) * w, ht - 3 - (v / max) * (ht - 8)]);
  const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
  const svg = document.createElementNS(SVGNS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${w} ${ht}`); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('class', 'spark');
  svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', `last ${n} minutes, peak ${max}`);
  const area = document.createElementNS(SVGNS, 'path');
  area.setAttribute('d', `${line} L ${w} ${ht} L 0 ${ht} Z`); area.setAttribute('fill', color); area.setAttribute('fill-opacity', '.13');
  const path = document.createElementNS(SVGNS, 'path');
  path.setAttribute('d', line); path.setAttribute('fill', 'none'); path.setAttribute('stroke', color); path.setAttribute('stroke-width', '2'); path.setAttribute('vector-effect', 'non-scaling-stroke');
  svg.append(area, path);
  return svg;
}
const canWrite = () => ['admin', 'operator'].includes(state.me?.role);
const isFed = () => state.me?.role === 'admin' && !state.me?.member_id;
const isAdmin = () => state.me?.role === 'admin';
const memberName = (id) => state.members.find((m) => m.id === id)?.name || id || 'Federation-wide';
function memberSelect(name, value, { all = false, global = false } = {}) {
  const opts = state.members.filter((m) => !state.me.member_id || m.id === state.me.member_id).map((m) => [m.id, m.name]);
  if (all) opts.unshift(['', 'All members']);
  if (global && isFed()) opts.unshift(['', 'Federation-wide']);
  return sel(name, value ?? (state.me.member_id || ''), opts);
}
function every(ms, fn) { const t = setInterval(() => { if (document.hidden) return; fn(); }, ms); state.timers.push(t); }
function problemsOf(e) { return e.problems || [e.message]; }

// ---------------------------------------------------------------- shell
const NAV = [['overview', 'Overview'], ['federation', 'Federation'], ['subscribers', 'Subscribers'], ['activity', 'Activity'], ['profiles', 'Profiles'], ['roaming', 'Roaming'],
  ['numbering', 'Numbering'], ['equipment', 'Equipment'], ['diameter', 'Diameter'], ['sites', 'Sites'], ['audit', 'Audit'], ['admin', 'Admin']];

function renderLogin() {
  state.timers.forEach(clearInterval); state.timers = [];
  (state.streams || []).forEach((x) => x.close()); state.streams = [];
  const err = h('p', { class: 'problems', role: 'alert' });
  const form = h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    try {
      state.me = await api.req('POST', '/api/v1/auth/login', { username: val(form, 'username'), password: $('[name=password]', form).value });
      await boot();
    } catch (x) { err.textContent = x.message; }
  } },
  field('Username', inp('username', '', { autocomplete: 'username', required: true })),
  field('Password', h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true })),
  err, h('button', { class: 'btn btn-blue', type: 'submit' }, 'Sign in'));
  $('#app').replaceChildren(h('div', { class: 'login' }, h('div', { class: 'ribbon' }),
    h('div', { class: 'login-card' },
      h('div', { class: 'login-brand' }, brand(), h('p', null, 'Home Subscriber Server by Lodestar Networks')),
      h('div', { class: 'login-body' }, h('h2', { style: 'margin-bottom:16px' }, 'Sign in'), form))));
  setTimeout(() => $('[name=username]')?.focus(), 20);
}

function renderShell() {
  const nav = h('nav', { class: 'primary-nav', 'aria-label': 'Primary' },
    NAV.filter(([id]) => id !== 'admin' || isAdmin()).map(([id, label]) => h('a', { href: '#/' + id, 'data-route': id }, label)));
  const who = state.me;
  $('#app').replaceChildren(
    h('header', { class: 'site-header' }, h('div', { class: 'shell header-row' },
      brand({ href: '#/overview' }),
      h('button', { class: 'menu-toggle', type: 'button', 'aria-label': 'Menu', onclick: () => nav.classList.toggle('open') }, icon('menu'), 'Menu'),
      nav,
      h('div', { class: 'nav-account', title: `${who.name}, ${who.role}, ${who.member_id ? memberName(who.member_id) : 'federation-wide'}` }, h('span', { class: 'who' }, h('b', null, who.name), who.member_id ? h('span', { class: 'who-member' }, memberName(who.member_id)) : ''),
        h('button', { type: 'button', onclick: logout }, 'Sign out')))),
    h('div', { class: 'contact-bar' }, h('div', { class: 'shell contact-row', id: 'statusbar' })),
    h('div', { id: 'page' }),
    h('footer', { class: 'site-footer' }, h('div', { class: 'shell' },
      h('div', { class: 'footer-grid' },
        h('div', null, h('img', { src: '/assets/logo.png', alt: 'Lodestar Networks' }), h('p', null, 'Hyperion HSS is built by Lodestar Networks: shared subscriber records, SIM authentication and policy for independent networks in the Community Networks Federation.')),
        h('div', null, h('strong', null, 'Operations'), h('a', { href: '/metrics' }, 'Prometheus metrics'), h('a', { href: '/readyz' }, 'Readiness probe'), h('a', { href: '#/diameter' }, 'Diameter peers')),
        h('div', null, h('strong', null, 'Standards'), h('span', null, 'S6a/S6d, S13, Cx, Sh, SWx, Zh, S6c, SLh'), h('br'), h('span', null, 'MILENAGE, TUAK, EAP-AKA′, 5G-AKA'))),
      h('div', { class: 'footer-meta' }, h('span', null, '© 2026 Lodestar Networks Ltd'), h('span', { id: 'footer-version' }, ''))))
  );
  updateStatusBar();
  every(15000, updateStatusBar);
}

async function updateStatusBar() {
  try {
    const [peers, repl] = await Promise.all([api.get('/api/v1/diameter/peers'), api.get('/api/v1/replication')]);
    const open = peers.peers.filter((p) => p.state === 'open').length;
    const replOK = repl.peers.every((p) => p.state === 'healthy');
    const bar = $('#statusbar'); if (!bar) return;
    bar.replaceChildren(
      h('span', { class: 'pill' }, `Site ${state.system?.site?.name || state.system?.site?.id || ''}`),
      h('span', { class: 'pill ' + (open ? 'ok' : 'warn') }, `Diameter ${open}/${peers.peers.length} peers open`),
      repl.enabled ? h('span', { class: 'pill ' + (replOK ? 'ok' : 'warn') }, `Replication ${repl.peers.length} site${repl.peers.length === 1 ? '' : 's'}`) : h('span', { class: 'pill' }, 'Single site'),
      h('span', { class: 'pill' }, `Load ${(peers.load * 100).toFixed(1)}%`));
    const fv = $('#footer-version'); if (fv) fv.textContent = `${state.system?.product || 'Hyperion HSS'} ${state.system?.version || ''} on ${peers.origin_host}`;
  } catch { /* status bar is best effort */ }
}

async function logout() { await api.post('/api/v1/auth/logout').catch(() => {}); state.me = null; renderLogin(); }

const PAGES = {};
async function route() {
  if (!state.me) return;
  state.timers.forEach(clearInterval); state.timers = [];
  updateStatusBar(); every(15000, updateStatusBar);
  const [name = 'overview', ...args] = location.hash.replace(/^#\/?/, '').split('?')[0].split('/').map(decodeURIComponent);
  $$('.primary-nav a').forEach((a) => a.setAttribute('aria-current', a.dataset.route === name || (name === 'subscriber' && a.dataset.route === 'subscribers') ? 'page' : 'false'));
  $('.primary-nav')?.classList.remove('open');
  const page = $('#page');
  const fn = PAGES[name] || PAGES.overview;
  try { await fn(page, ...args); } catch (e) { page.replaceChildren(phead({ eyebrow: 'Error', title: 'Something went wrong' }), h('main', null, h('div', { class: 'shell' }, card(null, h('p', null, e.message))))); }
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', route);

async function loadMembers() { state.members = (await api.get('/api/v1/members')).items; }
async function boot() {
  try { state.me = state.me || await api.get('/api/v1/auth/me'); } catch { renderLogin(); return; }
  [state.system] = await Promise.all([api.get('/api/v1/system'), loadMembers()]);
  renderShell();
  route();
}

// ---------------------------------------------------------------- overview
PAGES.overview = async (page) => {
  const draw = async () => {
    const o = await api.get('/api/v1/overview');
    const t = o.totals, s = o.series || {};
    const series = (k) => s[k] || new Array(60).fill(0);
    const last = (k) => { const a = series(k); return a[a.length - 1] + (a[a.length - 2] || 0); };
    const kpi = (label, value, sub) => h('div', { class: 'card' }, h('div', { class: 'card-label' }, label), h('div', { class: 'kpi-value' }, value), sub && h('div', { class: 'kpi-sub' }, sub));
    const traffic = (label, key, color) => h('div', { class: 'card' }, h('div', { class: 'card-label' }, label),
      h('div', { class: 'kpi-value', style: 'font-size:28px' }, fmt.n(last(key))), h('div', { class: 'kpi-sub' }, 'last 2 minutes'), spark(series(key), color));
    page.replaceChildren(
      phead({ ribbon: true, eyebrow: ['Community Mobile Federation', o.site.name || o.site.id], title: 'Shared subscriber services',
        lead: `Subscriber records and SIM authentication for ${t.members} federation member${t.members === 1 ? '' : 's'}. Each member keeps its own PLMN identity, numbering and customers; this HSS enforces that separation on every request.`,
        actions: [canWrite() && btn('New subscriber', 'btn-lime', () => newSubscriber()), btn('Federation', 'btn-ghost', () => { location.hash = '#/federation'; })] }),
      h('main', null, h('div', { class: 'shell' },
        h('div', { class: 'section grid kpis' },
          kpi('Members', fmt.n(t.members), `${t.roaming_agreements} active roaming agreement${t.roaming_agreements === 1 ? '' : 's'}`),
          kpi('Subscribers', fmt.n(t.subscribers), 'provisioned SIMs'),
          kpi('LTE attached', fmt.n(t.attached), 'registered with an MME'),
          kpi('IMS registered', fmt.n(t.ims_registered), 'VoLTE / Wi-Fi calling'),
          kpi('Diameter peers', `${o.diameter.open}/${o.diameter.peers}`, `load ${(o.diameter.load * 100).toFixed(1)}%`),
          kpi('Uptime', fmt.dur(o.uptime_seconds), `version ${o.version}`)),
        h('div', { class: 'section' }, h('div', { class: 'section-head' }, h('div', null, h('p', { class: 'kicker' }, 'Signalling'), h('h2', null, 'Traffic, last hour'))),
          h('div', { class: 'grid three' },
            traffic('Authentication vectors (S6a, Cx, SWx)', 'auth', '#168eb3'), traffic('Update-Location (S6a/S6d)', 'ulr', '#0c768d'),
            traffic('IMS authentication (Cx MAR)', 'mar', '#5a9f2e'), traffic('IMS registrations (Cx SAR)', 'ims_reg', '#8f6416'),
            traffic('Application server queries (Sh)', 'sh', '#12665a'), traffic('SMS routing (S6c)', 'sms', '#2c6579'))),
        h('div', { class: 'section' }, h('div', { class: 'section-head' }, h('div', null, h('p', { class: 'kicker' }, 'Federation'), h('h2', null, 'Members'))),
          table([
            { label: 'Member', render: (m) => h('div', null, h('b', null, m.name), h('div', { class: 'muted mono' }, m.id)) },
            { label: 'PLMN', render: (m) => h('div', { class: 'chips' }, m.plmns.map((p) => h('span', { class: 'chip mono' }, fmt.plmn(p)))) },
            { label: 'Status', render: (m) => statusPill(m.status) },
            { label: 'Subscribers', cls: 'num', render: (m) => fmt.n(m.subscribers) },
            { label: 'Attached', cls: 'num', render: (m) => fmt.n(m.attached) },
            { label: 'IMS', cls: 'num', render: (m) => fmt.n(m.ims_registered) },
            { label: 'Services', render: (m) => h('div', { class: 'chips' }, SERVICES.filter(([k]) => m.services[k]).map(([, l]) => h('span', { class: 'chip on' }, l))) },
          ], o.members, { onRow: (m) => { location.hash = `#/subscribers?member=${m.id}`; }, empty: 'No members yet. Add the first federation member on the Federation page.' })),
        h('div', { class: 'grid two' },
          card('Sites and replication', o.replication.length ? table([
            { label: 'Peer site', key: 'id' }, { label: 'State', render: (p) => statusPill(p.state) },
            { label: 'Lag', cls: 'num', render: (p) => p.lag_seconds ? `${p.lag_seconds.toFixed(1)} s` : none() }, { label: 'Applied', cls: 'num', render: (p) => fmt.n(p.applied) }], o.replication)
            : h('p', { class: 'muted' }, 'This HSS is running as a single site. Configure replication peers to run active-active across national sites.')),
          card('Recent activity', table([
            { label: 'When', render: (e) => fmt.ago(e.time) }, { label: 'Who', key: 'actor' }, { label: 'What', render: (e) => `${e.action.replace(/_/g, ' ')} ${e.entity.replace(/_/g, ' ')}` },
            { label: 'Item', render: (e) => h('span', { class: 'mono' }, e.entity_id || '') }], o.events, { empty: 'No activity yet.' }))))));
  };
  await draw();
  every(10000, () => draw().catch(() => {}));
};

// ---------------------------------------------------------------- federation
PAGES.federation = async (page) => {
  await loadMembers();
  const counts = Object.fromEntries(state.members.map((m) => [m.id, m.subscribers]));
  page.replaceChildren(
    phead({ eyebrow: 'Federation', title: 'Members', lead: 'PLMN identities, realms, numbering and services for each network this HSS serves.' }),
    h('main', null, h('div', { class: 'shell' },
      h('div', { class: 'section-head' }, h('div', null, h('h2', null, `${state.members.length} network${state.members.length === 1 ? '' : 's'}`)),
        isFed() && btn('Add member', 'btn-lime', () => editMember())),
      h('div', { class: 'grid two' }, state.members.map((m) => h('div', { class: 'card' },
        h('div', { class: 'btn-row' }, h('h3', { style: 'margin:0' }, m.name), statusPill(m.status), h('span', { class: 'spacer' }),
          isFed() && btn('Edit', 'btn-ghost btn-sm', () => editMember(m)),
          isAdmin() && (isFed() || state.me.member_id === m.id) && btn('Send reset', 'btn-ghost btn-sm', () => confirmBox('Send Reset (RSR)?',
            `Every MME and SGSN serving ${m.name} subscribers will be told to re-synchronise their subscription data. Use after restoring from backup.`, 'Send reset',
            () => act(() => api.post(`/api/v1/members/${enc(m.id)}/reset`), 'Reset sent')))),
        h('p', { class: 'muted mono', style: 'margin:4px 0 12px' }, m.id),
        kv([['PLMN', h('div', { class: 'chips' }, (m.plmns || []).map((p) => h('span', { class: 'chip mono' }, fmt.plmn(p))))],
          ['EPC realm', h('span', { class: 'mono' }, m.realm)], ['IMS domain', h('span', { class: 'mono' }, m.ims_domain)],
          m.extra_realms?.length && ['Other realms', h('span', { class: 'mono' }, m.extra_realms.join(', '))],
          ['Subscribers', fmt.n(counts[m.id]) + (m.max_subscribers ? ` of ${fmt.n(m.max_subscribers)}` : '')],
          m.number_ranges && ['Numbering', h('div', null, m.number_ranges.map((r) => h('div', { class: 'mono' }, `+${r.start} to +${r.end} `, h('span', { class: 'muted' }, r.service))))],
          ['Services', h('div', { class: 'chips' }, SERVICES.map(([k, l]) => h('span', { class: 'chip' + (m.services?.[k] ? ' on' : '') }, l)))]])))))));
};

function editMember(m) {
  const isNew = !m;
  m = m || { status: 'onboarding', plmns: [], services: { eps: true, ims: true, sms: true }, number_ranges: [], ims: {} };
  const f = h('form', { class: 'form' },
    h('div', { class: 'form-grid' },
      field('Member id', inp('id', m.id, { disabled: !isNew, placeholder: 'e.g. lodestar' }), 'Lowercase, permanent identifier'),
      field('Name', inp('name', m.name)),
      field('Status', sel('status', m.status, ['onboarding', 'active', 'suspended'])),
      field('PLMN identities', inp('plmns', (m.plmns || []).map(fmt.plmn).join(', '), { placeholder: '999-70, 999-071' }), 'MCC-MNC, comma separated'),
      field('EPC realm', inp('realm', m.realm, { placeholder: 'derived from the first PLMN' })),
      field('IMS domain', inp('ims_domain', m.ims_domain, { placeholder: 'derived from the first PLMN' })),
      field('Other realms', inp('extra_realms', (m.extra_realms || []).join(', '), { placeholder: 'lodestar, epc.example.net' }),
        'Comma separated. Include the P-Visited-Network-ID your own P-CSCFs send, or IMS registrations are refused as roaming.'),
      field('Subscriber limit', num('max_subscribers', m.max_subscribers || ''), '0 or empty for unlimited'),
      field('Contact', inp('contact', m.contact))),
    h('fieldset', null, h('legend', null, 'Permitted services'), h('div', { class: 'chips' }, SERVICES.map(([k, l]) => chk('svc', m.services?.[k], l, { value: k })))),
    h('fieldset', null, h('legend', null, 'Number ranges'),
      field('One range per line: start end service label', h('textarea', { name: 'ranges', placeholder: '447700900000 447700900999 mobile Pilot block' },
        (m.number_ranges || []).map((r) => [r.start, r.end, r.service, r.label].filter(Boolean).join(' ')).join('\n')), 'International format without +. Subscriber numbers must fall in these ranges.')),
    h('fieldset', null, h('legend', null, 'Roaming rules'),
      field('One rule per line: allow or deny, MCC, MNC or *, then an optional name', h('textarea', { name: 'rrules', placeholder: 'allow 234 30 Partner network\ndeny 234 15' },
        (m.roaming_rules || []).map((r) => [r.enabled === false ? '#' : '', r.allow ? 'allow' : 'deny', r.mcc, r.mnc, r.name].filter((x) => x).join(' ')).join('\n')),
        'The first matching rule decides. Deny bars a network; allow admits a network outside the federation. Start a line with # to disable it.')),
    h('fieldset', null, h('legend', null, 'IMS'), h('div', { class: 'form-grid' },
      field('S-CSCF names', inp('scscf', (m.ims?.scscf_names || []).join(', '), { placeholder: 'sip:scscf.ims.example:6060' })),
      field('Mandatory capabilities', inp('mcap', (m.ims?.mandatory_capabilities || []).join(', '))),
      field('Optional capabilities', inp('ocap', (m.ims?.optional_capabilities || []).join(', '))),
      field('Primary CCF', inp('pccf', m.ims?.primary_ccf)), field('Primary ECF', inp('pecf', m.ims?.primary_ecf)))),
    h('fieldset', null, h('legend', null, 'Auto-provisioning'),
      h('p', { class: 'muted', style: 'margin:0 0 10px' }, 'SIMs in this member\'s inventory get a subscription the first time they authenticate, built from these settings.'),
      h('div', { class: 'chips', style: 'margin-bottom:10px' }, chk('ap_on', m.auto_provision?.enabled, 'Provision inventory SIMs on first use'), chk('ap_cs', m.auto_provision?.circuit_switched, 'Circuit switched'),
        chk('ap_sms', m.auto_provision?.sms, 'SMS'), chk('ap_ims', m.auto_provision?.ims, 'IMS'), chk('ap_5g', m.auto_provision?.['5g'], '5G'),
        chk('ap_msisdn', m.auto_provision?.allocate_msisdn, 'Allocate a number'), chk('ap_test', m.auto_provision?.test, 'Mark as test')),
      h('div', { class: 'form-grid' }, field('APN profiles', inp('ap_apns', (m.auto_provision?.apns || []).join(', '), { placeholder: 'lodestar-internet, lodestar-ims' }), 'Profile ids, comma separated; the first is the default'),
        field('IMS service profile', inp('ap_imsp', m.auto_provision?.ims_profile)), field('Fair usage policy', inp('ap_usage', m.auto_provision?.usage_policy)),
        field('Label', inp('ap_label', m.auto_provision?.label, { placeholder: 'Auto provisioned' })))),
    field('Notes', h('textarea', { name: 'notes', style: 'font-family:inherit' }, m.notes || '')));
  modal(isNew ? 'Add federation member' : `Edit ${m.name}`, f, (close) => [btn('Cancel', 'btn-ghost', close), btn('Save member', 'btn-blue', async () => {
    const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
    const body = { ...m, id: val(f, 'id') || m.id, name: val(f, 'name'), status: val(f, 'status'), realm: val(f, 'realm'), ims_domain: val(f, 'ims_domain'),
      extra_realms: list(val(f, 'extra_realms')).map((r) => r.toLowerCase()),
      max_subscribers: Number(val(f, 'max_subscribers') || 0), contact: val(f, 'contact'), notes: val(f, 'notes'),
      plmns: list(val(f, 'plmns')).map((p) => { const d = p.replace(/[^0-9]/g, ''); return { mcc: d.slice(0, 3), mnc: d.slice(3) }; }),
      services: Object.fromEntries(SERVICES.map(([k]) => [k, checkedValues(f, 'svc').includes(k)])),
      roaming_rules: val(f, 'rrules').split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
        const off = l.startsWith('#'); const [act, mcc, mnc, ...name] = l.replace(/^#\s*/, '').split(/\s+/);
        return { allow: act === 'allow', mcc, mnc, name: name.join(' '), enabled: !off };
      }),
      number_ranges: val(f, 'ranges').split('\n').map((l) => l.trim().split(/\s+/)).filter((p) => p[0]).map(([start, end, service = 'mobile', ...label]) => ({ start, end: end || start, service, label: label.join(' ') })),
      ims: { ...m.ims, scscf_names: list(val(f, 'scscf')), mandatory_capabilities: list(val(f, 'mcap')).map(Number), optional_capabilities: list(val(f, 'ocap')).map(Number), primary_ccf: val(f, 'pccf'), primary_ecf: val(f, 'pecf') },
      auto_provision: { enabled: val(f, 'ap_on'), circuit_switched: val(f, 'ap_cs'), sms: val(f, 'ap_sms'), ims: val(f, 'ap_ims'), '5g': val(f, 'ap_5g'), allocate_msisdn: val(f, 'ap_msisdn'),
        test: val(f, 'ap_test'), apns: list(val(f, 'ap_apns')), default_apn: list(val(f, 'ap_apns'))[0] || '', ims_profile: val(f, 'ap_imsp'), usage_policy: val(f, 'ap_usage'), label: val(f, 'ap_label') } };
    for (const k of ['subscribers', 'created_at', 'updated_at', 'version', 'site']) delete body[k];
    await act(() => isNew ? api.post('/api/v1/members', body) : api.put(`/api/v1/members/${enc(m.id)}`, body), 'Member saved');
    close(); route();
  })]);
}

// ---------------------------------------------------------------- subscribers
function subscribersNav(tab) { return localNav([['list', 'Subscribers'], ['sims', 'SIM inventory']], tab, (t) => { location.hash = t === 'list' ? '#/subscribers' : '#/subscribers/' + t; }); }
PAGES.subscribers = async (page, tab = 'list') => {
  if (tab === 'sims') return simsPage(page);
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const q = { q: params.get('q') || '', member: params.get('member') || '', status: '', offset: 0, limit: 50 };
  const results = h('div');
  const search = h('input', { type: 'search', placeholder: 'IMSI, MSISDN, label or IMPU', value: q.q, oninput: debounce(() => { q.q = search.value; q.offset = 0; load(); }, 250) });
  const memberF = memberSelect('member', q.member, { all: true });
  memberF.onchange = () => { q.member = memberF.value; q.offset = 0; load(); };
  const statusF = sel('status', '', [['', 'Any status'], 'active', 'barred', 'suspended']);
  statusF.onchange = () => { q.status = statusF.value; q.offset = 0; load(); };
  async function load() {
    const r = await api.get(`/api/v1/subscribers?q=${enc(q.q)}&member=${enc(q.member)}&status=${q.status}&limit=${q.limit}&offset=${q.offset}`);
    results.replaceChildren(table([
      { label: 'IMSI', render: (s) => h('span', { class: 'mono' }, s.imsi) },
      { label: 'MSISDN', render: (s) => s.msisdn ? h('span', { class: 'mono' }, '+' + s.msisdn) : none() },
      { label: 'Member', render: (s) => memberName(s.member_id) },
      { label: 'Status', render: (s) => h('span', { class: 'chips' }, statusPill(s.status), s.test && h('span', { class: 'pill info' }, 'test')) },
      { label: 'LTE', render: (s) => s.attached ? h('span', { class: 'chips' }, statusPill('attached'), s.visited_plmn && h('span', { class: 'chip mono' }, s.visited_plmn)) : h('span', { class: 'muted' }, 'detached') },
      { label: 'IMS', render: (s) => s.ims_registered ? statusPill('registered') : h('span', { class: 'muted' }, s.ims?.enabled ? 'not registered' : 'not enabled') },
      { label: 'Label', render: (s) => s.label || '' },
      { label: 'Updated', render: (s) => fmt.ago(s.updated_at) }],
    r.items, { onRow: (s) => { location.hash = '#/subscriber/' + s.imsi; }, empty: 'No subscribers match.' }),
    h('div', { class: 'btn-row mt' }, h('span', { class: 'muted' }, r.total ? `Showing ${q.offset + 1} to ${Math.min(q.offset + q.limit, r.total)} of ${fmt.n(r.total)}` : ''), h('span', { class: 'spacer' }),
      btn('Previous', 'btn-ghost btn-sm', () => { q.offset = Math.max(0, q.offset - q.limit); load(); }, { disabled: q.offset === 0 }),
      btn('Next', 'btn-ghost btn-sm', () => { q.offset += q.limit; load(); }, { disabled: q.offset + q.limit >= r.total })));
  }
  page.replaceChildren(
    phead({ eyebrow: 'Subscriber records', title: 'Subscribers', lead: 'Search across every SIM your account can see. Keys are sealed with AES-256-GCM at rest and are never returned by the API.',
      actions: canWrite() && [btn('New subscriber', 'btn-lime', () => newSubscriber()), btn('Import CSV', 'btn-ghost', importSubscribers)] }),
    subscribersNav('list'), h('main', null, h('div', { class: 'shell' }, h('div', { class: 'toolbar' }, search, memberF, statusF), results)));
  await load();
};
async function simsPage(page) {
  const q = { q: '', member: '' };
  const results = h('div');
  const search = h('input', { type: 'search', placeholder: 'IMSI, ICCID or batch', oninput: debounce(() => { q.q = search.value; load(); }, 250) });
  const memberF = memberSelect('member', '', { all: true });
  memberF.onchange = () => { q.member = memberF.value; load(); };
  async function load() {
    const r = await api.get(`/api/v1/sims?q=${enc(q.q)}&member=${enc(q.member)}&limit=200`);
    results.replaceChildren(table([
      { label: 'IMSI', render: (c) => h('span', { class: 'mono' }, c.imsi) }, { label: 'ICCID', render: (c) => h('span', { class: 'mono' }, c.iccid || '') },
      { label: 'Member', render: (c) => memberName(c.member_id) }, { label: 'Vendor', render: (c) => c.vendor || '' }, { label: 'Batch', render: (c) => c.batch || '' },
      { label: 'Card', render: (c) => c.esim ? 'eSIM' : 'physical' }, { label: 'Algorithm', render: (c) => (c.algorithm || 'milenage').toUpperCase() },
      { label: 'Assignment', render: (c) => c.assigned ? h('a', { href: '#/subscriber/' + enc(c.imsi) }, statusPill('active')) : h('span', { class: 'pill info' }, 'in stock') },
      { label: '', render: (c) => canWrite() && !c.assigned && btn('Remove', 'btn-ghost btn-sm', () => confirmBox('Remove SIM?', `The card ${c.iccid || c.imsi} and its keys are deleted from the inventory.`, 'Remove',
        async () => { await act(() => api.del(`/api/v1/sims/${enc(c.imsi)}`), 'SIM removed'); load(); })) }],
    r.items, { empty: 'No SIM cards in stock. Import a batch from your SIM vendor.' }), h('p', { class: 'muted' }, `${fmt.n(r.total)} cards`));
  }
  page.replaceChildren(phead({ eyebrow: 'Subscriber records', title: 'SIM inventory', lead: 'Cards loaded with their keys before they are assigned. A subscriber provisioned for one of these IMSIs picks up its keys automatically, so keys never travel with provisioning requests.',
    actions: canWrite() && btn('Import SIM batch', 'btn-lime', importSIMs) }), subscribersNav('sims'),
  h('main', null, h('div', { class: 'shell' }, h('div', { class: 'toolbar' }, search, memberF), results)));
  await load();
}
function importSIMs() {
  const out = h('div');
  const memberF = memberSelect('member', state.me.member_id || state.members[0]?.id || '');
  const f = h('form', { class: 'form' }, h('p', { class: 'muted' }, 'CSV with a header row: imsi, ki and opc (or op), plus optional iccid, amf, algorithm, vendor, batch, esim, pin1, pin2, puk1, puk2, adm1, kid, kic, psk, des and lpa. Keys are sealed as they arrive.'),
    h('div', { class: 'form-grid' }, field('Member', memberF), field('CSV file', h('input', { type: 'file', name: 'file', accept: '.csv,text/csv' }))), out);
  modal('Import SIM batch', f, (close) => [btn('Close', 'btn-ghost', close), btn('Import', 'btn-blue', async () => {
    const file = $('[name=file]', f).files[0];
    if (!file) { toast('Choose a CSV file first.', 'err'); return; }
    const r = await act(() => api.req('POST', `/api/v1/sims/import?member=${enc(memberF.value)}`, file, 'text/csv'));
    out.replaceChildren(card('Import result', h('p', null, `${r.imported} imported, ${r.skipped} skipped.`), r.problems.length ? h('ul', { class: 'problems' }, r.problems.map((x) => h('li', null, x))) : null));
    route();
  })]);
}
function bundleSummary(r) {
  const c = r.counts || {};
  return card(`${r.header.source === 'vectorcore' ? 'VectorCore import' : 'Hyperion backup'} of ${r.header.site}`, kv([['Created', fmt.time(r.header.created_at)],
    ['Subscribers', fmt.n(c.subscriber || 0)], ['Keys', fmt.n(c.secret || 0)], ['SIM cards', fmt.n(c.sim || 0)], ['Devices (TAC)', fmt.n(c.tac || 0)],
    ['Key digest', h('span', { class: 'mono', style: 'word-break:break-all' }, r.key_digest)]]),
  r.conflicts?.length ? h('ul', { class: 'problems' }, r.conflicts.map((x) => h('li', null, x))) : null);
}
function fmtBytes(n) { return n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} kB`; }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

async function profileOptions(member) {
  const [apns, ims, usage] = await Promise.all([api.get(`/api/v1/apn-profiles?member=${enc(member)}`), api.get(`/api/v1/ims-profiles?member=${enc(member)}`),
    api.get(`/api/v1/usage-policies?member=${enc(member)}`).catch(() => ({ items: [] }))]);
  return { apns: apns.items.filter((a) => !a.member_id || a.member_id === member), ims: ims.items.filter((p) => !p.member_id || p.member_id === member),
    usage: usage.items.filter((u) => u.member_id === member) };
}

async function newSubscriber() {
  const member = state.me.member_id || state.members[0]?.id;
  if (!member) { toast('Add a federation member first.', 'err'); return; }
  const f = h('form', { class: 'form' });
  const apnBox = h('div', { class: 'chips' });
  const imsSel = h('span');
  const memberF = memberSelect('member_id', member);
  async function refreshProfiles() {
    const o = await profileOptions(memberF.value);
    apnBox.replaceChildren(...(o.apns.length ? o.apns.map((a, i) => chk('apn', i === 0, `${a.apn} (${a.id})`, { value: a.id })) : [h('span', { class: 'muted' }, 'No APN profiles for this member yet. Create one under Profiles.')]));
    imsSel.replaceChildren(sel('ims_profile', '', [['', 'None'], ...o.ims.map((p) => [p.id, p.name])]));
    const m = state.members.find((x) => x.id === memberF.value);
    if (m?.plmns?.[0] && !val(f, 'imsi')) $('[name=imsi]', f).placeholder = `${m.plmns[0].mcc}${m.plmns[0].mnc}${'0'.repeat(14 - m.plmns[0].mcc.length - m.plmns[0].mnc.length)}1`;
  }
  memberF.onchange = refreshProfiles;
  f.append(
    h('div', { class: 'form-grid' }, field('Member', memberF), field('IMSI', inp('imsi', '', { inputmode: 'numeric', autocomplete: 'off' })),
      field('MSISDN', inp('msisdn', '', { placeholder: '447700900001' }), 'International format without +'), field('Label', inp('label', '', { placeholder: 'ICCID or customer reference' }))),
    h('fieldset', null, h('legend', null, 'Authentication'), h('div', { class: 'form-grid' },
      field('Algorithm', sel('algorithm', 'milenage', [['milenage', 'MILENAGE'], ['tuak', 'TUAK'], ['xor', 'XOR (test SIMs)']])),
      field('K', inp('k', '', { class: 'mono', autocomplete: 'off', placeholder: '32 hex characters' })),
      field('OPc (or OP)', inp('opc', '', { class: 'mono', autocomplete: 'off', placeholder: '32 hex; TUAK: 64 hex TOPc' })),
      field('Value type', sel('optype', 'opc', [['opc', 'OPc / TOPc'], ['op', 'OP / TOP (derive per SIM)']])),
      field('AMF', inp('amf', '8000', { class: 'mono' })))),
    h('fieldset', null, h('legend', null, 'Services'),
      h('div', { class: 'chips', style: 'margin-bottom:10px' }, chk('eps', true, 'LTE data'), chk('ims', false, 'IMS voice'), chk('sms', true, 'SMS'), chk('non3gpp', false, 'Wi-Fi calling'), chk('roaming', true, 'Federation roaming'), chk('test', false, 'Test subscriber')),
      field('APN profiles', apnBox), field('IMS service profile', imsSel)));
  await refreshProfiles();
  modal('New subscriber', f, (close) => [btn('Cancel', 'btn-ghost', close), btn('Create subscriber', 'btn-blue', async () => {
    const apns = checkedValues(f, 'apn'), alg = val(f, 'algorithm'), op = val(f, 'opc'), isOP = val(f, 'optype') === 'op';
    const keys = val(f, 'k') ? { k: val(f, 'k'), [alg === 'tuak' ? (isOP ? 'top' : 'topc') : (isOP ? 'op' : 'opc')]: alg === 'xor' ? undefined : op } : undefined;
    const body = { imsi: val(f, 'imsi'), member_id: val(f, 'member_id'), msisdn: val(f, 'msisdn'), label: val(f, 'label'), test: val(f, 'test'),
      auth: { algorithm: alg, amf: val(f, 'amf') }, eps: { enabled: val(f, 'eps'), apns, default_apn: apns[0] || '' },
      ims: { enabled: val(f, 'ims'), service_profile_id: val(f, 'ims_profile') || '' }, sms: { enabled: val(f, 'sms') }, non_3gpp: val(f, 'non3gpp'),
      roaming: { allowed: val(f, 'roaming') }, keys };
    const s = await act(() => api.post('/api/v1/subscribers', body), 'Subscriber created');
    close(); location.hash = '#/subscriber/' + s.imsi;
  })]);
}

function importSubscribers() {
  const f = h('form', { class: 'form' });
  const apnBox = h('div', { class: 'chips' });
  const memberF = memberSelect('member', state.me.member_id || state.members[0]?.id);
  const load = async () => { const o = await profileOptions(memberF.value); apnBox.replaceChildren(...o.apns.map((a, i) => chk('apn', i === 0, a.apn, { value: a.id }))); };
  memberF.onchange = load;
  const out = h('div');
  f.append(h('p', { class: 'muted', style: 'margin:0' }, 'Upload the SIM vendor output file as CSV with a header row. Recognised columns: imsi, msisdn, k (or ki), opc, op, amf, algorithm, label (or iccid), status, apns, ims. Keys are sealed on arrival; OP values are converted to per-SIM OPc and never stored.'),
    h('div', { class: 'form-grid' }, field('Member', memberF), field('Default IMS', chk('ims', false, 'Enable IMS for imported SIMs'))),
    field('Default APN profiles', apnBox), field('CSV file', h('input', { type: 'file', name: 'file', accept: '.csv,text/csv' })), out);
  load();
  modal('Import subscribers', f, (close) => [btn('Close', 'btn-ghost', close), btn('Import', 'btn-blue', async () => {
    const file = $('[name=file]', f).files[0];
    if (!file) { toast('Choose a CSV file first.', 'err'); return; }
    const r = await act(() => api.req('POST', `/api/v1/subscribers/import?member=${enc(memberF.value)}&apns=${enc(checkedValues(f, 'apn').join(','))}&ims=${val(f, 'ims')}`, file, 'text/csv'));
    out.replaceChildren(card('Import result', h('p', null, `${r.created} created, ${r.failed.length} failed.`),
      r.failed.length ? table([{ label: 'Line', key: 'line' }, { label: 'IMSI', key: 'imsi' }, { label: 'Problem', key: 'error' }], r.failed.slice(0, 200)) : null));
  })]);
}

PAGES.subscriber = async (page, imsi, tab = 'status') => {
  const [sub, st] = await Promise.all([api.get(`/api/v1/subscribers/${enc(imsi)}`), api.get(`/api/v1/subscribers/${enc(imsi)}/state`)]);
  const mem = state.members.find((m) => m.id === sub.member_id) || {};
  const body = h('div');
  const tabs = [['status', 'Status'], ['activity', 'Activity'], ['profile', 'Profile'], ['ims', 'IMS'], ['keys', 'Keys'], ['actions', 'Actions'], ['history', 'History'], ['trace', 'Signalling trace']];
  const show = (t) => { location.replace(`#/subscriber/${enc(imsi)}/${t}`); };
  page.replaceChildren(
    phead({ eyebrow: [mem.name || sub.member_id, sub.label || 'Subscriber'], title: sub.imsi,
      lead: [sub.msisdn ? `+${sub.msisdn}` : 'No MSISDN', sub.ims?.enabled && 'IMS enabled', sub.test && 'test subscriber'].filter(Boolean).join(', '),
      actions: [statusPill(sub.status), canWrite() && btn('Delete', 'btn-danger', () => confirmBox('Delete subscriber?', `This cancels ${sub.imsi} at its MME/SGSN and S-CSCF, then removes the record and its keys. This cannot be undone.`, 'Delete',
        async () => { await act(() => api.del(`/api/v1/subscribers/${enc(imsi)}`), 'Subscriber deleted'); location.hash = '#/subscribers'; }))] }),
    localNav(tabs, tab, show), h('main', null, h('div', { class: 'shell' }, body)));
  const t = { status: subStatus, activity: subActivity, profile: subProfile, ims: subIMS, keys: subKeys, actions: subActions, history: subHistory, trace: subTrace }[tab] || subStatus;
  await t(body, sub, st, mem);
};

async function subStatus(body, sub, st) {
  const e = st.eps || {}, i = st.ims || {};
  const [seen, sess, usage] = await Promise.all([api.get(`/api/v1/subscribers/${enc(sub.imsi)}/imei-history`).catch(() => ({ items: [] })),
    api.get(`/api/v1/subscribers/${enc(sub.imsi)}/sessions`).catch(() => ({ gx: [], rx: [] })),
    sub.usage_policy ? api.get(`/api/v1/subscribers/${enc(sub.imsi)}/usage`).catch(() => null) : null]);
  const roaming = e.visited_plmn && !(state.members.find((m) => m.id === sub.member_id)?.plmns || []).some((p) => p.mcc + p.mnc === e.visited_plmn);
  body.replaceChildren(h('div', { class: 'grid two' },
    card('LTE / EPS', kv([
      ['State', e.mme_host && !e.purged_mme ? statusPill('attached') : statusPill(e.purged_mme ? 'purged' : 'detached')],
      ['MME', e.mme_host && h('span', { class: 'mono' }, e.mme_host)], ['MME realm', e.mme_realm],
      ['Serving PLMN', e.visited_plmn && h('span', null, h('span', { class: 'mono' }, e.visited_plmn), roaming ? h('span', { class: 'pill warn', style: 'margin-left:8px' }, 'federation roaming') : h('span', { class: 'pill ok', style: 'margin-left:8px' }, 'home'))],
      ['Radio', RAT[e.rat_type] || e.rat_type], ['IMEI / SV', e.imei && h('span', { class: 'mono' }, e.software_version ? `${e.imei} / ${e.software_version}` : e.imei)],
      ['Last update', fmt.time(e.mme_updated_at)], ['SGSN', e.sgsn_host], ['SMS in MME', e.sms_in_mme ? 'registered' : 'not registered'],
      ['Active PDN connections', e.active_apns?.length ? e.active_apns.map((a) => `${a.apn || a.context_id} via ${a.pgw_host || a.pgw_address || 'PGW'}`).join(', ') : 'None'],
      ['Wi-Fi (3GPP AAA)', e.aaa_host], ['SMS waiting', e.mwd?.length ? `${e.mwd.length} service centre(s)` : 'None']])),
    card('IMS', kv([['S-CSCF', i.scscf_name && h('span', { class: 'mono' }, i.scscf_name)], ['Registered since', fmt.time(i.registered_at)],
      ['Identities', i.registrations && Object.keys(i.registrations).length ? h('div', null, Object.entries(i.registrations).map(([u, s]) => h('div', null, statusPill(s), ' ', h('span', { class: 'mono' }, u)))) : 'not registered']])),
    card('Authentication', kv([['Algorithm', sub.auth.algorithm.toUpperCase()], ['AMF', h('span', { class: 'mono' }, sub.auth.amf)],
      ['Keys', sub.auth.key_set ? statusPill('active') : h('span', { class: 'pill bad' }, 'not provisioned')],
      ['SQN', h('span', { class: 'mono' }, `${st.sqn.hex} (SEQ ${fmt.n(st.sqn.seq)}, IND ${st.sqn.ind})`)], ['Re-synchronisations', fmt.n(e.resync_count || 0)]])),
    card('Subscription', kv([['Member', memberName(sub.member_id)], ['APNs', (sub.eps.apns || []).join(', ')], ['UE-AMBR', `${fmt.mbps(sub.eps.ambr_dl)} down / ${fmt.mbps(sub.eps.ambr_ul)} up`],
      ['Roaming', sub.roaming?.allowed ? 'permitted by agreement' : 'barred'], ['ICCID', sub.iccid ? h('span', { class: 'mono' }, sub.iccid) : null], ['Created', fmt.time(sub.created_at)], ['Updated', fmt.time(sub.updated_at)], ['Last written at site', sub.site]])),
    card('2G/3G and 5G', kv([
      ['MSC/VLR', e.vlr_name ? h('span', { class: 'mono' }, e.vlr_name) : null], ['SGSN (GSUP)', e.gsup_sgsn ? h('span', { class: 'mono' }, e.gsup_sgsn) : null],
      ['2G/3G update', e.vlr_updated_at || e.gsup_sgsn_updated_at ? fmt.time(e.vlr_updated_at || e.gsup_sgsn_updated_at) : null],
      ['AMF', e.amf_instance_id ? h('span', { class: 'mono' }, e.amf_instance_id) : null], ['AMF registered', e.amf_updated_at ? fmt.time(e.amf_updated_at) : null],
      ['PDU sessions', e.smf_registrations?.length ? e.smf_registrations.map((r) => `${r.pdu_session_id} ${r.dnn} via ${r.smf_instance_id}`).join(', ') : 'None'],
      ['Last 5G authentication', fmt.time(e.last_auth_5g)]])),
    card('Device', kv([['Make and model', st.device ? `${st.device.make} ${st.device.model}` : (e.imei ? 'not in the device database' : null)],
      ['IMEI', e.imei ? h('span', { class: 'mono' }, e.imei) : null]]),
    seen.items.length ? table([{ label: 'IMEI', render: (x) => h('span', { class: 'mono' }, x.imei) }, { label: 'Device', render: (x) => [x.make, x.model].filter(Boolean).join(' ') || none() },
      { label: 'Seen by', key: 'source' }, { label: 'EIR', render: (x) => x.status ? statusPill(x.status) : none() }, { label: 'Last seen', render: (x) => fmt.ago(x.last_seen) }], seen.items) : null),
    card('Policy sessions', sess.gx.length ? table([
      { label: 'APN', render: (g) => h('span', null, g.apn, g.emergency ? h('span', { class: 'pill warn', style: 'margin-left:6px' }, 'emergency') : null) },
      { label: 'UE address', render: (g) => h('span', { class: 'mono' }, g.ue_ipv4 || g.ue_ipv6_prefix || '') }, { label: 'PGW', render: (g) => h('span', { class: 'mono' }, g.pgw_host) },
      { label: 'Rules', render: (g) => (g.rules || []).length ? h('div', { class: 'chips' }, g.rules.map((r) => h('span', { class: 'chip mono' }, r))) : none() },
      { label: 'Throttled', render: (g) => g.throttled ? h('span', { class: 'pill warn' }, 'allowance used up') : none() },
      { label: 'Updated', render: (g) => fmt.ago(g.last_update) }], sess.gx) : h('p', { class: 'muted' }, 'No Gx sessions.'),
    sess.rx.length ? h('div', { class: 'mt' }, sess.rx.map((x) => h('div', null, h('b', { class: 'mono' }, x.af_host), ' ', (x.media || []).join(', ') || 'signalling only'))) : null),
    usage?.policy ? usageCard(sub, usage) : null));
}

const HIDDEN_FIELDS = ['created_at', 'updated_at', 'version', 'site'];
function changedPaths(a, b, prefix = '', depth = 0) {
  const out = [];
  for (const k of new Set([...Object.keys(a || {}), ...Object.keys(b || {})])) {
    if (!prefix && HIDDEN_FIELDS.includes(k)) continue;
    const x = a?.[k], y = b?.[k];
    if (JSON.stringify(x) === JSON.stringify(y)) continue;
    if (depth < 1 && x && y && typeof x === 'object' && typeof y === 'object' && !Array.isArray(x)) out.push(...changedPaths(x, y, prefix + k + '.', depth + 1));
    else out.push(prefix + k);
  }
  return out;
}
function historyTable(items, empty) {
  return table([{ label: 'When', render: (e) => fmt.time(e.time) }, { label: 'Account', render: (e) => e.actor },
    { label: 'Change', render: (e) => h('span', { class: 'pill ' + ({ create: 'ok', update: 'info', delete: 'bad' }[e.op] || '') }, e.op) },
    { label: 'Record', render: (e) => h('span', { class: 'mono' }, `${e.kind} ${e.id}`) },
    { label: 'Fields', render: (e) => e.kind === 'secret' ? 'keys' : (e.op === 'update' ? changedPaths(e.before, e.after).join(', ') : '') },
    { label: 'Site', key: 'site' },
    { label: '', render: (e) => canWrite() && btn('Revert', 'btn-ghost btn-sm', () => revertEntry(e)) }], items, { empty });
}
function revertEntry(e) {
  const what = e.op === 'create' ? `This deletes ${e.kind} ${e.id}, undoing its creation.` : `This restores ${e.kind} ${e.id} to how it was before this change.`;
  confirmBox('Revert change?', what, 'Revert', async () => {
    try { await api.post(`/api/v1/history/${e.seq}/revert`); toast('Change reverted'); route(); } catch (err) {
      if (err.status !== 409) { fail(err); return; }
      confirmBox('Revert over newer changes?', 'The record has changed since this entry. Reverting also replaces those newer changes.', 'Revert anyway',
        async () => { await act(() => api.post(`/api/v1/history/${e.seq}/revert?force=true`), 'Change reverted'); route(); });
    }
  });
}
async function subHistory(body, sub) {
  const [a, b] = await Promise.all([api.get(`/api/v1/history?kind=subscriber&id=${enc(sub.imsi)}&limit=100`), api.get(`/api/v1/history?kind=secret&id=${enc(sub.imsi)}&limit=50`)]);
  const items = [...a.items, ...b.items].sort((x, y) => y.seq - x.seq);
  body.replaceChildren(h('p', { class: 'muted' }, 'Every change to this subscriber and its keys, newest first. Key material is never shown; reverting a key change restores the previous sealed keys.'),
    historyTable(items, 'No recorded changes.'));
}

async function saveSubscriber(sub, patch) {
  const body = { ...sub, ...patch };
  for (const k of ['created_at', 'updated_at', 'version', 'site']) delete body[k];
  const r = await act(() => api.put(`/api/v1/subscribers/${enc(sub.imsi)}`, body), 'Subscriber saved, serving nodes update automatically');
  route();
  return r;
}

async function subProfile(body, sub) {
  const o = await profileOptions(sub.member_id);
  const e = sub.eps || {};
  const restrictions = state.system.access_restrictions || [];
  const f = h('form', { class: 'form' },
    h('fieldset', null, h('legend', null, 'Identity'), h('div', { class: 'form-grid' },
      field('MSISDN', inp('msisdn', sub.msisdn)), field('Additional MSISDNs', inp('amsisdn', (sub.additional_msisdns || []).join(', '))),
      field('Status', sel('status', sub.status, ['active', 'barred', 'suspended'])), field('Label', inp('label', sub.label)),
      field('IMEI lock', inp('imei_lock', sub.imei_lock, { placeholder: 'IMEI or TAC prefix' })), field('Test subscriber', chk('test', sub.test, 'Allowed on agreements in testing')))),
    h('fieldset', null, h('legend', null, 'LTE / EPS'),
      h('div', { class: 'chips', style: 'margin-bottom:10px' }, chk('eps', e.enabled, 'EPS subscription'), chk('i5gs', e.interworking_5gs, '5GS interworking'), chk('mps', e.mps_priority, 'MPS priority')),
      h('div', { class: 'form-grid' },
        field('Network access mode', sel('nam', e.network_access_mode, [['packet_only', 'Packet only'], ['packet_and_circuit', 'Packet and circuit']])),
        field('UE-AMBR downlink (Mbps)', num('ambr_dl', e.ambr_dl / 1e6)), field('UE-AMBR uplink (Mbps)', num('ambr_ul', e.ambr_ul / 1e6)),
        field('Default APN', sel('default_apn', e.default_apn, o.apns.map((a) => [a.id, a.apn]))),
        field('Charging characteristics', inp('cc', e.charging_characteristics, { placeholder: '0800' })), field('Periodic TAU timer (s)', num('tau', e.periodic_tau_timer || '')),
        field('RFSP index', num('rfsp', e.rfsp || '')), field('UE usage type', num('uut', e.ue_usage_type ?? '')), field('STN-SR', inp('stnsr', e.stn_sr)),
        field('Fair usage policy', sel('usage_policy', sub.usage_policy || '', [['', 'No allowance'], ...o.usage.map((u) => [u.id, u.name])]))),
      field('APN profiles', h('div', { class: 'chips' }, o.apns.map((a) => chk('apn', (e.apns || []).includes(a.id), `${a.apn} (context ${a.context_id})`, { value: a.id })))),
      field('Static IPs', h('div', { class: 'form-grid' }, o.apns.map((a) => field(a.apn, inp('ip_' + a.id, e.static_ips?.[a.id], { placeholder: 'dynamic' }))))),
      field('Access restrictions', h('div', { class: 'chips' }, restrictions.map((r) => chk('ar', (e.access_restrictions || []).includes(r), r.replace(/_/g, ' '), { value: r }))))),
    h('fieldset', null, h('legend', null, 'SMS, Wi-Fi and barring'), h('div', { class: 'chips' },
      chk('sms', sub.sms?.enabled, 'SMS'), chk('sms_mo', sub.sms?.mo_barred, 'Bar MO SMS'), chk('sms_mt', sub.sms?.mt_barred, 'Bar MT SMS'), chk('non3gpp', sub.non_3gpp, 'Wi-Fi calling (non-3GPP)'),
      chk('b_all', sub.barring?.all_packet, 'Bar all packet services'), chk('b_h', sub.barring?.roamer_hplmn_ap, 'Bar roamers from HPLMN APNs'), chk('b_v', sub.barring?.roamer_vplmn_ap, 'Bar roamers from VPLMN APNs'),
      chk('b_og', sub.barring?.all_outgoing, 'Bar outgoing calls'), chk('b_int', sub.barring?.international, 'Bar international calls'))),
    h('fieldset', null, h('legend', null, 'Federation roaming'), chk('roam', sub.roaming?.allowed, 'Allow roaming onto member networks with an agreement'),
      field('Restrict to members (none ticked = any member with an agreement)', h('div', { class: 'chips' }, state.members.filter((m) => m.id !== sub.member_id).map((m) => chk('roam_m', (sub.roaming?.allowed_members || []).includes(m.id), m.name, { value: m.id }))))),
    h('fieldset', null, h('legend', null, '5G'), h('div', { class: 'chips', style: 'margin-bottom:10px' }, chk('g5', sub['5g']?.enabled, '5G subscription (UDM)')),
      h('div', { class: 'form-grid' }, field('Authentication method', sel('g5auth', sub['5g']?.auth_method || '5G_AKA', [['5G_AKA', '5G-AKA'], ['EAP_AKA_PRIME', 'EAP-AKA prime']])),
        field('S-NSSAIs', inp('g5nssai', (sub['5g']?.nssai || []).map((n) => n.sd ? `${n.sst}:${n.sd}` : String(n.sst)).join(', '), { placeholder: '1, 1:000001' }), 'SST or SST:SD, comma separated; the first is the default'))),
    h('fieldset', null, h('legend', null, 'Attributes'), field('One per line as key=value', h('textarea', { name: 'attrs', placeholder: 'billing_ref=LN-0017' },
      Object.entries(sub.attributes || {}).map(([k, v]) => `${k}=${v}`).join('\n')))),
    field('Notes', h('textarea', { name: 'notes', style: 'font-family:inherit' }, sub.notes || '')),
    canWrite() && h('div', { class: 'btn-row' }, btn('Save profile', 'btn-blue', async () => {
      const apns = checkedValues(f, 'apn'), n = (k) => Number(val(f, k) || 0);
      await saveSubscriber(sub, { msisdn: val(f, 'msisdn'), additional_msisdns: val(f, 'amsisdn').split(',').map((s) => s.trim()).filter(Boolean),
        status: val(f, 'status'), label: val(f, 'label'), imei_lock: val(f, 'imei_lock'), test: val(f, 'test'), notes: val(f, 'notes'), non_3gpp: val(f, 'non3gpp'),
        usage_policy: val(f, 'usage_policy'),
        eps: { ...e, enabled: val(f, 'eps'), interworking_5gs: val(f, 'i5gs'), mps_priority: val(f, 'mps'), network_access_mode: val(f, 'nam'),
          ambr_dl: Math.round(n('ambr_dl') * 1e6), ambr_ul: Math.round(n('ambr_ul') * 1e6), apns, default_apn: apns.includes(val(f, 'default_apn')) ? val(f, 'default_apn') : (apns[0] || ''),
          charging_characteristics: val(f, 'cc'), periodic_tau_timer: n('tau'), rfsp: n('rfsp'), ue_usage_type: val(f, 'uut') === '' ? null : n('uut'), stn_sr: val(f, 'stnsr'),
          static_ips: Object.fromEntries(o.apns.map((a) => [a.id, val(f, 'ip_' + a.id)]).filter(([, v]) => v)), access_restrictions: checkedValues(f, 'ar') },
        sms: { enabled: val(f, 'sms'), mo_barred: val(f, 'sms_mo'), mt_barred: val(f, 'sms_mt') },
        barring: { ...sub.barring, all_packet: val(f, 'b_all'), roamer_hplmn_ap: val(f, 'b_h'), roamer_vplmn_ap: val(f, 'b_v'), all_outgoing: val(f, 'b_og'), international: val(f, 'b_int') },
        roaming: { allowed: val(f, 'roam'), allowed_members: checkedValues(f, 'roam_m') },
        '5g': { enabled: val(f, 'g5'), auth_method: val(f, 'g5auth'), nssai: val(f, 'g5nssai').split(',').map((x) => x.trim()).filter(Boolean)
          .map((x) => { const [sst, sd] = x.split(':'); return sd ? { sst: Number(sst), sd } : { sst: Number(sst) }; }) },
        attributes: Object.fromEntries(val(f, 'attrs').split('\n').map((l) => l.trim()).filter((l) => l.includes('='))
          .map((l) => [l.slice(0, l.indexOf('=')).trim(), l.slice(l.indexOf('=') + 1).trim()])) });
    })));
  body.replaceChildren(f);
}

async function subIMS(body, sub) {
  const o = await profileOptions(sub.member_id);
  const ims = sub.ims || {};
  const rows = h('tbody');
  const addRow = (u = { implicit_set: 1 }) => { const tr = h('tr', null,
    h('td', null, inp('uri', u.uri, { class: 'mono', placeholder: 'sip:+447700900001@ims.example' })), h('td', null, num('set', u.implicit_set, { style: 'width:90px' })),
    h('td', null, h('input', { type: 'checkbox', name: 'barred', checked: u.barred })), h('td', null, inp('dn', u.display_name)),
    h('td', null, inp('wild', u.wildcard, { class: 'mono', placeholder: 'sip:room-!.*!@ims.example' })),
    h('td', null, h('input', { type: 'checkbox', name: 'psi', checked: u.psi }), ' ', h('input', { type: 'checkbox', name: 'psion', checked: u.psi && !u.psi_inactive, title: 'Active' })),
    h('td', null, inp('asn', u.as_name, { class: 'mono', placeholder: 'sip:conf.ims.example' })),
    h('td', null, btn('Remove', 'btn-ghost btn-sm', (ev) => ev.target.closest('tr').remove())));
    tr.dataset.sp = u.service_profile_id || ''; rows.append(tr); };
  (ims.impus || []).forEach(addRow);
  const schemes = ['Digest-AKAv1-MD5', 'Digest-AKAv2-SHA-256', 'SIP Digest'];
  const f = h('form', { class: 'form' },
    h('div', { class: 'chips' }, chk('enabled', ims.enabled, 'IMS subscription')),
    h('div', { class: 'form-grid' }, field('Private identity (IMPI)', inp('impi', ims.impi, { class: 'mono', placeholder: 'derived from IMSI' })),
      field('Service profile (iFCs)', sel('sp', ims.service_profile_id, [['', 'None'], ...o.ims.map((p) => [p.id, p.name])])),
      field('Preferred S-CSCF', inp('scscf', ims.preferred_scscf))),
    field('Authentication schemes', h('div', { class: 'chips' }, schemes.map((s) => chk('scheme', (ims.auth_schemes || ['Digest-AKAv1-MD5']).includes(s), s, { value: s })))),
    field('Public identities (IMPUs)',
      h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, ['URI', 'Implicit set', 'Barred', 'Display name', 'Wildcard', 'PSI and active', 'Hosting AS', ''].map((x) => h('th', null, x)))), rows)),
      'Identities that share an implicit set number register together. A wildcard puts a regular expression between exclamation marks (TS 23.003). A public service identity with a hosting AS is routed straight to it; Sh can activate or deactivate it.'),
    canWrite() && h('div', { class: 'btn-row' }, btn('Add identity', 'btn-ghost btn-sm', () => addRow()), btn('Save IMS profile', 'btn-blue', () => saveSubscriber(sub, {
      ims: { enabled: val(f, 'enabled'), impi: val(f, 'impi'), service_profile_id: val(f, 'sp'), preferred_scscf: val(f, 'scscf'), auth_schemes: checkedValues(f, 'scheme'),
        impus: $$('tr', rows).map((tr) => ({ uri: val(tr, 'uri'), implicit_set: Number(val(tr, 'set') || 0), barred: val(tr, 'barred'), display_name: val(tr, 'dn'),
          wildcard: val(tr, 'wild'), psi: val(tr, 'psi'), psi_inactive: val(tr, 'psi') && !val(tr, 'psion'), as_name: val(tr, 'asn'), service_profile_id: tr.dataset.sp })).filter((u) => u.uri) } }))));
  body.replaceChildren(f);
}

function subKeys(body, sub) {
  const f = h('form', { class: 'form', autocomplete: 'off' },
    h('div', { class: 'announce', style: 'margin:0' }, 'Keys are write-only. They are sealed with AES-256-GCM bound to the IMSI and are never returned by the API. Supplying OP or TOP derives the per-SIM OPc/TOPc; the operator value itself is not stored.'),
    h('div', { class: 'form-grid' },
      field('Algorithm', sel('alg', sub.auth.algorithm, [['milenage', 'MILENAGE'], ['tuak', 'TUAK'], ['xor', 'XOR (test SIMs)']])),
      field('K', inp('k', '', { class: 'mono' })), field('OPc / OP / TOPc / TOP', inp('op', '', { class: 'mono' })),
      field('Value type', sel('optype', 'opc', [['opc', 'OPc / TOPc'], ['op', 'OP / TOP']])), field('AMF', inp('amf', sub.auth.amf, { class: 'mono' })),
      field('Initial SQN', inp('sqn', '', { placeholder: 'leave empty to keep' })), field('SIP Digest password', h('input', { type: 'password', name: 'dpw', autocomplete: 'new-password' }), 'Only for SIP Digest IMS clients')),
    h('fieldset', null, h('legend', null, 'TUAK parameters'), h('div', { class: 'form-grid' },
      field('MAC length (bytes)', sel('mac', sub.auth.tuak?.mac_len || 8, [8, 16, 32])), field('RES length', sel('res', sub.auth.tuak?.res_len || 8, [4, 8, 16, 32])),
      field('CK length', sel('ckl', sub.auth.tuak?.ck_len || 16, [16, 32])), field('IK length', sel('ikl', sub.auth.tuak?.ik_len || 16, [16, 32])),
      field('Keccak iterations', num('iter', sub.auth.tuak?.keccak_iterations || 1)))),
    canWrite() && h('div', { class: 'btn-row' }, btn('Store keys', 'btn-blue', async () => {
      const alg = val(f, 'alg'), isOP = val(f, 'optype') === 'op';
      const keys = { k: val(f, 'k'), digest_password: val(f, 'dpw') || undefined };
      if (alg !== 'xor') keys[alg === 'tuak' ? (isOP ? 'top' : 'topc') : (isOP ? 'op' : 'opc')] = val(f, 'op');
      if (val(f, 'sqn')) keys.sqn = Number(val(f, 'sqn'));
      const tuak = alg === 'tuak' ? { mac_len: +val(f, 'mac'), res_len: +val(f, 'res'), ck_len: +val(f, 'ckl'), ik_len: +val(f, 'ikl'), keccak_iterations: +val(f, 'iter') } : undefined;
      if (alg !== sub.auth.algorithm || val(f, 'amf') !== sub.auth.amf || tuak) {
        await saveSubscriber(sub, { auth: { ...sub.auth, algorithm: alg, amf: val(f, 'amf'), tuak }, keys });
      } else {
        await act(() => api.put(`/api/v1/subscribers/${enc(sub.imsi)}/keys`, keys), 'Keys stored');
        route();
      }
    })));
  body.replaceChildren(f);
}

function subActions(body, sub) {
  const action = (title, text, label, path, extra) => card(title, h('p', { class: 'muted' }, text), extra,
    canWrite() && btn(label, 'btn-ghost', async () => {
      const b = extra ? { sqn: Number(val(extra, 'sqn') || 0) } : undefined;
      await act(() => api.post(`/api/v1/subscribers/${enc(sub.imsi)}/actions/${path}`, b), `${title}: done`);
    }));
  const sqnIn = h('div', null, field('SQN value', inp('sqn', '0', { class: 'mono' })));
  const res = h('div', { class: 'mt' });
  const check = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Visited PLMN', inp('vplmn', '', { placeholder: '999-71' })), field('Service', sel('svc', 'data', [['data', 'Data'], ['voice', 'Voice (IMS)'], ['sms', 'SMS'], ['non_3gpp', 'Wi-Fi']]))),
  btn('Check policy', 'btn-blue', async () => {
    const d = await act(() => api.post('/api/v1/roaming/check', { imsi: sub.imsi, visited_plmn: val(check, 'vplmn'), service: val(check, 'svc') }));
    res.replaceChildren(h('div', { class: 'btn-row' }, statusPill(d.allowed ? 'allowed' : 'denied'), h('span', null, d.reason)),
      d.agreement && h('p', { class: 'muted' }, `Agreement ${d.agreement.id}, local breakout ${d.local_breakout ? 'on' : 'off'}`));
  }), res);
  body.replaceChildren(h('div', { class: 'grid two' },
    action('Cancel location', 'Sends Cancel-Location (subscription withdrawal, re-attach required) to the serving MME and SGSN.', 'Cancel location', 'cancel-location'),
    action('Push profile', 'Sends Insert-Subscriber-Data to the MME/SGSN and Push-Profile to the S-CSCF with the current profile.', 'Push profile', 'push-profile'),
    action('IMS de-register', 'Sends Registration-Termination to the assigned S-CSCF.', 'De-register', 'ims-deregister'),
    action('Set SQN', 'Overwrites the authentication sequence number. The USIM re-synchronises automatically if the value is behind.', 'Set SQN', 'reset-sqn', sqnIn),
    action('Clear serving state', 'Forgets the recorded MME, SGSN and S-CSCF without signalling them.', 'Clear state', 'clear-state'),
    action('Alert SMS centres', 'Sends Alert-Service-Centre for any message waiting data.', 'Alert', 'alert-sms'),
    action('P-CSCF restoration', 'Asks the serving MME, SGSN and 3GPP AAA server to re-establish the IMS connection with a working P-CSCF (TS 23.380).', 'Restore P-CSCF', 'pcscf-restore'),
    sub.usage_policy && card('Data allowance', h('p', { class: 'muted' }, 'Clears this period\'s usage at every site and restores full speed on throttled sessions.'),
      canWrite() && btn('Reset allowance', 'btn-ghost', async () => { const r = await act(() => api.post(`/api/v1/subscribers/${enc(sub.imsi)}/usage/reset`)); if (r) toast(`Allowance reset, ${r.restored_sessions} session(s) restored`); })),
    card('Roaming policy check', h('p', { class: 'muted' }, 'Evaluates the federation roaming rules for this subscriber without signalling.'), check)));
}

async function subTrace(body, sub) {
  const r = await api.get(`/api/v1/diameter/trace?user=${enc(sub.imsi)}&limit=100`);
  body.replaceChildren(traceTable(r.entries, 'No Diameter messages for this subscriber are in the trace buffer.'));
}

// ---------------------------------------------------------------- profiles
PAGES.profiles = async (page, tab = 'apn') => {
  const body = h('div');
  page.replaceChildren(phead({ eyebrow: 'Reusable configuration', title: 'Profiles', lead: 'APN profiles define default bearers and QoS for LTE and 5G. IMS service profiles carry the initial filter criteria that route sessions to application servers. Charging rules are predefined Gx rules an APN installs on every session.',
    actions: canWrite() && btn({ apn: 'New APN profile', ims: 'New IMS profile', rules: 'New charging rule', fair: 'New fair usage policy', ussd: 'New USSD code' }[tab] || 'New APN profile', 'btn-lime',
      () => ({ apn: editAPN, ims: editIMSProfile, rules: editRule, fair: editUsagePolicy, ussd: editUSSDRoute }[tab] || editAPN)()) }),
  localNav([['apn', 'APN profiles'], ['ims', 'IMS service profiles'], ['rules', 'Charging rules'], ['fair', 'Fair usage'], ['ussd', 'USSD codes']], tab, (t) => { location.hash = '#/profiles/' + t; }), h('main', null, h('div', { class: 'shell' }, body)));
  if (tab === 'fair') return fairUsageTab(body);
  if (tab === 'ussd') return ussdTab(body);
  if (tab === 'apn') {
    const r = await api.get('/api/v1/apn-profiles');
    body.replaceChildren(table([{ label: 'Profile', render: (a) => h('span', { class: 'mono' }, a.id) }, { label: 'APN', render: (a) => h('b', null, a.apn) },
      { label: 'Member', render: (a) => memberName(a.member_id) }, { label: 'Context', key: 'context_id', cls: 'num' }, { label: 'PDN type', key: 'pdn_type' },
      { label: 'QCI', key: 'qci', cls: 'num' }, { label: 'ARP', key: 'arp_priority', cls: 'num' }, { label: 'APN-AMBR', render: (a) => `${fmt.mbps(a.ambr_dl)} / ${fmt.mbps(a.ambr_ul)}` },
      { label: 'Local breakout', render: (a) => a.vplmn_dynamic_address_allowed ? 'allowed' : 'home routed' }, { label: 'PGW', render: (a) => a.pgw_host || a.pgw_address || 'dynamic' }],
    r.items, { onRow: editAPN, empty: 'No APN profiles yet.' }));
  } else if (tab === 'rules') {
    const r = await api.get('/api/v1/charging-rules');
    body.replaceChildren(table([{ label: 'Rule', render: (x) => h('span', { class: 'mono' }, x.id) }, { label: 'Name', render: (x) => h('b', null, x.name) },
      { label: 'Member', render: (x) => memberName(x.member_id) }, { label: 'QCI', key: 'qci', cls: 'num' }, { label: 'ARP', key: 'arp_priority', cls: 'num' },
      { label: 'MBR', render: (x) => `${fmt.mbps(x.mbr_dl)} / ${fmt.mbps(x.mbr_ul)}` }, { label: 'GBR', render: (x) => x.gbr_dl || x.gbr_ul ? `${fmt.mbps(x.gbr_dl)} / ${fmt.mbps(x.gbr_ul)}` : 'non-GBR' },
      { label: 'Flows', cls: 'num', render: (x) => (x.flows || []).length }], r.items, { onRow: editRule, empty: 'No charging rules yet.' }));
  } else {
    const r = await api.get('/api/v1/ims-profiles');
    body.replaceChildren(table([{ label: 'Profile', render: (p) => h('span', { class: 'mono' }, p.id) }, { label: 'Name', render: (p) => h('b', null, p.name) },
      { label: 'Member', render: (p) => memberName(p.member_id) }, { label: 'iFCs', cls: 'num', render: (p) => p.xml_template ? 'template' : (p.ifcs || []).length },
      { label: 'Application servers', render: (p) => [...new Set((p.ifcs || []).map((f) => f.server_name))].join(', ') }], r.items, { onRow: editIMSProfile, empty: 'No IMS service profiles yet.' }));
  }
};

async function editAPN(a) {
  const isNew = !a;
  const rules = (await api.get('/api/v1/charging-rules').catch(() => ({ items: [] }))).items;
  a = a || { pdn_type: 'ipv4v6', qci: 9, arp_priority: 8, context_id: 1, ambr_ul: 50e6, ambr_dl: 150e6, pgw_allocation: 'dynamic', member_id: state.me.member_id || '' };
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Profile id', inp('id', a.id, { disabled: !isNew, placeholder: 'lodestar-internet' })), field('Member', memberSelect('member_id', a.member_id, { global: true })),
    field('APN (Service-Selection)', inp('apn', a.apn, { placeholder: 'internet' })), field('Context identifier', num('ctx', a.context_id)),
    field('PDN type', sel('pdn', a.pdn_type, [['ipv4', 'IPv4'], ['ipv6', 'IPv6'], ['ipv4v6', 'IPv4v6'], ['ipv4_or_ipv6', 'IPv4 or IPv6'], ['non_ip', 'Non-IP'], ['ethernet', 'Ethernet']])),
    field('QCI', num('qci', a.qci)), field('ARP priority (1 to 15)', num('arp', a.arp_priority)),
    field('APN-AMBR downlink (Mbps)', num('dl', a.ambr_dl / 1e6)), field('APN-AMBR uplink (Mbps)', num('ul', a.ambr_ul / 1e6)),
    field('Charging characteristics', inp('cc', a.charging_characteristics, { placeholder: '0800' })),
    field('PGW allocation', sel('alloc', a.pgw_allocation || 'dynamic', ['dynamic', 'static'])),
    field('PGW host (FQDN)', inp('pgw_host', a.pgw_host)), field('PGW realm', inp('pgw_realm', a.pgw_realm)), field('PGW address', inp('pgw_addr', a.pgw_address)),
    field('S6d QoS-Subscribed (hex)', inp('qos', a.qos_subscribed, { class: 'mono', placeholder: 'default R99 interactive' }))),
  h('div', { class: 'chips' }, chk('pc', a.preemption_capability, 'May pre-empt'), chk('pv', a.preemption_vulnerability, 'May be pre-empted'),
    chk('vdyn', a.vplmn_dynamic_address_allowed, 'Local breakout (VPLMN address allowed)'), chk('i5gs', a.interworking_5gs, '5GS interworking')),
  h('fieldset', null, h('legend', null, 'Predefined charging rules'), rules.length ? h('div', { class: 'chips' }, rules.map((r) => chk('rule', (a.charging_rules || []).includes(r.id), `${r.name} (QCI ${r.qci})`, { value: r.id })))
    : h('p', { class: 'muted', style: 'margin:0' }, 'No charging rules defined yet.')),
  h('fieldset', null, h('legend', null, 'NB-IoT and non-IP data delivery'), h('div', { class: 'chips', style: 'margin-bottom:10px' }, chk('nbiot', a.nbiot, 'NB-IoT APN')),
    h('div', { class: 'form-grid' }, field('SCEF-ID', inp('scef_id', a.scef_id)), field('SCEF realm', inp('scef_realm', a.scef_realm)),
      field('Non-IP delivery', sel('nidd', a.nidd_mechanism ?? '', [['', 'Not set'], [0, 'SGi based'], [1, 'SCEF based']])),
      field('Preferred data mode', sel('pdm', a.preferred_data_mode ?? '', [['', 'Not set'], [1, 'User plane'], [2, 'Control plane'], [3, 'Both']])),
      field('Reliable data service', sel('rds', a.rds_indicator ?? '', [['', 'Not set'], [0, 'Disabled'], [1, 'Enabled']])))),
  field('Description', inp('desc', a.description)));
  modal(isNew ? 'New APN profile' : `APN profile ${a.id}`, f, (close) => [
    !isNew && canWrite() && btn('Delete', 'btn-danger', () => confirmBox('Delete APN profile?', 'Subscribers referencing it will lose this APN at their next update.', 'Delete', async () => { await act(() => api.del(`/api/v1/apn-profiles/${enc(a.id)}`), 'Deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), canWrite() && btn('Save', 'btn-blue', async () => {
      const n = (k) => Number(val(f, k) || 0);
      const body = { id: val(f, 'id') || a.id, member_id: val(f, 'member_id'), apn: val(f, 'apn'), context_id: n('ctx'), pdn_type: val(f, 'pdn'), qci: n('qci'), arp_priority: n('arp'),
        ambr_dl: Math.round(n('dl') * 1e6), ambr_ul: Math.round(n('ul') * 1e6), charging_characteristics: val(f, 'cc'), pgw_allocation: val(f, 'alloc'), pgw_host: val(f, 'pgw_host'),
        pgw_realm: val(f, 'pgw_realm'), pgw_address: val(f, 'pgw_addr'), qos_subscribed: val(f, 'qos'), preemption_capability: val(f, 'pc'), preemption_vulnerability: val(f, 'pv'),
        vplmn_dynamic_address_allowed: val(f, 'vdyn'), interworking_5gs: val(f, 'i5gs'), description: val(f, 'desc'), charging_rules: checkedValues(f, 'rule'),
        nbiot: val(f, 'nbiot'), scef_id: val(f, 'scef_id'), scef_realm: val(f, 'scef_realm'), nidd_mechanism: val(f, 'nidd') === '' ? null : Number(val(f, 'nidd')),
        preferred_data_mode: val(f, 'pdm') === '' ? null : Number(val(f, 'pdm')), rds_indicator: val(f, 'rds') === '' ? null : Number(val(f, 'rds')) };
      await act(() => api.put(`/api/v1/apn-profiles/${enc(body.id)}`, body), 'APN profile saved'); close(); route();
    })]);
}

const SPT_HELP = 'One trigger per line, such as "<group> method INVITE", "<group> header From <regex>", "<group> ruri <regex>", "<group> case <0-4>" or "<group> sdp m audio". Start a line with ! to negate it.';
function sptToLine(s) {
  const neg = s.negated ? '!' : '';
  if (s.method) return `${neg}${s.group} method ${s.method}`;
  if (s.header) return `${neg}${s.group} header ${s.header} ${s.header_content || ''}`.trim();
  if (s.request_uri) return `${neg}${s.group} ruri ${s.request_uri}`;
  if (s.session_case != null) return `${neg}${s.group} case ${s.session_case}`;
  if (s.sdp_line) return `${neg}${s.group} sdp ${s.sdp_line} ${s.sdp_content || ''}`.trim();
  return '';
}
function lineToSPT(l) {
  let neg = false; l = l.trim(); if (l.startsWith('!')) { neg = true; l = l.slice(1).trim(); }
  const [g, kind, a, ...rest] = l.split(/\s+/); const s = { group: Number(g) || 0, negated: neg };
  if (kind === 'method') s.method = a; else if (kind === 'header') { s.header = a; s.header_content = rest.join(' '); } else if (kind === 'ruri') s.request_uri = a;
  else if (kind === 'case') s.session_case = Number(a); else if (kind === 'sdp') { s.sdp_line = a; s.sdp_content = rest.join(' '); }
  return s;
}
function editIMSProfile(p) {
  const isNew = !p;
  p = p || { name: '', ifcs: [{ priority: 0, server_name: 'sip:mmtel.ims.example', default_handling: 0, condition_type_cnf: false, spts: [{ group: 0, method: 'INVITE' }] }], member_id: state.me.member_id || '' };
  const list = h('div', { class: 'grid' });
  const addIFC = (f = { priority: list.children.length, default_handling: 0, spts: [] }) => list.append(h('fieldset', { class: 'ifc' }, h('legend', null, 'Initial filter criterion'),
    h('div', { class: 'form-grid' }, field('Priority', num('prio', f.priority)), field('Application server', inp('as', f.server_name, { placeholder: 'sip:as.ims.example' })),
      field('Default handling', sel('dh', f.default_handling, [[0, 'Session continued'], [1, 'Session terminated']])),
      field('Applies when', sel('ppi', f.profile_part_indicator ?? '', [['', 'Always'], [0, 'Registered'], [1, 'Unregistered']])), field('Service info', inp('si', f.service_info))),
    h('div', { class: 'chips' }, chk('cnf', f.condition_type_cnf, 'Conjunctive normal form'), chk('irq', f.include_register_request, 'Include REGISTER request'), chk('irs', f.include_register_response, 'Include REGISTER response')),
    field('Service point triggers', h('textarea', { name: 'spts' }, (f.spts || []).map(sptToLine).join('\n')), SPT_HELP),
    btn('Remove', 'btn-ghost btn-sm', (e) => e.target.closest('fieldset').remove())));
  (p.ifcs || []).forEach(addIFC);
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' }, field('Profile id', inp('id', p.id, { disabled: !isNew })), field('Name', inp('name', p.name)),
    field('Member', memberSelect('member_id', p.member_id, { global: true })), field('Subscribed media profile', num('smp', p.subscribed_media_profile_id ?? '')),
    field('Shared iFC sets', inp('shared', (p.shared_ifc_sets || []).join(', ')))), list, btn('Add iFC', 'btn-ghost btn-sm', () => addIFC()),
    field('Service profile template (optional)', h('textarea', { name: 'xml', class: 'mono', style: 'min-height:140px', placeholder: '<PublicIdentity><Identity>tel:+{msisdn}</Identity></PublicIdentity>' }, p.xml_template || ''),
      'Raw ServiceProfile XML with {imsi}, {msisdn}, {mcc} and {mnc} placeholders, as VectorCore and PyHSS use. When set it replaces the identities and iFCs above in Cx and Sh.'));
  modal(isNew ? 'New IMS service profile' : `IMS profile ${p.name}`, f, (close) => [
    !isNew && canWrite() && btn('Delete', 'btn-danger', () => confirmBox('Delete IMS profile?', 'Subscribers using it will have no iFCs.', 'Delete', async () => { await act(() => api.del(`/api/v1/ims-profiles/${enc(p.id)}`), 'Deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), canWrite() && btn('Save', 'btn-blue', async () => {
      const body = { id: val(f, 'id') || p.id, name: val(f, 'name'), member_id: val(f, 'member_id'),
        subscribed_media_profile_id: val(f, 'smp') === '' ? null : Number(val(f, 'smp')), shared_ifc_sets: val(f, 'shared').split(',').map((x) => Number(x.trim())).filter((x) => !Number.isNaN(x) && x),
        ifcs: $$('fieldset.ifc', f).map((fs) => ({ priority: Number(val(fs, 'prio')), server_name: val(fs, 'as'), default_handling: Number(val(fs, 'dh')), service_info: val(fs, 'si'),
          profile_part_indicator: val(fs, 'ppi') === '' ? null : Number(val(fs, 'ppi')), condition_type_cnf: val(fs, 'cnf'), include_register_request: val(fs, 'irq'), include_register_response: val(fs, 'irs'),
          spts: val(fs, 'spts').split('\n').filter((l) => l.trim()).map(lineToSPT) })), xml_template: val(f, 'xml') };
      await act(() => api.put(`/api/v1/ims-profiles/${enc(body.id)}`, body), 'IMS profile saved'); close(); route();
    })]);
}

function editRule(x) {
  const isNew = !x;
  x = x || { qci: 1, arp_priority: 2, precedence: 100, flows: [], member_id: state.me.member_id || '' };
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Rule id', inp('id', x.id, { disabled: !isNew, placeholder: 'lodestar-voice' })), field('Charging-Rule-Name', inp('name', x.name, { placeholder: 'voice' })),
    field('Member', memberSelect('member_id', x.member_id, { global: true })), field('QCI', num('qci', x.qci)), field('ARP priority (1 to 15)', num('arp', x.arp_priority)),
    field('Precedence', num('prec', x.precedence)), field('Rating group', num('rg', x.rating_group || '')),
    field('MBR downlink (kbps)', num('mbr_dl', (x.mbr_dl || 0) / 1e3)), field('MBR uplink (kbps)', num('mbr_ul', (x.mbr_ul || 0) / 1e3)),
    field('GBR downlink (kbps)', num('gbr_dl', (x.gbr_dl || 0) / 1e3)), field('GBR uplink (kbps)', num('gbr_ul', (x.gbr_ul || 0) / 1e3))),
  h('div', { class: 'chips' }, chk('pc', x.preemption_capability, 'May pre-empt'), chk('pv', x.preemption_vulnerability, 'May be pre-empted')),
  field('Flows', h('textarea', { name: 'flows', class: 'mono', placeholder: 'downlink permit out 17 from any to assigned' },
    (x.flows || []).map((fl) => `${fl.direction || 'auto'} ${fl.description}`).join('\n')), 'One per line: downlink, uplink, bidirectional or auto, then an IPFilterRule. Auto takes the direction from the rule.'));
  modal(isNew ? 'New charging rule' : `Charging rule ${x.name}`, f, (close) => [
    !isNew && canWrite() && btn('Delete', 'btn-danger', () => confirmBox('Delete charging rule?', 'APN profiles must stop using it first.', 'Delete', async () => { await act(() => api.del(`/api/v1/charging-rules/${enc(x.id)}`), 'Deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), canWrite() && btn('Save', 'btn-blue', async () => {
      const n = (k) => Number(val(f, k) || 0);
      const body = { id: val(f, 'id') || x.id, name: val(f, 'name'), member_id: val(f, 'member_id'), qci: n('qci'), arp_priority: n('arp'), precedence: n('prec'), rating_group: n('rg'),
        mbr_dl: Math.round(n('mbr_dl') * 1e3), mbr_ul: Math.round(n('mbr_ul') * 1e3), gbr_dl: Math.round(n('gbr_dl') * 1e3), gbr_ul: Math.round(n('gbr_ul') * 1e3),
        preemption_capability: val(f, 'pc'), preemption_vulnerability: val(f, 'pv'),
        flows: val(f, 'flows').split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
          const [d, ...rest] = l.split(/\s+/);
          return ['downlink', 'uplink', 'bidirectional', 'auto'].includes(d) ? { direction: d === 'auto' ? '' : d, description: rest.join(' ') } : { description: l };
        }) };
      await act(() => api.put(`/api/v1/charging-rules/${enc(body.id)}`, body), 'Charging rule saved'); close(); route();
    })]);
}

// ---------------------------------------------------------------- roaming
PAGES.roaming = async (page) => {
  const r = await api.get('/api/v1/roaming');
  const members = state.members;
  const find = (h1, v) => r.items.find((a) => a.home_member === h1 && a.visited_member === v);
  const cell = (home, visited) => {
    if (home.id === visited.id) return h('span', { class: 'cell self' }, 'home');
    const a = find(home.id, visited.id);
    return h('span', { class: 'cell ' + (a?.status || ''), role: 'button', tabindex: 0, title: a ? `${a.status}: ${['data', 'voice', 'sms'].filter((k) => a.services[k]).join(', ')}` : 'No agreement',
      onclick: () => editAgreement(a || { home_member: home.id, visited_member: visited.id }) }, a ? a.status : 'none');
  };
  const res = h('div', { class: 'mt' });
  const sim = h('form', { class: 'form' }, h('div', { class: 'form-grid' }, field('IMSI', inp('imsi', '', { class: 'mono' })), field('Visited PLMN', inp('vplmn', '', { placeholder: '999-71' })),
    field('Service', sel('svc', 'data', [['data', 'Data'], ['voice', 'Voice (IMS)'], ['sms', 'SMS'], ['non_3gpp', 'Wi-Fi']]))),
  btn('Evaluate', 'btn-blue', async () => {
    const d = await act(() => api.post('/api/v1/roaming/check', { imsi: val(sim, 'imsi'), visited_plmn: val(sim, 'vplmn'), service: val(sim, 'svc') }));
    res.replaceChildren(h('div', { class: 'btn-row' }, statusPill(d.allowed ? 'allowed' : 'denied'), h('b', null, d.reason)),
      kv([['Home member', d.home_member], ['Visited member', d.visited_member || 'outside the federation'], ['Roaming', d.roaming ? 'yes' : 'no'], ['Local breakout', d.local_breakout ? 'yes' : 'no']]));
  }), res);
  page.replaceChildren(
    phead({ eyebrow: 'Community Mobile Federation', title: 'Federation roaming',
      lead: 'A member\'s coverage becomes available to another member\'s subscribers only through an explicit agreement. It never extends access to operators outside the federation.',
      announce: 'Agreements move from proposed to testing, where only test subscribers may roam, and become active after validation by the federation operator.',
      actions: canWrite() && btn('New agreement', 'btn-lime', () => editAgreement({ home_member: state.me.member_id || members[0]?.id })) }),
    h('main', null, h('div', { class: 'shell' },
      h('div', { class: 'section' }, h('p', { class: 'kicker' }, 'Agreement matrix'), h('h2', { style: 'margin-bottom:12px' }, 'Home subscribers (rows) on visited networks (columns)'),
        members.length < 2 ? card(null, h('p', { class: 'muted' }, 'Add at least two members to set up federation roaming.')) :
          h('div', { class: 'table-wrap' }, h('table', { class: 'matrix' }, h('thead', null, h('tr', null, h('th', { class: 'row' }, 'Home (rows) / Visited (columns)'), members.map((m) => h('th', null, m.name)))),
            h('tbody', null, members.map((hm) => h('tr', null, h('th', { class: 'row' }, hm.name), members.map((vm) => h('td', null, cell(hm, vm))))))))),
      h('div', { class: 'grid two section' },
        card('Policy simulator', h('p', { class: 'muted' }, 'Ask the HSS exactly what it would decide for a subscriber attaching through a visited PLMN.'), sim),
        card('Agreements', table([{ label: 'Agreement', render: (a) => h('span', { class: 'mono' }, a.id) }, { label: 'Home', render: (a) => memberName(a.home_member) },
          { label: 'Visited', render: (a) => a.visited_member ? memberName(a.visited_member) : (a.visited_plmns || []).map(fmt.plmn).join(', ') }, { label: 'Status', render: (a) => statusPill(a.status) },
          { label: 'Services', render: (a) => ['data', 'voice', 'sms'].filter((k) => a.services[k]).join(', ') }], r.items, { onRow: editAgreement, empty: 'No agreements yet.' }))))));
};

function editAgreement(a) {
  const isNew = !a.id;
  const statuses = isFed() ? ['proposed', 'testing', 'active', 'suspended'] : ['proposed', 'suspended'];
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Home member (subscribers)', memberSelect('home', a.home_member)), field('Visited member (network)', sel('visited', a.visited_member, state.members.map((m) => [m.id, m.name]))),
    field('Status', sel('status', a.status || 'proposed', statuses)), field('Valid from', h('input', { type: 'date', name: 'from', value: a.valid_from?.slice(0, 10) || '' })),
    field('Valid until', h('input', { type: 'date', name: 'until', value: a.valid_until?.slice(0, 10) || '' }))),
  h('div', { class: 'chips' }, chk('data', a.services?.data ?? true, 'Data'), chk('voice', a.services?.voice, 'Voice (IMS)'), chk('sms', a.services?.sms ?? true, 'SMS'),
    chk('lbo', a.local_breakout ?? true, 'Local internet breakout at the visited gateway')),
  field('Notes', h('textarea', { name: 'notes', style: 'font-family:inherit' }, a.notes || '')));
  modal(isNew ? 'New roaming agreement' : `Agreement ${a.id}`, f, (close) => [
    !isNew && isAdmin() && btn('Delete', 'btn-danger', () => confirmBox('Delete agreement?', 'Roaming under this agreement stops immediately.', 'Delete', async () => { await act(() => api.del(`/api/v1/roaming/${enc(a.id)}`), 'Deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), canWrite() && btn('Save agreement', 'btn-blue', async () => {
      const day = (v) => v ? new Date(v + 'T00:00:00Z').toISOString() : null;
      const body = { id: a.id || '', home_member: val(f, 'home'), visited_member: val(f, 'visited'), status: val(f, 'status'),
        services: { data: val(f, 'data'), voice: val(f, 'voice'), sms: val(f, 'sms') }, local_breakout: val(f, 'lbo'), valid_from: day(val(f, 'from')), valid_until: day(val(f, 'until')), notes: val(f, 'notes') };
      await act(() => isNew ? api.post('/api/v1/roaming', body) : api.put(`/api/v1/roaming/${enc(a.id)}`, body), 'Agreement saved'); close(); route();
    })]);
}

// ---------------------------------------------------------------- numbering
PAGES.numbering = async (page) => {
  const r = await api.get('/api/v1/numbering');
  page.replaceChildren(phead({ eyebrow: 'Shared voice and numbers', title: 'Numbering', lead: 'Every number is assigned to the correct member and service. Subscriber MSISDNs and tel: identities must fall inside the member\'s allocated or sub-allocated ranges.' }),
    h('main', null, h('div', { class: 'shell' }, table([
      { label: 'Member', render: (x) => x.member_name }, { label: 'Range', render: (x) => h('span', { class: 'mono' }, `+${x.start} to +${x.end}`) },
      { label: 'Service', key: 'service' }, { label: 'Label', render: (x) => x.label || '' }, { label: 'Size', cls: 'num', render: (x) => fmt.n(x.size) },
      { label: 'Assigned', cls: 'num', render: (x) => fmt.n(x.used) },
      { label: 'Utilisation', render: (x) => h('div', { style: 'min-width:140px' }, h('div', { class: 'bar' + (x.utilisation > .85 ? ' high' : '') }, h('i', { style: `width:${Math.min(100, x.utilisation * 100).toFixed(1)}%` })), h('small', { class: 'muted' }, `${(x.utilisation * 100).toFixed(1)}%`)) }],
    r.ranges, { empty: 'No number ranges are configured. Add ranges to members on the Federation page.' }),
    r.numbers_outside_ranges ? h('p', { class: 'muted mt' }, `${r.numbers_outside_ranges} provisioned numbers fall outside every configured range.`) : null)));
};

// ---------------------------------------------------------------- equipment
PAGES.equipment = async (page) => {
  const r = await api.get('/api/v1/equipment');
  const add = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('IMEI, TAC or pattern', inp('imei', '', { class: 'mono', placeholder: '00101005, 14 or 15 digits, or a regular expression' })),
    field('Bound to IMSI (optional)', inp('imsi', '', { class: 'mono', placeholder: 'any subscriber' })),
    field('Status', sel('status', 'blacklisted', ['blacklisted', 'greylisted', 'whitelisted'])), field('Scope', memberSelect('member_id', state.me.member_id || '', { global: true })), field('Reason', inp('reason', ''))),
  h('div', { class: 'chips' }, chk('regex', false, 'Regular expression (IMEI and IMSI fields are patterns)')),
  canWrite() && btn('Add to list', 'btn-blue', async () => {
    await act(() => api.post('/api/v1/equipment', { imei: val(add, 'imei'), imsi: val(add, 'imsi'), regex: val(add, 'regex'), status: val(add, 'status'), member_id: val(add, 'member_id'), reason: val(add, 'reason') }), 'Equipment entry saved'); route();
  }));
  const res = h('span');
  const chkF = h('form', { class: 'btn-row', onsubmit: (e) => e.preventDefault() }, inp('imei', '', { class: 'mono', placeholder: 'IMEI', style: 'max-width:220px' }),
    inp('imsi', '', { class: 'mono', placeholder: 'IMSI (optional)', style: 'max-width:200px' }), btn('Check', 'btn-ghost', async () => {
      const x = await act(() => api.get(`/api/v1/equipment/check?imei=${enc(val(chkF, 'imei'))}&imsi=${enc(val(chkF, 'imsi'))}`)); res.replaceChildren(statusPill(x.status));
    }), res);
  const tacOut = h('div');
  const tacF = h('form', { class: 'toolbar', onsubmit: (e) => e.preventDefault() }, inp('q', '', { type: 'search', placeholder: 'TAC, make or model' }));
  const tacLoad = async () => {
    const x = await api.get(`/api/v1/tac?q=${enc(val(tacF, 'q'))}&limit=15`);
    tacOut.replaceChildren(table([{ label: 'TAC', render: (t) => h('span', { class: 'mono' }, t.tac) }, { label: 'Make', key: 'make' }, { label: 'Model', key: 'model' }], x.items, { empty: 'No devices match.' }),
      h('p', { class: 'muted' }, `${fmt.n(x.total)} devices in the database`));
  };
  tacF.oninput = debounce(tacLoad, 300);
  const tacImport = isFed() && h('div', { class: 'btn-row' }, h('input', { type: 'file', name: 'tacfile', accept: '.csv,text/csv' }), btn('Import CSV', 'btn-ghost btn-sm', async (ev) => {
    const file = ev.target.closest('.btn-row').querySelector('input[type=file]').files[0];
    if (!file) { toast('Choose a CSV file with tac, make and model columns.', 'err'); return; }
    const x = await act(() => api.req('POST', '/api/v1/tac/import', file, 'text/csv')); toast(`${fmt.n(x.imported)} devices imported`); tacLoad();
  }));
  const seenOut = h('div');
  const seenF = h('form', { class: 'btn-row', onsubmit: (e) => e.preventDefault() }, inp('imei', '', { class: 'mono', placeholder: 'IMEI', style: 'max-width:260px' }), btn('Find subscribers', 'btn-ghost', async () => {
    const x = await act(() => api.get(`/api/v1/equipment/sightings?imei=${enc(val(seenF, 'imei'))}`));
    seenOut.replaceChildren(table([{ label: 'IMSI', render: (s) => h('a', { href: '#/subscriber/' + enc(s.imsi), class: 'mono' }, s.imsi) },
      { label: 'Device', render: (s) => [s.make, s.model].filter(Boolean).join(' ') || none() }, { label: 'Seen by', key: 'source' },
      { label: 'First seen', render: (s) => fmt.time(s.first_seen) }, { label: 'Last seen', render: (s) => fmt.time(s.last_seen) }], x.items, { empty: 'No subscriber has used this IMEI.' }));
  }));
  page.replaceChildren(phead({ eyebrow: 'Equipment Identity Register', title: 'Equipment', lead: `IMEI checks from MMEs (S13), MSCs (GSUP) and AMFs resolve member lists before federation-wide lists: exact IMEI, then TAC, IMSI-bound entries before unbound ones, and regular expressions last. Unknown equipment is treated as ${state.system.eir_unknown_status}.` }),
    h('main', null, h('div', { class: 'shell' }, h('div', { class: 'grid two section' }, card('Add an entry', add), card('Check an IMEI', chkF)),
      table([{ label: 'IMEI, TAC or pattern', render: (e) => h('span', { class: 'mono' }, e.imei) }, { label: 'Match', render: (e) => e.regex ? 'pattern' : (e.imei.length === 8 ? 'TAC' : 'IMEI') },
        { label: 'IMSI', render: (e) => e.imsi ? h('span', { class: 'mono' }, e.imsi) : 'any' }, { label: 'Scope', render: (e) => memberName(e.member_id) }, { label: 'Status', render: (e) => statusPill(e.status) },
        { label: 'Reason', render: (e) => e.reason || '' }, { label: 'Updated', render: (e) => fmt.ago(e.updated_at) },
        { label: '', render: (e) => canWrite() && btn('Remove', 'btn-ghost btn-sm', async (ev) => { ev.stopPropagation(); await act(() => api.del(`/api/v1/equipment?member=${enc(e.member_id || '')}&imei=${enc(e.imei)}&imsi=${enc(e.imsi || '')}`), 'Removed'); route(); }) }],
      r.items, { empty: 'No equipment entries.' }),
      h('div', { class: 'grid two section mt' }, card('Device database', h('p', { class: 'muted' }, 'Type allocation codes resolve IMEIs to a make and model across the console.'), tacF, tacImport, tacOut),
        card('Who used this IMEI', h('p', { class: 'muted' }, 'Every subscriber seen with a device, from S6a, S13, GSUP and 5G registrations.'), seenF, seenOut)))));
  await tacLoad();
};

// ---------------------------------------------------------------- diameter
function traceTable(entries, empty) {
  const wrap = h('div', { class: 'table-wrap' });
  if (!entries.length) { wrap.append(h('div', { class: 'empty' }, empty)); return wrap; }
  const tree = (nodes) => h('ul', null, nodes.map((n) => h('li', null, h('span', { class: 'n' }, n.name), n.value != null && n.value !== '' ? [': ', h('span', { class: 'v' }, n.value)] : '', n.children ? tree(n.children) : null)));
  const tbody = h('tbody');
  for (const e of entries) {
    const detail = h('tr', { class: 'hidden' }, h('td', { colspan: 7 }, h('div', { class: 'avp-tree' }, tree(e.avps))));
    tbody.append(h('tr', { class: 'clickable trace-row', onclick: () => detail.classList.toggle('hidden') },
      h('td', { class: 'nowrap' }, new Date(e.time).toLocaleTimeString('en-GB', { hour12: false }) + '.' + String(new Date(e.time).getMilliseconds()).padStart(3, '0')),
      h('td', null, h('span', { class: e.direction === 'in' ? 'dir-in' : 'dir-out' }, e.direction === 'in' ? 'in' : 'out')),
      h('td', { class: 'mono' }, e.peer), h('td', null, h('b', null, e.command)), h('td', null, e.app), h('td', { class: 'mono' }, e.user || ''),
      h('td', null, e.request ? '' : h('span', { class: 'pill ' + (e.result >= 2000 && e.result < 3000 ? 'ok' : 'bad') }, String(e.result)))), detail);
  }
  wrap.append(h('table', null, h('thead', null, h('tr', null, ['Time', 'Dir', 'Peer', 'Command', 'App', 'User', 'Result'].map((x) => h('th', null, x)))), tbody));
  return wrap;
}

PAGES.diameter = async (page, tab = 'peers') => {
  const body = h('div');
  const d = await api.get('/api/v1/diameter/peers');
  page.replaceChildren(phead({ eyebrow: ['Diameter base protocol', 'RFC 6733'], title: d.origin_host, lead: `Realm ${d.origin_realm}. Serving ${d.applications.join(', ')} over TCP, SCTP and TLS with RFC 3539 watchdogs and RFC 7683 overload reporting.` }),
    localNav([['peers', 'Peers'], ['interfaces', '2G/3G, 5G and policy'], ['trace', 'Message trace']], tab, (t) => { location.hash = '#/diameter/' + t; }), h('main', null, h('div', { class: 'shell' }, body)));
  if (tab === 'peers') {
    const draw = async () => {
      const x = await api.get('/api/v1/diameter/peers');
      body.replaceChildren(table([
        { label: 'Peer', render: (p) => h('div', null, h('b', { class: 'mono' }, p.host || '(awaiting CER)'), h('div', { class: 'muted' }, p.realm)) },
        { label: 'State', render: (p) => statusPill(p.state) }, { label: 'Address', render: (p) => h('span', { class: 'mono' }, `${p.transport} ${p.address || ''}`) },
        { label: 'Applications', render: (p) => h('div', { class: 'chips' }, (p.applications || []).map((a) => h('span', { class: 'chip' }, a))) },
        { label: 'Product', render: (p) => p.product || '' }, { label: 'Connected', render: (p) => p.opened_at && !p.opened_at.startsWith('0001') ? fmt.ago(p.opened_at) : 'Not connected' },
        { label: 'Messages in/out', cls: 'num', render: (p) => `${fmt.n(p.rx_messages)} / ${fmt.n(p.tx_messages)}` },
        { label: '', render: (p) => isFed() && p.state === 'open' && btn('Disconnect', 'btn-ghost btn-sm', () => confirmBox('Disconnect peer?', `Send DPR to ${p.host} and close the connection.`, 'Disconnect',
          async () => { await act(() => api.post(`/api/v1/diameter/peers/${enc(p.host)}/disconnect`), 'Disconnected'); draw(); })) }],
      x.peers, { empty: 'No Diameter peers yet. Point your MME, CSCFs or application servers at this HSS.' }));
    };
    await draw(); every(5000, () => draw().catch(() => {}));
  } else if (tab === 'interfaces') {
    const draw = async () => {
      const x = await api.get('/api/v1/interfaces');
      const on = (v) => statusPill(v ? 'active' : 'disabled');
      const mono = (v) => v ? h('span', { class: 'mono' }, v) : null;
      body.replaceChildren(h('div', { class: 'grid two' },
        card('GSUP for OsmoMSC and OsmoSGSN', kv([['Status', on(x.gsup.enabled)], ['Listening on', x.gsup.enabled ? mono(x.gsup.listen) : null], ['IPA unit name', mono(x.gsup.unit_name)],
          ['SMSC routes', (x.gsup.smsc_routes || []).length ? (x.gsup.smsc_routes || []).map((r) => `${r.prefix || 'any'} to ${r.unit}`).join(', ') : null],
          ['Default SMSC', mono(x.gsup.default_smsc)], ['Open USSD dialogues', x.gsup.enabled ? fmt.n(x.gsup.ussd_sessions || 0) : null]]),
          x.gsup.enabled ? table([{ label: 'Unit', render: (p) => h('b', { class: 'mono' }, p.name) }, { label: 'Address', render: (p) => h('span', { class: 'mono' }, p.address) },
            { label: 'Connected', render: (p) => fmt.ago(p.since) }, { label: 'Messages in/out', cls: 'num', render: (p) => `${fmt.n(p.rx_messages)} / ${fmt.n(p.tx_messages)}` }], x.gsup.peers, { empty: 'No MSC or SGSN connected.' }) : null),
        card('5G UDM', kv([['Status', on(x.udm.enabled)], ['Listening on', x.udm.enabled ? mono(x.udm.listen) : null], ['API root', mono(x.udm.api_root)],
          ['NRF', x.udm.nrf ? mono(x.udm.nrf) : 'not registering'], ['NF instance', mono(x.udm.nf_instance_id)], ['SUCI home network keys', fmt.n(x.udm.home_network_keys)],
          ['Built-in AUSF', x.udm.enabled ? on(x.udm.ausf) : null], ['5G-EIR', x.udm.enabled ? on(x.udm.eir) : null]])),
        card('PCRF (Gx and Rx)', kv([['Status', on(x.pcrf.enabled)], ['Gx sessions', fmt.n(x.pcrf.gx_sessions)], ['Rx sessions', fmt.n(x.pcrf.rx_sessions)],
          ['Voice and video QCI', `${x.pcrf.audio_qci} and ${x.pcrf.video_qci}`],
          ['Uplink filters', x.pcrf.uplink_flow_mode === 'flip' ? 'rewritten for Gx with Flow-Direction UPLINK' : 'passed through unchanged'],
          ['Emergency APNs', (x.pcrf.emergency_apns || []).join(', ') || 'None']]))));
    };
    await draw(); every(5000, () => draw().catch(() => {}));
  } else {
    const filt = h('form', { class: 'toolbar', onsubmit: (e) => e.preventDefault() }, inp('user', '', { type: 'search', placeholder: 'IMSI, IMPI or IMPU' }), inp('cmd', '', { placeholder: 'Command e.g. ULR', style: 'max-width:180px' }),
      chk('live', true, 'Live'));
    const out = h('div');
    const draw = async () => { const r = await api.get(`/api/v1/diameter/trace?user=${enc(val(filt, 'user'))}&command=${enc(val(filt, 'cmd'))}&limit=200`); out.replaceChildren(traceTable(r.entries, 'No messages captured yet.')); };
    filt.oninput = debounce(draw, 300);
    body.replaceChildren(h('p', { class: 'muted' }, 'The most recent messages, newest first. Authentication keys (XRES, KASME, CK, IK, Kc) are redacted. Click a row to expand its AVPs.'), filt, out);
    await draw(); every(3000, () => { if (val(filt, 'live')) draw().catch(() => {}); });
  }
};

// ---------------------------------------------------------------- sites
PAGES.sites = async (page) => {
  const r = await api.get('/api/v1/replication');
  const slots = 1 << r.ind_bits;
  const strip = h('div', { style: `display:grid;grid-template-columns:repeat(${Math.min(slots, 32)},1fr);gap:3px;margin-top:8px` },
    Array.from({ length: Math.min(slots, 32) }, (_, i) => h('div', { title: `IND ${i}`, style: `height:22px;border-radius:3px;${i >= r.ind_base && i < r.ind_base + r.ind_count ? 'background:linear-gradient(#3bb4d4,#08779e)' : 'background:#e3f1f4;border:1px solid #cfe4ea'}` })));
  page.replaceChildren(phead({ eyebrow: 'National resilience', title: 'Sites and replication',
    lead: 'Every site serves traffic. Subscriber data converges across sites with hybrid-logical-clock versions, and each site authenticates from its own slice of the USIM sequence-number array so sites never issue conflicting vectors.' }),
  h('main', null, h('div', { class: 'shell' }, h('div', { class: 'grid two section' },
    card('This site', kv([['Site id', h('span', { class: 'mono' }, r.site.id)], ['Name', r.site.name], ['Region', r.site.region], ['Replication', r.enabled ? 'enabled' : 'single site'],
      ['Journal head', fmt.n(r.journal_head)]])),
    card('Authentication SQN slice (TS 33.102 Annex C)', h('p', { class: 'muted', style: 'margin:0' }, `IND ${r.ind_base} to ${r.ind_base + r.ind_count - 1} of ${slots} slots are reserved for this site.`), strip)),
  h('p', { class: 'kicker' }, 'Peer sites'),
  table([{ label: 'Site', render: (p) => h('b', null, p.id) }, { label: 'URL', render: (p) => h('span', { class: 'mono' }, p.url) }, { label: 'State', render: (p) => statusPill(p.state) },
    { label: 'Last success', render: (p) => fmt.ago(p.last_success) }, { label: 'Lag', cls: 'num', render: (p) => p.lag_seconds ? `${p.lag_seconds.toFixed(1)} s` : none() },
    { label: 'Watermark', cls: 'num', render: (p) => `${fmt.n(p.watermark)} / ${fmt.n(p.remote_head)}` }, { label: 'Applied', cls: 'num', render: (p) => fmt.n(p.applied) },
    { label: 'Bootstraps', cls: 'num', key: 'bootstraps' }, { label: 'Last error', render: (p) => p.last_error ? h('span', { class: 'pill bad' }, p.last_error) : '' }],
  r.peers, { empty: 'No peer sites configured. Set replication.peers (or HSS_REPLICATION_PEERS) to run active-active.' }))));
};

// ---------------------------------------------------------------- audit
PAGES.audit = async (page) => {
  const out = h('div'); let items = [];
  const load = async (before = 0) => {
    const r = await api.get(`/api/v1/audit?limit=100&before=${before}`);
    items = before ? items.concat(r.items) : r.items;
    out.replaceChildren(table([{ label: 'Time', render: (e) => fmt.time(e.time) }, { label: 'Actor', key: 'actor' }, { label: 'Member', render: (e) => e.member_id ? memberName(e.member_id) : '' },
      { label: 'Action', render: (e) => e.action.replace(/_/g, ' ') }, { label: 'Entity', render: (e) => e.entity.replace(/_/g, ' ') }, { label: 'Item', render: (e) => h('span', { class: 'mono' }, e.entity_id) },
      { label: 'Detail', render: (e) => e.detail }, { label: 'Site', key: 'site' }], items),
    r.items.length === 100 && h('div', { class: 'btn-row mt' }, btn('Load older', 'btn-ghost', () => load(items[items.length - 1].id))));
  };
  page.replaceChildren(phead({ eyebrow: 'Accountability', title: 'Audit log', lead: 'Every provisioning change, sign-in and operational action, recorded with the acting account and site.' }), h('main', null, h('div', { class: 'shell' }, out)));
  await load();
};

// ---------------------------------------------------------------- admin
PAGES.admin = async (page, tab = 'users') => {
  const body = h('div');
  page.replaceChildren(phead({ eyebrow: 'Administration', title: 'Accounts, keys and tools' }),
    localNav([['users', 'Users'], ['keys', 'API keys'], ['webhooks', 'Webhooks'], ['tools', 'Tools'], isFed() && ['backups', 'Backups'], ['history', 'History'], ['system', 'System']].filter(Boolean), tab, (t) => { location.hash = '#/admin/' + t; }),
    h('main', null, h('div', { class: 'shell' }, body)));
  if (tab === 'webhooks') return webhooksTab(body);
  if (tab === 'users') {
    const r = await api.get('/api/v1/users');
    body.replaceChildren(h('div', { class: 'section-head' }, h('h2', null, 'Operator accounts'), btn('New user', 'btn-lime', () => editUser())),
      table([{ label: 'Username', render: (u) => h('b', null, u.username) }, { label: 'Name', key: 'name' }, { label: 'Role', key: 'role' }, { label: 'Scope', render: (u) => memberName(u.member_id) },
        { label: 'Status', render: (u) => statusPill(u.disabled ? 'suspended' : 'active') }, { label: 'Last sign-in', render: (u) => fmt.ago(u.last_login) }], r.items, { onRow: editUser }));
  } else if (tab === 'keys') {
    const r = await api.get('/api/v1/api-keys');
    body.replaceChildren(h('div', { class: 'section-head' }, h('div', null, h('h2', null, 'API keys'), h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'For provisioning systems and BSS integration. Send as Authorization: Bearer <token>.')), btn('New API key', 'btn-lime', createKey)),
      table([{ label: 'Name', render: (k) => h('b', null, k.name) }, { label: 'Prefix', render: (k) => h('span', { class: 'mono' }, k.prefix) }, { label: 'Role', key: 'role' },
        { label: 'Scope', render: (k) => memberName(k.member_id) }, { label: 'Created', render: (k) => fmt.ago(k.created_at) },
        { label: '', render: (k) => btn('Revoke', 'btn-ghost btn-sm', () => confirmBox('Revoke key?', `${k.name} stops working immediately.`, 'Revoke', async () => { await act(() => api.del(`/api/v1/api-keys/${enc(k.id)}`), 'Key revoked'); route(); })) }], r.items, { empty: 'No API keys.' }));
  } else if (tab === 'tools') {
    const out = h('div', { class: 'mt' });
    const f = h('form', { class: 'form', autocomplete: 'off' }, h('div', { class: 'form-grid' },
      field('Algorithm', sel('algorithm', 'milenage', [['milenage', 'MILENAGE'], ['tuak', 'TUAK'], ['xor', 'XOR']])), field('K', inp('k', '', { class: 'mono' })),
      field('OPc / TOPc', inp('opc', '', { class: 'mono' })), field('RAND', inp('rand', '', { class: 'mono', placeholder: 'random if empty' })),
      field('SQN', inp('sqn', '000000000021', { class: 'mono' })), field('AMF', inp('amf', '8000', { class: 'mono' })), field('Serving PLMN', inp('plmn', '', { placeholder: '001-01 (for KASME)' }))),
    btn('Compute', 'btn-blue', async () => {
      const alg = val(f, 'algorithm');
      const b = { algorithm: alg, k: val(f, 'k'), rand: val(f, 'rand'), sqn: val(f, 'sqn'), amf: val(f, 'amf'), plmn: val(f, 'plmn') };
      if (alg === 'tuak') b.topc = val(f, 'opc'); else if (alg === 'milenage') b.opc = val(f, 'opc');
      const r = await act(() => api.post('/api/v1/tools/vectors', b));
      out.replaceChildren(kv(Object.entries(r).map(([k, v]) => [k.toUpperCase().replace('_', '-'), h('span', { class: 'mono' }, v)])));
    }), out);
    const sout = h('div', { class: 'mt' });
    const sf = h('form', { class: 'form' }, field('SUCI', inp('suci', '', { class: 'mono', placeholder: 'suci-0-<mcc>-<mnc>-<routing indicator>-<scheme>-<key id>-<output>' })), btn('De-conceal', 'btn-blue', async () => {
      const r = await act(() => api.post('/api/v1/tools/suci', { suci: val(sf, 'suci') })); sout.replaceChildren(kv([['SUPI', h('span', { class: 'mono' }, r.supi)], ['Scheme', r.scheme]]));
    }), sout);
    body.replaceChildren(h('div', { class: 'grid two' }, card('Authentication vector calculator', h('p', { class: 'muted' }, 'Reproduce USIM computations when commissioning SIM batches. Inputs are not stored.'), f),
      card('5G SUCI de-concealment', h('p', { class: 'muted' }, 'Uses the home network keys in configuration (ECIES profiles A and B, TS 33.501 Annex C).'), sf)));
  } else if (tab === 'backups' && isFed()) {
    const [list, dig] = await Promise.all([api.get('/api/v1/backups'), api.get('/api/v1/system/key-digest')]);
    const out = h('div', { class: 'mt' });
    const rf = h('form', { class: 'form', onsubmit: (e) => e.preventDefault() }, field('Backup bundle (.hbk)', h('input', { type: 'file', name: 'bundle', accept: '.hbk' })),
      h('div', { class: 'btn-row' }, btn('Check bundle', 'btn-ghost', () => restore(true)),
        btn('Restore', 'btn-danger', () => confirmBox('Restore this bundle?', 'Records in the bundle replace the matching records here, keys are re-sealed with this HSS master key and sequence numbers only move forward. Nothing is deleted.', 'Restore', () => restore(false)))));
    async function restore(dry) {
      const file = $('[name=bundle]', rf).files[0];
      if (!file) { toast('Choose a .hbk bundle first.', 'err'); return; }
      const r = await act(() => api.req('POST', `/api/v1/backups/restore${dry ? '?dry_run=true' : ''}`, file, 'application/octet-stream'), dry ? 'Bundle verified' : 'Bundle restored');
      out.replaceChildren(bundleSummary(r));
    }
    body.replaceChildren(h('div', { class: 'grid two section' },
      card('Backups', h('p', { class: 'muted' }, list.directory ? `Encrypted bundles in ${list.directory}. Each holds every record, SIM key, sequence number, device and audit entry, sealed with AES-256-GCM.`
        : 'Set backup.directory in the configuration to keep scheduled backups on this host.'),
        list.directory ? btn('Back up now', 'btn-lime', async () => { const r = await act(() => api.post('/api/v1/backups'), 'Backup written'); toast(`${r.name}: ${fmt.n(r.counts.subscriber || 0)} subscribers`); route(); }) : null),
      card('Key digest', h('p', { class: 'muted' }, 'A SHA-256 summary of every Ki and OPc. Two systems with the same digest hold identical keys, so a migration can be confirmed without revealing any key.'),
        kv([['Subscribers with keys', fmt.n(dig.subscribers)], ['Digest', h('span', { class: 'mono', style: 'word-break:break-all' }, dig.key_digest)]]))),
    table([{ label: 'Bundle', render: (b) => h('span', { class: 'mono' }, b.name) }, { label: 'Size', cls: 'num', render: (b) => fmtBytes(b.size) }, { label: 'Written', render: (b) => fmt.time(b.modified) },
      { label: '', render: (b) => h('span', { class: 'btn-row' }, h('a', { class: 'btn btn-ghost btn-sm', href: `/api/v1/backups/${enc(b.name)}`, download: b.name }, 'Download'),
        btn('Verify', 'btn-ghost btn-sm', async () => { const r = await act(() => api.post(`/api/v1/backups/${enc(b.name)}/verify`), 'Bundle verified'); out.replaceChildren(bundleSummary(r)); })) }],
    list.files, { empty: 'No backups yet.' }),
    card('Restore', h('p', { class: 'muted' }, 'Upload a bundle from this or another Hyperion HSS, or one produced by the VectorCore importer. It is checked end to end before anything is written.'), rf), out);
  } else if (tab === 'history') {
    const r = await api.get('/api/v1/history?limit=200');
    body.replaceChildren(h('p', { class: 'muted' }, 'Every provisioning change to members, APN and IMS profiles, charging rules, subscribers, keys, SIM cards, equipment and accounts, newest first. Revert restores a record to how it was before a change.'),
      historyTable(r.items, 'No recorded changes.'));
  } else {
    const s = await api.get('/api/v1/system');
    body.replaceChildren(h('div', { class: 'grid two' }, card('Node', kv([['Product', s.product], ['Version', s.version], ['Origin-Host', h('span', { class: 'mono' }, s.origin_host)],
      ['Origin-Realm', h('span', { class: 'mono' }, s.origin_realm)], ['Applications', s.applications.join(', ')], ['Database', s.database], ['Started', fmt.time(s.started)]])),
    card('Policy', kv([['External roaming', s.federation.allow_external_roaming ? 'allowed by agreement' : 'federation members only'], ['Number ranges', s.federation.enforce_number_ranges ? 'enforced' : 'advisory'],
      ['IMSI prefixes', s.federation.enforce_imsi_prefix ? 'enforced' : 'advisory'], ['SQN IND bits', s.auth.ind_bits], ['Max vectors per request', s.auth.max_vectors], ['Unknown equipment', s.eir_unknown_status]]))));
  }
};

function editUser(u) {
  const isNew = !u; u = u || { role: 'operator' };
  const f = h('form', { class: 'form', autocomplete: 'off' }, h('div', { class: 'form-grid' }, field('Username', inp('username', u.username, { disabled: !isNew })), field('Name', inp('name', u.name)),
    field('Role', sel('role', u.role, [['admin', 'Administrator'], ['operator', 'Operator'], ['viewer', 'Viewer']])), field('Scope', memberSelect('member_id', u.member_id, { global: true })),
    field(isNew ? 'Password' : 'New password', h('input', { type: 'password', name: 'password', autocomplete: 'new-password' }), 'At least 10 characters')), chk('disabled', u.disabled, 'Account disabled'));
  modal(isNew ? 'New user' : `User ${u.username}`, f, (close) => [
    !isNew && btn('Delete', 'btn-danger', () => confirmBox('Delete user?', `${u.username} will no longer be able to sign in.`, 'Delete', async () => { await act(() => api.del(`/api/v1/users/${enc(u.username)}`), 'User deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), btn('Save', 'btn-blue', async () => {
      const body = { username: val(f, 'username') || u.username, name: val(f, 'name'), role: val(f, 'role'), member_id: val(f, 'member_id'), disabled: val(f, 'disabled'), password: $('[name=password]', f).value };
      await act(() => isNew ? api.post('/api/v1/users', body) : api.put(`/api/v1/users/${enc(u.username)}`, body), 'User saved'); close(); route();
    })]);
}

function createKey() {
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' }, field('Name', inp('name', '', { placeholder: 'BSS provisioning' })),
    field('Role', sel('role', 'operator', [['operator', 'Operator'], ['viewer', 'Viewer'], ['admin', 'Administrator']])), field('Scope', memberSelect('member_id', state.me.member_id || '', { global: true }))));
  modal('New API key', f, (close) => [btn('Cancel', 'btn-ghost', close), btn('Create key', 'btn-blue', async () => {
    const r = await act(() => api.post('/api/v1/api-keys', { name: val(f, 'name'), role: val(f, 'role'), member_id: val(f, 'member_id') }));
    f.replaceChildren(h('p', null, 'Copy this token now. It is shown once and only its hash is stored.'), h('div', { class: 'secret-box' }, r.token));
    route();
  })]);
}

// ---------------------------------------------------------------- activity, fair usage, USSD and webhooks
const EVENT_LABELS = { auth: 'Authentication', 'auth.failure': 'Authentication failure', 'auth.resync': 'Re-synchronisation',
  'location.update': 'Location update', 'location.cancel': 'Location cancelled', purge: 'Purged', 'ims.register': 'IMS registration',
  'ims.deregister': 'IMS de-registration', '5g.register': '5G registration', '5g.deregister': '5G de-registration',
  'device.change': 'New device', 'imei.check': 'Device check', 'policy.session.start': 'Data session started',
  'policy.session.stop': 'Data session ended', 'usage.exhausted': 'Allowance used up', 'usage.reset': 'Allowance restored',
  'sms.mo': 'SMS sent', 'sms.mt': 'SMS delivered', ussd: 'USSD', 'subscriber.provisioned': 'Auto-provisioned',
  'subscriber.created': 'Subscriber created', 'subscriber.updated': 'Subscriber updated', 'subscriber.deleted': 'Subscriber deleted',
  'pcscf.restoration': 'P-CSCF restoration', test: 'Test event' };
const EVENT_GROUPS = [['', 'All events'], ['auth', 'Authentication'], ['location', 'Location and registration'], ['ims', 'IMS'], ['device', 'Devices'],
  ['policy', 'Data sessions and allowance'], ['messaging', 'SMS and USSD'], ['provisioning', 'Provisioning']];
function eventGroup(t) {
  if (t.startsWith('auth')) return 'auth';
  if (t.startsWith('location') || t === 'purge' || t.startsWith('5g.')) return 'location';
  if (t.startsWith('ims') || t === 'pcscf.restoration') return 'ims';
  if (t.startsWith('device') || t.startsWith('imei')) return 'device';
  if (t.startsWith('policy') || t.startsWith('usage')) return 'policy';
  if (t.startsWith('sms') || t === 'ussd') return 'messaging';
  return 'provisioning';
}
function eventPill(e) {
  const bad = e.type.endsWith('failure') || (e.result && e.result !== 'ok');
  const warn = ['usage.exhausted', 'device.change', 'pcscf.restoration'].includes(e.type);
  return h('span', { class: 'pill ' + (bad ? 'bad' : warn ? 'warn' : 'info') }, EVENT_LABELS[e.type] || e.type);
}
function eventDetail(e) {
  const d = e.data || {};
  const parts = Object.entries(d).filter(([, v]) => v !== '' && v !== null && v !== undefined && v !== false)
    .map(([k, v]) => h('span', { class: 'chip' }, `${k.replace(/_/g, ' ')} ${typeof v === 'object' ? JSON.stringify(v) : v}`));
  if (e.result && e.result !== 'ok') parts.unshift(h('span', { class: 'chip' }, e.result));
  return parts.length ? h('div', { class: 'chips' }, parts) : none();
}
function eventsTable(items, { subscriber = false, empty = 'No events yet.' } = {}) {
  const cols = [{ label: 'Time', render: (e) => h('span', { title: fmt.time(e.time) }, fmt.ago(e.time)) }, { label: 'Event', render: eventPill }];
  if (!subscriber) cols.push({ label: 'Subscriber', render: (e) => e.imsi ? h('span', { class: 'mono' }, e.imsi) : none() }, { label: 'Member', render: (e) => memberName(e.member_id) });
  cols.push({ label: 'Interface', render: (e) => e.interface ? h('span', { class: 'chip mono' }, e.interface) : none() },
    { label: 'Node', render: (e) => e.node ? h('span', { class: 'mono' }, e.node) : none() }, { label: 'Details', render: eventDetail });
  return table(cols, items, { empty, onRow: subscriber ? null : (e) => { if (e.imsi) location.hash = '#/subscriber/' + e.imsi + '/activity'; } });
}
function liveStream(query, onEvent) {
  if (typeof EventSource === 'undefined') return null;
  const es = new EventSource('/api/v1/events/stream' + (query ? '?' + query : ''));
  Object.keys(EVENT_LABELS).forEach((t) => es.addEventListener(t, (m) => { try { onEvent(JSON.parse(m.data)); } catch { /* ignore */ } }));
  state.streams = state.streams || [];
  state.streams.push(es);
  return es;
}

async function subActivity(body, sub) {
  let items = (await api.get(`/api/v1/subscribers/${enc(sub.imsi)}/events?limit=200`)).items;
  const list = h('div');
  const live = h('span', { class: 'pill info' }, 'Live');
  const draw = () => list.replaceChildren(eventsTable(items, { subscriber: true, empty: 'No activity recorded for this subscriber yet. Authentications, location updates, registrations, device changes, data sessions, SMS and USSD appear here.' }));
  draw();
  liveStream('imsi=' + enc(sub.imsi), (e) => { items = [e, ...items].slice(0, 500); draw(); });
  body.replaceChildren(h('div', { class: 'section-head' }, h('div', null, h('h2', null, 'Activity'),
    h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Everything this site saw for the subscriber, newest first. New events appear as they happen.')), live), list);
}

function usageCard(sub, u) {
  const pct = u.quota ? Math.min(100, Math.round(u.used / u.quota * 100)) : 0;
  return card('Fair usage', kv([['Policy', u.policy.name], ['Used this period', `${fmtGB(u.used)} of ${fmtGB(u.quota)} (${pct} percent)`],
    ['Period', `${fmt.time(u.period_start)} to ${fmt.time(u.period_end)}`],
    ['State', u.exhausted ? h('span', { class: 'pill warn' }, u.policy.block ? 'blocked' : 'throttled') : statusPill('active')],
    ['After the allowance', u.policy.block ? 'New data sessions are refused' : `${fmt.mbps(u.policy.throttle_dl)} down, ${fmt.mbps(u.policy.throttle_ul)} up`]]),
  h('div', { class: 'meter', role: 'progressbar', 'aria-valuenow': pct, 'aria-valuemin': 0, 'aria-valuemax': 100 }, h('span', { style: `width:${pct}%` })));
}
function fmtGB(n) { return n >= 1e9 ? `${(n / 1e9).toLocaleString('en-GB', { maximumFractionDigits: 2 })} GB` : `${(n / 1e6).toLocaleString('en-GB', { maximumFractionDigits: 1 })} MB`; }

PAGES.activity = async (page) => {
  const q = { group: '', member: '' };
  let items = (await api.get('/api/v1/events?limit=300')).items;
  const list = h('div');
  const groupF = sel('group', '', EVENT_GROUPS);
  const memberF = memberSelect('member', '', { all: true });
  const draw = () => list.replaceChildren(eventsTable(items.filter((e) => (!q.group || eventGroup(e.type) === q.group) && (!q.member || e.member_id === q.member)),
    { empty: 'No events match. Events appear here as phones authenticate, attach, register, change device, start data sessions, send SMS or use USSD.' }));
  groupF.onchange = () => { q.group = groupF.value; draw(); };
  memberF.onchange = () => { q.member = memberF.value; draw(); };
  page.replaceChildren(phead({ eyebrow: 'Live operations', title: 'Activity',
    lead: 'Signalling and provisioning events from every interface: S6a, GSUP, Cx, SWx, 5G and the PCRF. The list updates live; select a row to open the subscriber. Webhooks deliver the same events to your own systems.' }),
  h('main', null, h('div', { class: 'shell' }, h('div', { class: 'toolbar' }, groupF, memberF, h('span', { class: 'pill info' }, 'Live')), list)));
  draw();
  liveStream('', (e) => { items = [e, ...items].slice(0, 1000); draw(); });
};

async function fairUsageTab(body) {
  const r = await api.get('/api/v1/usage-policies');
  body.replaceChildren(h('p', { class: 'muted' }, 'A fair usage policy gives subscribers a data allowance per day, week or month. The PCRF counts usage through Gx usage monitoring at every site; once the allowance is used the APN-AMBR drops to the throttle rate, or new sessions are refused, until the next period. Assign a policy on the subscriber profile.'),
    table([{ label: 'Policy', render: (u) => h('b', null, u.name) }, { label: 'Id', render: (u) => h('span', { class: 'mono' }, u.id) }, { label: 'Member', render: (u) => memberName(u.member_id) },
      { label: 'Period', key: 'period' }, { label: 'Allowance', render: (u) => fmtGB(u.quota_bytes) },
      { label: 'Afterwards', render: (u) => u.block ? 'blocked' : `${fmt.mbps(u.throttle_dl)} / ${fmt.mbps(u.throttle_ul)}` },
      { label: 'APNs', render: (u) => (u.apns || []).join(', ') || 'all' }, { label: 'Status', render: (u) => statusPill(u.enabled ? 'active' : 'suspended') }],
    r.items, { onRow: editUsagePolicy, empty: 'No fair usage policies yet.' }));
}

function editUsagePolicy(u) {
  const isNew = !u;
  u = u || { period: 'monthly', reset_day: 1, quota_bytes: 50e9, throttle_dl: 1e6, throttle_ul: 512e3, enabled: true, member_id: state.me.member_id || '' };
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Policy id', inp('id', u.id, { disabled: !isNew, placeholder: 'e.g. lodestar-50gb' })), field('Name', inp('name', u.name, { placeholder: '50 GB a month' })),
    field('Member', memberSelect('member_id', u.member_id)), field('Period', sel('period', u.period, [['daily', 'Daily'], ['weekly', 'Weekly (from Monday)'], ['monthly', 'Monthly']])),
    field('Monthly reset day', num('reset_day', u.reset_day || 1, { min: 1, max: 28 })), field('Allowance (GB)', num('quota', u.quota_bytes / 1e9, { step: '0.1' })),
    field('Throttled downlink (Mbps)', num('tdl', u.throttle_dl / 1e6, { step: '0.1' })), field('Throttled uplink (Mbps)', num('tul', u.throttle_ul / 1e6, { step: '0.1' })),
    field('APNs counted', inp('apns', (u.apns || []).join(', '), { placeholder: 'all APNs' }), 'APN names, comma separated; empty counts every APN')),
  h('div', { class: 'chips' }, chk('block', u.block, 'Refuse new sessions instead of throttling'), chk('enabled', u.enabled, 'Enabled')));
  modal(isNew ? 'New fair usage policy' : `Policy ${u.name}`, f, (close) => [
    !isNew && canWrite() && btn('Delete', 'btn-danger', () => confirmBox('Delete policy?', `${u.name} can only be deleted when no subscriber uses it.`, 'Delete', async () => { await act(() => api.del(`/api/v1/usage-policies/${enc(u.id)}`), 'Policy deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), canWrite() && btn('Save policy', 'btn-blue', async () => {
      const n = (k) => Number(val(f, k) || 0);
      const body = { id: val(f, 'id') || u.id, name: val(f, 'name'), member_id: val(f, 'member_id'), period: val(f, 'period'), reset_day: n('reset_day'),
        quota_bytes: Math.round(n('quota') * 1e9), throttle_dl: Math.round(n('tdl') * 1e6), throttle_ul: Math.round(n('tul') * 1e6),
        apns: val(f, 'apns').split(',').map((x) => x.trim()).filter(Boolean), block: val(f, 'block'), enabled: val(f, 'enabled') };
      await act(() => isNew ? api.post('/api/v1/usage-policies', body) : api.put(`/api/v1/usage-policies/${enc(u.id)}`, body), 'Policy saved'); close(); route();
    })]);
}

const USSD_HANDLERS = [['own-msisdn', 'Own number'], ['own-imsi', 'Own IMSI'], ['own-info', 'Number, IMSI and network'], ['echo', 'Echo (testing)']];
async function ussdTab(body) {
  const r = await api.get('/api/v1/ussd-routes');
  const target = (x) => x.action === 'internal' ? (USSD_HANDLERS.find(([k]) => k === x.handler)?.[1] || x.handler) : x.action === 'euse' ? h('span', { class: 'mono' }, x.euse) : h('span', { class: 'mono' }, x.url);
  body.replaceChildren(h('p', { class: 'muted' }, 'USSD codes dialled on 2G and 3G (and LTE through SGs) reach Hyperion over GSUP. Each code prefix goes to a built-in answer, an external USSD entity connected over GSUP, or your own HTTP application, which can run menus. Member codes win over federation-wide ones and the longest prefix wins.'),
    table([{ label: 'Code prefix', render: (x) => h('b', { class: 'mono' }, x.prefix) }, { label: 'Member', render: (x) => memberName(x.member_id) },
      { label: 'Handled by', render: (x) => ({ internal: 'Built in', euse: 'USSD entity', http: 'HTTP application' }[x.action] || x.action) }, { label: 'Target', render: target },
      { label: 'Description', key: 'description' }, { label: 'Status', render: (x) => statusPill(x.enabled ? 'active' : 'suspended') }],
    r.items, { onRow: editUSSDRoute, empty: 'No USSD codes yet. Add *#100# with the own number answer to get started.' }));
}

function editUSSDRoute(x) {
  const isNew = !x;
  x = x || { action: 'internal', handler: 'own-msisdn', enabled: true, member_id: state.me.member_id || '' };
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Route id', inp('id', x.id, { disabled: !isNew, placeholder: 'e.g. own-number' })), field('Code prefix', inp('prefix', x.prefix, { class: 'mono', placeholder: '*#100#' })),
    field('Member', memberSelect('member_id', x.member_id, { global: true })),
    field('Handled by', sel('action', x.action, [['internal', 'Built-in answer'], ['euse', 'USSD entity over GSUP'], ['http', 'HTTP application']])),
    field('Built-in answer', sel('handler', x.handler || 'own-msisdn', USSD_HANDLERS)), field('USSD entity IPA name', inp('euse', x.euse, { class: 'mono', placeholder: 'foobar-00-00-00-00-00-00' })),
    field('Application URL', inp('url', x.url, { class: 'mono', placeholder: 'https://ussd.example/app' })),
    field('Signing secret', h('input', { type: 'password', name: 'secret', autocomplete: 'new-password', placeholder: x.secret_set ? 'Leave blank to keep the current secret' : 'Optional' }),
      'Requests carry X-Hyperion-Signature, HMAC-SHA256 over the timestamp and body'),
    field('Timeout (ms)', num('timeout_ms', x.timeout_ms || '', { placeholder: '5000' })), field('Description', inp('description', x.description))),
  h('p', { class: 'muted' }, 'HTTP applications receive JSON with session_id, imsi, msisdn, member, code, input and state, and answer JSON with text and end, or plain text starting with CON to continue or END to finish.'),
  chk('enabled', x.enabled, 'Enabled'));
  modal(isNew ? 'New USSD code' : `USSD code ${x.prefix}`, f, (close) => [
    !isNew && canWrite() && btn('Delete', 'btn-danger', () => confirmBox('Delete USSD code?', `Dialling ${x.prefix} will no longer reach this handler.`, 'Delete', async () => { await act(() => api.del(`/api/v1/ussd-routes/${enc(x.id)}`), 'USSD code deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), canWrite() && btn('Save', 'btn-blue', async () => {
      const body = { id: val(f, 'id') || x.id, prefix: val(f, 'prefix'), member_id: val(f, 'member_id'), action: val(f, 'action'), handler: val(f, 'handler'), euse: val(f, 'euse'),
        url: val(f, 'url'), secret: $('[name=secret]', f).value, timeout_ms: Number(val(f, 'timeout_ms') || 0), description: val(f, 'description'), enabled: val(f, 'enabled') };
      await act(() => isNew ? api.post('/api/v1/ussd-routes', body) : api.put(`/api/v1/ussd-routes/${enc(x.id)}`, body), 'USSD code saved'); close(); route();
    })]);
}

async function webhooksTab(body) {
  const r = await api.get('/api/v1/webhooks');
  body.replaceChildren(h('div', { class: 'section-head' }, h('div', null, h('h2', null, 'Webhooks'),
    h('p', { class: 'muted', style: 'margin:4px 0 0' }, 'Deliver subscriber events to your own systems as signed JSON. Each request carries X-Hyperion-Event, X-Hyperion-Timestamp and X-Hyperion-Signature (HMAC-SHA256 over the timestamp and body). Failed deliveries are retried twice.')),
  btn('New webhook', 'btn-lime', () => editWebhook())),
  table([{ label: 'Name', render: (w) => h('b', null, w.name) }, { label: 'URL', render: (w) => h('span', { class: 'mono' }, w.url) }, { label: 'Scope', render: (w) => memberName(w.member_id) },
    { label: 'Events', render: (w) => h('div', { class: 'chips' }, (w.events || []).map((e) => h('span', { class: 'chip' }, e === '*' ? 'All events' : EVENT_LABELS[e] || e))) },
    { label: 'Status', render: (w) => statusPill(w.enabled ? 'active' : 'suspended') },
    { label: '', render: (w) => h('div', { class: 'btn-row' }, btn('Send test', 'btn-ghost btn-sm', async (ev) => { ev.stopPropagation(); const d = await act(() => api.post(`/api/v1/webhooks/${enc(w.id)}/test`)); if (d) toast(d.error ? `Test failed: ${d.error}` : `Test delivered with HTTP ${d.status}`, d.error ? 'err' : 'ok'); }),
      btn('Deliveries', 'btn-ghost btn-sm', (ev) => { ev.stopPropagation(); webhookDeliveries(w); })) }],
  r.items, { onRow: editWebhook, empty: 'No webhooks yet.' }));
}

async function webhookDeliveries(w) {
  const r = await api.get(`/api/v1/webhooks/${enc(w.id)}/deliveries`);
  modal(`Deliveries for ${w.name}`, table([{ label: 'Time', render: (d) => fmt.time(d.time) }, { label: 'Event', render: (d) => EVENT_LABELS[d.event] || d.event },
    { label: 'Subscriber', render: (d) => d.imsi ? h('span', { class: 'mono' }, d.imsi) : none() }, { label: 'Result', render: (d) => d.error ? h('span', { class: 'pill bad' }, d.error) : h('span', { class: 'pill ok' }, `HTTP ${d.status}`) },
    { label: 'Attempts', key: 'attempts', cls: 'num' }, { label: 'Time taken', render: (d) => `${fmt.n(d.ms)} ms` }], r.items, { empty: 'Nothing delivered since this site started.' }),
  (close) => [btn('Close', 'btn-ghost', close)]);
}

async function editWebhook(w) {
  const isNew = !w;
  w = w || { events: ['*'], enabled: true, member_id: state.me.member_id || '' };
  const types = (await api.get('/api/v1/events/types')).items;
  const f = h('form', { class: 'form' }, h('div', { class: 'form-grid' },
    field('Webhook id', inp('id', w.id, { disabled: !isNew, placeholder: 'e.g. crm' })), field('Name', inp('name', w.name, { placeholder: 'CRM device changes' })),
    field('Scope', memberSelect('member_id', w.member_id, { global: true })), field('URL', inp('url', w.url, { class: 'mono', placeholder: 'https://hooks.example/hyperion' })),
    field('Signing secret', h('input', { type: 'password', name: 'secret', autocomplete: 'new-password', placeholder: w.secret_set ? 'Leave blank to keep the current secret' : 'Recommended' }))),
  field('Events', h('div', { class: 'chips' }, chk('ev', (w.events || []).includes('*'), 'All events', { value: '*' }),
    types.map((t) => chk('ev', (w.events || []).includes(t), EVENT_LABELS[t] || t, { value: t })))),
  chk('enabled', w.enabled, 'Enabled'));
  modal(isNew ? 'New webhook' : `Webhook ${w.name}`, f, (close) => [
    !isNew && btn('Delete', 'btn-danger', () => confirmBox('Delete webhook?', `${w.name} stops receiving events.`, 'Delete', async () => { await act(() => api.del(`/api/v1/webhooks/${enc(w.id)}`), 'Webhook deleted'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close), btn('Save webhook', 'btn-blue', async () => {
      const body = { id: val(f, 'id') || w.id, name: val(f, 'name'), member_id: val(f, 'member_id'), url: val(f, 'url'), secret: $('[name=secret]', f).value,
        events: checkedValues(f, 'ev'), enabled: val(f, 'enabled') };
      await act(() => isNew ? api.post('/api/v1/webhooks', body) : api.put(`/api/v1/webhooks/${enc(w.id)}`, body), 'Webhook saved'); close(); route();
    })]);
}

boot();
