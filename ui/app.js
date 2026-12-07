'use strict';
// Dashboard for the Zoraxy Traffic Analytics plugin.
// Every value shown here comes from request data that a visitor controls, so
// text is only ever written with textContent, never as HTML.

const OUTCOMES = ['Served', 'Client error (4xx)', 'Server error (5xx)', 'Blocked by Zoraxy'];
const OUTCOME_KEYS = ['served', 'client error', 'server error', 'blocked'];
const RANGE_LABEL = { '30m': 'Last 30 minutes', '1h': 'Last hour', '24h': 'Day', '7d': 'Week', '30d': 'Month' };

const CARDS = [
  ['host', 'Hosts (origin)'], ['path', 'Requested paths'], ['cc', 'Countries'], ['city', 'Cities'], ['ip', 'Client IPs'],
  ['ref', 'Referrers'], ['dev', 'Devices'], ['br', 'Browsers and clients'], ['os', 'Operating systems'],
  ['status', 'Status codes'], ['outcome', 'Outcome'], ['class', 'Zoraxy rule'], ['method', 'Methods'],
  ['bot', 'Bots and tools'], ['port', 'Destination ports'], ['proto', 'Protocol'], ['sch', 'Scheme'],
  ['via', 'Arrived via'], ['edge', 'Cloudflare edge'], ['lang', 'Languages'], ['src', 'Data source'],
];
const DIM_NAME = Object.fromEntries(CARDS);

const STATUS_TEXT = { 0: 'no log line', 200: 'OK', 201: 'Created', 204: 'No Content', 206: 'Partial Content',
  301: 'Moved Permanently', 302: 'Found', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect',
  400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
  418: "I'm a teapot", 429: 'Too Many Requests', 444: 'No Response', 499: 'Client Closed', 500: 'Internal Server Error',
  502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout', 521: 'Web Server Is Down' };
const SRC_TEXT = { log: 'Access log only', both: 'Access log + headers', sniff: 'Headers only (no log line)' };

const MAP_CITIES = 200;    // city dots drawn; the server sends this many
const OTHER = '(other)';   // the server's row for values past its limit
const CARD_ROWS = 10;      // rows in a card; an expanded card shows up to 200 (set by the server)
const FEED_ROWS = 400;     // rows kept in the live list
const HISTORY_ROWS = 300;  // rows in the list of a Day, Week or Month
const MAX_SHIFT = 400;     // periods the server lets one page back
const MAX_DAYS = 31;       // the longest date range the server takes
const PULSE_MAX_AGE = 8000; // ms: older requests get no ring on the map
const FEED_EVERY = 2000, SUMMARY_EVERY = 5000, STATUS_EVERY = 15000; // ms
const SLOW_TICKS = 6;      // summary ticks between refreshes of Day, Week and Month
const HOUR_MS = 3600000, DAY_MS = 24 * HOUR_MS;
const framed = window.self !== window.top;

// ---------- page state ----------
// expanded: card dimension -> true. gen counts view changes, so an answer to a
// request made for an earlier view can be told apart and dropped. from and to
// (ms, to not included) are a period chosen by a bar of the chart or by dates;
// 0 while a range is on show, and range and shift are then the view to go back to.
const state = { range: '30m', shift: 0, from: 0, to: 0, filters: {}, q: '', paused: false, seq: 0, boot: 0, expanded: {}, gen: 0 };
let lastSummary = null;  // the summary on show
let shownGen = -1;       // the view (state.gen) that lastSummary is for
let skew = 0;            // ms the plugin's clock is ahead of this browser's
const serverNow = () => Date.now() + skew;
let keptDays = 0;        // days the plugin keeps, once the status has said
let chartHover = null;   // { t: bucket start, clientX, clientY } while the mouse is on a column
let chartWidth = 0;      // the width the chart was last drawn at
let viewCtl = new AbortController(); // ends the requests of a view that was left

const nf = new Intl.NumberFormat();
const nfCompact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const dtf = (o) => new Intl.DateTimeFormat(undefined, o);
const FMT = {
  hm: dtf({ hour: '2-digit', minute: '2-digit' }),
  hms: dtf({ hour: '2-digit', minute: '2-digit', second: '2-digit' }),
  hmDate: dtf({ hour: '2-digit', minute: '2-digit', day: 'numeric', month: 'short' }),
  clock: dtf({ hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }),
  day: dtf({ day: 'numeric', month: 'short' }),
  dayYear: dtf({ day: 'numeric', month: 'short', year: 'numeric' }),
  weekday: dtf({ weekday: 'short', day: 'numeric' }),
  weekdayMonth: dtf({ weekday: 'short', day: 'numeric', month: 'short' }),
  weekdayYear: dtf({ weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }),
  monthYear: dtf({ month: 'short', year: 'numeric' }),
};
let regionNames = null;
try { regionNames = new Intl.DisplayNames(undefined, { type: 'region' }); } catch (e) { /* older browsers */ }

const $ = (id) => document.getElementById(id);
// setText writes only when the text changed: an unchanged status is then not
// announced again by screen readers, and a selection in it survives a refresh.
function setText(node, text) { if (node.textContent !== text) node.textContent = text; }
const hostPort = (e) => e.h + (e.port ? ':' + e.port : '');
const pathQuery = (e) => e.p + (e.q ? '?' + e.q : '');

function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of kids) if (c != null) n.append(c);
  return n;
}
function svg(tag, attrs) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  return n;
}

function flag(cc) {
  if (!/^[A-Z]{2}$/.test(cc)) return '';
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65)) + ' ';
}
function countryName(cc) {
  if (!cc) return 'Unknown';
  if (cc === 'LAN') return 'Local network';
  let name = cc;
  try { if (regionNames) name = regionNames.of(cc) || cc; } catch (e) { /* not a region code */ }
  return flag(cc) + name;
}
function label(dim, k) {
  if (k === OTHER) return OTHER;
  switch (dim) {
    case 'cc': return countryName(k);
    case 'city': { // "Sydney, New South Wales, AU"
      const i = k.lastIndexOf(', ');
      return i > 0 && /^[A-Z]{2}$/.test(k.slice(i + 2)) ? flag(k.slice(i + 2)) + k.slice(0, i) : k;
    }
    case 'status': return STATUS_TEXT[k] ? k + ' ' + STATUS_TEXT[k] : k;
    case 'dev': case 'via': return k.charAt(0).toUpperCase() + k.slice(1);
    case 'outcome': return OUTCOMES[OUTCOME_KEYS.indexOf(k)] || k;
    case 'src': return SRC_TEXT[k] || k;
    default: return k;
  }
}

// ---------- state in the URL fragment, so a reload keeps the view ----------
function saveHash() {
  const p = new URLSearchParams();
  p.set('range', state.range);
  if (state.shift) p.set('shift', state.shift);
  if (isCustom()) { p.set('from', state.from); p.set('to', state.to); }
  if (state.q) p.set('q', state.q);
  for (const [k, v] of Object.entries(state.filters)) p.set('f.' + k, v);
  history.replaceState(null, '', '#' + p.toString());
}
function loadHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  if (Object.hasOwn(RANGE_LABEL, p.get('range'))) state.range = p.get('range');
  state.shift = Math.min(MAX_SHIFT, Math.max(0, parseInt(p.get('shift') || '0', 10) || 0));
  const from = Number(p.get('from')), to = Number(p.get('to'));
  if (Number.isSafeInteger(from) && Number.isSafeInteger(to) && from > 0 && to > from && to - from <= MAX_DAYS * DAY_MS + HOUR_MS) {
    state.from = from; state.to = to;
  }
  state.q = p.get('q') || '';
  for (const [k, v] of p) if (k.startsWith('f.') && Object.hasOwn(DIM_NAME, k.slice(2))) state.filters[k.slice(2)] = v;
}
function query(extra) {
  const tz = -new Date().getTimezoneOffset(); // minutes east of UTC, as of now
  const p = new URLSearchParams(isCustom() ? { from: state.from, to: state.to, tz } : { range: state.range, shift: state.shift, tz });
  if (state.q) p.set('q', state.q);
  for (const [k, v] of Object.entries(state.filters)) p.set('f.' + k, v);
  for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
  return p.toString();
}
async function getJSON(url, signal) {
  const r = await fetch(url, { cache: 'no-store', credentials: 'same-origin', signal });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}
// api asks about the current view. Its requests end when the view changes, so
// the server stops reading for an answer nobody is waiting for.
const api = (path, extra) => getJSON('api/' + path + '?' + query(extra), viewCtl.signal);

// ---------- header, chips ----------
function renderControls() {
  for (const b of $('ranges').querySelectorAll('button[data-range]')) {
    b.setAttribute('aria-pressed', String(!isCustom() && b.dataset.range === state.range));
  }
  $('dates').setAttribute('aria-pressed', String(isCustom()));
  renderPaging();
  // not while it is being typed in: writing the value back would eat a space just typed
  if (document.activeElement !== $('search')) $('search').value = state.q;
  $('export').href = 'api/export.csv?' + query();
  const chips = $('chips');
  chips.replaceChildren();
  if (isCustom()) {
    const back = RANGE_LABEL[state.range] + (state.shift ? ', ' + state.shift + (state.shift === 1 ? ' period' : ' periods') + ' back' : '');
    chips.append(el('button', { class: 'chip', title: 'Remove the time filter and go back to the view you came from (' + back + ')', onclick: clearCustom },
      el('b', { text: 'Time: ' }), spanText(state.from, state.to)));
  }
  for (const [k, v] of Object.entries(state.filters)) {
    chips.append(el('button', { class: 'chip', title: 'Remove this filter', onclick: () => { delete state.filters[k]; changed(); } },
      el('b', { text: DIM_NAME[k] + ': ' }), label(k, v)));
  }
  if (state.q) {
    chips.append(el('button', { class: 'chip', title: 'Remove the search', onclick: () => { state.q = ''; changed(); } },
      el('b', { text: 'Search: ' }), state.q));
  }
  $('pause').hidden = !isLive();
  $('feedTitle').textContent = isLive() ? 'Live requests' : 'Latest requests in this period';
}
// Earlier and Later: a range pages by whole periods, a chosen period by its own length.
function renderPaging() {
  const now = serverNow();
  $('next').disabled = isCustom() ? state.to > now : state.shift === 0;
  $('prev').disabled = isCustom() ? keptDays > 0 && state.from <= now - keptDays * DAY_MS : state.shift >= MAX_SHIFT;
}
const isLive = () => !isCustom() && state.shift === 0 && (state.range === '30m' || state.range === '1h');

// ---------- a period chosen by its start and end ----------
const isCustom = () => state.from > 0;
// isOver: the numbers on show are final, so they need no more refreshing. The
// plugin says so a few minutes after the period ends, once requests that are
// recorded late have come in.
const isOver = () => shownGen === state.gen && !!lastSummary.final;
const isMidnight = (ms) => { const d = new Date(ms); return !d.getHours() && !d.getMinutes() && !d.getSeconds() && !d.getMilliseconds(); };
// addDays moves by calendar days, so a day of 23 or 25 hours stays a whole day.
const addDays = (ms, n) => { const d = new Date(ms); return new Date(d.getFullYear(), d.getMonth(), d.getDate() + n).getTime(); };
function ymd(ms) { // the value of a date input
  const d = new Date(ms);
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}
function parseYmd(s) {
  const m = /^(\d{4})-(\d\d)-(\d\d)$/.exec(s);
  return m ? new Date(+m[1], m[2] - 1, +m[3]).getTime() : NaN;
}
// spanText names a period: whole days by their dates, anything shorter by its times.
function spanText(from, to) {
  if (isMidnight(from) && isMidnight(to)) {
    const last = addDays(to, -1);
    return last === from ? FMT.weekdayYear.format(from) : FMT.day.format(from) + ' to ' + FMT.dayYear.format(last);
  }
  const f = from % 60000 || to % 60000 ? FMT.hms : FMT.hm; // seconds only when it has them
  if (addDays(from, 0) === addDays(to - 1, 0)) return FMT.weekdayYear.format(from) + ', ' + f.format(from) + ' to ' + f.format(to);
  return FMT.day.format(from) + ', ' + f.format(from) + ' to ' + FMT.dayYear.format(to) + ', ' + f.format(to);
}
// setCustom shows a chosen period: by Show, an arrow or a bar of the chart, so the date range panel takes
// its dates also over dates being chosen there.
function setCustom(from, to) {
  if (from !== state.from || to !== state.to) { state.from = from; state.to = to; state.expanded = {}; changed(); }
  fillDates(true);
}
function clearCustom() { followDates(); state.from = state.to = 0; state.expanded = {}; changed(); }
// moveCustom shows the period just before (-1) or after (+1) the one on show.
function moveCustom(dir) {
  let { from, to } = state;
  if (isMidnight(from) && isMidnight(to)) { // whole days stay whole across a clock change
    const days = Math.round((to - from) / DAY_MS) * dir;
    from = addDays(from, days); to = addDays(to, days);
  } else {
    const span = (to - from) * dir;
    from += span; to += span;
  }
  setCustom(from, to);
}
// The date range panel. It opens with the dates of the view on show and stays open, its dates following
// the view (Show, the arrows, a bar of the chart), until it is closed or a range is chosen.
let datesFilled = '';    // the dates last written into the panel
let datesEdited = false; // dates have been typed or picked there since
// followDates makes the panel take the dates of the next view, also over dates being chosen there: the view
// was moved on purpose. A range's dates come with its summary.
function followDates() { datesFilled = ''; datesEdited = false; }
// fillDates writes the dates of the view on show into the open panel. A refresh writes them only when they
// changed and nothing has been typed or picked there; force (opening, a period chosen) writes them anyway.
function fillDates(force) {
  if ($('datesForm').hidden) return;
  const now = serverNow();
  const max = ymd(now), min = keptDays ? ymd(now - keptDays * DAY_MS) : '';
  for (const id of ['dFrom', 'dTo']) { // only when changed: Chrome lays a date field out again and drops what is half-typed
    if ($(id).max !== max) $(id).max = max;
    if ($(id).min !== min) $(id).min = min;
  }
  let from = now, to = now + 1;
  if (isCustom()) ({ from, to } = state);
  else if (lastSummary && (force || shownGen === state.gen)) { from = lastSummary.from; to = Math.min(lastSummary.to, now + 1); }
  else if (!force) return;
  const a = ymd(from), b = ymd(Math.max(from, to - 1));
  if (!force && (datesEdited || a + ' ' + b === datesFilled)) return;
  // opened before the summary of the range on show came: its dates replace these when it comes
  datesFilled = !isCustom() && shownGen !== state.gen ? '' : a + ' ' + b;
  datesEdited = false;
  for (const [id, v] of [['dFrom', a], ['dTo', b]]) { $(id).value = v; $(id).setCustomValidity(''); }
}
function showDates(open) {
  $('datesForm').hidden = !open;
  $('dates').setAttribute('aria-expanded', String(open));
  if (!open) return;
  fillDates(true);
  $('dFrom').focus();
}
// applyDates shows the dates chosen. The date range is not a <form>: Zoraxy shows this page in a frame
// sandboxed without allow-forms, where a form is never submitted and its submit event never fires.
function applyDates() {
  for (const id of ['dFrom', 'dTo']) if (!$(id).reportValidity()) return;
  let a = parseYmd($('dFrom').value), b = parseYmd($('dTo').value);
  if (Number.isNaN(a) || Number.isNaN(b)) return;
  if (b < a) [a, b] = [b, a];
  const to = addDays(b, 1);
  if (Math.round((to - a) / DAY_MS) > MAX_DAYS) {
    $('dTo').setCustomValidity('Choose at most ' + MAX_DAYS + ' days.');
    $('dTo').reportValidity();
    return;
  }
  setCustom(a, to); // dates given the wrong way round, or the same period again, read as shown
}
function initDates() {
  $('dates').addEventListener('click', () => showDates($('datesForm').hidden));
  $('datesShow').addEventListener('click', applyDates);
  $('datesClose').addEventListener('click', () => { showDates(false); $('dates').focus(); });
  $('datesForm').addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') { showDates(false); $('dates').focus(); }
    else if (ev.key === 'Enter' && ev.target.tagName === 'INPUT') { ev.preventDefault(); applyDates(); }
  });
  $('datesForm').addEventListener('input', () => { datesEdited = true; $('dTo').setCustomValidity(''); });
}

function setFilter(dim, value) {
  if (state.filters[dim] === value) delete state.filters[dim]; else state.filters[dim] = value;
  changed();
}
function setPaused(on) {
  state.paused = on;
  $('pause').textContent = on ? 'Resume' : 'Pause';
  $('pause').setAttribute('aria-pressed', String(on));
}
function changed() {
  saveHash();
  setPaused(false); // a new view starts with a fresh list
  renderControls();
  state.gen++; // answers to earlier requests are now stale and get dropped
  viewCtl.abort();
  viewCtl = new AbortController();
  state.seq = 0;
  if (mapHover.key) { stopMapLoad(); mapHover.events = null; } // the open popup's list is for the old view
  $('feed').tBodies[0].replaceChildren();
  refresh();
  loadFeed();
}

// ---------- tiles ----------
function pct(n, total) { return total ? (100 * n / total).toFixed(n * 10 < total && n ? 1 : 0) + '%' : '0%'; }
function renderTiles(d) {
  const t = d.total;
  const tiles = [];
  if (!isCustom() && state.shift === 0) {
    tiles.push(['Active visitors', nf.format(d.active_ips_5m), 'client IPs, last 5 minutes']);
    tiles.push(['Requests per minute', nf.format(d.req_last_min), 'last 60 seconds']);
  }
  tiles.push(['Requests', nf.format(t), periodName()]);
  // past the server's limit the rest are counted together, so the figure is a floor
  tiles.push(['Unique client IPs', nf.format(d.unique_ips) + (d.unique_ips_capped ? '+' : ''), periodName()]);
  tiles.push(['Blocked by Zoraxy', nf.format(d.out[3]), pct(d.out[3], t) + ' of requests']);
  tiles.push(['Errors', nf.format(d.out[1] + d.out[2]), nf.format(d.out[1]) + ' 4xx, ' + nf.format(d.out[2]) + ' 5xx']);
  tiles.push(['Bots and tools', pct(d.bots, t), nf.format(d.bots) + ' requests']);
  $('tiles').replaceChildren(...tiles.map(([k, v, s]) =>
    el('div', { class: 'tile' }, el('div', { class: 'k', text: k }), el('div', { class: 'v', text: v }), el('div', { class: 's', text: s }))));
}
function periodName() { return isCustom() || state.shift ? 'selected period' : RANGE_LABEL[state.range].toLowerCase().replace(/^(day|week|month)$/, 'last $1'); }

const fmtTime = (ms, withDate) => (withDate ? FMT.hmDate : FMT.hm).format(ms);
// Daily bars are cut at today's UTC offset. Across a clock change a bar then
// starts at 23:00 or 01:00, so a day is named by the middle of its bar.
const dayOf = (bucketStart) => bucketStart + DAY_MS / 2;
function renderPeriod(d) {
  if (d.range === 'custom') { setText($('period'), ''); return; } // the Time chip names it
  const daily = d.bucket >= DAY_MS;
  const txt = daily
    ? FMT.day.format(dayOf(d.from)) + ' to ' + FMT.dayYear.format(state.shift ? d.to - DAY_MS / 2 : d.to - 1)
    : fmtTime(d.from, true) + ' to ' + fmtTime(d.to, true);
  setText($('period'), RANGE_LABEL[d.range] + ': ' + txt);
}

// ---------- chart: stacked bars by outcome ----------
function bucketLabel(d, t) {
  if (d.bucket >= DAY_MS) return FMT.weekdayMonth.format(dayOf(t));
  if (d.bucket >= HOUR_MS) return fmtTime(t, true) + ' to ' + fmtTime(t + d.bucket);
  if (d.bucket === 60000) return fmtTime(t);
  if (d.bucket === 1000) return FMT.hms.format(t);
  const f = d.bucket < 60000 ? FMT.hms : FMT.hm;
  return f.format(t) + ' to ' + f.format(t + d.bucket);
}
// byDays: hourly bars over several days are labelled once a day, at midnight.
const byDays = (d) => d.range === '7d' || (d.range === 'custom' && d.bucket === HOUR_MS && d.series.length > 48);
function axisLabel(d, t) {
  if (d.bucket >= DAY_MS) return FMT.day.format(dayOf(t));
  if (d.range === '7d' || (d.range === 'custom' && d.bucket === HOUR_MS && new Date(t).getHours() === 0)) return FMT.weekday.format(t);
  if (d.bucket < 60000) return FMT.hms.format(t);
  return fmtTime(t);
}
// The y axis has four steps of 1, 2 or 5 times a power of ten, so every grid
// line is a whole, round number.
function axisStep(max) {
  const raw = Math.max(1, max / 4);
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  for (const m of [1, 2, 5]) if (raw <= m * p) return m * p;
  return 10 * p;
}
function bucketName(d) {
  if (d.bucket >= DAY_MS) return 'day';
  if (d.bucket >= HOUR_MS) return 'hour';
  if (d.bucket >= 60000) return d.bucket === 60000 ? 'minute' : d.bucket / 60000 + ' minutes';
  return d.bucket === 1000 ? 'second' : d.bucket / 1000 + ' seconds';
}
// canZoom: a bar can be clicked to show only its time (not when it is already all that is shown).
const canZoom = (d) => !(d.range === 'custom' && d.to - d.from <= d.bucket);
function renderChart(d) {
  const c = $('chart');
  const W = c.clientWidth || 900, H = 220, L = 44, R = 8, T = 8, B = 22;
  chartWidth = W;
  c.setAttribute('viewBox', `0 0 ${W} ${H}`);
  const hover = chartHover; // redrawing removes the column under the mouse
  c.replaceChildren();
  const s = d.series;
  const totals = s.map((r) => r[1] + r[2] + r[3] + r[4]);
  const peak = Math.max(0, ...totals);
  const step0 = axisStep(peak);
  const max = 4 * step0;
  const tick = max >= 10000 ? nfCompact : nf; // long numbers would not fit the margin
  const ph = H - T - B, pw = W - L - R;
  for (let i = 0; i <= 4; i++) {
    const y = T + ph - (ph * i) / 4;
    c.append(svg('line', { class: 'gridline', x1: L, x2: W - R, y1: y, y2: y }));
    const tx = svg('text', { x: L - 6, y: y + 4, 'text-anchor': 'end' });
    tx.textContent = tick.format(step0 * i);
    c.append(tx);
  }
  const step = pw / s.length;
  const bw = Math.max(1, Math.min(28, step - (step > 6 ? 2 : 0.5)));
  const every = Math.ceil(s.length / Math.max(2, Math.floor(pw / 90)));
  s.forEach((r, i) => {
    const x = L + i * step + (step - bw) / 2;
    let y = T + ph;
    for (let k = 0; k < 4; k++) {
      const v = r[k + 1];
      if (!v) continue;
      const h = Math.max(1, (ph * v) / max);
      y -= h;
      c.append(svg('rect', { class: 'c' + k, x, y: y + (h > 3 ? 1 : 0), width: bw, height: Math.max(1, h - (h > 3 ? 1 : 0)), rx: bw > 6 ? 2 : 0 }));
    }
    const labelled = byDays(d) ? new Date(r[0]).getHours() === 0 : i % every === 0;
    if (labelled) {
      const tx = svg('text', { x: L + i * step + step / 2, y: H - 6, 'text-anchor': 'middle' });
      tx.textContent = axisLabel(d, r[0]);
      c.append(tx);
    }
    // the column's hover area; the chart's own mouse handlers (initChart) read data-i
    c.insertBefore(svg('rect', { class: r[0] === chartKey ? 'hit key' : 'hit', 'data-i': i, x: L + i * step, y: T, width: step, height: ph }), c.firstChild);
  });
  if (!s.some((r) => r[0] === chartKey)) chartKey = null;
  // Keep an open popup in step with the new numbers, or close it if its
  // column is gone (the period changed).
  const cur = hover && s.find((r) => r[0] === hover.t);
  if (cur && hover.t === chartKey) placeAtBar(hover, s.indexOf(cur)); // the bars may have moved
  chartHover = cur ? hover : null;
  if (cur) showTip(hover, d, cur); else $('tip').hidden = true;
  setText($('chartTitle'), 'Requests per ' + bucketName(d));
  c.classList.toggle('zoom', canZoom(d));
  // the chart in words, for screen readers
  const at = totals.indexOf(peak);
  const words = 'Requests per ' + bucketName(d) + ' by outcome: ' + nf.format(d.total) + ' in total' +
    (peak ? ', most ' + nf.format(peak) + ' at ' + bucketLabel(d, s[at][0]) : '') + '.' +
    (s.length ? ' The arrow keys go from bar to bar' + (canZoom(d) ? '; Enter shows only the time of one.' : '.') : '');
  if (c.getAttribute('aria-label') !== words) c.setAttribute('aria-label', words);
}
function hideChartTip() { chartHover = null; $('tip').hidden = true; }
let pointer = 'mouse'; // what last pointed at the chart: mouse, pen, touch or key
let tapShown = false;  // the bar a touch pressed already had its numbers on show
let chartKey = null;   // the start of the bar chosen with the arrow keys
// placeAtBar puts the popup's anchor on bar i, for the keyboard.
function placeAtBar(hover, i) {
  const hit = $('chart').querySelector('.hit[data-i="' + i + '"]');
  if (!hit) return;
  const b = hit.getBoundingClientRect();
  hover.clientX = b.left + b.width / 2;
  hover.clientY = b.top + b.height / 3;
}
function markKey() {
  for (const h of $('chart').querySelectorAll('.hit')) {
    const r = lastSummary && lastSummary.series[+h.dataset.i];
    h.classList.toggle('key', !!r && r[0] === chartKey);
  }
}
// zoomTo shows only the time of bar r.
function zoomTo(d, r) {
  hideChartTip();
  chartKey = null;
  if (d.bucket >= DAY_MS) { // the viewer's own day, even where a clock change moved the bar
    const day = addDays(dayOf(r[0]), 0);
    setCustom(day, addDays(day, 1));
  } else setCustom(r[0], r[0] + d.bucket);
}
function initChart() {
  const c = $('chart');
  c.addEventListener('mousemove', (ev) => {
    const hit = ev.target.closest('.hit');
    const r = hit && lastSummary && lastSummary.series[+hit.dataset.i];
    if (!r) { hideChartTip(); return; }
    chartHover = { t: r[0], clientX: ev.clientX, clientY: ev.clientY };
    showTip(chartHover, lastSummary, r);
  });
  c.addEventListener('mouseleave', hideChartTip);
  // A click on a bar shows only its time. On a touch screen the first tap
  // shows the bar's numbers and a second tap on it goes in. Whether they were
  // on show is read when the finger goes down: some browsers open the popup
  // on that tap and then send no click for it.
  for (const t of ['pointerdown', 'pointermove']) c.addEventListener(t, (ev) => {
    pointer = ev.pointerType;
    if (t === 'pointerdown' && pointer === 'touch') {
      const hit = ev.target.closest('.hit');
      const r = hit && lastSummary && lastSummary.series[+hit.dataset.i];
      tapShown = !!(r && chartHover && chartHover.t === r[0] && !$('tip').hidden);
    }
  });
  c.addEventListener('click', (ev) => {
    const hit = ev.target.closest('.hit');
    const d = lastSummary;
    const r = hit && d && d.series[+hit.dataset.i];
    if (!r || !canZoom(d)) return;
    if (pointer === 'touch' && !tapShown) {
      chartHover = { t: r[0], clientX: ev.clientX, clientY: ev.clientY };
      showTip(chartHover, d, r);
      return;
    }
    zoomTo(d, r);
  });
  // The keyboard: arrow keys, Home and End choose a bar, Enter goes in.
  c.addEventListener('keydown', (ev) => {
    const d = lastSummary;
    if (!d || !d.series.length || ev.altKey || ev.ctrlKey || ev.metaKey) return;
    const s = d.series, n = s.length;
    let i = s.findIndex((r) => r[0] === chartKey);
    if (ev.key === 'Enter' || ev.key === ' ') {
      if (i < 0) return;
      ev.preventDefault();
      if (canZoom(d)) zoomTo(d, s[i]);
      return;
    }
    if (ev.key === 'Escape') { chartKey = null; markKey(); hideChartTip(); return; }
    const step = { ArrowLeft: -1, ArrowRight: 1, Home: -n, End: n }[ev.key];
    if (!step) return;
    ev.preventDefault();
    i = i < 0 && ev.key !== 'Home' ? n - 1 : Math.min(n - 1, Math.max(0, i + step)); // from the latest bar
    pointer = 'key';
    chartKey = s[i][0];
    markKey();
    chartHover = { t: chartKey, clientX: 0, clientY: 0 };
    placeAtBar(chartHover, i);
    showTip(chartHover, d, s[i]);
  });
  c.addEventListener('blur', () => { if (chartKey !== null) { chartKey = null; markKey(); hideChartTip(); } });
  // redraw when the chart's own width changes (window, sidebar, zoom), once per frame
  const redraw = () => requestAnimationFrame(() => {
    if (lastSummary && $('chart').clientWidth !== chartWidth) draw('chart', renderChart, lastSummary);
  });
  if (window.ResizeObserver) new ResizeObserver(redraw).observe(c.parentNode);
  else window.addEventListener('resize', redraw);
}
// placeTip puts a popup beside the pointer (client position cx, cy) inside
// the box it belongs to: to the right, else to the left. When neither fits
// (a narrow screen) it goes below the pointer, or above, so that it does not
// sit on what is being pointed at.
function placeTip(tip, box, cx, cy) {
  const mx = cx - box.left, my = cy - box.top;
  const w = tip.offsetWidth, h = tip.offsetHeight;
  let x = mx + 14, y = my - 20;
  if (x + w > box.width) x = mx - w - 14;
  if (x < 0) {
    x = Math.min(Math.max(0, mx - w / 2), Math.max(0, box.width - w));
    y = my + 18;
    if (y + h > box.height && my - h - 12 >= 0) y = my - h - 12;
  } else if (y + h > box.height) y = box.height - h;
  tip.style.left = Math.max(0, x) + 'px';
  tip.style.top = Math.max(0, y) + 'px';
}
function showTip(ev, d, r) {
  const tip = $('tip');
  const rows = [el('div', { class: 't', text: bucketLabel(d, r[0]) })];
  for (let k = 0; k < 4; k++) {
    rows.push(el('div', { class: 'r' }, el('span', null, el('i', { class: 'c' + k }), OUTCOMES[k]), el('span', { text: nf.format(r[k + 1]) })));
  }
  rows.push(el('div', { class: 'r' }, el('span', { text: 'Total' }), el('span', { text: nf.format(r[1] + r[2] + r[3] + r[4]) })));
  if (canZoom(d)) {
    const unit = bucketName(d);
    const how = { touch: 'Tap again to show ', key: 'Press Enter to show ' }[pointer] || 'Click to show ';
    rows.push(el('div', { class: 'm', text: how + (/^\d/.test(unit) ? 'these ' : 'this ') + unit }));
  }
  tip.replaceChildren(...rows);
  tip.hidden = false;
  placeTip(tip, $('chart').getBoundingClientRect(), ev.clientX, ev.clientY);
}
function renderLegend() {
  $('legend').replaceChildren(...OUTCOMES.map((n, k) => el('span', null, el('i', { class: 'c' + k }), n)));
}

// ---------- world map: shading by country, a dot per city, a ring for each new request ----------
let world = null;
// Country codes are used as keys, so these maps have no prototype: a code such
// as "constructor" then cannot match anything by accident.
const mapEls = Object.create(null); // country code -> its shape or marker
async function loadWorld() {
  try {
    const r = await fetch('world.json', { credentials: 'same-origin' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const w = await r.json();
    const frag = document.createDocumentFragment();
    for (const d of w.o) frag.append(svg('path', { class: 'land', d }));
    for (const [cc, c] of Object.entries(w.c)) mapEls[cc] = frag.appendChild(svg('path', { class: 'land', d: c.d }));
    // the selected country's outline: above every country, below the markers
    frag.append(svg('g', { id: 'selLayer' }));
    for (const [cc, p] of Object.entries(w.p)) mapEls[cc] = frag.appendChild(svg('circle', { class: 'dot', cx: p[0], cy: p[1], r: 2.6 }));
    for (const cc of Object.keys(mapEls)) {
      const node = mapEls[cc];
      node.addEventListener('mousemove', (ev) => showMapTip(ev, 'cc', cc));
      node.addEventListener('mouseleave', hideMapTip);
      node.addEventListener('click', () => { if (mapCounts[cc]) setFilter('cc', cc); });
    }
    frag.append(svg('g', { id: 'cities' }), svg('g', { id: 'pulses' }));
    const m = $('map');
    m.setAttribute('viewBox', `0 0 ${w.w} ${w.h}`);
    m.replaceChildren(frag);
    world = w; // only once the map is complete
    initMapView();
  } catch (e) {
    console.warn('map not drawn', e);
    $('mapPanel').hidden = true; // the Countries card still has the numbers
    return;
  }
  if (lastSummary) renderMap(lastSummary);
}
let mapCounts = Object.create(null);
let mapTotal = 0;
let mapMax = 0;
// Five shades on a log scale, because a few countries usually dominate. The
// busiest country always gets the strongest shade.
const mapBin = (n) => (mapMax <= 1 ? 4 : Math.min(4, Math.floor((5 * Math.log(n)) / Math.log(mapMax))));
const onMap = (cc) => typeof cc === 'string' && cc in mapEls;
function renderMap(d) {
  if (!world) return;
  mapCounts = Object.create(null);
  mapTotal = d.total;
  mapMax = 0;
  const off = [];
  for (const r of d.dims.cc.top) {
    if (onMap(r.k)) { mapCounts[r.k] = r.n; mapMax = Math.max(mapMax, r.n); } else off.push(label('cc', r.k) + ' ' + nf.format(r.n));
  }
  for (const cc of Object.keys(mapEls)) {
    const node = mapEls[cc];
    const n = mapCounts[cc] || 0;
    const base = node.tagName === 'circle' ? 'dot' : 'land';
    const cls = base + (n ? ' has b' + mapBin(n) : '') + (state.filters.cc === cc ? ' sel' : '');
    if (node.getAttribute('class') !== cls) node.setAttribute('class', cls);
  }
  // The selected country's outline is drawn again in its own layer, so that
  // neighbours do not cover it. The country itself stays where it is: moved
  // to the front it would cover the markers of small states inside it.
  const sel = onMap(state.filters.cc) && mapEls[state.filters.cc].tagName === 'path' ? state.filters.cc : '';
  const layer = $('selLayer');
  if (layer.getAttribute('data-cc') !== sel) {
    layer.setAttribute('data-cc', sel);
    layer.replaceChildren(...(sel ? [svg('path', { class: 'selout', d: mapEls[sel].getAttribute('d') })] : []));
  }
  draw('city dots', renderCities, d); // the shading still stands without them
  const lg = [el('span', null, el('i', { class: 'lg none' }), '0')];
  if (mapMax > 0) {
    let prev = 0;
    for (let i = 0; i < 5; i++) {
      // largest count that still falls in shade i
      let hi = Math.min(mapMax, Math.max(prev + 1, Math.ceil(Math.pow(mapMax, (i + 1) / 5))));
      while (hi > prev && mapBin(hi) > i) hi--;
      while (hi < mapMax && mapBin(hi + 1) <= i) hi++;
      if (i === 4) hi = mapMax;
      if (hi <= prev) continue;
      lg.push(el('span', null, el('i', { class: 'lg b' + i }), prev + 1 === hi ? nf.format(hi) : nf.format(prev + 1) + '\u2013' + nf.format(hi)));
      prev = hi;
    }
  }
  if (cityEls.size) lg.push(el('span', null, el('i', { class: 'lg city' }), 'city'));
  if (isLive()) lg.push(el('span', null, el('i', { class: 'lg ring' }), 'request just now'));
  $('mapLegend').replaceChildren(...lg);
  setText($('mapTitle'), isLive() ? 'Live traffic by country' : 'Traffic by country');
  setText($('mapNote'), off.length ? 'Not on the map: ' + off.join(' \u00b7 ') : '');
  refreshMapTip();
}
// ---------- map zoom and drag ----------
// The view is the SVG viewBox: zoom factor z and the top-left corner in map
// units. Zoom with the buttons, Ctrl/Cmd + wheel, or a pinch; drag to move
// once zoomed in. A plain wheel is left to scroll the page.
const view = { z: 1, x: 0, y: 0 };
const MAX_ZOOM = 24;
const COUNTRY_DOT = 2.6;
// Dots and rings shrink more slowly than the map grows, so cities that sit on
// top of each other at world scale come apart when zooming in.
const markScale = () => Math.pow(view.z, 0.8);
function applyView(zoomChanged) {
  const w = world.w / view.z, h = world.h / view.z;
  view.x = Math.min(Math.max(0, view.x), world.w - w);
  view.y = Math.min(Math.max(0, view.y), world.h - h);
  const m = $('map');
  m.setAttribute('viewBox', `${view.x.toFixed(2)} ${view.y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)}`);
  m.classList.toggle('zoomed', view.z > 1);
  $('mapOut').disabled = $('mapReset').disabled = view.z === 1;
  $('mapIn').disabled = view.z >= MAX_ZOOM;
  if (!zoomChanged) return;
  const r = (COUNTRY_DOT / markScale()).toFixed(2);
  for (const cc of Object.keys(mapEls)) if (mapEls[cc].tagName === 'circle') mapEls[cc].setAttribute('r', r);
  if (lastSummary) draw('city dots', renderCities, lastSummary);
}
// Zooms by factor, keeping the map point under the client position (cx, cy)
// where it is; without a position, the middle of the view.
function zoomBy(factor, cx, cy) {
  const z = Math.min(MAX_ZOOM, Math.max(1, view.z * factor));
  if (z === view.z) return;
  let fx = 0.5, fy = 0.5;
  const ctm = cx === undefined ? null : $('map').getScreenCTM();
  if (ctm) {
    const p = new DOMPoint(cx, cy).matrixTransform(ctm.inverse()); // client point -> map units
    fx = Math.min(1, Math.max(0, (p.x - view.x) / (world.w / view.z)));
    fy = Math.min(1, Math.max(0, (p.y - view.y) / (world.h / view.z)));
  }
  const px = view.x + (fx * world.w) / view.z, py = view.y + (fy * world.h) / view.z;
  view.z = z;
  view.x = px - (fx * world.w) / z;
  view.y = py - (fy * world.h) / z;
  hideMapTip();
  applyView(true);
}
function resetView() {
  view.z = 1; view.x = 0; view.y = 0;
  hideMapTip();
  applyView(true);
}
let hintTimer = 0;
function mapHint() {
  const h = $('mapHint');
  h.textContent = (/Mac|iPhone|iPad/.test(navigator.platform) ? '\u2318' : 'Ctrl') + ' + scroll to zoom the map';
  h.hidden = false;
  clearTimeout(hintTimer);
  hintTimer = setTimeout(() => { h.hidden = true; }, 1600);
}
function initMapView() {
  const m = $('map');
  $('mapIn').addEventListener('click', () => zoomBy(1.6));
  $('mapOut').addEventListener('click', () => zoomBy(1 / 1.6));
  $('mapReset').addEventListener('click', resetView);
  $('mapZoom').hidden = false;
  let wheel = null; // wheel steps of one frame, applied together
  m.addEventListener('wheel', (ev) => {
    if (!ev.ctrlKey && !ev.metaKey) { if (ev.deltaY) mapHint(); return; } // the page scrolls
    ev.preventDefault();
    if (!wheel) {
      wheel = { f: 1, x: 0, y: 0 };
      requestAnimationFrame(() => { const w = wheel; wheel = null; zoomBy(w.f, w.x, w.y); });
    }
    wheel.f *= Math.exp(-ev.deltaY * (ev.deltaMode ? 0.05 : 0.01));
    wheel.x = ev.clientX; wheel.y = ev.clientY;
  }, { passive: false });

  const ptrs = new Map(); // pointer id -> last client position
  let drag = null, pinch = null, moved = false;
  const dist = () => { const [a, b] = [...ptrs.values()]; return Math.hypot(a.x - b.x, a.y - b.y) || 1; };
  m.addEventListener('pointerdown', (ev) => {
    if (ev.pointerType === 'mouse' && ev.button !== 0) return;
    ptrs.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
    moved = false;
    if (ptrs.size === 1) {
      const ctm = m.getScreenCTM();
      drag = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y, scale: ctm ? ctm.a : 1 };
    } else if (ptrs.size === 2) {
      drag = null;
      pinch = { d: dist(), z: view.z };
    }
  });
  m.addEventListener('pointermove', (ev) => {
    if (!ptrs.has(ev.pointerId)) return;
    ptrs.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
    if (pinch && ptrs.size === 2) {
      const [a, b] = [...ptrs.values()];
      moved = true;
      zoomBy((pinch.z * dist()) / pinch.d / view.z, (a.x + b.x) / 2, (a.y + b.y) / 2);
    } else if (drag && view.z > 1) {
      const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
      if (!moved && Math.hypot(dx, dy) < 4) return; // still a click
      if (!moved) { moved = true; hideMapTip(); try { m.setPointerCapture(ev.pointerId); } catch (e) { /* pointer already gone */ } }
      m.classList.add('dragging');
      view.x = drag.vx - dx / drag.scale;
      view.y = drag.vy - dy / drag.scale;
      applyView(false);
    }
  });
  const end = (ev) => {
    ptrs.delete(ev.pointerId);
    if (ptrs.size < 2) pinch = null;
    if (ptrs.size === 0) { drag = null; m.classList.remove('dragging'); }
  };
  // on the window: a button released outside the map must still end the drag
  window.addEventListener('pointerup', end);
  window.addEventListener('pointercancel', end);
  // the click that ends a drag or pinch must not filter by the country under it
  m.addEventListener('click', (ev) => { if (moved) { moved = false; ev.stopPropagation(); ev.preventDefault(); } }, true);
  applyView(true);
}

// Cities: one dot each, where the city database places it, sized by requests.
// Dots are kept across redraws (not rebuilt), so one under the mouse stays put.
const cityEls = new Map(); // city key -> its dot
let cityCounts = Object.create(null);
const MAP_TOP = 84, MAP_BOTTOM = -58; // the latitudes world.json covers (tools/build_world.py)
function project(lat, lon) {
  if (!(lat <= MAP_TOP && lat >= MAP_BOTTOM && lon >= -180 && lon <= 180)) return null;
  return [((lon + 180) / 360) * world.w, ((MAP_TOP - lat) / (MAP_TOP - MAP_BOTTOM)) * world.h];
}
function renderCities(d) {
  const g = $('cities');
  if (!g) return;
  cityCounts = Object.create(null);
  const loc = d.city_loc || {};
  const top = ((d.dims.city && d.dims.city.top) || []).filter((r) => r.k !== OTHER && Object.hasOwn(loc, r.k)).slice(0, MAP_CITIES);
  const max = top.length ? top[0].n : 1;
  const keep = new Set();
  for (const r of top) {
    const xy = project(loc[r.k][0], loc[r.k][1]);
    if (!xy) continue;
    cityCounts[r.k] = r.n;
    keep.add(r.k);
    let n = cityEls.get(r.k);
    if (!n) {
      n = svg('circle', { class: 'city' });
      n.addEventListener('mousemove', (ev) => showMapTip(ev, 'city', r.k));
      n.addEventListener('mouseleave', hideMapTip);
      n.addEventListener('click', () => setFilter('city', r.k));
      cityEls.set(r.k, n);
      g.append(n);
    }
    const attrs = { cx: xy[0].toFixed(1), cy: xy[1].toFixed(1), r: ((1.8 + (max > 1 ? (3.2 * Math.log(r.n)) / Math.log(max) : 3.2)) / markScale()).toFixed(2),
      class: 'city' + (state.filters.city === r.k ? ' sel' : '') };
    for (const [k, v] of Object.entries(attrs)) if (n.getAttribute(k) !== v) n.setAttribute(k, v);
  }
  for (const [k, n] of cityEls) {
    if (keep.has(k)) continue;
    n.remove();
    cityEls.delete(k);
    if (mapHover.dim === 'city' && mapHover.key === k) hideMapTip();
  }
}
// Hovering a country or a city shows its totals at once, then its last 10 requests (IP,
// host, path) for the current period and filters. The list is fetched after a
// short pause, so sweeping the mouse across the map does not fire a request
// per country; only one such request runs at a time, and answers are kept for
// a few seconds (longer for past periods, where each one reads day files).
const MAP_RECENT = 10;
const mapRecent = new Map(); // query -> { at, events }
// events: null = not loaded yet, false = failed, otherwise the list on show
const mapHover = { dim: 'cc', key: null, x: 0, y: 0, timer: 0, ctl: null, events: null };
function stopMapLoad() {
  clearTimeout(mapHover.timer);
  if (mapHover.ctl) mapHover.ctl.abort();
  mapHover.ctl = null;
}
function hideMapTip() {
  stopMapLoad();
  mapHover.key = null;
  mapHover.events = null;
  $('mapTip').hidden = true;
}
const placeMapTip = () => placeTip($('mapTip'), $('map').getBoundingClientRect(), mapHover.x, mapHover.y);
const hoverCount = () => (mapHover.dim === 'city' ? cityCounts[mapHover.key] : mapCounts[mapHover.key]) || 0;
function drawMapTip() {
  const { dim, key } = mapHover;
  if (!key) return;
  const tip = $('mapTip');
  const recent = mapHover.events;
  const n = hoverCount();
  const kids = [el('div', { class: 't', text: label(dim, key) }),
    el('div', { class: 'r' }, el('span', { text: 'Requests' }), el('span', { text: nf.format(n) })),
    el('div', { class: 'r' }, el('span', { text: 'Share' }), el('span', { text: pct(n, mapTotal) }))];
  const dated = !isLive();
  if (n) {
    kids.push(el('div', { class: 'h', text: 'Last ' + MAP_RECENT + ' requests' }));
    if (recent === null) kids.push(el('div', { class: 'm', text: 'Loading…' }));
    else if (recent === false) kids.push(el('div', { class: 'm', text: 'Could not load the requests.' }));
    else if (!recent.length) kids.push(el('div', { class: 'm', text: 'None in this period.' }));
    else {
      const rows = recent.map((e) => el('tr', null,
        el('td', { text: (dated ? FMT.day.format(e.t) + ' ' : '') + FMT.clock.format(e.t) }),
        el('td', { text: e.ip }),
        el('td', { text: e.ci || '' }),
        el('td', { text: hostPort(e) }),
        el('td', { text: pathQuery(e) })));
      kids.push(el('table', { class: 'recent' + (dated ? ' dated' : '') }, el('tbody', null, ...rows)));
    }
  }
  tip.className = 'tip' + (n ? ' wide' : '');
  tip.replaceChildren(...kids);
  tip.hidden = false;
  placeMapTip();
}
// Loads the list for the hovered country or city. The list already on show stays up
// while a newer one is fetched.
function loadMapTip() {
  const { dim, key: what } = mapHover;
  stopMapLoad();
  if (!what || !hoverCount()) return;
  const live = isLive();
  const key = query({ ['f.' + dim]: what, limit: MAP_RECENT });
  const hit = mapRecent.get(key);
  if (hit && Date.now() - hit.at < (live ? 4000 : 60000)) { mapHover.events = hit.events; drawMapTip(); return; }
  mapHover.timer = setTimeout(async () => {
    const ctl = new AbortController();
    mapHover.ctl = ctl;
    let events = false;
    try { events = (await getJSON('api/events?' + key, ctl.signal)).events || []; } catch (e) { /* shown in the popup */ }
    if (ctl.signal.aborted) return; // the mouse moved on, or the view changed
    mapHover.ctl = null;
    if (events) {
      if (mapRecent.size > 50) mapRecent.clear();
      mapRecent.set(key, { at: Date.now(), events });
    }
    if (mapHover.dim === dim && mapHover.key === what) { mapHover.events = events; drawMapTip(); }
  }, live ? 150 : 400);
}
function showMapTip(ev, dim, key) {
  if ($('map').classList.contains('dragging')) return;
  mapHover.x = ev.clientX;
  mapHover.y = ev.clientY;
  if (mapHover.dim === dim && mapHover.key === key) { placeMapTip(); return; }
  mapHover.dim = dim;
  mapHover.key = key;
  mapHover.events = null;
  drawMapTip();
  loadMapTip();
}
// The map was redrawn with new numbers: bring an open popup up to date.
function refreshMapTip() {
  if (!mapHover.key) return;
  drawMapTip();
  if (!mapHover.ctl) loadMapTip();
}
function pulse(e) {
  const g = $('pulses');
  if (!world || !g || document.hidden || g.childElementCount > 90) return;
  let x, y;
  const at = e.la || e.lo ? project(e.la || 0, e.lo || 0) : null;
  if (at) [x, y] = at; // the city itself
  else {
    const cc = e.cc;
    if (!onMap(cc)) return;
    const c = Object.hasOwn(world.c, cc) ? [world.c[cc].x, world.c[cc].y] : world.p[cc];
    if (!c) return;
    // no city known: the middle of the country, with a little scatter so
    // several requests stay visible
    x = c[0] + (Math.random() - 0.5) * 6;
    y = c[1] + (Math.random() - 0.5) * 6;
  }
  for (const [cls, r] of [['pulse halo', 5], ['pulse', 5], ['pulse core', 2]]) {
    const n = svg('circle', { class: cls, cx: x.toFixed(1), cy: y.toFixed(1), r: (r / markScale()).toFixed(2) });
    n.addEventListener('animationend', () => n.remove());
    setTimeout(() => n.remove(), 2500); // in case the animation never runs
    g.append(n);
  }
}

// ---------- breakdown cards ----------
// A card is built once and then updated in place, so a row or button keeps
// keyboard focus and a click is never lost to a refresh.
function ensureCard(wrap, dim, title) {
  let card = wrap.querySelector(`[data-dim="${dim}"]`);
  if (card) return card;
  const more = el('button', { class: 'more', hidden: '', onclick: () => {
    if (state.expanded[dim]) delete state.expanded[dim]; else state.expanded[dim] = true;
    if (lastSummary) renderCards(lastSummary);
    refresh(); // the longer list comes with the next summary
  } });
  card = el('div', { class: 'card', 'data-dim': dim },
    el('header', null, el('h2', { text: title }), el('small')), el('div', { class: 'rows' }), el('div', { class: 'foot' }, more));
  card.querySelector('.rows').addEventListener('click', (ev) => { // one handler for all rows
    const b = ev.target.closest('button.row');
    if (b && !b.disabled) setFilter(dim, b.dataset.k);
  });
  wrap.append(card);
  return card;
}
function updateRows(rows, dim, list, total) {
  if (!list.length) {
    rows.replaceChildren(el('p', { class: 'empty', text: emptyText(dim) }));
    return;
  }
  if (rows.firstElementChild && rows.firstElementChild.tagName !== 'BUTTON') rows.replaceChildren();
  while (rows.children.length > list.length) rows.lastElementChild.remove();
  while (rows.children.length < list.length) {
    rows.append(el('button', { class: 'row' }, el('span', { class: 'fill' }), el('span', { class: 'l' }), el('span', { class: 'n' }), el('span', { class: 'p' })));
  }
  const max = list[0].n;
  list.forEach((r, i) => {
    const b = rows.children[i];
    const text = label(dim, r.k);
    const other = r.k === OTHER; // values past the server's limit, counted together: nothing to filter by
    const active = !other && state.filters[dim] === r.k;
    b.dataset.k = r.k;
    b.disabled = other;
    b.title = other ? 'All further values, counted together' : (active ? 'Remove filter: ' : 'Filter by: ') + text;
    if (other) b.removeAttribute('aria-pressed'); else b.setAttribute('aria-pressed', String(active));
    b.children[0].style.width = (100 * r.n / max).toFixed(1) + '%';
    setText(b.children[1], (active ? '✓ ' : '') + text);
    setText(b.children[2], nf.format(r.n));
    setText(b.children[3], pct(r.n, total));
  });
}
function renderCards(d) {
  const wrap = $('cards');
  for (const [dim, title] of CARDS) {
    const card = ensureCard(wrap, dim, title);
    const data = d.dims[dim] || { distinct: 0, top: [] };
    if (data.distinct <= CARD_ROWS) delete state.expanded[dim]; // nothing more to show
    const open = !!state.expanded[dim];
    setText(card.querySelector('small'), data.distinct ? nf.format(data.distinct) + (data.distinct === 1 ? ' value' : ' values') : '');
    const rows = card.querySelector('.rows');
    rows.classList.toggle('scroll', open);
    updateRows(rows, dim, open ? data.top : data.top.slice(0, CARD_ROWS), d.total);
    const more = card.querySelector('.more');
    more.hidden = data.distinct <= CARD_ROWS;
    more.setAttribute('aria-expanded', String(open));
    setText(more, open ? 'Show top ' + CARD_ROWS : data.distinct <= 200 ? 'Show all ' + nf.format(data.distinct) : 'Show top 200 of ' + nf.format(data.distinct));
  }
}
const NEEDS_TAG = { ref: 1, port: 1, proto: 1, sch: 1, via: 1, edge: 1, lang: 1 };
function emptyText(dim) {
  return NEEDS_TAG[dim] ? 'No data. This needs the plugin assigned to your hosts (see the note at the bottom).' : 'No data in this period.';
}

// ---------- request feed ----------
function statusCell(e) {
  const k = e.c && blocked(e.c) ? 3 : e.s >= 500 ? 2 : e.s >= 400 ? 1 : 0;
  return el('span', { class: 'st', title: OUTCOMES[k] }, el('i', { class: 'c' + k }), e.s ? String(e.s) : '–');
}
const BLOCKED = ['blacklist', 'whitelist', 'ratelimit', 'exploit-blocked', 'captcha-required', 'mtls-blocked', 'plugin-deny', 'vdir-block', 'root-no_resp', 'root-teapot'];
const blocked = (c) => BLOCKED.includes(c.startsWith('plugin-deny') ? 'plugin-deny' : c);

const STATUS_COL = 6, FEED_COLS = 11;
const rowEvent = new WeakMap(); // table row -> its request
function eventRow(e, fresh) {
  const cells = [
    FMT.clock.format(e.t) + (isLive() ? '' : ' ' + FMT.day.format(e.t)),
    countryName(e.cc) + (e.ci ? ' \u00b7 ' + e.ci : ''), e.ip, hostPort(e), e.m, pathQuery(e), null,
    e.d || '', e.bot || e.br || '', e.ref || '', e.c || '',
  ];
  const tr = el('tr', { class: 'ev' + (fresh ? ' new' : '') });
  cells.forEach((c, i) => {
    const td = el('td', i === STATUS_COL ? { class: 'num' } : null);
    if (i === STATUS_COL) td.append(statusCell(e));
    // the time is a button, so the details can be opened from the keyboard too
    else if (i === 0) td.append(el('button', { class: 'rowbtn', 'aria-expanded': 'false', title: 'Show or hide the details', text: c }));
    else { td.textContent = c; td.title = c; }
    tr.append(td);
  });
  rowEvent.set(tr, e);
  return tr;
}
function toggleDetail(tr) {
  const e = rowEvent.get(tr);
  if (!e) return;
  const btn = tr.querySelector('.rowbtn');
  const next = tr.nextElementSibling;
  if (next && next.classList.contains('detail')) { next.remove(); btn.setAttribute('aria-expanded', 'false'); return; }
  btn.setAttribute('aria-expanded', 'true');
  const dl = el('dl', { class: 'dl' });
  const add = (name, value, dim, raw) => {
    if (value === undefined || value === '' || value === 0) return;
    const dd = el('dd', { text: String(value) });
    if (dim) dd.append(el('button', { text: 'filter', onclick: (ev) => { ev.stopPropagation(); setFilter(dim, raw === undefined ? String(value) : raw); } }));
    dl.append(el('dt', { text: name }), dd);
  };
  add('Time', new Date(e.t).toLocaleString());
  add('Host', e.h, 'host');
  add('Destination port', e.port, 'port');
  add('Scheme', e.sch, 'sch');
  add('Protocol', e.pr, 'proto');
  add('Method', e.m, 'method');
  add('Path', e.p, 'path');
  add('Query', e.q);
  add('Status', e.s ? e.s + (STATUS_TEXT[e.s] ? ' ' + STATUS_TEXT[e.s] : '') : 'no access log line', 'status', String(e.s));
  add('Zoraxy rule', e.c, 'class');
  add('Client IP', e.ip, 'ip');
  add('Country', countryName(e.cc), e.cc ? 'cc' : null, e.cc);
  if (e.ci) add('City', e.ci + (e.rg ? ', ' + e.rg : ''), 'city', e.ci + ', ' + (e.rg ? e.rg + ', ' : '') + e.cc);
  add('Arrived via', e.via, 'via');
  add('Connected from', e.peer ? e.peer + (e.sport ? ' port ' + e.sport : '') : (e.sport ? 'source port ' + e.sport : ''));
  add('Cloudflare edge', e.edge, 'edge');
  add('Device', e.d, 'dev');
  add('Operating system', e.os, 'os');
  add('Browser / client', e.br, 'br');
  add('Bot / tool', e.bot, 'bot');
  add('Language', e.lang, 'lang');
  add('Referrer', e.ref ? e.ref + (e.refp || '') : '', e.ref ? 'ref' : null, e.ref);
  add('User agent', e.ua);
  add('Data source', SRC_TEXT[e.src] || e.src);
  if (e.odd) add('Note', 'The log line for this request was ambiguous (the URI contains a space), so method, path and user agent may have been forged by the sender.');
  tr.after(el('tr', { class: 'detail' }, el('td', { colspan: FEED_COLS }, dl)));
}
async function loadFeed() {
  const body = $('feed').tBodies[0];
  const gen = state.gen;
  if (feedBusy) return;
  feedBusy = true;
  try {
    if (isLive()) {
      if (state.paused) return;
      const first = state.seq === 0;
      const d = await api('live', { since: state.seq });
      if (gen !== state.gen) return;
      // the plugin restarted: its numbering began again
      if ((state.boot && d.boot && d.boot !== state.boot) || d.seq < state.seq) {
        state.boot = d.boot; state.seq = 0;
        body.replaceChildren();
        return; // the next poll fills the list afresh
      }
      state.boot = d.boot;
      state.seq = d.seq;
      for (const e of d.events) body.prepend(eventRow(e, !first));
      // Rings are for requests from the last few seconds only (by the server's
      // clock), newest first, so a backlog after Resume is not shown as "just now".
      if (!first) for (let i = d.events.length - 1; i >= 0; i--) {
        if (d.now - d.events[i].t < PULSE_MAX_AGE) pulse(d.events[i]);
      }
      while (body.rows.length > FEED_ROWS) body.deleteRow(-1);
    } else {
      // a refresh must not close the details someone is reading
      if (body.querySelector('tr.detail')) return;
      const d = await api('events', { limit: HISTORY_ROWS });
      if (gen !== state.gen || body.querySelector('tr.detail')) return;
      body.replaceChildren(...d.events.map((e) => eventRow(e, false)));
    }
    $('feedEmpty').hidden = body.rows.length > 0;
  } catch (e) { /* the summary poll reports connection problems */ } finally {
    feedBusy = false;
    if (gen !== state.gen) loadFeed(); // the view changed while this request was running
  }
}
let feedBusy = false;
function initFeed() {
  $('feed').tBodies[0].addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr.ev');
    if (tr) toggleDetail(tr);
  });
}

// ---------- status line ----------
function bytes(n) {
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + ' ' + u[i];
}
async function loadStatus() {
  try {
    const s = await getJSON('api/status');
    const p = s.pipeline;
    keptDays = s.config.retention_days || 0;
    const parts = ['Plugin ' + s.version + (s.zoraxy ? ' on Zoraxy ' + s.zoraxy : ''),
      nf.format(p.log_lines) + ' log lines read', nf.format(p.sniffs) + ' requests seen with headers',
      s.store.days + ' days stored (' + bytes(s.store.bytes) + '), kept ' + s.config.retention_days + ' days'];
    if (!s.geo.ready) parts.push('country database still loading');
    const c = s.city || {};
    if (c.loaded) parts.push('city database' + (c.built ? ' of ' + FMT.monthYear.format(c.built) : ''));
    if (s.log.unparsed) parts.push(nf.format(s.log.unparsed) + ' log lines not understood');
    setText($('status'), parts.join(' · '));
    const notes = [];
    if (s.config.error) notes.push('Nothing is being recorded: config.json in the plugin folder cannot be read (' + s.config.error + '). Fix the file, then restart the plugin.');
    else if (s.config.warning) notes.push('config.json in the plugin folder: ' + s.config.warning + '. That setting is ignored; check its spelling.');
    if (p.untrusted_proxy > 0) notes.push('Some requests come through a proxy that Zoraxy trusts but this plugin does not, so they show the proxy address. Add that proxy to "trusted_proxies" in config.json in the plugin folder, then restart the plugin.');
    if (!s.config.error && !s.log.found) notes.push('The Zoraxy access log was not found in ' + s.log.dir + (s.log.error ? ' (' + s.log.error + ')' : '') + '. Set "log_dir" in config.json in the plugin folder, then restart the plugin.');
    if (s.log.catching_up) notes.push('Reading older log files. History is still filling in.');
    if (s.store.last_error) notes.push('Storage error: ' + s.store.last_error);
    if (!c.loaded && c.downloading) notes.push('Downloading the city database (about 65 MB). Cities and exact map positions appear for requests recorded after it has loaded.');
    else if (!c.loaded && c.error) notes.push('The city database could not be downloaded (' + c.error + '). The plugin tries again by itself; until then there are no cities and map points sit in the middle of the country.');
    else if (!c.loaded && s.config.city_update === false) notes.push('No city database: downloads are switched off ("city_update" in config.json) and there is no .mmdb file in the plugin\'s geo folder.');
    if (s.log.found && p.sniffs === 0) notes.push('Only the access log is being read. To also get referrer, protocol, ports, language and the real visitor IP behind Cloudflare, add a tag to your HTTP proxy rules and assign this plugin to that tag (Plugins → Traffic Analytics).');
    else if (p.hidden_client > 0 && p.joined === 0) notes.push('Some requests show the proxy address instead of the visitor. Assign this plugin to the tag of those hosts to see the real client IP.');
    const n = $('notice');
    n.hidden = notes.length === 0;
    if (n.textContent !== notes.join('')) n.replaceChildren(...notes.map((t) => el('div', { text: t }))); // only when it changed
  } catch (e) { /* shown by the live indicator */ }
}

// ---------- refresh loop ----------
// draw runs one part of the page; a fault in it must not stop the others.
function draw(name, fn, d) {
  try { fn(d); } catch (e) { console.warn(name + ' not drawn', e); }
}
let busy = false;
let again = false; // a refresh was asked for while one was running
async function refresh() {
  if (busy) { again = true; return; }
  busy = true;
  const gen = state.gen;
  try {
    const open = Object.keys(state.expanded);
    const d = await api('summary', open.length ? { expand: open.join(',') } : null);
    if (gen !== state.gen) return; // the view changed meanwhile: do not draw the old one
    lastSummary = d;
    shownGen = gen;
    skew = d.now - Date.now();
    draw('dates', () => fillDates(), d);
    draw('period', renderPeriod, d);
    draw('tiles', renderTiles, d);
    draw('chart', renderChart, d);
    draw('cards', renderCards, d);
    draw('map', renderMap, d);
    $('live').className = 'live on';
    setText($('liveText'), isOver() ? 'history' : 'live');
    renderPaging(); // a chosen period that was still going on may have ended
  } catch (e) {
    if (gen === state.gen) { // not a request that was ended because the view changed
      $('live').className = 'live off';
      setText($('liveText'), 'not connected');
    }
  } finally {
    busy = false;
    if (again || gen !== state.gen) { again = false; refresh(); }
  }
}

function init() {
  loadHash();
  renderLegend();
  renderControls();
  initChart();
  initFeed();
  initDates();
  $('ranges').addEventListener('click', (ev) => {
    const r = ev.target.dataset.range;
    if (!r) return;
    showDates(false);
    state.range = r; state.shift = 0; state.from = state.to = 0; state.expanded = {};
    changed();
  });
  $('prev').addEventListener('click', () => {
    if (isCustom()) moveCustom(-1);
    else if (state.shift < MAX_SHIFT) { followDates(); state.shift++; state.expanded = {}; changed(); }
  });
  $('next').addEventListener('click', () => {
    if (isCustom()) { if (state.to <= serverNow()) moveCustom(1); }
    else if (state.shift > 0) { followDates(); state.shift--; state.expanded = {}; changed(); }
  });
  let timer = null;
  $('search').addEventListener('input', (ev) => {
    clearTimeout(timer);
    timer = setTimeout(() => { state.q = ev.target.value.trim(); changed(); }, 350);
  });
  $('pause').addEventListener('click', () => { setPaused(!state.paused); if (!state.paused) loadFeed(); });
  if (framed) {
    // Zoraxy shows plugins in a sandboxed frame that blocks downloads and new tabs.
    $('export').addEventListener('click', (ev) => {
      ev.preventDefault();
      const n = $('frameNote');
      n.hidden = false;
      n.replaceChildren(el('div', { text: 'Downloads are blocked inside the Zoraxy plugin frame. Open this address in its own browser tab, then use Export CSV there:' }),
        el('code', { text: location.href }));
    });
  }
  // back on the tab: show the present at once, not at the next tick
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    loadStatus();
    if (!isOver()) { refresh(); loadFeed(); }
  });
  refresh(); loadFeed(); loadStatus(); loadWorld();
  setInterval(() => { if (isLive() && !document.hidden) loadFeed(); }, FEED_EVERY);
  let ticks = 0;
  setInterval(() => {
    if (document.hidden || isOver()) return; // a past period does not change
    if (isLive()) refresh();
    else if (isCustom() && state.to - state.from <= 2 * HOUR_MS) { refresh(); loadFeed(); } // a short period still going on
    else if (++ticks % SLOW_TICKS === 0) { refresh(); loadFeed(); } // Day, Week, Month: twice a minute
  }, SUMMARY_EVERY);
  setInterval(() => { if (!document.hidden) loadStatus(); }, STATUS_EVERY);
}
init();
