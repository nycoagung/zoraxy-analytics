'use strict';
// Dashboard for the Zoraxy Traffic Analytics plugin.
// Every value shown here comes from request data that a visitor controls, so
// text is only ever written with textContent, never as HTML.

const OUTCOMES = ['Served', 'Client error (4xx)', 'Server error (5xx)', 'Blocked by Zoraxy'];
const OUTCOME_KEYS = ['served', 'client error', 'server error', 'blocked'];
const RANGE_LABEL = { '30m': 'Last 30 minutes', '1h': 'Last hour', '24h': 'Day', '7d': 'Week', '30d': 'Month' };

const MAIN_CARDS = 6; // the first ones; the rest is folded away
const CARDS = [
  ['host', 'Hosts (origin)'], ['path', 'Requested paths'], ['cc', 'Countries'], ['ip', 'Client IPs'],
  ['status', 'Status codes'], ['br', 'Browsers and clients'],
  ['city', 'Cities'], ['ref', 'Referrers'], ['dev', 'Devices'], ['os', 'Operating systems'], ['outcome', 'Outcome'], ['class', 'Zoraxy rule'], ['method', 'Methods'],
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
const BANNED = 'plugin-deny:local.zoraxy.trafficanalytics:banned'; // Zoraxy's log about a request this plugin refused
const CARD_ROWS = 10;      // rows in a card
const EXPAND_ROWS = 200;   // rows of a card that was opened; the server sends this many
const MAX_KEY = 160;       // bytes of a value the server counts and filters by; of a longer one, its start
const FEED_ROWS = 400;     // rows kept in the live list
const HISTORY_ROWS = 300;  // rows in the list of a Day, Week or Month
const MAX_SHIFT = 400;     // periods the server lets one page back
const MAX_DAYS = 31;       // the longest date range the server takes
const PULSE_MAX_AGE = 8000; // ms: older requests get no ring on the map
const FEED_EVERY = 2000, SUMMARY_EVERY = 5000, STATUS_EVERY = 15000, VIEW_EVERY = 10000; // ms
const SLOW_TICKS = 6;      // summary ticks between refreshes of Day, Week and Month
const HOUR_MS = 3600000, DAY_MS = 24 * HOUR_MS;
const framed = window.self !== window.top;

// ---------- page state ----------
// expanded: card dimension -> true. gen counts view changes, so an answer to a
// request made for an earlier view can be told apart and dropped. from and to
// (ms, to not included) are a period chosen by a bar of the chart or by dates;
// 0 while a range is on show, and range and shift are then the view to go back to. view is one of VIEWS.
const VIEWS = ['traffic', 'suspicious', 'banned', 'settings'];
const state = { view: 'traffic', range: '30m', shift: 0, from: 0, to: 0, filters: {}, q: '', paused: false, seq: 0, boot: 0, expanded: {}, gen: 0 };
const hasPeriod = () => state.view === 'traffic' || state.view === 'suspicious'; // the others show how things are now
let lastSummary = null;  // the summary on show; in the Suspicious view its answer, which has the period but no series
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
    case 'status': return Object.hasOwn(STATUS_TEXT, k) ? k + ' ' + STATUS_TEXT[k] : k;
    case 'dev': case 'via': return k.charAt(0).toUpperCase() + k.slice(1);
    case 'outcome': return OUTCOMES[OUTCOME_KEYS.indexOf(k)] || k;
    case 'class': return k === BANNED ? 'banned by this plugin' : k;
    case 'src': return Object.hasOwn(SRC_TEXT, k) ? SRC_TEXT[k] : k;
    default: return k;
  }
}

// ---------- state in the URL fragment, so a reload keeps the view ----------
function saveHash() {
  const p = new URLSearchParams();
  if (state.view !== 'traffic') p.set('view', state.view);
  p.set('range', state.range);
  if (state.shift) p.set('shift', state.shift);
  if (isCustom()) { p.set('from', state.from); p.set('to', state.to); }
  if (state.q) p.set('q', state.q);
  for (const [k, v] of Object.entries(state.filters)) p.set('f.' + k, v);
  // browsers refuse this when it is called very often (an arrow held down): the view must still change
  try { history.replaceState(null, '', '#' + p.toString()); } catch (e) { /* the address keeps the earlier view */ }
}
// cutKey cuts a value the way the server does: to MAX_KEY bytes, never inside a character. A filter set from a
// request's details (a long path) is then the row of the card that counts it, and is shown as that row.
function cutKey(s) {
  const b = new TextEncoder().encode(s);
  if (b.length <= MAX_KEY) return s;
  let n = MAX_KEY;
  while (n > 0 && (b[n] & 0xc0) === 0x80) n--;
  return new TextDecoder().decode(b.subarray(0, n));
}
function loadHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  if (VIEWS.includes(p.get('view'))) state.view = p.get('view');
  if (Object.hasOwn(RANGE_LABEL, p.get('range'))) state.range = p.get('range');
  state.shift = Math.min(MAX_SHIFT, Math.max(0, parseInt(p.get('shift') || '0', 10) || 0));
  const from = Number(p.get('from')), to = Number(p.get('to'));
  if (Number.isSafeInteger(from) && Number.isSafeInteger(to) && from > 0 && to > from && to - from <= MAX_DAYS * DAY_MS + HOUR_MS) {
    state.from = from; state.to = to;
  }
  state.q = p.get('q') || '';
  for (const [k, v] of p) if (k.startsWith('f.') && Object.hasOwn(DIM_NAME, k.slice(2))) state.filters[k.slice(2)] = cutKey(v);
}
function query(extra) {
  const tz = -new Date().getTimezoneOffset(); // minutes east of UTC, as of now
  const p = new URLSearchParams(isCustom() ? { from: state.from, to: state.to, tz } : { range: state.range, shift: state.shift, tz });
  if (state.q) p.set('q', state.q);
  for (const [k, v] of Object.entries(state.filters)) p.set('f.' + k, v);
  for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
  return p.toString();
}
// post sends what somebody changed on the page. It returns what went wrong, or what the plugin asks first; both are ''
// when it is done.
const SIGNED_OUT = 'you are no longer signed in to Zoraxy. Reload the page.', UNREACHED = 'the plugin cannot be reached.';
let csrf = ''; // Zoraxy lets a POST through only with this; the lists of bans and settings bring it
async function post(path, body) {
  try {
    const r = await fetch('api/' + path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body) });
    if (r.redirected) return { wrong: SIGNED_OUT, ask: '' };
    if (r.ok) return { wrong: '', ask: '' };
    if (r.status === 428) return { wrong: '', ask: (await r.text()).trim() };
    // the plugin's own words; those of Zoraxy, about its token, would help nobody
    if ([400, 404, 409, 500].includes(r.status)) return { wrong: cutKey((await r.text()).trim()) + '.', ask: '' };
    return { wrong: 'HTTP ' + r.status + '. Reload the page and try again.', ask: '' };
  } catch (e) { return { wrong: UNREACHED, ask: '' }; }
}
async function getJSON(url, signal) {
  const r = await fetch(url, { cache: 'no-store', credentials: 'same-origin', signal });
  if (r.redirected) throw new Error(SIGNED_OUT); // to the page where one signs in
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}
// api asks about the current view. Its requests end when the view changes, so
// the server stops reading for an answer nobody is waiting for.
const api = (path, extra) => getJSON('api/' + path + '?' + query(extra), viewCtl.signal);

// ---------- header, chips ----------
function online(ok) {
  $('live').className = ok ? 'live on' : 'live off';
  setText($('liveText'), !ok ? 'not connected' : hasPeriod() && isOver() ? 'history' : 'live');
}
function setView(view) {
  if (view === state.view) return;
  state.view = view;
  lastSummary = null; // the other view's: this one cannot be drawn from it
  changed();
  loadView();
  preview(); // or its end
  window.scrollTo(0, 0);
}
// loadView asks for what a view without a period shows.
function loadView() {
  if (state.view === 'banned') loadBans();
  else if (state.view === 'settings') loadSettings();
}
// showRequests goes to Traffic, to the requests that a row stands for. A row of the Suspicious page is about the
// period and the filters on show; from the others, which have none, it goes to a range, and to these requests alone.
function showRequests(filters, range) {
  if (range) Object.assign(state, { range, shift: 0, from: 0, to: 0, q: '', filters: {} });
  for (const [k, v] of Object.entries(filters)) state.filters[k] = cutKey(v);
  setView('traffic');
  focusChips();
}
function renderControls() {
  for (const b of $('views').querySelectorAll('button')) {
    if (b.dataset.view === state.view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
  for (const v of VIEWS) $(v).hidden = v !== state.view;
  $('periodBar').hidden = !hasPeriod();
  $('export').hidden = state.view !== 'traffic';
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
    chips.append(el('button', { class: 'chip', title: 'Remove the time filter and go back to the view you came from (' + back + ')', onclick: () => { clearCustom(); focusChips(); } },
      el('b', { text: 'Time: ' }), spanText(state.from, state.to)));
  }
  for (const [k, v] of Object.entries(state.filters)) {
    chips.append(el('button', { class: 'chip', title: 'Remove this filter', onclick: () => { delete state.filters[k]; changed(); focusChips(); } },
      el('b', { text: DIM_NAME[k] + ': ' }), label(k, v)));
  }
  if (state.q) {
    chips.append(el('button', { class: 'chip', title: 'Remove the search', onclick: () => { state.q = ''; changed(); focusChips(); } },
      el('b', { text: 'Search: ' }), state.q));
  }
  $('pause').hidden = !isLive();
  $('feedTitle').textContent = isLive() ? 'Live requests' : 'Latest requests in this period';
}
// focusChips: the chips are built anew at every change, so the one that was clicked is gone and the keyboard
// would start again at the top of the page; it goes on at the first chip left, else at the search box.
function focusChips() { ($('chips').querySelector('button') || $('search')).focus(); }
// Earlier and Later: a range pages by whole periods, a chosen period by its own length.
function renderPaging() {
  const now = serverNow();
  $('next').disabled = isCustom() ? state.to > now : state.shift === 0;
  $('prev').disabled = isCustom() ? keptDays > 0 && state.from <= now - keptDays * DAY_MS : state.shift >= MAX_SHIFT;
}
const isFiltered = () => state.q !== '' || Object.keys(state.filters).length > 0;
const isLive = () => !isCustom() && state.shift === 0 && (state.range === '30m' || state.range === '1h');
