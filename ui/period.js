'use strict';
// A period chosen by its start and end (a bar of the chart, a date range), and what every change of the view
// goes through: filters, pause, changed(). Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, banned.js, settings.js, app.js (see index.html) and share their top-level names.
// ---------- a period chosen by its start and end ----------
const isCustom = () => state.from > 0;
// isOver: the numbers on show are final, so they need no more refreshing. The
// plugin says so a few minutes after the period ends, once requests that are
// recorded late have come in.
const isOver = () => shownGen === state.gen && !!lastSummary.final;
// addDays moves by calendar days, so a day of 23 or 25 hours stays a whole day.
const addDays = (ms, n) => { const d = new Date(ms); return new Date(d.getFullYear(), d.getMonth(), d.getDate() + n).getTime(); };
// isMidnight: the start of a day. Where the clocks change at midnight that is 01:00 once a year, not 00:00.
const isMidnight = (ms) => ms === addDays(ms, 0);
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
  else if (lastSummary && (force || shownGen === state.gen)) {
    from = lastSummary.from; to = Math.min(lastSummary.to, now + 1);
    if (lastSummary.bucket >= DAY_MS) { const [a, b] = daysOf(lastSummary); from = a; to = Math.min(b, now) + 1; } // the days the header names
  }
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
  value = cutKey(value);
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
  hideChartTip(); // and the chart's popup is for a bar of the old view
  $('feed').tBodies[0].replaceChildren();
  refresh();
  loadFeed();
}
