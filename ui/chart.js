'use strict';
// The tiles of key figures and the chart of requests over time. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, app.js (see index.html) and share their top-level names.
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
// daysOf: the first and the last day that a summary with daily bars covers, each as a time within that day.
const daysOf = (d) => [dayOf(d.from), state.shift ? d.to - DAY_MS / 2 : d.to - 1];
const PAGED_LABEL = { '30m': '30 minutes', '1h': 'Hour' }; // paged back, they are no longer the last ones
function renderPeriod(d) {
  if (d.range === 'custom') { setText($('period'), ''); return; } // the Time chip names it
  const daily = d.bucket >= DAY_MS;
  const days = daysOf(d);
  const txt = daily
    ? FMT.day.format(days[0]) + ' to ' + FMT.dayYear.format(days[1])
    : fmtTime(d.from, true) + ' to ' + fmtTime(d.to, true);
  setText($('period'), ((state.shift && PAGED_LABEL[d.range]) || RANGE_LABEL[d.range]) + ': ' + txt);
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
  if (d.range === '7d' || (d.range === 'custom' && d.bucket === HOUR_MS && isMidnight(t))) return FMT.weekday.format(t);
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
    const labelled = byDays(d) ? isMidnight(r[0]) : i % every === 0;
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
    if (state.view === 'traffic' && lastSummary && $('chart').clientWidth !== chartWidth) draw('chart', renderChart, lastSummary);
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
let tipSays = ''; // what the popup says now
function showTip(ev, d, r) {
  const tip = $('tip');
  const unit = bucketName(d);
  const how = !canZoom(d) ? '' : ({ touch: 'Tap again to show ', key: 'Press Enter to show ' }[pointer] || 'Click to show ') +
    (/^\d/.test(unit) ? 'these ' : 'this ') + unit;
  const title = bucketLabel(d, r[0]);
  // Written only when it says something new: every mouse move and every refresh comes here, and a popup
  // written again is read out again by a screen reader.
  const says = [title, r[1], r[2], r[3], r[4], how].join('\n');
  if (says !== tipSays) {
    tipSays = says;
    const rows = [el('div', { class: 't', text: title })];
    for (let k = 0; k < 4; k++) {
      rows.push(el('div', { class: 'r' }, el('span', null, el('i', { class: 'c' + k }), OUTCOMES[k]), el('span', { text: nf.format(r[k + 1]) })));
    }
    rows.push(el('div', { class: 'r' }, el('span', { text: 'Total' }), el('span', { text: nf.format(r[1] + r[2] + r[3] + r[4]) })));
    if (how) rows.push(el('div', { class: 'm', text: how }));
    tip.replaceChildren(...rows);
  }
  tip.hidden = false;
  placeTip(tip, $('chart').getBoundingClientRect(), ev.clientX, ev.clientY);
}
function renderLegend() {
  $('legend').replaceChildren(...OUTCOMES.map((n, k) => el('span', null, el('i', { class: 'c' + k }), n)));
}
