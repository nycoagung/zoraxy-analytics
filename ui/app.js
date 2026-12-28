'use strict';
// The status line, the refresh loop and the start of the page. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, app.js (see index.html) and share their top-level names.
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
      nf.format(p.log_lines) + ' log lines read', nf.format(p.sniffs - p.copies) + ' requests seen with headers',
      s.store.days + ' days stored (' + bytes(s.store.bytes) + '), kept ' + s.config.retention_days + ' days'];
    if (!s.geo.ready) parts.push('country database still loading');
    const c = s.city || {};
    if (c.loaded) parts.push('city database' + (c.built ? ' of ' + FMT.monthYear.format(c.built) : ''));
    if (s.log.unparsed) parts.push(nf.format(s.log.unparsed) + ' log lines not understood');
    setText($('status'), parts.join(' · '));
    const notes = [];
    if (s.config.error) notes.push('Nothing is being recorded: config.json in the plugin folder cannot be read (' + s.config.error + '). Fix the file, then restart the plugin.');
    else if (s.config.warning) notes.push('config.json in the plugin folder: ' + s.config.warning + '. That setting is ignored; check its spelling.');
    if (!s.config.error && s.config.ban_error) notes.push('The ban is off, because a setting in config.json in the plugin folder cannot be used (' + s.config.ban_error + '). Correct it there and restart the plugin' + (numberWrong(s.config.ban_error) ? ', or set the numbers here, under Suspicious.' : '.'));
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
    const traffic = state.view === 'traffic';
    if (!traffic && shownGen !== gen) waitForProbes(gen);
    const d = await (traffic ? api('summary', open.length ? { expand: open.join(',') } : null) : api('probes', probeParams()));
    if (gen !== state.gen) return; // the view changed meanwhile: do not draw the old one
    lastSummary = d;
    shownGen = gen;
    skew = d.now - Date.now();
    draw('dates', () => fillDates(), d);
    draw('period', renderPeriod, d);
    if (traffic) {
      draw('tiles', renderTiles, d);
      draw('chart', renderChart, d);
      draw('cards', renderCards, d);
      draw('map', renderMap, d);
    } else draw('probes', renderProbes, d);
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
  initProbes();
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
    timer = setTimeout(() => {
      const q = ev.target.value.trim();
      if (q === state.q) return; // only a space more or less
      state.q = q; changed();
    }, 350);
  });
  $('pause').addEventListener('click', () => { setPaused(!state.paused); if (!state.paused) loadFeed(); });
  if (framed) {
    // Zoraxy shows plugins in a sandboxed frame that blocks downloads and new tabs.
    $('dbip').replaceWith($('dbip').textContent); // a link that cannot open; its address is printed beside it
    $('export').addEventListener('click', (ev) => {
      ev.preventDefault();
      const n = $('frameNote');
      n.hidden = false;
      n.replaceChildren(el('div', { text: 'Downloads are blocked inside the Zoraxy plugin frame. Open this address in its own browser tab, then use Export CSV there:' }),
        el('code', { text: location.href }));
    });
  }
  // Nobody is looking: the tab is in the background, or Zoraxy shows another of its pages and keeps this
  // frame loaded without a size. Nothing is asked for meanwhile.
  const away = () => document.hidden || window.innerWidth === 0;
  // back on the page: show the present at once, not at the next tick
  const back = () => {
    loadStatus(); loadBans();
    if (!isOver()) { refresh(); loadFeed(); }
  };
  document.addEventListener('visibilitychange', () => { if (!away()) back(); });
  refresh(); loadFeed(); loadStatus(); loadBans(); loadWorld();
  setInterval(() => { if (isLive() && !away()) loadFeed(); }, FEED_EVERY);
  let ticks = 0, wasAway = false;
  setInterval(() => {
    if (away()) { wasAway = true; return; }
    if (wasAway) { wasAway = false; back(); return; } // a frame gets no event when it is shown again
    if (feedFailed) loadFeed(); // also for a past period, which is otherwise not asked about again
    if (isOver()) return; // a past period does not change
    // With a filter the Suspicious view is read from the files, a day and more of them: not every few seconds.
    const slow = state.view === 'suspicious' && isFiltered();
    if (isLive() && !slow) refresh();
    else if (isCustom() && !slow && state.to - state.from <= 2 * HOUR_MS) { refresh(); loadFeed(); } // a short period still going on
    else if (++ticks % SLOW_TICKS === 0) { refresh(); loadFeed(); } // the others: twice a minute
  }, SUMMARY_EVERY);
  setInterval(() => { if (!away()) loadStatus(); }, STATUS_EVERY);
  setInterval(() => { if (!away()) loadBans(); }, BANS_EVERY);
}
init();
