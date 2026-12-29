'use strict';
// The world map. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, banned.js, settings.js, app.js (see index.html) and share their top-level names.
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
  if (state.view === 'traffic' && lastSummary) renderMap(lastSummary);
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
  if (state.view === 'traffic' && lastSummary) draw('city dots', renderCities, lastSummary);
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
