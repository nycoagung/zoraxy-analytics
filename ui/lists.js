'use strict';
// The breakdown cards and the request list. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, app.js (see index.html) and share their top-level names.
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
