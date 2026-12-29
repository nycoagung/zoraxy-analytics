'use strict';
// The Suspicious view: who sent probes, and whether one got an answer. It only shows; the ban is in banned.js and
// settings.js. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, banned.js, settings.js, app.js (see index.html) and share their top-level names.
const KINDS = {
  secret: 'secret files', wp: 'WordPress', inject: 'code injection', trick: 'path tricks',
  admin: 'control pages', door: 'back doors', tool: 'scanner tools',
};
const kindName = (k) => (Object.hasOwn(KINDS, k) ? KINDS[k] : k);
const WAIT_MS = 400; // figures of the view before stay this long
const WHY = {
  differs: 'The site says "not found" to other probes',
  few: 'Too few probes on this site to compare with',
};

const count = (n, one, many) => nf.format(n) + ' ' + (n === 1 ? one : many || one + 's');
const kindsText = (kinds) => Object.entries(kinds).sort((a, b) => b[1] - a[1]).map(([k, n]) => kindName(k) + ' ' + nf.format(n)).join(', ');

// ---------- tables ----------
const cell = (text, cls) => el('td', { class: cls || '', title: text, text });
const num = (n) => cell(nf.format(n), 'num');
const time = (ms) => cell(FMT.hmDate.format(ms));
// goButton: a value that leads to its requests. It is a button and never a link: what a visitor sent is not a
// place to go to.
const goButton = (text, filters, range) => el('button', { class: 'linkbtn', title: 'Show these requests in Traffic: ' + text, text, onclick: () => showRequests(filters, range) });
const goCell = (text, filters, range) => (Object.values(filters).includes(OTHER) ? cell(text) : el('td', null, goButton(text, filters, range)));
// whoCell: an address, its country, and whether it is banned now.
function whoCell(r, range) {
  const td = goCell(r.ip, { ip: r.ip }, range);
  td.append(el('small', { text: countryName(r.cc) }));
  if (r.ban) td.append(el('button', { class: 'mark', title: 'Show the ban of ' + r.ban, text: 'Banned', onclick: () => showBan(r.ban) }));
  return td;
}
const tableShown = {}; // table -> the rows on show
// fillTable builds a table anew only when its rows changed, and gives the keyboard back its place.
function fillTable(id, heads, rows, cells) {
  const now = JSON.stringify(rows), t = $(id);
  if (tableShown[id] === now) return;
  tableShown[id] = now;
  const focus = t.contains(document.activeElement) ? document.activeElement.title : null;
  t.replaceChildren(
    el('thead', null, el('tr', null, ...heads.map((h) => (h.startsWith('#') ? el('th', { class: 'num', text: h.slice(1) }) : el('th', { text: h }))))),
    el('tbody', null, ...rows.map((r) => el('tr', null, ...cells(r)))));
  if (focus) for (const b of t.querySelectorAll('button')) if (b.title === focus) { b.focus(); break; }
}
function fillTiles(id, tiles) {
  $(id).replaceChildren(...tiles.map(([k, v, s]) =>
    el('div', { class: 'tile' }, el('div', { class: 'k', text: k }), el('div', { class: 'v', text: v }), el('div', { class: 's', text: s }))));
}
const cutNote = (shown, all) => (shown < all ? nf.format(shown) + ' of ' + nf.format(all) + ' are shown.' : '');

// ---------- the view ----------
function renderAnswers(a) {
  const heads = ['Site', 'Path', 'Looks for', '#Status', '#Times', '#Addresses', 'Last'];
  const row = (r) => [
    goCell(r.h, { host: r.h }), goCell(r.p, { host: r.h, path: r.p }), cell(r.name),
    cell(r.s + (r.now !== r.s ? ', now ' + r.now : ''), 'num'), num(r.n), r.ips ? num(r.ips) : cell('not known', 'num'), time(r.last),
  ];
  $('pLookPanel').hidden = !a.n_look;
  setText($('pLookTitle'), count(a.n_look, 'probe') + ' got an answer. Check ' + (a.look.length === 1 ? 'this path' : 'these paths'));
  fillTable('pLook', [...heads, 'Why it stands out'], a.look, (r) => [...row(r), cell(WHY[r.why], 'wrap')]);
  setText($('pLookCut'), cutNote(a.look.length, a.look_rows));
  $('pPagePanel').hidden = !a.n_page;
  setText($('pPageTitle'), count(a.n_page, 'probe') + ' probably got the normal page of ' + count(a.page_rows, 'site') + ' that ' + (a.page_rows === 1 ? 'answers' : 'answer') + ' everything');
  fillTable('pPage', ['Site', '#Probes answered', '#Different paths'], a.page, (r) => [goCell(r.h, { host: r.h }), num(r.n), num(r.paths)]);
  setText($('pPageCut'), cutNote(a.page.length, a.page_rows));
  $('pUnknownPanel').hidden = !a.n_unknown;
  setText($('pUnknownTitle'), count(a.n_unknown, 'answer') + ' that cannot be judged from the log');
  fillTable('pUnknown', heads, a.unknown, row);
  setText($('pUnknownCut'), cutNote(a.unknown.length, a.unknown_rows));
}
function probeNotes(d) {
  const notes = [];
  if (d.capped) notes.push('There were more probes, addresses, paths or sites in a day than are kept one by one. Figures with a + are at least that many, and what did not fit is shown as ' + OTHER + '.');
  if (d.hidden) notes.push(count(d.hidden, 'probe') + ' came without the address of the visitor, because a proxy in front did not name it. ' + (d.hidden === 1 ? 'It is' : 'They are') + ' counted, but not in the list of addresses, and no ban comes from ' + (d.hidden === 1 ? 'it' : 'them') + '.');
  if (!d.store_query) notes.push('What comes after "?" is not stored (see Settings). New requests are checked before it is dropped. Of requests recorded before version 1.9.0 only the path and the user agent can be checked.');
  if (d.mask_ips) notes.push('Addresses are shortened before they are stored (see Settings), so each row stands for a whole network of neighbours.');
  return notes;
}
// renderOwn shows the probes of the owner's addresses, and says at the top when one got an answer: with a rented server
// in front, everybody comes from the address of that.
function renderOwn(d) {
  const n = d.own.reduce((sum, r) => sum + r.n, 0), look = d.own.reduce((sum, r) => sum + r.look, 0);
  $('pOwnLook').hidden = !look;
  setText($('pOwnLookText'), count(look, 'probe') + ' from your own addresses got an answer.');
  $('pCalm').hidden = !(d.probes || n) || d.answers.n_look + look > 0;
  if (!d.probes) setText($('pNone'), 'No probes in this period' + (n ? ', except from your own addresses.' : '.'));
  setText($('pOwnTitle'), 'Your own addresses: ' + (!d.own.length ? 'none are set'
    : n ? count(n, 'probe') + ', ' + (look ? count(look, 'answer') + ' to check' : 'nothing to check') : 'no probes'));
  $('pOwnPart').hidden = !d.own.length;
  fillTable('pOwn', ['Address or network', '#Probes', 'Last probe', 'Kinds of probe', '#Answers to check'], d.own, (r) => [
    r.ip && r.n && !d.mask_ips ? goCell(r.entry, { ip: r.ip }) : cell(r.entry), num(r.n), r.n ? time(r.last) : cell('–'), cell(kindsText(r.kinds) || '–', 'wrap'), num(r.look)]);
}
function renderProbes(d) {
  const more = d.capped ? '+' : '';
  $('pWait').hidden = true;
  $('pBody').hidden = false;
  renderAnswers(d.answers);
  fillTiles('pTiles', [
    ['Suspicious addresses', nf.format(d.addresses) + more, periodName()],
    ['Probes', nf.format(d.probes) + more, periodName()],
    ['Sites tried', nf.format(d.sites) + more, periodName()],
  ]);
  const notes = probeNotes(d);
  $('pNotes').hidden = !notes.length;
  if ($('pNotes').textContent !== notes.join('')) $('pNotes').replaceChildren(...notes.map((t) => el('div', { text: t })));

  $('pRowsPart').hidden = !d.rows.length;
  $('pNone').hidden = d.rows.length > 0;
  setText($('pNone'), 'The addresses behind these probes are not known.');
  fillTable('pRows', ['Address', 'Looking for', '#Probes', '#Sites', '#Answered', 'First', 'Last'], d.rows, (r) => [
    whoCell(r), cell(kindsText(r.kinds), 'wrap'), num(r.n), num(r.sites), num(r.answered), time(r.first), time(r.last)]);
  setText($('pRowsCut'), cutNote(d.rows.length, d.addresses));
  renderOwn(d);
  setText($('pList'), 'A probe is known by what it asks for, from ' + count(d.patterns, 'pattern') + ' of ' + FMT.dayYear.format(parseYmd(d.patterns_date)) +
    '. The list is part of the plugin and is renewed only with a new version. An error alone, however often, is never counted: programs that sync files cause thousands of them.');
}
// waitForProbes takes the figures of the view before off the page when those of this one take a while: a long
// period is read day by day the first time, and "nothing to do" must not stand under another period.
function waitForProbes(gen) {
  setTimeout(() => {
    if (state.view !== 'suspicious' || gen !== state.gen || shownGen === gen) return;
    $('pBody').hidden = true;
    $('pWait').hidden = false;
  }, WAIT_MS);
}
function initProbes() {
  $('pOwnSet').addEventListener('click', () => showSettings($('sWhoTitle')));
  $('pOwnShow').addEventListener('click', () => {
    $('pOwnPanel').open = true;
    $('pOwnPanel').scrollIntoView({ block: 'center' });
    $('pOwnTitle').focus({ preventScroll: true });
  });
  $('views').addEventListener('click', (ev) => {
    const b = ev.target.closest('button');
    if (b) setView(b.dataset.view);
  });
}
