'use strict';
// The Suspicious view: who is banned, who sent probes, whether one got an answer, and what another ban would have
// done. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, app.js (see index.html) and share their top-level names.
const KINDS = {
  secret: 'secret files', wp: 'WordPress', inject: 'code injection', trick: 'path tricks',
  admin: 'control pages', door: 'back doors', tool: 'scanner tools',
};
// A ban: probes, within minutes, for hours. The server takes no more than BAN_MAX.
let banRule = null; // the one of config.json, once the server has told it
const BAN_MAX = [20, 60, 168];
const PREVIEW_HOURS = 24; // the preview reckons no further
const BAN_FIELDS = ['banN', 'banMin', 'banH'];
const BAN_OFF = {
  config: 'Nobody is refused.',
  error: 'config.json cannot be read, so nobody is refused until it is fixed.',
  wrong: 'Nobody is refused, because a setting in config.json cannot be used: ',
  zoraxy: 'Zoraxy lets a plugin refuse requests since version 3.3.6. This one is older, so nobody is refused.',
};
const WAIT_MS = 400; // figures of the view before stay this long
const WHY = {
  differs: 'The site says "not found" to other probes',
  few: 'Too few probes on this site to compare with',
};

const count = (n, one, many) => nf.format(n) + ' ' + (n === 1 ? one : many || one + 's');
const kindsText = (kinds) => Object.entries(kinds).sort((a, b) => b[1] - a[1])
  .map(([k, n]) => (Object.hasOwn(KINDS, k) ? KINDS[k] : k) + ' ' + nf.format(n)).join(', ');
// banOf takes three numbers when they are a ban the server knows, and not that of config.json, which needs no mention.
function banOf(list) {
  const ok = list.length === 3 && list.every((n, i) => Number.isInteger(n) && n >= 1 && n <= BAN_MAX[i]);
  return ok && !(banRule && list.every((n, i) => n === banRule[i])) ? list : null;
}
function probeParams() {
  if (!state.ban) return null;
  const [n, min, h] = state.ban;
  return { ban_n: n, ban_min: min, ban_h: h };
}
function setView(view) {
  if (view === state.view) return;
  state.view = view;
  lastSummary = null; // the other view's: this one cannot be drawn from it
  changed();
  loadBans();
}
// showRequests goes to Traffic, to the requests that a row stands for.
function showRequests(filters) {
  for (const [k, v] of Object.entries(filters)) state.filters[k] = cutKey(v);
  setView('traffic');
  focusChips();
}

// ---------- tables ----------
const cell = (text, cls) => el('td', { class: cls || '', title: text, text });
const num = (n) => cell(nf.format(n), 'num');
const time = (ms) => cell(FMT.hmDate.format(ms));
// goCell: a value that leads to its requests. It is a button and never a link: what a visitor sent is not a
// place to go to.
function goCell(text, filters) {
  if (Object.values(filters).includes(OTHER)) return cell(text);
  return el('td', null, el('button', { class: 'linkbtn', title: 'Show these requests in Traffic: ' + text, text, onclick: () => showRequests(filters) }));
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

// ---------- who is banned now, whatever the period on show ----------
let csrf = ''; // Zoraxy lets a POST through only with this
let bans = null; // the last answer
let offAsked = false; // "Switch the ban off" was pressed once
const numberWrong = (why) => /^ban_(probes|minutes|hours):/.test(why); // the page can put that right, and no other setting
// post sends what somebody changed on the page. It returns '' when that is done, or else what went wrong.
async function post(path, body) {
  try {
    const r = await fetch('api/' + path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body) });
    if (r.redirected) return 'you are no longer signed in to Zoraxy. Reload the page.';
    if (r.ok) return '';
    // the plugin's own words; those of Zoraxy, about its token, would help nobody
    if ([400, 404, 409, 500].includes(r.status)) return cutKey((await r.text()).trim()) + '.';
    return 'HTTP ' + r.status + '. Reload the page and try again.';
  } catch (e) { return 'the plugin cannot be reached.'; }
}
async function loadBans() {
  if (state.view !== 'suspicious') return;
  try {
    const d = await getJSON('api/bans');
    csrf = d.csrf;
    if (bans && bans.on !== d.on) setText($('pBansSaid'), ''); // it told of the state before
    bans = d;
    banRule = [d.rule.n, d.rule.min, d.rule.h];
    renderProbeControls();
    draw('bans', renderBans, d);
  } catch (e) { /* shown by the live indicator */ }
}
function renderBans(d) {
  const [n, min, h] = banRule;
  $('pBans').hidden = false;
  setText($('pBansTitle'), d.on ? count(d.n, 'address', 'addresses') + ' banned now' : 'The ban is off');
  setText($('pBansRule'), d.on
    ? 'An address that sends ' + (n === 1 ? 'one probe' : n + ' different probes within ' + count(min, 'minute')) + ' is refused for ' + count(h, 'hour') +
      ', on every site that has this plugin on its tag. Errors never count, and the addresses in "own_ips" are never banned. ' +
      'Other numbers can be tried and set below, under "What a ban would have done".'
    : BAN_OFF[d.off] + (d.wrong ? d.wrong + '.' : ''));
  renderSwitch();
  fillTable('pBanList', d.bans.length ? ['Country', 'Address', 'Since', 'Until', 'What led to it', '#Refused', 'Last page it asked for', ''] : [], d.bans, (r) => {
    const who = goCell(r.ip, { ip: r.ip });
    if (r.person) who.append(el('div', { class: 'mark', text: 'Keeps coming back: a person or a monitor?' }));
    const why = cell(r.why.map((w) => w.h + w.p).join(', '), 'wrap');
    why.title = r.why.map((w) => w.h + w.p + ': ' + w.name).join('\n');
    return [cell(countryName(r.cc)), who, time(r.from), time(r.until), why, num(r.refused), cell(r.asked || '–'),
      el('td', null, el('button', { class: 'btn', title: 'Let ' + r.ip + ' in again', text: 'Unban', onclick: (ev) => unban(r.ip, ev.target) }))];
  });
  setText($('pBansCut'), cutNote(d.bans.length, d.n));
  $('pUnban').hidden = d.bans.length === d.n;
}
async function unban(ip, button) {
  button.disabled = true;
  const wrong = await post('unban', { ip });
  button.disabled = false;
  setText($('pBansSaid'), wrong ? 'The ban of ' + ip + ' could not be lifted: ' + wrong
    : ip + ' is let in again. The same probes would bring the same ban: if the address is yours, add it to "own_ips" in config.json.');
  await loadBans();
  if (document.activeElement === document.body) $('pBansTitle').focus(); // the button is gone
}
// The switch lifts every ban when it goes off, so with bans it wants a second press.
function renderSwitch() {
  $('pSwitch').hidden = !bans.on && bans.off !== 'config';
  setText($('banSwitch'), !bans.on ? 'Switch the ban on' : offAsked ? 'Press again to let ' + count(bans.n, 'banned address', 'banned addresses') + ' in' : 'Switch the ban off');
}
async function switchBan(ev) {
  if (ev.detail > 1) return; // the second half of a double click
  const on = !bans.on; // what the button said
  if (!on && !offAsked) {
    await loadBans(); // somebody may have been banned since the last look
    if (bans.n) {
      offAsked = true;
      const said = 'Switching the ban off lets everybody in again. Press the button once more to do it.';
      setTimeout(() => { offAsked = false; renderSwitch(); if ($('pBansSaid').textContent === said) setText($('pBansSaid'), ''); }, 6000);
      renderSwitch();
      setText($('pBansSaid'), said);
      return;
    }
  }
  offAsked = false;
  $('banSwitch').disabled = true;
  const wrong = await post('settings', { auto_ban: on });
  await Promise.all([loadBans(), loadStatus()]);
  $('banSwitch').disabled = false;
  setText($('pBansSaid'), wrong ? 'The ban could not be switched ' + (on ? 'on: ' : 'off: ') + wrong
    : bans.on ? 'The ban is on, also after a restart.' : 'The ban is off, also after a restart. Everybody is let in again.');
  if (document.activeElement === document.body) $('banSwitch').focus();
}
// The numbers in the fields, and whether they can be made those of the ban.
const banTyped = () => BAN_FIELDS.map((id) => Number($(id).value));
function renderSave() {
  const now = banTyped();
  $('banSave').disabled = !bans || bans.off === 'error' || bans.off === 'wrong' && !numberWrong(bans.wrong) || !BAN_FIELDS.every((id) => $(id).checkValidity()) ||
    bans.off !== 'wrong' && now.every((n, i) => n === banRule[i]);
  $('pBanDay').hidden = !(now[2] > PREVIEW_HOURS);
}
async function saveBan() {
  if (!BAN_FIELDS.every((id) => $(id).reportValidity())) return;
  const [n, min, h] = banTyped();
  $('banSave').disabled = true;
  const wrong = await post('settings', { ban_probes: n, ban_minutes: min, ban_hours: h });
  await Promise.all([loadBans(), loadStatus()]); // that one says what is wrong in config.json
  setText($('banSaid'), wrong ? 'Not saved: ' + wrong
    : bans.on ? 'Saved in config.json, and in force now. Bans that are running keep their end.' : 'Saved in config.json. The ban is off.');
  if (!wrong) tryBan(null);
  if (document.activeElement === document.body) $('banH').focus();
}

// ---------- the view ----------
function renderAnswers(a, probes) {
  const heads = ['Site', 'Path', 'Looks for', '#Status', '#Times', '#Addresses', 'Last'];
  const row = (r) => [
    goCell(r.h, { host: r.h }), goCell(r.p, { host: r.h, path: r.p }), cell(r.name),
    cell(r.s + (r.now !== r.s ? ', now ' + r.now : ''), 'num'), num(r.n), r.ips ? num(r.ips) : cell('not known', 'num'), time(r.last),
  ];
  $('pLookPanel').hidden = !a.n_look;
  setText($('pLookTitle'), count(a.n_look, 'probe') + ' got an answer. Check ' + (a.look.length === 1 ? 'this path' : 'these paths'));
  fillTable('pLook', [...heads, 'Why it stands out'], a.look, (r) => [...row(r), cell(WHY[r.why], 'wrap')]);
  setText($('pLookCut'), cutNote(a.look.length, a.look_rows));
  $('pCalm').hidden = !probes || a.n_look > 0;
  $('pPagePanel').hidden = !a.n_page;
  setText($('pPageTitle'), count(a.n_page, 'probe') + ' probably got the normal page of ' + count(a.page_rows, 'site') + ' that ' + (a.page_rows === 1 ? 'answers' : 'answer') + ' everything');
  fillTable('pPage', ['Site', '#Probes answered', '#Different paths'], a.page, (r) => [goCell(r.h, { host: r.h }), num(r.n), num(r.paths)]);
  setText($('pPageCut'), cutNote(a.page.length, a.page_rows));
  $('pUnknownPanel').hidden = !a.n_unknown;
  setText($('pUnknownTitle'), count(a.n_unknown, 'answer') + ' that cannot be judged from the log');
  fillTable('pUnknown', heads, a.unknown, row);
  setText($('pUnknownCut'), cutNote(a.unknown.length, a.unknown_rows));
}
function renderBan(d, more) {
  const b = d.ban;
  fillTiles('pBanTiles', [
    ['Addresses banned', nf.format(b.addresses) + more, 'by this rule'],
    ['Probes stopped', nf.format(b.stopped) + more, pct(b.stopped, b.of) + ' of ' + nf.format(b.of)],
    ['Ordinary requests lost', (b.lost ? 'up to ' : '') + nf.format(b.lost) + (more || (b.capped ? '+' : '')), b.refused ? count(b.refused, 'other') + ' had got an error anyway' : 'of banned addresses'],
  ]);
  $('pBanBlocked').hidden = !b.blocked;
  setText($('pBanBlocked'), count(b.blocked, 'request') + ' of banned addresses ' + (b.blocked === 1 ? 'is' : 'are') + ' left out here: a rule of Zoraxy had refused ' + (b.blocked === 1 ? 'it' : 'them') + ' already.');
  $('pOrdinaryPart').hidden = !b.ordinary.length;
  fillTable('pOrdinary', ['Country', 'Address', '#Probes', '#Ordinary requests lost'], b.ordinary,
    (r) => [cell(countryName(r.cc)), goCell(r.ip, { ip: r.ip }), num(r.n), num(r.lost)]);
  setText($('pOrdinaryCut'), cutNote(b.ordinary.length, b.n_ordinary));
}
function probeNotes(d) {
  const notes = [];
  if (d.capped) notes.push('There were more probes, addresses, paths or sites in a day than are kept one by one. Figures with a + are at least that many, and what did not fit is shown as ' + OTHER + '.');
  else if (d.ban.capped) notes.push('Some addresses sent more ordinary requests in a day than are kept for the ban preview. The number lost, with a +, is at least that many.');
  if (d.hidden) notes.push(count(d.hidden, 'probe') + ' came without the address of the visitor, because a proxy in front did not name it. ' + (d.hidden === 1 ? 'It is' : 'They are') + ' counted, but not in the list of addresses, and no ban comes from ' + (d.hidden === 1 ? 'it' : 'them') + '.');
  if (!d.store_query) notes.push('Query strings are not stored ("store_query" in config.json). New requests are checked before the query is dropped. Of requests recorded before version 1.9.0 only the path and the user agent can be checked.');
  if (d.mask_ips) notes.push('Addresses are shortened before they are stored ("mask_ips" in config.json). Each row, and each ban of the preview, stands for a whole network of neighbours.');
  return notes;
}
function renderProbes(d) {
  const more = d.capped ? '+' : '';
  $('pWait').hidden = true;
  $('pAnswers').hidden = $('pBody').hidden = false;
  banFigures(true);
  renderAnswers(d.answers, d.probes);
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
  setText($('pNone'), d.probes ? 'The addresses behind these probes are not known.' : 'No probes in this period.');
  fillTable('pRows', ['Country', 'Address', 'First probe', 'Last probe', '#Probes', '#Sites', '#Got a 2xx', 'Kinds of probe'], d.rows, (r) => [
    cell(countryName(r.cc)), goCell(r.ip, { ip: r.ip }), time(r.first), time(r.last), num(r.n), num(r.sites), num(r.answered), cell(kindsText(r.kinds), 'wrap')]);
  setText($('pRowsCut'), cutNote(d.rows.length, d.addresses));
  renderBan(d, more);

  $('pOwnPart').hidden = !d.own.length;
  $('pOwnNone').hidden = d.own.length > 0;
  fillTable('pOwn', ['Entry in own_ips', '#Probes', 'Last probe', 'Kinds of probe', '#Answers to check'], d.own, (r) => [
    cell(r.entry), num(r.n), r.n ? time(r.last) : cell('–'), cell(kindsText(r.kinds) || '–', 'wrap'), num(r.look)]);
  setText($('pList'), count(d.patterns, 'pattern') + ', list of ' + FMT.dayYear.format(parseYmd(d.patterns_date)) + '. It is part of the plugin and is renewed only with a new version. An error alone, however often, is never counted as a probe.');
}
function banFigures(shown) {
  $('pBanFigures').classList.toggle('away', !shown);
  $('pBanWait').hidden = shown;
}
let banGen = -1; // the view (state.gen) that differs from the one on show by its ban alone
// tryBan previews another ban, null for the one in force. All else on the page stays: the fields too, and the button
// that somebody may be about to press.
function tryBan(ban) {
  const rest = shownGen === state.gen || banGen === state.gen;
  state.ban = ban;
  changed();
  if (rest) banGen = state.gen;
}
// waitForProbes takes the figures of the view before off the page when those of this one take a while: a long
// period is read day by day the first time, and "nothing stands out" must not stand under another period.
function waitForProbes(gen) {
  setTimeout(() => {
    if (state.view !== 'suspicious' || gen !== state.gen || shownGen === gen) return;
    if (gen === banGen) { banFigures(false); return; }
    $('pAnswers').hidden = $('pBody').hidden = true;
    $('pWait').hidden = false;
  }, WAIT_MS);
}
// renderProbeControls writes the ban into its fields, though not into one being typed in.
function renderProbeControls() {
  const ban = state.ban || banRule;
  if (!ban) return;
  BAN_FIELDS.forEach((id, i) => { if (document.activeElement !== $(id)) $(id).value = ban[i]; });
  renderSave();
}
function initProbes() {
  BAN_FIELDS.forEach((id, i) => {
    $(id).max = BAN_MAX[i];
    $(id).addEventListener('input', () => { setText($('banSaid'), ''); renderSave(); });
    $(id).addEventListener('change', () => {
      if (!BAN_FIELDS.every((f) => $(f).reportValidity())) return;
      tryBan(banOf(banTyped()));
    });
  });
  $('banSave').addEventListener('click', saveBan);
  // Leaving the field would start the preview while the button is down, and what the answer adds above could move it away.
  $('banSave').addEventListener('mousedown', (ev) => ev.preventDefault());
  $('banSwitch').addEventListener('click', switchBan);
  $('banSwitch').addEventListener('keydown', (ev) => { if (ev.repeat) ev.preventDefault(); }); // Enter held down is one press
  // not a form: Zoraxy's frame lets none be sent
  $('pUnbanGo').addEventListener('click', () => { if ($('pUnbanIP').reportValidity()) unban($('pUnbanIP').value.trim(), $('pUnbanGo')); });
  $('pUnbanIP').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') $('pUnbanGo').click(); });
  $('views').addEventListener('click', (ev) => { if (ev.target.dataset.view) setView(ev.target.dataset.view); });
}
