'use strict';
// The Banned page: who is refused now, why, and for how long. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, banned.js, settings.js, app.js (see index.html) and share their top-level names.
const BAN_OFF = {
  config: 'Nobody is refused.',
  error: 'config.json cannot be read, so nobody is refused until it is fixed.',
  wrong: 'Nobody is refused, because a setting in config.json cannot be used: ',
  zoraxy: 'Zoraxy lets a plugin refuse requests since version 3.3.6. This one is older, so nobody is refused.',
};
let bans = null; // the last answer
let bansAsked = 0, bansShown = 0; // an answer that comes after a later one is out of date
const banOpen = new Set(); // the bans whose details are open, by key

// asked: the plugin looks for what was typed, as it knows all bans and lists 200. The names of countries and kinds are
// known here, so it is told the codes of those that fit.
const AZ = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'], COUNTRIES = ['', 'LAN', ...AZ.flatMap((a) => AZ.map((b) => a + b))];
function bansWanted() {
  const find = $('bFind').value.trim().toLowerCase(), fit = (list, name) => list.filter((c) => name(c).toLowerCase().includes(find));
  if (!find) return '';
  const cc = fit(COUNTRIES, countryName), kind = fit(Object.keys(KINDS), kindName);
  return '?' + new URLSearchParams({ find, ...(cc.length && { cc }), ...(kind.length && { kind }) });
}
async function loadBans() {
  const nth = ++bansAsked;
  try {
    const d = await getJSON('api/bans' + bansWanted());
    if (nth < bansShown) return;
    bansShown = nth;
    skew = d.now - Date.now();
    csrf = d.csrf;
    bans = d;
    showBanned(d.n);
    draw('bans', renderBans, d);
    online(true);
  } catch (e) { online(false); }
}
// showBanned writes the number beside the tab.
function showBanned(n) {
  $('nBanned').hidden = !n;
  setText($('nBanned'), nf.format(n));
}
const banText = ([n, min, h]) => (n === 1 ? 'One probe' : n + ' different probes within ' + count(min, 'minute')) + ': refused for ' + count(h, 'hour') + '.';
function leftText(ms) {
  const min = Math.floor(ms / 60000), h = Math.floor(min / 60), d = Math.floor(h / 24);
  if (d) return d + ' d ' + h % 24 + ' h';
  if (h) return h + ' h ' + min % 60 + ' min';
  return min > 0 ? min + ' min' : 'under 1 min';
}
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const uniq = (list) => [...new Set(list)];
// whyText names what an address was looking for; a ban of an earlier version has only the names of the patterns.
const whyText = (r) => capital(uniq(r.why.map((w) => (w.kind ? kindName(w.kind) : w.name))).join(', '));
function sitesText(r) {
  const sites = uniq(r.why.map((w) => w.h));
  return sites.length > 2 ? sites[0] + ' and ' + (sites.length - 1) + ' more' : sites.join(', ');
}
function renderBans(d) {
  $('bWait').hidden = true;
  $('bBody').hidden = false;
  $('bState').classList.toggle('off', !d.on);
  setText($('bStateTitle'), d.on ? 'The ban is on' : 'The ban is off');
  setText($('bRule'), d.on ? banText([d.rule.n, d.rule.min, d.rule.h]) : BAN_OFF[d.off] + (d.wrong ? d.wrong + '.' : ''));
  $('bOn').hidden = !d.on;
  if (!d.on) return;
  fillTiles('bTiles', [
    ['Banned now', nf.format(d.n), d.n === 1 ? 'address' : 'addresses'],
    ['Requests refused', nf.format(d.refused), 'of these addresses'],
    ['Next ban ends', d.next ? 'in ' + leftText(d.next - d.now) : '–', d.next ? FMT.hmDate.format(d.next) : 'nobody is banned'],
  ]);
  renderBanList();
}
// renderBanList changes the rows in place: a button that has the keyboard, or is about to be clicked, stays.
function renderBanList() {
  const list = $('bList'), keys = new Set(), shown = [];
  for (const r of bans.bans) {
    let key = r.ip + ' ' + r.from;
    while (keys.has(key)) key += "'"; // with mask_ips two neighbours can look the same
    keys.add(key);
    shown.push([key, r]);
  }
  for (const key of banOpen) if (!keys.has(key)) banOpen.delete(key);
  const nodes = new Map([...list.children].map((li) => [li.dataset.key, li]));
  shown.forEach(([key, r], i) => {
    const li = nodes.get(key) || banNode(key);
    nodes.delete(key);
    if (list.children[i] !== li) list.insertBefore(li, list.children[i] || null);
    fillBan(li, key, r);
  });
  for (const li of nodes.values()) li.remove();
  $('bFind').hidden = !bans.n;
  setText($('bNone'), shown.length ? '' : bans.n ? 'No ban fits this.' : 'Nobody is banned now.');
  setText($('bCut'), shown.length < bans.fit ? cutNote(shown.length, bans.fit) + ' Search to find the others.' : '');
}
const banRowOf = new WeakMap(); // list entry -> its ban
function banNode(key) {
  const part = (cls) => el('div', { class: cls }, el('span'), el('small'));
  const li = el('li', { 'data-key': key }, el('div', { class: 'who' }, el('button', { class: 'linkbtn', onclick: () => {
    if (!banOpen.delete(key)) banOpen.add(key);
    renderBanList();
  } }), el('small')), part('why'), part('n'), part('left'), el('button', { class: 'btn', text: 'Unban', onclick: (ev) => { if (ev.detail < 2) unban(banRowOf.get(li).ip, ev.target); } }));
  return li;
}
function fillBan(li, key, r) {
  const [who, why, n, left, button] = li.children, open = banOpen.has(key);
  banRowOf.set(li, r);
  setText(who.children[0], r.ip);
  who.children[0].setAttribute('aria-expanded', String(open));
  who.children[0].title = 'Show or hide the details';
  setText(who.children[1], countryName(r.cc));
  if (!!r.person !== who.children.length > 2) {
    if (r.person) who.append(el('small', { class: 'warn', text: 'Keeps coming back: a person or a monitor?' })); else who.lastElementChild.remove();
  }
  setText(why.children[0], whyText(r));
  setText(why.children[1], sitesText(r));
  setText(n.children[0], nf.format(r.refused));
  setText(n.children[1], 'refused');
  setText(left.children[0], leftText(r.until - bans.now));
  setText(left.children[1], 'to go');
  button.title = 'Let ' + r.ip + ' in again';
  let more = li.querySelector('.more');
  if (!open) { if (more) more.remove(); return; }
  if (!more) {
    more = el('div', { class: 'details more' }, el('b', { text: 'What led to it' }), el('ul', null, ...r.why.map((w) => el('li', { text: w.h + w.p + ' (' + w.name + ')' }))),
      el('p'), el('button', { class: 'btn', text: 'Show its requests', onclick: () => showRequests({ ip: r.ip }, bans.now - r.from < 6 * DAY_MS ? '7d' : '30d') }));
    li.append(more);
  }
  setText(more.children[2], 'Banned ' + FMT.hmDate.format(r.from) + ', until ' + FMT.hmDate.format(r.until) + '.' +
    (r.last ? ' Last refused ' + FMT.hmDate.format(r.last) + '.' : '') + (r.asked ? ' The last ordinary page it asked for: ' + r.asked : ''));
}
// showBan goes to the list, to one address.
async function showBan(ip) {
  $('bFind').value = ip;
  setText($('bSaid'), '');
  setView('banned');
  await loadBans();
  $('bListTitle').focus({ preventScroll: true });
}
async function unban(ip, button) {
  button.disabled = true;
  const { wrong } = await post('unban', { ip });
  const said = el('span', { text: wrong ? 'The ban of ' + ip + ' could not be lifted: ' + wrong
    : ip + ' is let in again. The same probes would bring the same ban.' });
  $('bSaid').replaceChildren(said);
  // not a whole network: the neighbours would be let off as well
  if (!wrong && !bans.mask_ips) $('bSaid').append(' ', el('button', { class: 'btn', text: 'It is mine: never ban it', onclick: () => { addOwn(ip); } }));
  await loadBans();
  button.disabled = false;
  if (document.activeElement === document.body) (button.isConnected ? button : $('bListTitle')).focus(); // a lifted ban takes its button along
}
function initBanned() {
  $('bChange').addEventListener('click', () => showSettings($('sBanTitle')));
  let timer = null;
  $('bFind').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(loadBans, 200); }); // not at every key
}
