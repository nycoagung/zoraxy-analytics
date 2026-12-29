'use strict';
// The Settings page. What is changed here waits, also while another page is on show, until Save sends it to the plugin,
// which writes it into config.json. Part of the dashboard: the files are loaded in the order
// core.js, period.js, chart.js, map.js, lists.js, probes.js, banned.js, settings.js, app.js (see index.html) and share their top-level names.
const BAN_MAX = [20, 60, 168]; // the server takes no more: probes, minutes, hours
const KEEP_MAX = 3650;         // nor more days
const PREVIEW_HOURS = 24;      // the preview reckons no further
const BAN_KEYS = ['ban_probes', 'ban_minutes', 'ban_hours'];
const LISTS = { // what an entry is, as it is asked for
  ban_skip_hosts: 'Site, such as www.example.com', own_ips: 'Address or network', ignore_hosts: 'Site, such as www.example.com', ignore_ips: 'Address or network',
};
let saved = null;  // the settings in force, as last heard
let asked = 0, shown = 0; // an answer that comes after a later one is out of date
let broken = false; // nothing can be changed here
let banWrong = ''; // the setting of the ban that cannot be used
// Only what differs is kept of a list, and only that is sent, so nobody undoes what another page saved, or what somebody
// wrote into the file.
const edits = Object.fromEntries(Object.keys(LISTS).map((k) => [k, { add: [], del: [] }]));
const inputOf = (key) => document.querySelector('#settings [data-set="' + key + '"]');
const inputs = () => [...document.querySelectorAll('#settings [data-set]')];
const typed = (input) => (input.type === 'checkbox' ? input.checked : Number(input.value));
function show(input) {
  const v = saved[input.dataset.set];
  if (input.type === 'checkbox') input.checked = v; else if (typed(input) !== v) input.value = v; // the cursor stays where it is
}
const listNow = (key) => [...saved[key].filter((v) => !edits[key].del.includes(v)), ...edits[key].add.filter((v) => !saved[key].includes(v))];

// loadSettings returns '', or why they could not be read.
async function loadSettings() {
  const nth = ++asked;
  try {
    const d = await getJSON('api/settings');
    if (nth < shown) return '';
    shown = nth;
    csrf = d.csrf;
    draw('settings', renderSettings, d);
    online(true);
    return '';
  } catch (e) { online(false); return e.message === SIGNED_OUT ? SIGNED_OUT : UNREACHED; }
}
function renderSettings(d) {
  const first = !saved, was = saved;
  saved = d.set;
  banWrong = d.wrong;
  broken = !!d.error;
  $('sWait').hidden = true;
  $('sBody').hidden = false;
  $('sBroken').hidden = !broken;
  for (const input of inputs()) { // what somebody changed here stays
    const key = input.dataset.set;
    if (first || typed(input) === was[key]) show(input);
  }
  for (const key of Object.keys(LISTS)) { // and what somebody saved elsewhere is no change any more
    edits[key].add = edits[key].add.filter((v) => !saved[key].includes(v));
    edits[key].del = edits[key].del.filter((v) => saved[key].includes(v));
    renderList(key);
  }
  $('sBanWrong').hidden = !banWrong;
  setText($('sBanWrong'), 'config.json: ' + banWrong + '. Nobody is refused until this is put right. ' +
    (banWrong.includes('is not a host name') ? 'Remove that entry below, then save.' : 'Save puts the settings shown here in its place.'));
  renderFixed(d.fixed);
  renderBar();
  if (first) preview();
}
function renderFixed(f) {
  const proxies = f.trusted_proxies || [];
  const rows = [['Log folder', f.log_dir], ['Start of the log file names', f.log_prefix], ['Data folder', f.data_dir],
    ['Trusted proxies', proxies.length ? proxies.join(', ') : "Cloudflare's networks"], ['Read old log files at the first start', f.backfill ? 'yes' : 'no']];
  if ($('sFixed').textContent !== rows.flat().join('')) $('sFixed').replaceChildren(...rows.flatMap(([k, v]) => [el('dt', { text: k }), el('dd', { text: v })]));
}

// ---------- lists of addresses and sites ----------
function initList(key) {
  const box = document.querySelector('#settings [data-list="' + key + '"]'), name = box.firstElementChild.firstChild.textContent;
  const input = el('input', { type: 'text', placeholder: LISTS[key], 'aria-label': 'Add to: ' + name, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const button = el('button', { class: 'btn', text: 'Add', 'aria-label': 'Add to: ' + name, onclick: () => { addTyped(key); input.focus(); } });
  button.addEventListener('mousedown', (ev) => ev.preventDefault()); // the keyboard stays in the field
  input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && !ev.repeat) addTyped(key); });
  input.addEventListener('change', () => addTyped(key)); // left with something in it: Save must not pass it over
  input.addEventListener('input', () => { said = ''; setText(box.querySelector('.bad'), ''); renderBar(); });
  box.append(el('div', { class: 'list' }, el('ul', { class: 'entries', 'aria-label': name }), el('div', { class: 'line' }, input, button), el('small', { class: 'bad', role: 'status' })));
}
const listBox = (key) => document.querySelector('#settings [data-list="' + key + '"]');
function renderList(key) {
  const now = listNow(key), ul = listBox(key).querySelector('ul');
  if (ul.dataset.shown === JSON.stringify([now, saved[key]])) return;
  ul.dataset.shown = JSON.stringify([now, saved[key]]);
  ul.replaceChildren(...now.map((v) => el('li', { class: saved[key].includes(v) ? '' : 'fresh' }, el('span', { text: v }),
    el('button', { text: '×', title: 'Remove ' + v, 'aria-label': 'Remove ' + v, onclick: (ev) => {
      if (ev.detail < 2) remove(key, v); // the second half of a double click would take the next one
      listBox(key).querySelector('input').focus();
    } }))));
  if (!now.length) ul.append(el('li', { class: 'none', text: 'None' }));
}
function remove(key, v) {
  const e = edits[key];
  if (saved[key].includes(v)) e.del.push(v); else e.add = e.add.filter((x) => x !== v);
  edited(key);
}
function edited(key) {
  said = '';
  sure = '';
  renderList(key);
  renderBar();
}
// entryOf makes an entry out of what was typed or pasted, or returns '' when it can be none. The plugin looks closer.
function entryOf(key, text) {
  if (key.endsWith('_ips')) return /^[\da-f.:]*[.:][\da-f.:]*(\/\d{1,3})?$/i.test(text) ? text : '';
  const host = text.replace(/^[a-z][a-z\d+.-]*:\/\//i, '').replace(/[/?#].*$/, '').replace(/^(\[[^\]]*\]|[^:]*):\d+$/, '$1').replace(/\.$/, '').toLowerCase(); // a page's address: its site
  if (!host || /[\s*@]/.test(host)) return '';
  try { return /[^\0-\x7f]/.test(host) ? new URL('http://' + host).hostname : host; } catch (e) { return ''; } // as browsers ask for it: xn--…
}
// addTyped takes over what stands in the field of a list, and reports whether all of it could be used.
function addTyped(key) {
  const box = listBox(key), input = box.querySelector('input'), texts = input.value.split(/[\s,;]+/).filter(Boolean), wrong = [];
  if (!texts.length) return true;
  for (const text of texts) {
    const v = entryOf(key, text);
    if (v) add(key, v); else wrong.push(text);
  }
  input.value = wrong.join(' ');
  setText(box.querySelector('.bad'), wrong.length ? 'This is no ' + (key.endsWith('_ips') ? 'address or network' : 'site name') + ': ' + wrong.join(' ') : '');
  edited(key);
  return !wrong.length;
}
function add(key, v) {
  const e = edits[key];
  if (e.del.includes(v)) e.del = e.del.filter((x) => x !== v); else if (!listNow(key).includes(v)) e.add.push(v);
}
// showSettings goes to a part of this page.
async function showSettings(part, focus = part) {
  setView('settings');
  if (!saved) await loadSettings(); // else there is nothing to go to yet
  part.scrollIntoView({ block: 'center' });
  focus.focus({ preventScroll: true });
}
// addOwn is asked for on the Banned page. It is saved here, like all else.
async function addOwn(ip) {
  setView('settings');
  if (!saved && await loadSettings()) return;
  add('own_ips', ip);
  edited('own_ips');
  showSettings(listBox('own_ips'), $('sSave'));
}

// ---------- what is not saved yet ----------
// changes returns the settings to send. What is not among them stays as config.json has it.
function changes() {
  const out = {};
  for (const input of inputs()) if (typed(input) !== saved[input.dataset.set]) out[input.dataset.set] = typed(input);
  for (const [key, e] of Object.entries(edits)) if (e.add.length || e.del.length) out[key] = e;
  return out;
}
const unsaved = () => Object.keys(changes()).length;
let said = '';      // what came of the last Save, until something else is changed
let sure = '';      // what the plugin asked: the next press of Save says yes to it
let saving = false;
let saidTimer = null;
function renderBar() {
  if (!saved) return;
  const n = unsaved(), wrong = !!banWrong && !broken;
  $('nUnsaved').hidden = !n;
  const covered = $('sBar').hidden && document.activeElement;
  $('sBar').hidden = !n && !said && !wrong;
  if (covered && !$('sBar').hidden && $('sAll').contains(covered)) covered.scrollIntoView({ block: 'nearest' }); // else the bar may come up over it
  $('sBar').classList.toggle('done', !n && !wrong);
  $('sUndo').hidden = !n;
  $('sSave').hidden = !n && !wrong;
  $('sSave').disabled = $('sUndo').disabled = saving;
  $('sAll').disabled = saving || broken;
  setText($('sSave'), sure ? 'Save anyway' : 'Save');
  setText($('sText'), saving ? 'Saving.' : sure || said || (n ? count(n, 'change is', 'changes are') + ' not saved.' : wrong ? 'A setting of the ban has to be put right.' : ''));
}
function say(text, ms) {
  clearTimeout(saidTimer);
  said = text;
  if (ms) saidTimer = setTimeout(() => { if (said === text) { said = ''; renderBar(); } }, ms);
  renderBar();
}
// undo shows the settings in force again.
function undo() {
  for (const input of inputs()) show(input);
  for (const key of Object.keys(LISTS)) {
    edits[key] = { add: [], del: [] };
    listBox(key).querySelector('input').value = '';
    setText(listBox(key).querySelector('.bad'), '');
    renderList(key);
  }
  sure = '';
  say('');
  preview();
  $('sBanTitle').focus({ preventScroll: true });
}
async function save(ev) {
  if (saving || ev.detail > 1) return; // the second half of a double click
  // a list whose field still holds something that is no entry, or a number out of its limits
  for (const key of Object.keys(LISTS)) if (!addTyped(key)) { listBox(key).querySelector('input').focus(); return; }
  for (const input of inputs()) if (typed(input) !== saved[input.dataset.set] && !input.reportValidity()) return; // config.json may hold more days than the page takes
  saving = true;
  renderBar();
  const { wrong, ask } = await post('settings', sure ? { ...changes(), sure } : changes());
  sure = ask;
  if (ask) {
    saving = false;
    renderBar();
    if (document.activeElement === document.body) $('sSave').focus(); // it was disabled for a moment
    return;
  }
  await Promise.all([loadSettings(), loadStatus()]);
  saving = false;
  // Should only the answer have been lost, there is nothing left to save.
  if (wrong && (unsaved() || banWrong)) say('Not saved: ' + wrong);
  else say(unsaved() ? '' : 'Saved in config.json, and in force now.', 8000); // something may have come in meanwhile
  preview();
  if (document.activeElement === document.body) $('sBanTitle').focus({ preventScroll: true });
}

// ---------- what the ban would have done ----------
let previewCtl = null, previewTimer = null;
function preview() {
  clearTimeout(previewTimer);
  if (previewCtl) previewCtl.abort(); // nobody waits for the answer any more
  previewCtl = null;
  if (state.view === 'settings') previewTimer = setTimeout(loadPreview, 400); // not at every key
}
async function loadPreview() {
  if (!saved) return;
  const ctl = previewCtl = new AbortController();
  const nums = BAN_KEYS.map(inputOf);
  const only = (text) => { setText($('sPreviewText'), text); $('sOrdinaryPart').hidden = true; }; // the addresses belong to other numbers
  if (!nums.every((i) => i.checkValidity())) { only(''); return; }
  const [n, min, h] = nums.map(typed);
  const slow = setTimeout(() => only('Trying these numbers on the last 7 days.'), WAIT_MS);
  try {
    const d = await getJSON('api/probes?' + new URLSearchParams({ range: '7d', ban_n: n, ban_min: min, ban_h: h }), ctl.signal);
    clearTimeout(slow);
    if (ctl === previewCtl) draw('preview', renderPreview, d);
  } catch (e) {
    clearTimeout(slow);
    if (ctl === previewCtl) only('What these numbers would have done cannot be shown now.');
  }
}
function renderPreview(d) {
  const b = d.ban, more = d.capped ? '+' : '';
  setText($('sPreviewText'), 'Last 7 days with these numbers: ' + nf.format(b.addresses) + more + (b.addresses === 1 ? ' address' : ' addresses') + ' banned, ' +
    nf.format(b.stopped) + more + ' of ' + nf.format(b.of) + ' probes stopped, ' + (b.lost ? 'up to ' + nf.format(b.lost) + (more || (b.capped ? '+' : '')) : 'no') + ' ordinary requests lost. ' +
    (b.ordinary.length ? '' : 'No likely visitor among them.') + (inputOf('ban_hours').value > PREVIEW_HOURS ? ' (Reckoned with ' + PREVIEW_HOURS + ' hours.)' : ''));
  $('sOrdinaryPart').hidden = !b.ordinary.length;
  fillTable('sOrdinary', ['Address', '#Probes', '#Ordinary requests lost'], b.ordinary, (r) => [whoCell(r, '7d'), num(r.n), num(r.lost)]);
  setText($('sOrdinaryCut'), cutNote(b.ordinary.length, b.n_ordinary));
}
function initSettings() {
  BAN_KEYS.forEach((key, i) => { inputOf(key).max = BAN_MAX[i]; });
  inputOf('retention_days').max = KEEP_MAX;
  for (const input of inputs()) {
    input.addEventListener('input', () => {
      sure = said = '';
      renderBar();
      if (BAN_KEYS.includes(input.dataset.set)) preview();
    });
  }
  for (const key of Object.keys(LISTS)) initList(key);
  $('sUndo').addEventListener('click', undo);
  $('sSave').addEventListener('click', save);
  $('sSave').addEventListener('keydown', (ev) => { if (ev.repeat) ev.preventDefault(); }); // Enter held down is one press
}
