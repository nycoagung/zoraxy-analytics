// Tests of the page's own code: the page runs in a real Chrome, and this file plays the plugin.
//   node --test tools/page_test.mjs
// needs Node 22 and Chrome (CHROME=/path/to/it when it is not found), and nothing else. UI=folder tests another copy.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';

const UI = process.env.UI || fileURLToPath(new URL('../ui', import.meta.url));
const CHROME = [process.env.CHROME, '/usr/bin/google-chrome', '/usr/bin/chromium', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].find((p) => p && existsSync(p));
const HOUR = 3600e3, DAY = 24 * HOUR;

// ---------- the plugin ----------
let plugin; // of the test that runs
function newPlugin(change = {}) {
  return {
    set: { auto_ban: true, ban_probes: 3, ban_minutes: 10, ban_hours: 24, ban_skip_hosts: [], own_ips: ['192.0.2.1'], ignore_hosts: [], ignore_ips: [],
      retention_days: 90, store_query: true, mask_ips: false, city_update: true, cloudflare_country: false },
    error: '',         // why config.json cannot be read
    wrong: '',         // the setting of the ban that cannot be used
    bans: [], most: 200, // of them in one answer
    rows: [], own: [], probes: 3, look: 0, ordinary: [], events: [],
    posts: [], asked: [], tokens: [], ended: [],
    refuse: '',        // the answer to the next save
    question: '',      // or what it asks first
    held: {},          // promises: what is asked for by this name waits for it
    lost: false,       // the answer to a save does not arrive
    signedOut: false,  // Zoraxy sends a save to the page where one signs in
    fails: '',         // what cannot be read
    fast: 1,           // how much faster the page looks for news
    ...change,
  };
}
const ban = (ip, more) => ({ ip, cc: 'AU', from: Date.now() - 20 * HOUR, until: Date.now() + 4 * HOUR, last: Date.now() - 19 * HOUR, refused: 1, probes: 3,
  why: [{ h: 'www.example.com', p: '/.env', name: 'env file', kind: 'secret' }], ...more });
const probing = (ip) => ({ ip, cc: 'AU', first: Date.now() - HOUR, last: Date.now(), n: 3, sites: 1, answered: 0, lost: 40, kinds: { secret: 3 }, ban: ip });
const fitting = (p, find) => (p.wrong ? [] : p.bans.filter((b) => (b.ip + ' ' + b.why[0].h + b.why[0].p).includes(find)));
const answers = {
  settings: (p) => ({ set: p.set, fixed: { log_dir: '/logs', log_prefix: 'zr', data_dir: '/data', trusted_proxies: null, backfill: true }, error: p.error, wrong: p.wrong, csrf: 'token' }),
  bans: (p, find) => ({ on: p.set.auto_ban && !p.wrong, off: p.wrong ? 'wrong' : p.set.auto_ban ? undefined : 'config', wrong: p.wrong || undefined, rule: { n: 3, min: 10, h: 24 },
    n: p.wrong ? 0 : p.bans.length, fit: fitting(p, find).length, bans: fitting(p, find).slice(0, p.most), refused: 1, next: Date.now() + HOUR, mask_ips: p.set.mask_ips, now: Date.now(), csrf: 'token' }),
  status: (p) => ({ version: '1.2.3', zoraxy: '3.3.6', pipeline: { log_lines: 1, sniffs: 1, copies: 0 }, store: { days: 1, bytes: 1 }, config: { retention_days: p.set.retention_days },
    geo: { ready: true }, city: { loaded: true }, log: { found: true }, banned: p.bans.length }),
  probes: (p) => ({ ban: { addresses: 0, stopped: 0, of: 0, lost: 0, ordinary: p.ordinary, n_ordinary: p.ordinary.length }, now: Date.now(), from: Date.now() - DAY, to: Date.now(), bucket: HOUR, rows: p.rows,
    addresses: p.rows.length, probes: p.probes, sites: 1, own: p.own, patterns: 3, patterns_date: '2026-12-01', store_query: true,
    answers: { n_look: p.look, look: Array(p.look).fill({ h: 'www.example.com', p: '/.env', name: 'env file', s: 200, now: 200, n: 1, ips: 1, last: Date.now(), why: 'differs' }), look_rows: p.look, n_page: 0, page: [], page_rows: 0, n_unknown: 0, unknown: [], unknown_rows: 0 } }),
  live: (p) => ({ seq: p.events.length, boot: 1, now: Date.now(), events: p.events }),
  events: (p) => ({ events: p.events }),
  summary: () => ({ range: '30m', from: Date.now() - HOUR / 2, to: Date.now(), bucket: 60000, now: Date.now(), final: false, total: 1234, out: [1200, 20, 10, 4], bots: 0, unique_ips: 56, active_ips_5m: 7,
    req_last_min: 8, series: [], city_loc: {},
    dims: Object.fromEntries('host path cc ip status br city ref dev os outcome class method bot port proto sch via edge lang src'.split(' ').map((k) => [k, { top: [], distinct: 0 }])) }),
};
async function answer(req, res) {
  const url = new URL(req.url, 'http://x'), send = (code, type, body) => { res.writeHead(code, { 'Content-Type': type }); res.end(body); };
  const name = url.pathname.slice(1) || 'index.html', p = plugin;
  if (!name.startsWith('api/')) {
    if (!existsSync(join(UI, name))) return send(404, 'text/plain', '');
    return send(200, { html: 'text/html; charset=utf-8', js: 'text/javascript', css: 'text/css', json: 'application/json' }[name.split('.').at(-1)], readFileSync(join(UI, name)));
  }
  const what = name.slice(4);
  if (req.method === 'GET') {
    p.asked.push(what + url.search);
    if (p.fails === what) return send(500, 'text/plain', 'no');
    res.on('close', () => { if (!res.writableEnded) p.ended.push(what); });
    const now = JSON.stringify(answers[what](p, url.searchParams.get('find') || ''));
    await p.held[what];
    return send(200, 'application/json', now);
  }
  let text = '';
  for await (const part of req) text += part;
  const body = JSON.parse(text);
  p.posts.push([what, body]);
  p.tokens.push(req.headers['x-csrf-token']);
  await p.held.save;
  if (p.signedOut) { res.writeHead(302, { Location: '/' }); return res.end(); }
  if (p.refuse) return send(409, 'text/plain', p.refuse);
  if (p.question && body.sure !== p.question) return send(428, 'text/plain', p.question);
  if (what === 'unban') p.bans = p.bans.filter((b) => b.ip !== body.ip);
  else {
    for (const [k, v] of Object.entries(body)) if (k !== 'sure') p.set[k] = v.add || v.del ? [...p.set[k].filter((x) => !(v.del || []).includes(x)), ...(v.add || [])] : v;
    p.wrong = '';
  }
  if (p.lost) return req.socket.destroy();
  send(200, 'text/plain', '');
}

// ---------- the browser ----------
let server, chrome, folder, ws, calls = 0, faults = [];
const waiting = new Map();
const cdp = (method, params = {}) => new Promise((done, fail) => {
  if (ws.readyState !== WebSocket.OPEN) { fail(new Error('Chrome has ended')); return; }
  waiting.set(++calls, [done, fail]);
  ws.send(JSON.stringify({ id: calls, method, params }));
});
// also when the run is stopped
process.on('exit', () => { if (chrome) chrome.kill('SIGKILL'); if (folder) rmSync(folder, { recursive: true, force: true, maxRetries: 5 }); });
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => process.exit(1));
before(async () => {
  assert.ok(CHROME, 'no Chrome found: set CHROME');
  server = createServer((req, res) => answer(req, res).catch((e) => { faults.push(String(e)); res.destroy(); })).listen(0, '127.0.0.1');
  folder = mkdtempSync(join(tmpdir(), 'page-test-'));
  chrome = spawn(CHROME, ['--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + folder, '--no-first-run', '--lang=en-GB',
    '--disable-background-networking', '--disable-component-update', '--disable-breakpad', '--disable-crash-reporter', '--window-size=1280,900',
    ...(process.env.CI ? ['--no-sandbox'] : []), 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const port = await new Promise((done, fail) => {
    let said = '';
    chrome.stderr.on('data', (d) => { const m = /DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/.exec(said += d); if (m) done(m[1]); });
    chrome.on('exit', () => fail(new Error('Chrome ended: ' + said)));
  });
  const tab = (await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()).find((t) => t.type === 'page');
  ws = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((done) => { ws.onopen = done; });
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.id) { waiting.get(d.id)[0](d.result || d); waiting.delete(d.id); }
    if (d.method === 'Runtime.exceptionThrown') faults.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
    if (d.method === 'Runtime.consoleAPICalled') faults.push(d.params.args.map((a) => a.description || a.value).join(' ')); // the page says nothing there when all is well
  };
  ws.onclose = () => { for (const [, fail] of waiting.values()) fail(new Error('Chrome has ended')); waiting.clear(); };
  await cdp('Runtime.enable');
  await cdp('Page.enable');
  await cdp('Emulation.setFocusEmulationEnabled', { enabled: true });
});
after(async () => {
  if (ws) ws.close();
  if (chrome && chrome.exitCode === null && chrome.signalCode === null) { const gone = new Promise((done) => chrome.on('exit', done)); chrome.kill(); await gone; }
  if (chrome) chrome.stderr.destroy(); // a helper of Chrome may live on and hold it, and this run would never end
  if (server) { server.closeAllConnections(); server.close(); }
});
// run runs a function in the page.
async function run(fn, ...args) {
  const r = await cdp('Runtime.evaluate', { expression: '(' + fn + ')(...' + JSON.stringify(args) + ')', awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}
const pause = (ms) => new Promise((done) => setTimeout(done, ms));
// until waits for something in the page, or here.
async function until(what, fn, ...args) {
  for (const end = Date.now() + 5000; Date.now() < end;) {
    if (await fn(...args)) return;
    await pause(20);
  }
  assert.fail('this did not come: ' + what);
}
const shows = (id, text) => until('"' + text + '" in ' + id, () => run((id, text) => { const n = document.getElementById(id); return n.checkVisibility() && n.textContent.includes(text); }, id, text));
const text = (id) => run((id) => document.getElementById(id).textContent, id);
const focus = () => run(() => document.activeElement.id || document.activeElement.textContent);
// click presses the mouse on a button that is on show; it is named by its id or its text.
async function click(name, times = 1, first = 1) {
  const at = await run((name) => {
    const n = document.getElementById(name) || [...document.querySelectorAll('button')].find((b) => b.checkVisibility() && (b.textContent === name || b.ariaLabel === name));
    if (!n || !n.checkVisibility()) return null;
    n.scrollIntoView({ block: 'center' });
    const r = n.getBoundingClientRect();
    return { x: r.x + Math.min(20, r.width / 2), y: r.y + r.height / 2 };
  }, name);
  assert.ok(at, 'nothing to press: ' + name);
  for (let n = first; n < first + times; n++) {
    if (n > first) await pause(100); // as long as a hand takes
    for (const type of ['mousePressed', 'mouseReleased']) await cdp('Input.dispatchMouseEvent', { type, ...at, button: 'left', clickCount: n });
  }
}
// tab opens a page and waits until there is something on it.
async function tab(view) {
  await run((view) => document.querySelector('#views [data-view=' + view + ']').click(), view);
  await drawn(view);
}
const drawn = (view) => until('the figures of ' + view, () => run((id) => !id || document.getElementById(id).hidden, { banned: 'bWait', settings: 'sWait', suspicious: 'pWait' }[view]));
async function type(selector, value) {
  assert.ok(await run((s) => { const n = document.querySelector(s); n.focus(); n.select(); return document.activeElement === n; }, selector), 'nothing to type in: ' + selector);
  await cdp('Input.insertText', { text: value });
}
const enter = async () => { for (const type of ['keyDown', 'keyUp']) await cdp('Input.dispatchKeyEvent', { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: type === 'keyDown' ? '\r' : undefined }); };
const OWN = '[data-list=own_ips] input';

function page(name, change, hash, fn) {
  test(name, { timeout: 20000 }, async () => {
    plugin = newPlugin(change);
    faults = [];
    await cdp('Page.navigate', { url: 'about:blank' });
    const { identifier } = await cdp('Page.addScriptToEvaluateOnNewDocument', { source: 'const every = window.setInterval; window.setInterval = (fn, ms) => every(fn, ms / ' + (plugin.fast || 1) + ');' });
    await cdp('Page.navigate', { url: 'http://127.0.0.1:' + server.address().port + '/' + hash });
    await until('the page', () => run(() => document.readyState === 'complete' && document.getElementById('status')?.textContent !== '').catch(() => false));
    const view = /view=(\w+)/.exec(hash);
    if (view) await drawn(view[1]);
    await cdp('Page.removeScriptToEvaluateOnNewDocument', { identifier });
    await fn();
    assert.deepEqual(faults, [], 'the page had a fault');
  });
}

// ---------- the Settings page ----------
page('only what was changed is sent, with the token', {}, '#view=settings', async () => {
  assert.equal(await run(() => document.getElementById('sBar').hidden), true);
  await type(OWN, '203.0.113.0/24, 2001:db8::7');
  await enter();
  await click('Remove 192.0.2.1');
  await type('#sDays', '120');
  await shows('sText', '2 changes are not saved.');
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.deepEqual(plugin.posts, [['settings', { own_ips: { add: ['203.0.113.0/24', '2001:db8::7'], del: ['192.0.2.1'] }, retention_days: 120 }]]);
  assert.deepEqual(plugin.tokens, ['token']);
  assert.equal(await run(() => document.getElementById('nUnsaved').hidden), true);
});
page('Undo brings back what is in force', { set: { ...newPlugin().set, retention_days: 4000 } }, '#view=settings', async () => {
  await type(OWN, '203.0.113.5');
  await click('Remove 192.0.2.1');
  await type('#sDays', '30');
  await click('sMask');
  await shows('sText', '3 changes are not saved.');
  await click('sUndo');
  assert.equal(await run(() => document.getElementById('sBar').hidden), true);
  assert.deepEqual(await run(() => [document.getElementById('sDays').value, document.getElementById('sMask').checked, ...[...document.querySelectorAll('[data-list=own_ips] li span')].map((n) => n.textContent)]), ['4000', false, '192.0.2.1']);
});
page('what cannot be used is not sent', {}, '#view=settings', async () => {
  await type(OWN, 'my phone');
  await click('sDays');
  await type('#sDays', '5000');
  await click('sSave');
  await shows('settings', 'This is no address or network: my phone');
  await type(OWN, ' ');
  await click('sSave');
  await pause(100);
  assert.deepEqual(plugin.posts, []);
});
page('a save that is refused loses nothing', { refuse: 'config.json: mask_ips: wrong kind of value' }, '#view=settings', async () => {
  await type('#sHours', '48');
  await click('sSave');
  await shows('sText', 'Not saved: config.json: mask_ips: wrong kind of value.');
  assert.equal(await run(() => document.getElementById('sHours').value), '48');
  plugin.refuse = '';
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.equal(plugin.set.ban_hours, 48);
});
page('what comes in while a save is running is kept', { bans: [ban('203.0.113.5')] }, '#view=banned', async () => {
  await click('Unban');
  await shows('bSaid', 'is let in again');
  let go;
  plugin.held.save = new Promise((done) => { go = done; });
  await tab('settings');
  await type(OWN, '198.51.100.7');
  await enter();
  await click('sSave');
  await until('the save', () => plugin.posts.length === 2);
  assert.equal(await run(() => document.getElementById('sHours').matches(':disabled')), true, 'a field can be changed during the save');
  await tab('banned');
  await click('It is mine: never ban it');
  go();
  await until('the end of the save', () => run(() => !document.getElementById('sSave').disabled));
  await shows('sText', '1 change is not saved.');
  await click('sSave');
  await until('the second save', () => plugin.posts.length === 3);
  assert.deepEqual(plugin.posts[2], ['settings', { own_ips: { add: ['203.0.113.5'], del: [] } }]);
});
page('what another page saved is taken over, but not over what is typed here', {}, '#view=settings', async () => {
  await run(() => document.getElementById('sDays').focus());
  await type('#sHours', '48');
  await run(() => document.getElementById('sDays').focus());
  Object.assign(plugin.set, { retention_days: 30, ban_hours: 5, own_ips: ['192.0.2.1', '192.0.2.9'] });
  await run(() => loadSettings());
  assert.deepEqual(await run(() => [document.getElementById('sDays').value, document.getElementById('sHours').value]), ['30', '48']);
  assert.match(await text('settings'), /192\.0\.2\.9/);
  await shows('sText', '1 change is not saved.');
});
page('what the plugin asks is asked, and answered only on purpose', { question: 'Saving deletes all requests older than 7 days for good.' }, '#view=settings', async () => {
  const asked = async () => { await shows('sText', plugin.question); await shows('sSave', 'Save anyway'); };
  await type('#sDays', '7');
  await click('sSave', 2); // a double click is one press, not the question and its answer
  await asked();
  await pause(50);
  assert.deepEqual(plugin.posts, [['settings', { retention_days: 7 }]]);
  await type('#sDays', '8'); // another save is another question
  await shows('sText', '1 change is not saved.');
  plugin.held.save = pause(200);
  await click('sSave');
  await asked();
  assert.equal(await focus(), 'sSave');
  await click('Remove 192.0.2.1');
  await shows('sText', '2 changes are not saved.');
  await type(OWN, '192.0.2.1');
  await enter();
  await click('sSave');
  await asked();
  assert.deepEqual(plugin.posts.slice(1), [['settings', { retention_days: 8 }], ['settings', { retention_days: 8 }]]);
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.deepEqual(plugin.posts[3], ['settings', { retention_days: 8, sure: plugin.question }]);
  assert.equal(plugin.set.retention_days, 8);
});
page('a wrong setting of the ban can be put right with nothing changed', { wrong: 'ban_hours: 200 is not between 1 and 168' }, '#view=settings', async () => {
  await shows('sBanWrong', 'config.json: ban_hours: 200 is not between 1 and 168. Nobody is refused until this is put right.');
  await shows('sText', 'A setting of the ban has to be put right.');
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.deepEqual(plugin.posts, [['settings', {}]]); // the plugin knows what the file has by now, the page does not
  assert.equal(await run(() => document.getElementById('sBanWrong').hidden), true);
});
page('nothing can be changed while config.json cannot be read', { error: 'unexpected end', wrong: 'ban_hours: 200' }, '#view=settings', async () => {
  await shows('sBroken', 'until config.json is repaired');
  assert.deepEqual(await run(() => [document.getElementById('sDays').matches(':disabled'), document.getElementById('sBar').hidden]), [true, true]);
});
page('one press on a list does one thing', { set: { ...newPlugin().set, own_ips: ['192.0.2.1', '192.0.2.2', '192.0.2.3'] } }, '#view=settings', async () => {
  await click('Remove 192.0.2.1', 2); // the next one moves under the mouse
  assert.deepEqual(await run(() => [...document.querySelectorAll('[data-list=own_ips] li span')].map((n) => n.textContent)), ['192.0.2.2', '192.0.2.3']);
  await type(OWN, '192.0.2.2 198.51.100.7 198.51.100.7');
  await enter();
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.deepEqual(plugin.posts, [['settings', { own_ips: { add: ['198.51.100.7'], del: ['192.0.2.1'] } }]]);
});
page('a site is taken as Zoraxy names it', {}, '#view=settings', async () => {
  await type('[data-list=ignore_hosts] input', 'https://M\u00fcnchen.example/a?b www.example.com. Host:8443 [2001:db8::1]:443 *.example.com');
  await enter();
  await click('sSave');
  await shows('settings', 'This is no site name: *.example.com');
  await type('[data-list=ignore_hosts] input', ' ');
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.deepEqual(plugin.set.ignore_hosts, ['xn--mnchen-3ya.example', 'www.example.com', 'host', '[2001:db8::1]']);
});
page('an answer that comes late changes nothing', {}, '#view=settings', async () => {
  let go;
  plugin.held.settings = new Promise((done) => { go = done; });
  await run(() => { window.late = loadSettings(); });
  await until('the first question', () => plugin.asked.filter((a) => a === 'settings').length === 2);
  plugin.held.settings = null;
  await type('#sHours', '48');
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  go();
  await run(() => window.late);
  assert.equal(await run(() => document.getElementById('sHours').value), '48');
});
page('a slow save says so', {}, '#view=settings', async () => {
  let go;
  plugin.held.save = new Promise((done) => { go = done; });
  await type('#sHours', '48');
  await click('sSave');
  await shows('sText', 'Saving');
  go();
  await shows('sText', 'Saved in config.json');
});
page('the preview is of the numbers on show, or none', { ordinary: [probing('203.0.113.6')] }, '#view=settings', async () => {
  await shows('sPreview', '203.0.113.6');
  plugin.fails = 'probes';
  await type('#sHours', '48');
  await shows('sPreviewText', 'cannot be shown now');
  assert.equal(await run(() => document.getElementById('sOrdinaryPart').hidden), true);
  plugin.fails = '';
  let go;
  plugin.held.probes = new Promise((done) => { go = done; });
  await type('#sHours', '47');
  await until('the question', () => plugin.asked.some((a) => a.includes('ban_h=47')));
  await tab('banned'); // nobody waits for the answer any more
  await until('its end', () => plugin.ended.includes('probes'));
  go();
});
page('what is only in config.json can be copied', {}, '#view=settings', async () => {
  await run(() => { window.first = document.querySelector('#sFixed dd'); });
  await run(() => loadSettings());
  assert.equal(await run(() => window.first.isConnected && window.first.textContent), '/logs');
});
page('a wrong site has to be taken out', { wrong: 'ban_skip_hosts: "https://a.example" is not a host name (write the name alone: no scheme, port, path or *)', set: { ...newPlugin().set, ban_skip_hosts: ['https://a.example'] } }, '#view=settings', async () => {
  await shows('sBanWrong', 'Remove that entry below, then save.');
});
page('the numbers of the ban have names', {}, '#view=settings', async () => {
  const { nodes } = await cdp('Accessibility.getFullAXTree');
  assert.deepEqual(nodes.filter((n) => n.role?.value === 'spinbutton').map((n) => n.name.value).slice(-3), ['Ban after: number of different probes', 'Within: minutes', 'For: hours']);
});
page('a save whose answer is lost is a save', { lost: true }, '#view=settings', async () => {
  await type('#sHours', '48');
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  plugin.wrong = 'ban_hours: 200';
  plugin.refuse = 'no';
  await run(() => loadSettings());
  await click('sSave');
  await shows('sText', 'Not saved: no.');
});

// ---------- the Banned page ----------
page('"It is mine" waits for Save', { bans: [ban('203.0.113.5')] }, '#view=banned', async () => {
  await click('Unban');
  await shows('bSaid', '203.0.113.5 is let in again.');
  await click('It is mine: never ban it');
  await shows('sText', '1 change is not saved.');
  assert.equal(await focus(), 'sSave');
  assert.deepEqual(plugin.posts, [['unban', { ip: '203.0.113.5' }]]);
  await click('sSave');
  await shows('sText', 'Saved in config.json');
  assert.deepEqual(plugin.set.own_ips, ['192.0.2.1', '203.0.113.5']);
});
page('all requests of an address, whatever was on show in Traffic', { bans: [ban('203.0.113.5'), ban('203.0.113.6', { from: Date.now() - 6.9 * DAY })] }, '#range=24h&shift=3&q=login&f.host=other.example.com', async () => {
  for (const [ip, range] of [['203.0.113.5', '7d'], ['203.0.113.6', '30d']]) {
    await tab('banned');
    await until('the list', () => run(() => document.querySelectorAll('#bList > li').length === 2));
    await click(ip);
    plugin.asked = [];
    await click('Show its requests');
    await until('the requests', () => plugin.asked.some((a) => a.startsWith('events')));
    const q = new URLSearchParams(plugin.asked.find((a) => a.startsWith('summary')).slice(8));
    q.delete('tz');
    assert.equal(decodeURIComponent(q), 'range=' + range + '&shift=0&f.ip=' + ip);
    await tab('banned');
    await click(ip); // closed again
  }
});
page('one press on Unban lifts one ban', { bans: ['203.0.113.5', '203.0.113.6', '203.0.113.7'].map((ip) => ban(ip)) }, '#view=banned', async () => {
  await click('Unban');
  await shows('bSaid', '203.0.113.5 is let in again');
  await until('two bans', () => run(() => document.querySelectorAll('#bList > li').length === 2));
  await click('Unban', 1, 2); // the second half of a double click, when the next ban has moved there
  await pause(100);
  assert.deepEqual(plugin.posts, [['unban', { ip: '203.0.113.5' }]]);
});
page('a mark leads to its ban, however many there are', { bans: Array.from({ length: 250 }, (_, i) => ban('198.51.100.' + i)), rows: [probing('198.51.100.249')] }, '#view=suspicious', async () => {
  const listed = () => run(() => [...document.querySelectorAll('#bList > li')].map((li) => li.querySelector('button').textContent));
  await click('Banned');
  await until('the ban', async () => (await listed()).join() === '198.51.100.249');
  assert.equal(await run(() => document.getElementById('bFind').value), '198.51.100.249');
  assert.equal(await text('bCut'), '');
  await type('#bFind', ' ');
  await until('all', async () => (await listed()).length === 200);
  await shows('bCut', '200 of 250 are shown. Search to find the others.');
  await type('#bFind', '198.51.100.24');
  await until('eleven', async () => (await listed()).length === 11);
  await type('#bFind', 'nobody');
  await shows('bNone', 'No ban fits this.');
  await type('#bFind', 'austral');
  await until('the question', () => plugin.asked.some((a) => a.startsWith('bans?') && new URLSearchParams(a.slice(5)).get('cc')?.split(',').includes('AU')));
  await type('#bFind', 'Secret');
  await until('the question', () => plugin.asked.some((a) => a.startsWith('bans?') && new URLSearchParams(a.slice(5)).get('kind') === 'secret'));
});
page('a ban from an older version says why, and one that keeps coming back says so', { bans: [ban('203.0.113.5', { person: true, why: [{ h: 'www.example.com', p: '/.env', name: 'a file of settings' }] })] }, '#view=banned', async () => {
  await shows('bList', 'A file of settings');
  await shows('bList', 'Keeps coming back');
});
page('signed out is said', { signedOut: true, bans: [ban('203.0.113.5')] }, '#view=banned', async () => {
  await click('Unban');
  await shows('bSaid', 'could not be lifted: you are no longer signed in to Zoraxy');
  await tab('settings');
  await type('#sHours', '168');
  await click('sSave');
  await shows('sText', 'Not saved: you are no longer signed in to Zoraxy');
});
page('a list that comes late changes nothing', { bans: [ban('203.0.113.5')] }, '#view=banned', async () => {
  let go;
  plugin.held.bans = new Promise((done) => { go = done; });
  await run(() => { window.late = loadBans(); });
  await until('the first question', () => plugin.asked.filter((a) => a === 'bans').length === 2);
  plugin.held.bans = null;
  await click('Unban');
  await shows('bNone', 'Nobody is banned now.');
  go();
  await run(() => window.late);
  assert.equal(await text('bNone'), 'Nobody is banned now.');
});
page('a whole network is not made your own', { set: { ...newPlugin().set, mask_ips: true }, bans: [ban('203.0.113.0/24')] }, '#view=banned', async () => {
  await click('Unban');
  await shows('bSaid', '203.0.113.0/24 is let in again.');
  assert.equal(await run(() => document.querySelectorAll('#bSaid button').length), 0);
});
page('text from outside is shown, and no more', { bans: [ban('203.0.113.5', { why: [{ h: 'www.example.com', p: '/<img src=x onerror=boom()>', name: '<b>x</b>', kind: 'secret' }] })] }, '#view=banned', async () => {
  await click('203.0.113.5');
  await shows('bList', '/<img src=x onerror=boom()>');
  assert.equal(await run(() => document.querySelectorAll('#bList img, #bList b b').length), 0);
});
// ---------- the other pages ----------
const own = (more) => [{ entry: '192.0.2.0/24', n: 0, look: 0, last: 0, kinds: {} }, { entry: '192.0.2.1', ip: '192.0.2.1', n: 80, look: 0, last: Date.now(), kinds: { secret: 80 }, ...more }];
const onShow = () => run(() => ['pLookPanel', 'pOwnLook', 'pCalm'].filter((id) => document.getElementById(id).checkVisibility()).join());
for (const [name, change, box, none] of [
  ['nothing', { probes: 0 }, '', 'No probes in this period.'],
  ['probes without an answer', {}, 'pCalm', ''],
  ['an answer', { look: 1, own: own() }, 'pLookPanel', ''],
  ['only your own probes', { probes: 0, own: own() }, 'pCalm', 'No probes in this period, except from your own addresses.'],
  ['an answer to your own address', { own: own({ look: 40 }) }, 'pOwnLook', ''],
  ['only an answer to your own address', { probes: 0, own: own({ look: 40 }) }, 'pOwnLook', 'No probes in this period, except from your own addresses.'],
  ['answers to both', { look: 2, own: own({ look: 40 }) }, 'pLookPanel,pOwnLook', ''],
]) {
  page('whether there is something to do: ' + name, change, '#view=suspicious', async () => {
    assert.equal(await onShow(), box);
    if (none) assert.equal(await text('pNone'), none);
    if (change.look) await shows('pLookTitle', change.look === 1 ? '1 probe got an answer' : '2 probes got an answer');
  });
}
page('answers to your own addresses can be looked at', { own: own({ look: 40 }) }, '#view=suspicious', async () => {
  await shows('pOwnLook', '40 probes from your own addresses got an answer');
  await click('Show them');
  await shows('pOwn', '192.0.2.0/24');
  assert.equal(await focus(), 'pOwnTitle');
  await click('192.0.2.1');
  await until('Traffic', () => run(() => location.hash === '#range=30m&f.ip=192.0.2.1'));
  await shows('tiles', '8 requests in the last minute');
  await shows('tiles', '1,234');
});
page('the pages keep themselves up to date', { fast: 40 }, '#view=banned', async () => {
  await shows('bNone', 'Nobody is banned now.');
  plugin.bans = [ban('203.0.113.5')];
  await shows('bList', '203.0.113.5');
  await tab('traffic');
  plugin.bans = [];
  await until('the number beside the tab', () => run(() => document.getElementById('nBanned').hidden));
  plugin.asked = [];
  for (const what of ['summary', 'live', 'status']) await until(what, () => plugin.asked.some((a) => a.startsWith(what)));
});
page('each page has what belongs to it', {}, '', async () => {
  await shows('tiles', '1,234');
  // six lists on show, the others folded away
  assert.deepEqual(await run(() => ['cards', 'cards2'].map((id) => document.getElementById(id).childElementCount === (id === 'cards' ? 6 : CARDS.length - 6))), [true, true]);
  const bars = () => run(() => ['periodBar', 'export'].filter((id) => document.getElementById(id).checkVisibility()).join());
  assert.equal(await bars(), 'periodBar,export');
  for (const [view, want] of [['suspicious', 'periodBar'], ['banned', ''], ['settings', ''], ['traffic', 'periodBar,export']]) {
    await tab(view);
    assert.equal(await bars(), want, view);
  }
});
page('on a phone the bar covers no field that has the keyboard', { set: { ...newPlugin().set, own_ips: ['192.0.2.1', '2001:db8:1:2:3:4:5:6'], ban_skip_hosts: ['a-rather-long-name-of-a-site.example.com'] } }, '#view=settings', async () => {
  await cdp('Emulation.setDeviceMetricsOverride', { width: 375, height: 667, deviceScaleFactor: 1, mobile: false });
  try {
    await run(() => window.scrollTo(0, 0));
    // a field at the lower edge, where the bar comes up when something is typed
    await run(() => { const n = document.querySelector('[data-list=own_ips] input'); window.scrollBy(0, n.getBoundingClientRect().bottom - innerHeight + 4); n.focus({ preventScroll: true }); });
    await cdp('Input.insertText', { text: '203.0.113.5' });
    await enter();
    await shows('sText', '1 change is not saved.');
    const covered = () => run(() => document.activeElement.getBoundingClientRect().bottom > document.getElementById('sBar').getBoundingClientRect().top + 1);
    assert.equal(await covered(), false, 'the field that was typed in');
    for (let i = 0; i < 20; i++) {
      const name = await run((i) => { const all = [...document.querySelectorAll('#sAll input, #sAll button')]; if (!all[i]) return ''; document.activeElement.blur(); all[i].focus(); return all[i].id || all[i].ariaLabel; }, i);
      if (name) assert.equal(await covered(), false, name);
    }
    assert.ok(await run(() => document.documentElement.scrollWidth <= innerWidth), 'the page is wider than the phone');
  } finally { await cdp('Emulation.clearDeviceMetricsOverride'); }
});
page('the keyboard goes along to another page', { bans: [ban('203.0.113.5')], rows: [probing('203.0.113.5')] }, '#view=suspicious', async () => {
  for (const time of ['first', 'second']) {
    await click('Banned');
    await until('the list has the keyboard, the ' + time + ' time', async () => await focus() === 'bListTitle');
    await tab('suspicious');
  }
  await tab('banned');
  await shows('bChange', 'Change in Settings');
  await click('bChange');
  await until('the settings have it', async () => await focus() === 'sBanTitle');
  await tab('suspicious');
  await run(() => { document.getElementById('pOwnPanel').open = true; });
  await click('pOwnSet');
  await until('the addresses have it', async () => await focus() === 'sWhoTitle');
});
page('an address in Suspicious keeps the period, one of the preview does not', { rows: [probing('203.0.113.5')], ordinary: [probing('203.0.113.6')] }, '#view=suspicious&range=24h&shift=2&f.host=www.example.com', async () => {
  await click('203.0.113.5');
  await until('Traffic', () => run(() => location.hash === '#range=24h&shift=2&f.host=www.example.com&f.ip=203.0.113.5'));
  await tab('settings');
  await shows('sPreview', '203.0.113.6');
  await click('203.0.113.6');
  await until('Traffic', () => run(() => location.hash === '#range=7d&f.ip=203.0.113.6'));
});
page('the details of the last request on show can be opened', { events: Array.from({ length: 60 }, (_, i) => ({ t: Date.now(), h: 'www.example.com', ip: '203.0.113.5', m: 'GET', p: '/' + i, s: 200, seq: i + 1 })) }, '', async () => {
  const seen = () => run(() => [...document.querySelectorAll('#feed tbody tr')].filter((tr) => tr.checkVisibility()).map((tr) => tr.className).reduce((n, c) => ({ ...n, [c]: (n[c] || 0) + 1 }), {}));
  await until('the list', async () => (await seen()).ev === 50);
  await run(() => [...document.querySelectorAll('#feed .ev')].filter((tr) => tr.checkVisibility()).at(-1).querySelector('button').click());
  assert.deepEqual(await seen(), { ev: 50, detail: 1 });
  await click('feedMore');
  await run(() => document.querySelectorAll('#feed .ev')[55].querySelector('button').click());
  assert.deepEqual(await seen(), { ev: 60, detail: 2 });
  await click('feedMore');
  assert.deepEqual(await seen(), { ev: 50, detail: 1 });
});
for (const mode of ['light', 'dark']) {
  page('red text can be read in ' + mode + ' mode', { bans: [ban('203.0.113.5', { person: true })], rows: [probing('203.0.113.5')] }, '#view=banned', async () => {
    await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: mode }] });
    await tab('settings');
    await type(OWN, 'my phone');
    await enter();
    await tab('suspicious');
    await shows('suspicious', '203.0.113.5');
    const faint = await run(() => {
      const light = ([r, g, b]) => [r, g, b].map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
      const color = (s) => s.match(/[\d.]+/g).map(Number);
      const behind = (n) => { for (; n; n = n.parentElement) { const c = color(getComputedStyle(n).backgroundColor); if (c.length < 4 || c[3] > 0) return c; } return [255, 255, 255]; };
      const out = [];
      for (const s of ['#nBanned', '#pRows .mark', '#bList small.warn', '#settings [data-list=own_ips] .bad']) {
        const n = document.querySelector(s), [a, b] = [light(color(getComputedStyle(n).color)), light(behind(n))].sort((x, y) => y - x);
        if (!n.textContent || (a + 0.05) / (b + 0.05) < 4.5) out.push(s + ' ' + ((a + 0.05) / (b + 0.05)).toFixed(2));
      }
      return out;
    });
    assert.deepEqual(faint, []);
    assert.deepEqual(await run(() => [...document.querySelectorAll('#views button')].map((b) => b.textContent)), ['Traffic', 'Suspicious', 'Banned 1', 'Settings not saved']);
  });
}
