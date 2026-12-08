// browser-e2e.js - real two-tab round trip through /send.
//
// Proves the frontend and whichever backend is wired to /api/send agree, end to
// end: stage a file, upload, follow the share link, let the page decrypt, and
// independently decrypt chunk 0 straight from the wire-format spec.
//
//   node tests/browser-e2e.js                      # against http://127.0.0.1:8080
//   BASE=http://127.0.0.1:8099 API_PATH=/send node tests/browser-e2e.js
//   BASE=https://example.com node tests/browser-e2e.js
const { chromium } = require('playwright');

const BASE = process.env.BASE || 'http://127.0.0.1:8080';
const API_PATH = process.env.API_PATH || '/api/send';
const PAYLOAD = 'xend-browser-test-payload';

(async () => {
  const results = [];
  const check = (name, pass, extra) => {
    results.push({ name, pass });
    console.log((pass ? 'PASS' : 'FAIL') + '  ' + name + (extra ? '  [' + extra + ']' : ''));
  };

  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });

  // ---- sender ----
  const p = await ctx.newPage();
  const apiCalls = [];
  p.on('response', r => {
    const u = r.url();
    if (u.includes('/api/send')) apiCalls.push(r.status() + ' ' + u.split('/api/')[1].slice(0, 40));
  });
  await p.goto(BASE + '/send', { waitUntil: 'domcontentloaded', timeout: 30000 });
  await p.waitForTimeout(800);
  check('upload page loaded', await p.$('#go') !== null, BASE + '/send');

  const gate = await p.evaluate(() => !!document.querySelector('script[src="/assets/gate.js"]'));
  check('no gate.js injected into /send', !gate);

  // route the frontend's API constant at the chosen backend without deploying
  await p.evaluate(path => {
    const orig = window.fetch;
    window.fetch = (u, o) => orig(String(u).replace('/api/send', path), o);
  }, API_PATH);

  const staged = await p.evaluate(payload => {
    const f = new File([payload], 'hello-test.txt', { type: 'text/plain' });
    const dt = new DataTransfer();
    dt.items.add(f);
    const inp = document.getElementById('file');
    inp.files = dt.files;
    inp.dispatchEvent(new Event('change', { bubbles: true }));
    return f.size;
  }, PAYLOAD);
  check('file staged through the real input', staged === PAYLOAD.length, staged + ' bytes');

  const row = await p.evaluate(() => ({
    name: document.getElementById('fname').textContent,
    goDisabled: document.getElementById('go').disabled,
  }));
  check('picker shows the file', row.name === 'hello-test.txt' && !row.goDisabled, JSON.stringify(row));

  await p.click('#go');

  let link = null;
  for (let i = 0; i < 60; i++) {
    link = await p.evaluate(() =>
      document.getElementById('linkbox').classList.contains('show')
        ? document.getElementById('link').textContent.trim()
        : null);
    if (link) break;
    await p.waitForTimeout(400);
  }
  const shortForm = !!link && /#([A-Za-z0-9_-]{8})$/.test(link);
  check('upload produced a share link', shortForm,
    (shortForm ? '8-char key, ' : 'wrong shape, ') + (link ? link.length + ' chars' : ''));

  if (!link) {
    await p.screenshot({ path: '/tmp/send-sender-fail.png' });
    const st = await p.evaluate(() => document.getElementById('status').textContent);
    console.log('  status text: ' + st);
    await browser.close();
    process.exit(1);
  }

  const frag = link.split('#')[1];
  const parts = frag.split(':');
  const keyB64 = parts.length === 2 ? parts[1] : parts[0];

  const status = await p.evaluate(() => document.getElementById('status').textContent);
  check('sender reports completion', /Done/.test(status), status.slice(0, 70));

  // QR: the click handler redraws synchronously, so poll briefly
  await p.click('#showqr');
  let qrImgs = 0;
  for (let i = 0; i < 10; i++) {
    await p.waitForTimeout(200);
    qrImgs = await p.evaluate(() => document.querySelectorAll('#qr img').length);
    if (qrImgs === 1) break;
  }
  check('QR renders for the share link', qrImgs === 1, qrImgs + ' img');

  // ---- receiver ----
  const p2 = await ctx.newPage();
  await p2.goto(link, { waitUntil: 'domcontentloaded', timeout: 30000 });
  await p2.waitForTimeout(1500);
  check('receiver routed to download view',
    await p2.evaluate(() => document.getElementById('view-download').classList.contains('show')));

  const name = await p2.evaluate(() => document.getElementById('dl-name').textContent);
  check('receiver decrypted the filename', name === 'hello-test.txt', name);

  const vitals = await p2.evaluate(() => ({
    size: document.getElementById('dl-size').textContent,
    chunks: document.getElementById('dl-chunks').textContent,
    disabled: document.getElementById('dl-go').disabled,
  }));
  check('receiver shows size/chunks and enables download',
    vitals.chunks === '1' && !vitals.disabled, JSON.stringify(vitals));

  // independent decrypt straight from docs/wire-format.md, bypassing page code
  const dec = await p2.evaluate(async ({ keyB64, apiPath }) => {
    const s = keyB64.replace(/-/g, '+').replace(/_/g, '/');
    const raw = Uint8Array.from(atob(s + '='.repeat((4 - (s.length % 4)) % 4)), c => c.charCodeAt(0));
    const kdfBase = await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveBits']);
    // PBKDF2-SHA256, 600k iterations (docs/wire-format.md key schedule)
    const material = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: new TextEncoder().encode('xend/share/v1'), iterations: 600000, hash: 'SHA-256' },
      kdfBase, 256));
    const key = await crypto.subtle.importKey('raw', material.slice(16, 32), 'AES-GCM', false, ['decrypt']);
    const ivRoot = material.slice(0, 16);
    // the upload id is derived, not carried: first 16 bytes of the KDF material as hex
    const id = Array.from(material.subarray(0, 16), b => b.toString(16).padStart(2, '0')).join('');
    const iv = new Uint8Array(12);
    iv.set(new Uint8Array(ivRoot.buffer, 0, 8), 0);        // seq 0 in the tail u32
    const aad = new Uint8Array(9);                          // seq=0, isLast=1 at index 8
    aad[8] = 1;
    const r = await fetch(apiPath + '?op=chunk&id=' + id + '&seq=0');
    const ct = new Uint8Array(await r.arrayBuffer());
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, ct);
    return new TextDecoder().decode(pt);
  }, { keyB64, apiPath: API_PATH });
  check('independent AES-GCM decrypt of chunk 0', dec === PAYLOAD, JSON.stringify(dec));

  // keep the store clean
  const burned = await p.evaluate(async ({ keyB64, apiPath }) => {
    const s = keyB64.replace(/-/g, '+').replace(/_/g, '/');
    const raw = Uint8Array.from(atob(s + '='.repeat((4 - (s.length % 4)) % 4)), c => c.charCodeAt(0));
    const kdfBase = await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveBits']);
    // PBKDF2-SHA256, 600k iterations (docs/wire-format.md key schedule)
    const material = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: new TextEncoder().encode('xend/share/v1'), iterations: 600000, hash: 'SHA-256' },
      kdfBase, 256));
    const id = Array.from(material.subarray(0, 16), b => b.toString(16).padStart(2, '0')).join('');
    const r = await fetch(apiPath + '?op=burn&id=' + id, { method: 'POST' });
    return r.status;
  }, { keyB64, apiPath: API_PATH });
  check('burn after test', burned === 200, 'HTTP ' + burned);

  await p.screenshot({ path: '/tmp/xend-sender.png' });
  await p2.screenshot({ path: '/tmp/xend-receiver.png' });

  console.log('  api calls: ' + (apiCalls.length ? apiCalls.join(', ') : 'none seen'));
  const failed = results.filter(r => !r.pass);
  console.log((failed.length ? 'E2E: ' + failed.length + ' FAILED of ' + results.length
                             : 'E2E: ALL PASS (' + results.length + ' checks)') + '  [' + API_PATH + ']');
  await browser.close();
  process.exit(failed.length ? 1 : 0);
})().catch(e => { console.error('FAIL', e); process.exit(1); });
