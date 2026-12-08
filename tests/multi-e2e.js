// multi-e2e.js - multi-file round trip through /send, with legacy compatibility.
//
// Proves three things through the real page (no unit-test shortcuts):
//   1. one link carries N files, each download row returns the exact bytes
//   2. "download all" produces a zip whose members match the originals
//   3. a single file can be pulled by fetching only the chunks it covers
//   4. an old single-file tag (meta without a version byte) still opens
//
//   node tests/multi-e2e.js                       # against http://127.0.0.1:8080
//   BASE=https://example.com node tests/multi-e2e.js
//   EDGE=1 node tests/multi-e2e.js                # adds the 8 MiB cross-file chunk case
const { chromium } = require('playwright');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const BASE = process.env.BASE || 'http://127.0.0.1:8080';
const API_PATH = process.env.API_PATH || '/api/send';
const EDGE = process.env.EDGE === '1';
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'xend-multi-'));

// deterministic bytes so both sides can regenerate the same content
function pattern(seed, size) {
  const b = Buffer.alloc(size);
  for (let i = 0; i < size; i++) b[i] = (i * 37 + seed * 91 + (i >> 8) * 7) & 0xff;
  return b;
}
function same(file, buf) {
  const got = fs.readFileSync(file);
  return got.length === buf.length && got.equals(buf);
}

const results = [];
const check = (name, pass, extra) => {
  results.push({ name, pass });
  console.log((pass ? 'PASS' : 'FAIL') + '  ' + name + (extra ? '  [' + extra + ']' : ''));
};

// stage a list of {name, seed, size} through the real file input
async function stage(page, list) {
  return page.evaluate(items => {
    const dt = new DataTransfer();
    for (const it of items) {
      const b = new Uint8Array(it.size);
      for (let i = 0; i < b.length; i++) b[i] = (i * 37 + it.seed * 91 + (i >> 8) * 7) & 0xff;
      dt.items.add(new File([b], it.name, { type: 'application/octet-stream' }));
    }
    const inp = document.getElementById('file');
    inp.files = dt.files;
    inp.dispatchEvent(new Event('change', { bubbles: true }));
    return dt.files.length;
  }, list);
}

async function upload(page) {
  await page.click('#go');
  for (let i = 0; i < 200; i++) {
    const link = await page.evaluate(() =>
      document.getElementById('linkbox').classList.contains('show')
        ? document.getElementById('link').textContent.trim() : null);
    if (link) return link;
    await page.waitForTimeout(250);
  }
  const st = await page.evaluate(() => document.getElementById('status').textContent);
  throw new Error('upload never produced a link: ' + st);
}

async function grab(page, selector, name) {
  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), page.click(selector)]);
  const out = path.join(TMP, name);
  await dl.saveAs(out);
  return out;
}

async function burn(page, link) {
  const frag = link.split('#')[1];
  const status = await page.evaluate(async ({ frag, apiPath }) => {
    const s = frag.replace(/-/g, '+').replace(/_/g, '/');
    const raw = Uint8Array.from(atob(s + '='.repeat((4 - (s.length % 4)) % 4)), c => c.charCodeAt(0));
    const kdfBase = await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveBits']);
    // PBKDF2-SHA256, 600k iterations (docs/wire-format.md key schedule)
    const material = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: new TextEncoder().encode('xend/share/v1'), iterations: 600000, hash: 'SHA-256' },
      kdfBase, 256));
    const id = Array.from(material.subarray(0, 16), b => b.toString(16).padStart(2, '0')).join('');
    const r = await fetch(apiPath + '?op=burn&id=' + id, { method: 'POST' });
    return r.status;
  }, { frag, apiPath: API_PATH });
  return status;
}

// ---------------------------------------------------------------- runs
async function multiSmall(ctx) {
  const list = [
    { name: 'alpha.txt', seed: 1, size: 1024 },
    { name: 'beta.bin', seed: 2, size: 2048 },
    { name: 'notes-ü.txt', seed: 3, size: 300 },
  ];
  const p = await ctx.newPage();
  await p.goto(BASE + '/send', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(400);
  await stage(p, list);
  const ui = await p.evaluate(() => ({
    rows: document.querySelectorAll('#picklist .fpick').length,
    sum: document.getElementById('picksum').textContent,
    first: document.getElementById('fname').textContent,
    goOff: document.getElementById('go').disabled,
    hit: document.getElementById('chunkest').textContent,
  }));
  check('three files staged as three rows', ui.rows === 3, JSON.stringify(ui));
  check('summary counts files and total bytes', /^3 files · /.test(ui.sum), ui.sum);
  check('#fname still shows the first file (legacy hook)', ui.first === 'alpha.txt', ui.first);
  check('upload button enabled for a multi selection', ui.goOff === false);

  const link = await upload(p);
  check('multi upload produced a share link', /#([A-Za-z0-9_-]{8})$/.test(link), link);
  const senderStatus = await p.evaluate(() => document.getElementById('status').textContent);
  check('sender reports the file count', /Done: 3 files/.test(senderStatus), senderStatus.slice(0, 80));

  // ---- receiver ----
  const r = await ctx.newPage();
  const chunkSeqs = [];
  r.on('request', q => {
    const m = /op=chunk&id=[^&]+&seq=(\d+)/.exec(q.url());
    if (m) chunkSeqs.push(Number(m[1]));
  });
  await r.goto(link, { waitUntil: 'domcontentloaded' });
  await r.waitForTimeout(1200);
  const dl = await r.evaluate(() => ({
    name: document.getElementById('dl-name').textContent,
    rows: Array.from(document.querySelectorAll('#dl-list .dlrow .fn')).map(e => e.textContent),
    midLabel: document.getElementById('dl-mid-label').textContent,
    midVal: document.getElementById('dl-chunks').textContent,
    size: document.getElementById('dl-size').textContent,
    goHidden: document.getElementById('dl-go').style.display === 'none',
    allShown: document.getElementById('dl-all').style.display !== 'none',
  }));
  check('receiver titles the link as 3 files', dl.name === '3 files', dl.name);
  check('receiver lists every decrypted name', JSON.stringify(dl.rows) === JSON.stringify(list.map(f => f.name)), JSON.stringify(dl.rows));
  check('vitals switch from chunks to files', dl.midLabel === 'files' && dl.midVal === '3', dl.midLabel + '=' + dl.midVal);
  check('single-file download button hidden, zip button shown', dl.goHidden && dl.allShown);
  check('total size matches 3372 B', dl.size === '3.4 KB', dl.size);

  for (let i = 0; i < list.length; i++) {
    const out = await grab(r, `#dl-list .dlrow:nth-child(${i + 1}) button`, 'one-' + i);
    check('download row ' + (i + 1) + ' returns exact bytes (' + list[i].name + ')',
      same(out, pattern(list[i].seed, list[i].size)));
  }

  const zip = await grab(r, '#dl-all', 'all.zip');
  const dir = path.join(TMP, 'unzip');
  fs.mkdirSync(dir, { recursive: true });
  execFileSync('python3', ['-c', 'import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])', zip, dir]);
  let zipped = 0;
  for (const f of list) {
    const ok = fs.existsSync(path.join(dir, f.name)) && same(path.join(dir, f.name), pattern(f.seed, f.size));
    if (ok) zipped++;
  }
  check('zip contains all 3 files byte-exact', zipped === 3, zipped + '/3 (members: ' +
    execFileSync('python3', ['-c', 'import zipfile,sys;print(",".join(zipfile.ZipFile(sys.argv[1]).namelist()))', zip]).toString().trim() + ')');

  check('burn multi upload', (await burn(p, link)) === 200);
  await p.close(); await r.close();
}

async function multiEdge(ctx) {
  // 4 MiB + 4 MiB + 64 B = 8 MiB: chunk 0 (6 MiB) ends inside the second file,
  // so reading and slicing across a file boundary is exercised on both sides.
  const A = 4 * 1024 * 1024, B = 4 * 1024 * 1024, C = 64;
  const list = [
    { name: 'part-a.bin', seed: 11, size: A },
    { name: 'part-b.bin', seed: 12, size: B },
    { name: 'tail.bin', seed: 13, size: C },
  ];
  const p = await ctx.newPage();
  await p.goto(BASE + '/send', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(400);
  await stage(p, list);
  const link = await upload(p);
  const st = await p.evaluate(() => ({
    status: document.getElementById('status').textContent,
    chunkest: document.getElementById('chunkest').textContent,
  }));
  check('8 MiB across 3 files reports 2 chunks', /2 chunks/.test(st.chunkest), st.chunkest + ' | ' + st.status.slice(0, 60));

  const r = await ctx.newPage();
  const seqs = [];
  r.on('request', q => {
    const m = /op=chunk&id=[^&]+&seq=(\d+)/.exec(q.url());
    if (m) seqs.push(Number(m[1]));
  });
  await r.goto(link, { waitUntil: 'domcontentloaded' });
  await r.waitForTimeout(1500);

  // the tail file lives entirely in chunk 1: one file, one chunk fetched
  seqs.length = 0;
  const tail = await grab(r, '#dl-list .dlrow:nth-child(3) button', 'edge-tail');
  check('tail file fetches only chunk 1', JSON.stringify(seqs) === '[1]', JSON.stringify(seqs));
  check('tail file bytes exact', same(tail, pattern(13, C)));

  // part-b spans both chunks: it must fetch 0 and 1 and slice them
  seqs.length = 0;
  const partB = await grab(r, '#dl-list .dlrow:nth-child(2) button', 'edge-partb');
  check('straddling file fetches both chunks', JSON.stringify(seqs) === '[0,1]', JSON.stringify(seqs));
  check('straddling file bytes exact', same(partB, pattern(12, B)));

  const zip = await grab(r, '#dl-all', 'edge.zip');
  const dir = path.join(TMP, 'edge');
  fs.mkdirSync(dir, { recursive: true });
  execFileSync('python3', ['-c', 'import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])', zip, dir]);
  const okz = list.every(f => same(path.join(dir, f.name), pattern(f.seed, f.size)));
  check('8 MiB zip is byte-exact', okz);

  check('burn edge upload', (await burn(p, link)) === 200);
  await p.close(); await r.close();
}

async function legacyTag(ctx) {
  // an upload whose meta is the old unversioned tag: uint16 nameLen || name
  const p = await ctx.newPage();
  await p.goto(BASE + '/send', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(300);
  const made = await p.evaluate(async apiPath => {
    const b64u = b => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const raw = crypto.getRandomValues(new Uint8Array(6));
    const kdfBase = await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveBits']);
    // PBKDF2-SHA256, 600k iterations (docs/wire-format.md key schedule)
    const material = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: new TextEncoder().encode('xend/share/v1'), iterations: 600000, hash: 'SHA-256' },
      kdfBase, 256));
    const key = await crypto.subtle.importKey('raw', material.slice(16, 32), 'AES-GCM', false, ['encrypt']);
    const ivRoot = material.slice(0, 16);
    const id = Array.from(ivRoot.subarray(0, 16), b => b.toString(16).padStart(2, '0')).join('');
    const iv = n => {
      const v = new Uint8Array(12);
      v.set(ivRoot.subarray(0, 8), 0);
      new DataView(v.buffer).setUint32(8, n >>> 0, false);
      return v;
    };
    const plain = new TextEncoder().encode('legacy-tag-payload');
    const aad = new Uint8Array(9); aad[8] = 1;                      // seq 0, isLast
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv(0), additionalData: aad, tagLength: 128 }, key, plain));
    const nm = new TextEncoder().encode('legacy-name.txt');
    const tag = new Uint8Array(2 + nm.length);                      // no version byte
    new DataView(tag.buffer).setUint16(0, nm.length, false);
    tag.set(nm, 2);
    const tagCt = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv(0xFFFFFFFF), tagLength: 128 }, key, tag));

    const r = await fetch(apiPath + '?op=new', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chunks: 1, size: plain.length, ttl: 1, hash: id }),
    });
    if (!r.ok) return { error: 'new ' + r.status };
    const put = await fetch(apiPath + '?op=put&id=' + id + '&seq=0', {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: ct,
    });
    if (!put.ok) return { error: 'put ' + put.status };
    const meta = await fetch(apiPath + '?op=meta&id=' + id, {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: tagCt,
    });
    if (!meta.ok) return { error: 'meta ' + meta.status };
    return { link: location.origin + '/send#' + b64u(raw), id };
  }, API_PATH);
  if (made.error) { check('legacy tag upload', false, made.error); await p.close(); return; }

  const r = await ctx.newPage();
  await r.goto(made.link, { waitUntil: 'domcontentloaded' });
  await r.waitForTimeout(1200);
  const view = await r.evaluate(() => ({
    name: document.getElementById('dl-name').textContent,
    goOff: document.getElementById('dl-go').disabled,
    midLabel: document.getElementById('dl-mid-label').textContent,
    list: document.getElementById('dl-list').style.display,
  }));
  check('legacy tag still opens as a single file', view.name === 'legacy-name.txt' && !view.goOff,
    JSON.stringify(view));
  check('legacy tag keeps the chunks vital', view.midLabel === 'chunks' && view.list === 'none');
  const out = await grab(r, '#dl-go', 'legacy.out');
  check('legacy tag content byte-exact', fs.readFileSync(out).toString() === 'legacy-tag-payload');
  check('burn legacy upload', (await burn(p, made.link)) === 200);
  await p.close(); await r.close();
}

// picking a second file must add to the list, not replace the first
async function pickTwice(ctx) {
  const p = await ctx.newPage();
  await p.goto(BASE + '/send', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(400);
  const rows = () => p.evaluate(() => ({
    names: Array.from(document.querySelectorAll('#picklist .fpick .fn')).map(e => e.textContent),
    sum: document.getElementById('picksum').textContent,
  }));

  await stage(p, [{ name: 'one.txt', seed: 11, size: 400 }]);
  let s = await rows();
  check('first pick stages one file', s.names.join(',') === 'one.txt', JSON.stringify(s));

  await stage(p, [{ name: 'two.txt', seed: 12, size: 500 }]);
  s = await rows();
  check('second pick appends and keeps the first', s.names.join(',') === 'one.txt,two.txt', JSON.stringify(s));
  check('summary counts both staged files', /^2 files · /.test(s.sum), s.sum);

  await p.click('#picklist .fpick:nth-child(1) .x');
  s = await rows();
  check('removing a row keeps the other file', s.names.join(',') === 'two.txt', JSON.stringify(s));

  await stage(p, [{ name: 'one.txt', seed: 11, size: 400 }]);
  s = await rows();
  check('re-picking a removed file appends it back', s.names.join(',') === 'two.txt,one.txt', JSON.stringify(s));

  await stage(p, [{ name: 'one.txt', seed: 13, size: 77 }]);
  s = await rows();
  check('same name, different bytes becomes one (2).txt',
    s.names.join(',') === 'two.txt,one.txt,one (2).txt', JSON.stringify(s));

  await p.close();
}

(async () => {
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, acceptDownloads: true });
  try {
    await pickTwice(ctx);
    await multiSmall(ctx);
    if (EDGE) await multiEdge(ctx);
    await legacyTag(ctx);
  } catch (e) {
    check('harness completed', false, e.message);
  }
  const failed = results.filter(x => !x.pass);
  console.log((failed.length ? 'MULTI: ' + failed.length + ' FAILED of ' + results.length
    : 'MULTI: ALL PASS (' + results.length + ' checks)') + '  [' + BASE + ']');
  await browser.close();
  process.exit(failed.length ? 1 : 0);
})();
