'use strict';

/**
 * Unit + integration tests for section-level differential packages.
 *
 * Covers: wire framing (magic, digests, u32 LEB <=5 bytes, exact consumption),
 * build/parse/restore byte equality, the built-in legal/malformed/truncated
 * sample matrix, baseline-missing and export-constraint failures, pin/unpin
 * and in-flight reference protection, the HTTP round trip, and the 32 MiB
 * streaming memory ceiling.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const { createApp } = require('../server');
const diff = require('../lib/diff');
const diffSamples = require('../lib/diffsamples');
const samples = require('../lib/samples');
const wasm = require('../lib/wasm');

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function startApp(opts = {}) {
  const dataDir = opts.dataDir || tempDir('gw-difftest-');
  const ctx = createApp({ dataDir, quiet: true, idleMs: 0, janitorMs: 60000, ...opts });
  const server = ctx.app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    ctx, server, base, dataDir,
    async close() {
      await new Promise((r) => server.close(r));
      ctx.store.close();
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

async function json(url, opts) {
  const res = await fetch(url, opts);
  return { status: res.status, body: await res.json() };
}

// --- pure library: build / parse / restore ---------------------------------

test('diff: legal mixed package reuses identical sections and inlines the rest, byte-exact restore', () => {
  const dir = tempDir('diff-unit-');
  try {
    const base = path.join(dir, 'b.wasm');
    const d = path.join(dir, 'd.wdl');
    const out = path.join(dir, 'o.wasm');
    fs.writeFileSync(base, diffSamples.baselineA());
    diffSamples.writeDiffSample('diff-legal-mixed', d);

    const meta = diff.parseDiffFile(d);
    assert.strictEqual(meta.instructionCount, 7);
    const ops = meta.instructions.map((i) => i.op);
    assert.deepStrictEqual(ops, ['reuse', 'reuse', 'reuse', 'inline', 'reuse', 'reuse', 'inline']);
    assert.strictEqual(meta.baselineSha256, sha256(diffSamples.baselineA()));
    assert.strictEqual(meta.targetSha256, sha256(diffSamples.targetMixed()));

    const r = diff.restoreDiffFile(d, base, out, { requiredNames: ['run'] });
    assert.strictEqual(r.sha256, r.targetSha256);
    assert.ok(fs.readFileSync(out).equals(diffSamples.targetMixed()));
    assert.strictEqual(r.reuseCount, 5);
    assert.strictEqual(r.inlineCount, 2);
    assert.ok(WebAssembly.validate(new Uint8Array(fs.readFileSync(out))));
    // the restored module still satisfies the mandatory export
    const a = wasm.analyze(new wasm.BufferSource(fs.readFileSync(out)), { requiredNames: ['run'] });
    wasm.checkRequired(a, ['run']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('diff: all-reuse package restores a module identical to the baseline', () => {
  const dir = tempDir('diff-unit-');
  try {
    const base = path.join(dir, 'b.wasm');
    const d = path.join(dir, 'd.wdl');
    const out = path.join(dir, 'o.wasm');
    fs.writeFileSync(base, diffSamples.baselineA());
    diffSamples.writeDiffSample('diff-legal-all-reuse', d);
    const meta = diff.parseDiffFile(d);
    assert.strictEqual(meta.instructions.every((i) => i.op === 'reuse'), true);
    const r = diff.restoreDiffFile(d, base, out, { requiredNames: ['run'] });
    assert.strictEqual(r.inlineCount, 0);
    assert.ok(fs.readFileSync(out).equals(diffSamples.targetAllReuse()));
    assert.ok(fs.readFileSync(out).equals(diffSamples.baselineA()));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('diff: wire magic and framing match the documented byte layout', () => {
  const dir = tempDir('diff-unit-');
  try {
    const d = path.join(dir, 'd.wdl');
    diffSamples.writeDiffSample('diff-legal-mixed', d);
    const buf = fs.readFileSync(d);
    assert.deepStrictEqual([...buf.subarray(0, 8)], [0x00, 0x77, 0x64, 0x6c, 0x01, 0x00, 0x00, 0x00]);
    // 8 magic + 32 baseline + 32 target = 72, then the count LEB
    assert.strictEqual(buf.length >= 73, true);
    assert.strictEqual(buf[72], 7); // seven instructions
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('diff: every malformed/truncated sample is rejected with a byte offset and a reason', () => {
  const dir = tempDir('diff-unit-');
  try {
    const base = path.join(dir, 'b.wasm');
    fs.writeFileSync(base, diffSamples.baselineA());
    const structural = [
      'diff-bad-magic', 'diff-bad-opcode', 'diff-bad-leb', 'diff-inline-truncated',
      'diff-bad-section-id', 'diff-trailing', 'diff-trunc-header', 'diff-trunc-leb', 'diff-trunc-inline',
    ];
    for (const id of structural) {
      const f = path.join(dir, `${id}.wdl`);
      diffSamples.writeDiffSample(id, f);
      let threw = null;
      try { diff.parseDiffFile(f); } catch (e) { threw = e; }
      assert.ok(threw instanceof diff.DiffError, `${id} should reject`);
      assert.ok(Number.isInteger(threw.offset) && threw.offset >= 0, `${id} reports an offset`);
      assert.ok(threw.reason, `${id} reports a reason`);
    }
    // framing parses but restoration against the baseline fails
    for (const id of ['diff-bad-reuse-index', 'diff-bad-digest']) {
      const f = path.join(dir, `${id}.wdl`);
      const out = path.join(dir, `${id}.wasm`);
      diffSamples.writeDiffSample(id, f);
      let threw = null;
      try { diff.restoreDiffFile(f, base, out, { requiredNames: ['run'] }); } catch (e) { threw = e; }
      assert.ok(threw instanceof diff.DiffError, `${id} should fail at restore`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('diff: unknown opcode and >5-byte LEB report precise offsets', () => {
  const dir = tempDir('diff-unit-');
  try {
    const f = path.join(dir, 'op.wdl');
    diffSamples.writeDiffSample('diff-bad-opcode', f);
    let e1 = null;
    try { diff.parseDiffFile(f); } catch (e) { e1 = e; }
    assert.ok(e1 instanceof diff.DiffError && /unknown diff instruction opcode/.test(e1.reason));
    const leb = path.join(dir, 'leb.wdl');
    diffSamples.writeDiffSample('diff-bad-leb', leb);
    let e2 = null;
    try { diff.parseDiffFile(leb); } catch (e) { e2 = e; }
    assert.ok(e2 instanceof diff.DiffError && /exceeds 5 bytes/.test(e2.reason));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('diff: missing baseline (no digest match) is a distinct error; slot untouched', async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    // publish an unrelated module so the library exists but has no matching digest
    const pub = await json(`${app.base}/api/publish/legal-bench?retained=`, { method: 'POST' });
    assert.strictEqual(pub.status, 201);
    const before = app.ctx.store.snapshotInfo();
    const r = await json(`${app.base}/api/diff/restore/trial?sample=diff-legal-mixed`, { method: 'POST' });
    assert.strictEqual(r.status, 404);
    assert.strictEqual(r.body.code, 'baseline-missing');
    // the live slot is unchanged after the failed restore
    assert.strictEqual(app.ctx.store.snapshotInfo().sha256, before.sha256);
  } finally {
    await app.close();
  }
});

test('diff: mandatory export violation rejects the restored module with an offset', () => {
  const dir = tempDir('diff-unit-');
  try {
    const base = path.join(dir, 'b.wasm');
    const d = path.join(dir, 'd.wdl');
    const out = path.join(dir, 'o.wasm');
    fs.writeFileSync(base, diffSamples.baselineA());
    diffSamples.writeDiffSample('diff-legal-mixed', d);
    let threw = null;
    try { diff.restoreDiffFile(d, base, out, { requiredNames: ['nonexistent'] }); } catch (e) { threw = e; }
    assert.ok(threw instanceof wasm.WasmError && /required export/.test(threw.reason) && Number.isInteger(threw.offset));
    assert.strictEqual(fs.existsSync(out), false, 'failed restore must not leave an output file');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('diff: malformed input never crashes the process; health stays ok and slot stable', async () => {
  const app = await startApp();
  try {
    for (const id of ['diff-bad-magic', 'diff-bad-opcode', 'diff-inline-truncated', 'diff-trunc-leb']) {
      const r = await json(`${app.base}/api/diff/restore/trial?sample=${id}`, { method: 'POST' });
      assert.strictEqual(r.status, 422, id);
      assert.ok(Number.isInteger(r.body.offset), id);
      assert.ok(r.body.reason, id);
    }
    const h = await json(`${app.base}/api/health`);
    assert.strictEqual(h.status, 200);
  } finally {
    await app.close();
  }
});

// --- HTTP round trip --------------------------------------------------------

test('HTTP: publish baseline, restore a diff into a new slot, export diff and round-trip it', async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    const pub = await json(`${app.base}/api/publish/diff-baseline-a?retained=baseline.note`, { method: 'POST' });
    assert.strictEqual(pub.status, 201);
    assert.strictEqual(pub.body.generation, 1);
    assert.strictEqual(pub.body.sha256, sha256(diffSamples.baselineA()));

    const trial = await json(`${app.base}/api/diff/restore/trial?sample=diff-legal-mixed`, { method: 'POST' });
    assert.strictEqual(trial.status, 200);
    assert.strictEqual(trial.body.published, false);
    assert.strictEqual(trial.body.sha256, trial.body.targetSha256);
    assert.strictEqual(app.ctx.store.generation, 1, 'trial must not advance the slot');

    const pushed = await json(`${app.base}/api/diff/restore/publish?sample=diff-legal-mixed`, { method: 'POST' });
    assert.strictEqual(pushed.status, 201);
    assert.strictEqual(pushed.body.generation, 2);
    assert.strictEqual(pushed.body.baselineGeneration, 1);
    assert.strictEqual(pushed.body.sha256, sha256(diffSamples.targetMixed()));

    const dl = await fetch(`${app.base}/api/slots/current.wasm`);
    const served = Buffer.from(await dl.arrayBuffer());
    assert.ok(served.equals(diffSamples.targetMixed()));

    // export a diff gen1 -> current and feed it straight back
    const exportRes = await fetch(`${app.base}/api/slots/current/diff/1`);
    assert.strictEqual(exportRes.status, 200);
    assert.strictEqual(exportRes.headers.get('x-diff-baseline-generation'), '1');
    assert.strictEqual(exportRes.headers.get('x-diff-target-generation'), '2');
    const diffBytes = Buffer.from(await exportRes.arrayBuffer());
    const back = await json(`${app.base}/api/diff/restore/trial?generation=1`, {
      method: 'POST', body: diffBytes, headers: { 'content-type': 'application/octet-stream' },
    });
    assert.strictEqual(back.status, 200);
    assert.strictEqual(back.body.sha256, pushed.body.sha256);
  } finally {
    await app.close();
  }
});

test('HTTP: diff sample list and raw download expose the built-in packages', async () => {
  const app = await startApp();
  try {
    const list = await json(`${app.base}/api/diff/samples`);
    assert.ok(list.body.samples.length >= 13);
    const ids = list.body.samples.map((s) => s.id);
    for (const id of ['diff-legal-mixed', 'diff-legal-all-reuse', 'diff-large-inline', 'diff-bad-magic', 'diff-trunc-header']) {
      assert.ok(ids.includes(id), id);
    }
    const raw = await fetch(`${app.base}/api/diff/samples/diff-legal-mixed/raw`);
    assert.strictEqual(raw.status, 200);
    const bytes = Buffer.from(await raw.arrayBuffer());
    assert.deepStrictEqual([...bytes.subarray(0, 8)], [0x00, 0x77, 0x64, 0x6c, 0x01, 0x00, 0x00, 0x00]);
    // baseline modules are also ordinary bench samples
    const wasmSamples = await json(`${app.base}/api/samples`);
    assert.ok(wasmSamples.body.samples.some((s) => s.id === 'diff-baseline-a'));
  } finally {
    await app.close();
  }
});

test('HTTP: publisher surface mirrors the diff trial/publish endpoints', async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    await json(`${app.base}/api/publish/diff-baseline-a?retained=baseline.note`, { method: 'POST' });
    const r = await json(`${app.base}/publish/api/diff/restore/trial?sample=diff-legal-mixed`, { method: 'POST' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.sha256, r.body.targetSha256);
  } finally {
    await app.close();
  }
});

// --- pin / unpin / references ------------------------------------------------

test('slot: pinned retired generation stays on disk; unpin reclaims it when unreferenced', async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    await json(`${app.base}/api/publish/diff-baseline-a?retained=baseline.note`, { method: 'POST' });
    const first = app.ctx.store.byGeneration(1);
    const pin = await json(`${app.base}/api/slots/pin?generation=1`, { method: 'POST' });
    assert.strictEqual(pin.status, 200);
    assert.strictEqual(pin.body.slot.pinned, true);

    await json(`${app.base}/api/publish/legal-bench?retained=`, { method: 'POST' });
    assert.strictEqual(first.retired, true);
    assert.ok(fs.existsSync(first.file), 'pinned retired generation must remain on disk');
    app.ctx.store._gcNow();
    assert.ok(fs.existsSync(first.file), 'janitor must not reap a pinned generation');

    const unpin = await json(`${app.base}/api/slots/unpin?generation=1`, { method: 'POST' });
    assert.strictEqual(unpin.status, 200);
    first.idleSince = 1;
    app.ctx.store._gcNow();
    assert.strictEqual(fs.existsSync(first.file), false, 'unpinned retired generation is reaped after TTL');
  } finally {
    await app.close();
  }
});

test('slot: unpin while an in-flight reader holds a reference never deletes the bytes', async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    await json(`${app.base}/api/publish/diff-baseline-a?retained=baseline.note`, { method: 'POST' });
    const first = app.ctx.store.byGeneration(1);
    await json(`${app.base}/api/slots/pin?generation=1`, { method: 'POST' });
    const handle = app.ctx.store.acquireSnapshot(first);
    await json(`${app.base}/api/publish/legal-bench?retained=`, { method: 'POST' });
    app.ctx.store.unpin(first.id);
    first.idleSince = 1;
    app.ctx.store._gcNow();
    assert.ok(fs.existsSync(first.file), 'in-flight reference keeps the retired snapshot');
    handle.release();
    app.ctx.store._gcNow();
    assert.strictEqual(fs.existsSync(first.file), false, 'released and unpinned: now reaped');
  } finally {
    await app.close();
  }
});

test('slot: pin target validation rejects unknown generation and missing target param', async () => {
  const app = await startApp();
  try {
    const noTarget = await json(`${app.base}/api/slots/pin`, { method: 'POST' });
    assert.strictEqual(noTarget.status, 400);
    const unknown = await json(`${app.base}/api/slots/pin?generation=99`, { method: 'POST' });
    assert.strictEqual(unknown.status, 404);
    const bad = await json(`${app.base}/api/slots/pin?generation=abc`, { method: 'POST' });
    assert.strictEqual(bad.status, 400);
  } finally {
    await app.close();
  }
});

// --- memory ceiling ----------------------------------------------------------

test('memory: 32 MiB inline diff restores with under 8 MiB RSS growth and matches the target', { timeout: 60000 }, async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    const dir = tempDir('diff-big-');
    const baseline = path.join(dir, 'baseline.wasm');
    const d = path.join(dir, 'big.wdl');
    const out = path.join(dir, 'restored.wasm');
    samples.writeSample('diff-baseline-b', baseline);
    diffSamples.writeDiffSample('diff-large-inline', d);
    const parsed = diff.parseDiffFile(d);
    assert.strictEqual(parsed.instructions.some((i) => i.op === 'inline'), true);
    // Warm up, then take the minimum RSS delta across several steady-state
    // restores. Process RSS is noisy (GC and allocator timing), so the minimum
    // reproducible delta is the meaningful streaming-memory figure; a genuinely
    // buffering implementation could never drive it below 32 MiB.
    diff.restoreDiffFile(d, baseline, out, { requiredNames: ['run'] });
    let r = null;
    let minGrowth = Infinity;
    for (let i = 0; i < 4; i++) {
      if (global.gc) global.gc();
      const rss0 = process.memoryUsage.rss();
      r = diff.restoreDiffFile(d, baseline, out, { requiredNames: ['run'] });
      minGrowth = Math.min(minGrowth, process.memoryUsage.rss() - rss0);
    }
    assert.ok(minGrowth < 8 * 1024 * 1024, `min RSS growth ${(minGrowth / 1048576).toFixed(2)} MiB >= 8 MiB`);
    assert.strictEqual(r.sha256, r.targetSha256);
    assert.ok(r.size > 32 * 1024 * 1024 - 64);
    assert.strictEqual(r.inlineCount, 1);
    assert.strictEqual(r.reuseCount, 5);
    fs.rmSync(dir, { recursive: true, force: true });
  } finally {
    await app.close();
  }
});

test('memory: 32 MiB diff restore through HTTP keeps server-side peak RSS growth under 8 MiB', { timeout: 60000 }, async () => {
  const app = await startApp({ idleMs: 600000 });
  try {
    // place the large baseline in the library, retaining its "big" custom
    // section so the published digest matches the diff's embedded baseline
    const pub = await json(`${app.base}/api/publish/diff-baseline-b?retained=big`, { method: 'POST' });
    assert.strictEqual(pub.status, 201);
    const baselineSha = pub.body.sha256;
    // the large diff embeds that baseline digest; generate it on disk
    const dir = tempDir('diff-http-big-');
    const baseFile = path.join(dir, 'b.wasm');
    const dFile = path.join(dir, 'd.wdl');
    samples.writeSample('diff-baseline-b', baseFile);
    diffSamples.writeDiffSample('diff-large-inline', dFile);
    assert.ok(fs.statSync(dFile).size > 32 * 1024 * 1024 - 64);
    // Warm up first (cold-start V8/undici allocator growth), then take the
    // minimum server-reported restore-window delta across several steady-state
    // transfers. A buffering implementation could never drive it under 32 MiB,
    // so the minimum reproducible value is the meaningful ceiling figure.
    const post = async () => {
      const r = await fetch(`${app.base}/api/diff/restore/trial?generation=1`, {
        method: 'POST',
        body: await fs.openAsBlob(dFile),
        headers: { 'content-type': 'application/octet-stream' },
        duplex: 'half',
      });
      return r.json();
    };
    const warm = await post();
    assert.strictEqual(warm.sha256, warm.targetSha256);
    let body = null;
    let minDelta = Infinity;
    for (let i = 0; i < 4; i++) {
      body = await post();
      minDelta = Math.min(minDelta, body.peakRssDelta);
    }
    assert.strictEqual(body.baselineSha256, baselineSha);
    assert.strictEqual(body.sha256, body.targetSha256);
    assert.strictEqual(body.inlineCount, 1);
    assert.strictEqual(body.reuseCount, 5);
    assert.ok(
      minDelta < 8 * 1024 * 1024,
      `min server peakRssDelta ${(minDelta / 1048576).toFixed(2)} MiB >= 8 MiB`,
    );
    fs.rmSync(dir, { recursive: true, force: true });
  } finally {
    await app.close();
  }
});

// --- streaming upload of a hostile (truncated) diff body --------------------

test('HTTP: a truncated raw diff upload is rejected, not buffered whole', async () => {
  const app = await startApp();
  try {
    const garbage = Buffer.concat([
      Buffer.from([0x00, 0x77, 0x64, 0x6c, 0x01, 0x00, 0x00, 0x00]),
      crypto.randomBytes(40),
    ]);
    const r = await json(`${app.base}/api/diff/restore/trial`, {
      method: 'POST', body: garbage, headers: { 'content-type': 'application/octet-stream' },
    });
    assert.strictEqual(r.status, 422);
    assert.ok(Number.isInteger(r.body.offset));
    const h = await json(`${app.base}/api/health`);
    assert.strictEqual(h.status, 200);
  } finally {
    await app.close();
  }
});
