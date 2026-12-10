'use strict';

/**
 * Built-in differential-package samples.
 *
 * Every diff sample pairs with an in-library baseline module (also exposed as
 * ordinary Wasm samples through lib/samples):
 *
 *   diff-baseline-a    shared baseline for the legal/malformed/truncated set
 *   diff-baseline-b    baseline carrying a 32 MiB custom section (memory test)
 *
 * Small diffs are built once in memory; the oversized diff streams its inline
 * section straight to disk in 64 KiB chunks so the process never materialises
 * the payload. All framing uses the lib/diff wire format:
 *   magic(8) | baseline digest(32) | target digest(32) | count(LEB) | ops
 */

const fs = require('fs');
const crypto = require('crypto');

const { buildDeltaModule, u32Leb, section, custom, magic } = require('./build');
const diff = require('./diff');

const CHUNK = 64 * 1024;
const MAX_SECTION_BYTES = 32 * 1024 * 1024;
const DIFF_MAGIC = [...diff.MAGIC];

// --- baseline / target modules ---------------------------------------------

function baselineA() {
  return buildDeltaModule({
    exports: ['run'],
    customs: [{ name: 'baseline.note', payload: [0x01, 0x02, 0x03] }],
    data: [0x11, 0x22, 0x33],
  });
}

/** Same standard sections as baselineA plus one extra export + different data. */
function targetMixed() {
  return buildDeltaModule({
    exports: ['run', 'diagnose'],
    customs: [{ name: 'baseline.note', payload: [0x01, 0x02, 0x03] }],
    data: [0x44, 0x55, 0x66, 0x77],
  });
}

/** Every section identical to baselineA: the all-reuse edge case. */
function targetAllReuse() {
  return buildDeltaModule({
    exports: ['run'],
    customs: [{ name: 'baseline.note', payload: [0x01, 0x02, 0x03] }],
    data: [0x11, 0x22, 0x33],
  });
}

function shaHex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function diffHead(baseline, target, count) {
  return Buffer.from([
    ...DIFF_MAGIC,
    ...Buffer.from(shaHex(baseline), 'hex'),
    ...Buffer.from(shaHex(target), 'hex'),
    ...u32Leb(count),
  ]);
}

/** Legal diff built with the production encoder. */
function legalMixedDiff() {
  const baseline = baselineA();
  const target = targetMixed();
  return buildInMemory(baseline, target);
}

function legalAllReuseDiff() {
  const baseline = baselineA();
  const target = targetAllReuse();
  return buildInMemory(baseline, target);
}

function buildInMemory(baseline, target) {
  // Reuse the streaming file encoder so the samples exercise real code paths.
  const dir = fs.mkdtempSync(require('os').tmpdir() + '/diff-sample-');
  try {
    const b = `${dir}/b.wasm`;
    const t = `${dir}/t.wasm`;
    const d = `${dir}/d.wdl`;
    fs.writeFileSync(b, baseline);
    fs.writeFileSync(t, target);
    diff.buildDiffFile(b, t, d);
    return fs.readFileSync(d);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// --- malformed framing ------------------------------------------------------

function malformedMagic() {
  const good = legalMixedDiff();
  const bad = Buffer.from(good);
  bad[0] = 0x09;
  return bad;
}

function malformedOpcode(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  return Buffer.from([...head, 0x05]);
}

function malformedReuseIndex(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  // baselineA has 6 sections, so index 99 is out of range
  return Buffer.from([...head, 0x00, ...u32Leb(99)]);
}

function malformedLeb(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  // 6-byte u32 LEB128 is illegal
  return Buffer.from([...head, 0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]);
}

function malformedInlineTruncated(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  // inline section id 10 (code), declares 8 body bytes, supplies only 3
  return Buffer.from([...head, 0x01, 10, ...u32Leb(8), 0x01, 0x00, 0x0b]);
}

function malformedBadSectionId(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  // section id 12 is never valid in Wasm 1.0
  return Buffer.from([...head, 0x01, 12, ...u32Leb(0)]);
}

function malformedDigest(baseline = baselineA()) {
  const good = legalMixedDiff();
  const bad = Buffer.from(good);
  bad[8] ^= 0xff; // flip the first byte of the embedded baseline digest
  return bad;
}

function malformedTrailing() {
  const good = legalMixedDiff();
  return Buffer.concat([good, Buffer.from([0xaa])]);
}

// --- truncated framing ------------------------------------------------------

function truncInHeader() {
  return legalMixedDiff().subarray(0, 20); // mid-digest
}

function truncInLeb(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  // reuse op with a LEB128 that simply stops after its continuation byte
  return Buffer.from([...head, 0x00, 0x80]);
}

function truncInInline(baseline = baselineA()) {
  const head = diffHead(baseline, Buffer.alloc(0), 1);
  // inline op with the section id byte missing
  return Buffer.from([...head, 0x01]);
}

// --- large streamed diff (32 MiB inline section) ----------------------------

function baselineB() {
  return buildDeltaModule({
    exports: ['run'],
    customs: [{ name: 'big', payload: [] }],
  });
}

/**
 * Write the diff-baseline-b module: a valid module whose single custom section
 * body holds `payloadSize` filler bytes. The whole module stays well under the
 * 64 MiB upload ceiling while exercising the 32 MiB section ceiling.
 */
function writeBaselineB(dest, payloadSize = MAX_SECTION_BYTES - 8) {
  const nameBuf = Buffer.from('big');
  const bodySize = u32Leb(nameBuf.length).length + nameBuf.length + payloadSize;
  const head = Buffer.from([
    ...magic(),
    0x00, ...u32Leb(bodySize), ...u32Leb(nameBuf.length), ...nameBuf,
  ]);
  const tail = buildDeltaModule({ exports: ['run'] }).subarray(8);
  const fd = fs.openSync(dest, 'w');
  try {
    fs.writeSync(fd, head);
    const filler = Buffer.alloc(CHUNK, 0x5a);
    let left = payloadSize;
    while (left > 0) {
      const n = Math.min(left, filler.length);
      fs.writeSync(fd, filler, 0, n);
      left -= n;
    }
    fs.writeSync(fd, tail);
  } finally {
    fs.closeSync(fd);
  }
  return fs.statSync(dest).size;
}

/**
 * Stream the target module (same layout as baseline B but a different filler
 * byte in the oversized custom section), then build the diff with the
 * production encoder. The five standard sections are byte-identical and become
 * reuse ops; only the 32 MiB custom section is inlined. Nothing larger than
 * 64 KiB is buffered.
 */
function writeLargeDiff(baselineFile, dest) {
  const payloadSize = MAX_SECTION_BYTES - 8;
  const targetFile = `${dest}.target.wasm`;
  writeBaselineB(targetFile, payloadSize);
  // Rewrite just the filler bytes (everything after the section header, before
  // the trailing standard sections) so only the custom section payload changes.
  const nameBuf = Buffer.from('big');
  const headerLen = 8 /* wasm header */ + 1 /* id */ + u32Leb(payloadSize + nameBuf.length + u32Leb(nameBuf.length).length).length
    + u32Leb(nameBuf.length).length + nameBuf.length;
  const tFd = fs.openSync(targetFile, 'r+');
  try {
    const filler = Buffer.alloc(CHUNK, 0x7b);
    let left = payloadSize;
    let pos = headerLen;
    while (left > 0) {
      const n = Math.min(left, filler.length);
      fs.writeSync(tFd, filler, 0, n, pos);
      pos += n;
      left -= n;
    }
    fs.fsyncSync(tFd);
  } finally {
    fs.closeSync(tFd);
  }
  const meta = diff.buildDiffFile(baselineFile, targetFile, dest);
  return { size: fs.statSync(dest).size, targetFile, ...meta };
}

// --- spec registry ----------------------------------------------------------

const SPECS = [];

function small(spec, buffer) {
  SPECS.push({
    ...spec,
    kind: 'diff',
    size: buffer.length,
    build: () => buffer,
    generate: (dest) => fs.writeFileSync(dest, buffer),
  });
}

(function define() {
  small({
    id: 'diff-legal-mixed',
    label: '合法差分包：节复用 + 内联混合',
    expect: 'valid',
    baseline: 'diff-baseline-a',
    note: '基线与目标的 type/function/memory/code 与自定义节按原字节复用，export/data 内联；还原后逐字节等于目标并满足必选导出 run。',
  }, legalMixedDiff());

  small({
    id: 'diff-legal-all-reuse',
    label: '合法差分包：全部节复用',
    expect: 'valid',
    baseline: 'diff-baseline-a',
    note: '目标与基线每个节同字节，指令流全部为 0x00 复用；还原结果与目标逐字节一致。',
  }, legalAllReuseDiff());

  small({
    id: 'diff-bad-magic',
    label: '畸形：差分魔数错误',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
    expectOffset: 0,
  }, malformedMagic());

  small({
    id: 'diff-bad-opcode',
    label: '畸形：未知指令操作码',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedOpcode());

  small({
    id: 'diff-bad-reuse-index',
    label: '畸形：复用节号超出基线范围',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedReuseIndex());

  small({
    id: 'diff-bad-leb',
    label: '畸形：u32 LEB128 超 5 字节',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedLeb());

  small({
    id: 'diff-inline-truncated',
    label: '畸形：内联节声明长度越过包尾',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedInlineTruncated());

  small({
    id: 'diff-bad-section-id',
    label: '畸形：内联非法节 id 12',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedBadSectionId());

  small({
    id: 'diff-bad-digest',
    label: '畸形：内嵌基线摘要与在库基线不符',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedDigest());

  small({
    id: 'diff-trailing',
    label: '畸形：指令流读完后存在尾随字节',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, malformedTrailing());

  small({
    id: 'diff-trunc-header',
    label: '截断：在摘要区被截断',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, truncInHeader());

  small({
    id: 'diff-trunc-leb',
    label: '截断：节号 LEB128 不完整',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, truncInLeb());

  small({
    id: 'diff-trunc-inline',
    label: '截断：内联指令缺少节 id',
    expect: 'invalid',
    baseline: 'diff-baseline-a',
  }, truncInInline());

  SPECS.push({
    id: 'diff-large-inline',
    kind: 'diff',
    label: '合法差分包：32 MiB 内联节（内存上限）',
    expect: 'valid',
    baseline: 'diff-baseline-b',
    note: '目标自定义节填充字节改变，整节内联；流式还原时峰值 RSS 增幅小于 8 MiB，还原摘要匹配目标。',
    size: null, // computed on first generation
    build: null,
    streamed: true,
    generate: (dest) => {
      const dir = require('path').dirname(dest);
      const base = `${dir}/large-baseline-${crypto.randomBytes(6).toString('hex')}.wasm`;
      try {
        writeBaselineB(base);
        const r = writeLargeDiff(base, dest);
        try { fs.unlinkSync(r.targetFile); } catch (_) { /* best effort */ }
        return fs.statSync(dest).size;
      } finally {
        try { fs.unlinkSync(base); } catch (_) { /* best effort */ }
      }
    },
  });
}());

const BY_ID = new Map(SPECS.map((s) => [s.id, s]));

function publicMeta(s) {
  return {
    id: s.id,
    kind: s.kind,
    label: s.label,
    expect: s.expect,
    note: s.note || '',
    baseline: s.baseline || null,
    size: s.size,
    expectOffset: s.expectOffset,
    streamed: !!s.streamed,
  };
}

function allDiffSamples() {
  return SPECS.map(publicMeta);
}

function findDiffSample(id) {
  const s = BY_ID.get(id);
  return s ? publicMeta(s) : null;
}

function writeDiffSample(id, dest) {
  const s = BY_ID.get(id);
  if (!s) throw new Error(`unknown diff sample ${id}`);
  const result = s.generate(dest);
  if (!s.size) s.size = typeof result === 'number' ? result : fs.statSync(dest).size;
  return fs.statSync(dest).size;
}

/** The Wasm modules that back the diff samples, also exposed as bench samples. */
const WASM_SAMPLE_BUILDERS = {
  'diff-baseline-a': () => baselineA(),
  'diff-baseline-b': () => { throw new Error('diff-baseline-b is streamed; use writeBaselineB'); },
};

module.exports = {
  allDiffSamples,
  findDiffSample,
  writeDiffSample,
  writeBaselineB,
  baselineA,
  targetMixed,
  targetAllReuse,
  legalMixedDiff,
  legalAllReuseDiff,
  WASM_SAMPLE_BUILDERS,
  specExists: (id) => BY_ID.has(id),
  _specs: SPECS,
};
