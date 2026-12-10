'use strict';

/**
 * Section-level differential packages ("diffs") between two Wasm 1.0 modules.
 *
 * On-disk wire format (all multi-byte integers are u32 LEB128, max 5 bytes):
 *
 *   magic        00 77 64 6c 01 00 00 00          (8 bytes, "wd l" + version 1)
 *   baseline     32 raw bytes, binary SHA-256 of the baseline module
 *   target       32 raw bytes, binary SHA-256 of the target module
 *   count        u32 LEB128, number of instructions
 *   count times:
 *     reuse      single byte 0x00, then u32 LEB128 baseline section index
 *                (zero-based, counting every section in the baseline file,
 *                custom sections included); the whole section (id+size+body)
 *                is copied byte-for-byte from the baseline
 *     inline     single byte 0x01, then one complete Wasm section encoded
 *                exactly as it appears in a module: section id byte, u32 LEB
 *                section body length, then that many body bytes
 *
 * The reconstructed module is the 8-byte Wasm header followed by the sections
 * in instruction order, and is byte-identical to the target when its digest
 * matches. Everything is streamed through 64 KiB windows, so a 32 MiB inline
 * section never inflates RSS beyond one small buffer plus V8's baseline.
 */

const fs = require('fs');
const crypto = require('crypto');
const wasm = require('./wasm');

const MAGIC = Buffer.from([0x00, 0x77, 0x64, 0x6c, 0x01, 0x00, 0x00, 0x00]);
const WasmHeader = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const WINDOW = 64 * 1024;
const DIGEST_LEN = 32;
const OP_REUSE = 0x00;
const OP_INLINE = 0x01;
const U32_MAX = 0xffffffff;

class DiffError extends Error {
  constructor(offset, reason) {
    super(`at byte ${offset}: ${reason}`);
    this.name = 'DiffError';
    this.offset = offset;
    this.reason = reason;
  }
}

// ---------------------------------------------------------------------------
// low level streaming helpers (one reusable 64 KiB scratch buffer per file)
// ---------------------------------------------------------------------------

function openFile(file) {
  const fd = fs.openSync(file, 'r');
  const size = fs.fstatSync(fd).size;
  const scratch = Buffer.allocUnsafe(WINDOW);
  const one = Buffer.allocUnsafe(1);
  return {
    fd, size, scratch,
    // Each read returns an independent copy: callers may hold the returned
    // view across reads of other file handles (hash/compare interleaving), so
    // a persistent scratch view would be silently overwritten. The copy is at
    // most 64 KiB, which keeps the memory ceiling intact.
    read(pos, len) {
      const want = Math.min(len, scratch.length, size - pos);
      if (want <= 0) return Buffer.alloc(0);
      const out = Buffer.allocUnsafe(want);
      let got = 0;
      while (got < want) {
        const n = fs.readSync(fd, out, got, want - got, pos + got);
        if (n <= 0) break;
        got += n;
      }
      return got === want ? out : out.subarray(0, got);
    },
    /** Single byte via a private buffer: never aliases the window scratch. */
    byte(pos) {
      let got = 0;
      while (got < 1) {
        const n = fs.readSync(fd, one, 0, 1, pos);
        if (n <= 0) throw new DiffError(pos, 'unexpected end of input reading opcode');
        got += n;
      }
      return one[0];
    },
    close() { fs.closeSync(fd); },
  };
}

function readExact(file, pos, len, what) {
  // Small fixed-size framing fields (digests, header): one positional read into
  // a private buffer so the result can never alias or be shifted by windowing.
  const out = Buffer.allocUnsafe(len);
  let off = 0;
  while (off < len) {
    const n = fs.readSync(file.fd, out, off, len - off, pos + off);
    if (n <= 0) throw new DiffError(pos + off, `truncated diff: ${what} runs past end of file`);
    off += n;
  }
  return out;
}

function readDigest(file, pos, what) {
  const raw = readExact(file, pos, DIGEST_LEN, `${what} SHA-256 digest`);
  return { raw, hex: raw.toString('hex') };
}

/** SHA-256 of a byte span [start, end) inside an open file. */
function hashSpan(file, start, end) {
  const h = crypto.createHash('sha256');
  let pos = start;
  while (pos < end) {
    const n = Math.min(WINDOW, end - pos);
    const data = file.read(pos, n);
    if (data.length === 0) throw new DiffError(pos, 'unexpected end of input while hashing');
    h.update(data);
    pos += data.length;
  }
  return h.digest('hex');
}

/** Byte-for-byte equality of two spans, streamed so nothing large is buffered. */
function spansEqual(fileA, startA, fileB, startB, len) {
  let a = startA;
  let b = startB;
  let left = len;
  while (left > 0) {
    const n = Math.min(WINDOW, left);
    const ca = fileA.read(a, n);
    const cb = fileB.read(b, n);
    if (ca.length === 0 || cb.length === 0 || ca.length !== cb.length || !ca.equals(cb)) return false;
    a += ca.length;
    b += cb.length;
    left -= ca.length;
  }
  return true;
}

function writeAll(fd, buf) {
  let off = 0;
  while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
}

function pipeSpan(file, destFd, hash, start, end) {
  let pos = start;
  while (pos < end) {
    const n = Math.min(WINDOW, end - pos);
    const data = file.read(pos, n);
    if (data.length === 0) throw new DiffError(pos, 'unexpected end of input while copying a section');
    writeAll(destFd, data);
    if (hash) hash.update(data);
    pos += data.length;
  }
}

/**
 * Self-contained Wasm section table scan. It deliberately does NOT reuse
 * wasm.FileSource: a second source on the same fd owns a different scratch
 * buffer whose reloads would alias any window view still in use, so framing is
 * read only through this file's private byte()/readExact() helpers. u32 LEB
 * max-5-byte and 32 MiB section-ceiling rules are enforced identically; deeper
 * structural validation of the restored output happens later via analyzeFile.
 */
function scanSections(file) {
  if (file.size < 8) throw new DiffError(0, 'truncated Wasm header');
  const head = readExact(file, 0, 8, 'Wasm header');
  for (let i = 0; i < 4; i++) {
    if (head[i] !== WasmHeader[i]) {
      throw new DiffError(i, i < 4 ? 'bad Wasm magic in baseline module' : 'bad Wasm version in baseline module');
    }
  }
  const sections = [];
  let pos = 8;
  let lastStandard = 0;
  while (pos < file.size) {
    const offset = pos;
    const id = file.byte(pos);
    pos += 1;
    if (id > 11) throw new DiffError(offset, `invalid section id ${id} in baseline module`);
    const sizeAt = pos;
    const sizeRead = readU32Leb(file, sizeAt);
    const bodyLen = sizeRead.value;
    if (bodyLen > wasm.MAX_SECTION_BYTES) {
      throw new DiffError(sizeAt, `section ${id} size ${bodyLen} exceeds the ${wasm.MAX_SECTION_BYTES} byte ceiling`);
    }
    const bodyStart = sizeRead.next;
    const bodyEnd = bodyStart + bodyLen;
    if (bodyEnd > file.size) throw new DiffError(sizeAt, `section ${id} runs past end of module`);
    const section = { id, offset, sizeAt, bodyStart, bodyEnd, size: bodyLen };
    if (id === 0) {
      section.name = readName(file, bodyStart, bodyEnd, 'custom section name').text;
    } else {
      if (id <= lastStandard) throw new DiffError(offset, `standard section ${id} out of order or duplicated in baseline module`);
      lastStandard = id;
    }
    sections.push(section);
    pos = bodyEnd;
  }
  return sections;
}

/**
 * Strict u32 LEB128 read straight from the open file via single-byte reads.
 * At most 5 bytes, no continuation on byte 5, no bits above 32. Mirrors the
 * rules of wasm.Reader.u32Leb but is self-contained so it cannot alias the
 * 64 KiB window buffer. Returns { value, next }.
 */
function readU32Leb(file, pos) {
  let value = 0;
  for (let i = 0; i < 5; i++) {
    if (pos >= file.size) throw new DiffError(pos, 'unexpected end of input in u32 LEB128');
    const b = file.byte(pos);
    pos += 1;
    if (i === 4) {
      if (b & 0x80) throw new DiffError(pos - 1, 'u32 LEB128 exceeds 5 bytes');
      if (b > 0x0f) throw new DiffError(pos - 1, 'u32 LEB128 overflow (5th byte exceeds 4 bits)');
      return { value: value + b * 2 ** 28, next: pos };
    }
    value = value + (b & 0x7f) * 2 ** (7 * i);
    if ((b & 0x80) === 0) return { value, next: pos };
  }
  /* istanbul ignore next */
  throw new DiffError(pos, 'u32 LEB128 exceeds 5 bytes');
}

/** Read a length-prefixed UTF-8 name inside [bodyStart, bodyEnd). */
function readName(file, bodyStart, bodyEnd, what) {
  const lenAt = bodyStart;
  const lenRead = readU32Leb(file, lenAt);
  const len = lenRead.value;
  if (len > wasm.MAX_CUSTOM_NAME) throw new DiffError(lenAt, `${what} length ${len} exceeds limit ${wasm.MAX_CUSTOM_NAME}`);
  const textAt = lenRead.next;
  if (len > bodyEnd - textAt) throw new DiffError(textAt, `${what} runs past section end`);
  const raw = readExact(file, textAt, len, what);
  if (!wasm.isUtf8(raw)) throw new DiffError(textAt, `${what} is not valid UTF-8`);
  return { text: raw.toString('utf8'), next: textAt + len };
}

// ---------------------------------------------------------------------------
// diff construction
// ---------------------------------------------------------------------------

/**
 * Build a diff from `baselineFile` to `targetFile`, streamed to `diffFile`.
 * Sections whose full encoded bytes (id byte through body end) are identical
 * become reuse instructions; every other target section is inlined.
 *
 * Returns wire metadata: digests, instruction count, reuse/inline breakdown.
 */
function buildDiffFile(baselineFile, targetFile, diffFile) {
  const base = openFile(baselineFile);
  const tgt = openFile(targetFile);
  let destFd;
  try {
    const baseSections = scanSections(base);
    const tgtSections = scanSections(tgt);
    const baseDigest = hashSpan(base, 0, base.size);
    const targetDigest = hashSpan(tgt, 0, tgt.size);

    // Index baseline sections by content hash; identical bytes collapse onto
    // the first matching section index.
    const byHash = new Map();
    baseSections.forEach((s, idx) => {
      const h = hashSpan(base, s.offset, s.bodyEnd);
      if (!byHash.has(h)) byHash.set(h, idx);
    });

    const plan = tgtSections.map((s) => {
      const h = hashSpan(tgt, s.offset, s.bodyEnd);
      const candidate = byHash.get(h);
      if (candidate !== undefined) {
        const baseSec = baseSections[candidate];
        // defence in depth: never trust a hash alone, compare every byte
        if (spansEqual(tgt, s.offset, base, baseSec.offset, s.bodyEnd - s.offset)) {
          return { op: OP_REUSE, sectionIndex: candidate };
        }
      }
      return { op: OP_INLINE, section: s };
    });

    destFd = fs.openSync(diffFile, 'w');
    writeAll(destFd, MAGIC);
    writeAll(destFd, Buffer.from(baseDigest, 'hex'));
    writeAll(destFd, Buffer.from(targetDigest, 'hex'));
    writeAll(destFd, Buffer.from(wasmU32Leb(plan.length)));

    const instructions = [];
    let reuseCount = 0;
    let inlineCount = 0;
    plan.forEach((p, i) => {
      if (p.op === OP_REUSE) {
        writeAll(destFd, Buffer.from([OP_REUSE, ...wasmU32Leb(p.sectionIndex)]));
        reuseCount += 1;
        instructions.push({ index: i, op: 'reuse', sectionIndex: p.sectionIndex });
      } else {
        const s = p.section;
        writeAll(destFd, Buffer.from([OP_INLINE]));
        pipeSpan(tgt, destFd, null, s.offset, s.bodyEnd);
        inlineCount += 1;
        instructions.push({ index: i, op: 'inline', sectionId: s.id, name: s.name || null, size: s.bodyEnd - s.offset });
      }
    });
    fs.fsyncSync(destFd);
    return {
      baselineSha256: baseDigest,
      targetSha256: targetDigest,
      instructionCount: plan.length,
      reuseCount,
      inlineCount,
      instructions,
    };
  } finally {
    if (destFd !== undefined) fs.closeSync(destFd);
    base.close();
    tgt.close();
  }
}

// ---------------------------------------------------------------------------
// diff parsing / restoration
// ---------------------------------------------------------------------------

/**
 * Strict streaming parser. Reads only framing (no section bodies are buffered
 * beyond the 64 KiB window). Throws DiffError with byte offsets on any
 * violation and guarantees the instruction stream is consumed exactly.
 */
function parseDiffFile(diffPath) {
  const file = openFile(diffPath);
  try {
    if (file.size < MAGIC.length) throw new DiffError(0, 'truncated diff: shorter than the 8-byte magic');
    const head = readExact(file, 0, MAGIC.length, 'magic');
    if (!head.equals(MAGIC)) {
      throw new DiffError(0, 'bad diff magic (expected 00 77 64 6c 01 00 00 00)');
    }
    const baseline = readDigest(file, MAGIC.length, 'baseline');
    const target = readDigest(file, MAGIC.length + DIGEST_LEN, 'target');
    // magic(8) + baseline digest(32) + target digest(32) = 72, then count
    const countAt = MAGIC.length + DIGEST_LEN * 2;
    const countRead = readU32Leb(file, countAt);
    const count = countRead.value;
    let pos = countRead.next;

    const instructions = [];
    for (let i = 0; i < count; i++) {
      const opAt = pos;
      if (pos >= file.size) throw new DiffError(opAt, 'truncated diff: instruction opcode missing');
      const op = file.byte(pos);
      pos += 1;
      if (op === OP_REUSE) {
        const lebAt = pos;
        const r = readU32Leb(file, lebAt);
        pos = r.next;
        instructions.push({ index: i, op: 'reuse', sectionIndex: r.value, opAt, lebAt });
      } else if (op === OP_INLINE) {
        const idAt = pos;
        if (pos >= file.size) throw new DiffError(idAt, 'truncated diff: inline section id missing');
        const id = file.byte(idAt);
        if (id > 11) throw new DiffError(idAt, `invalid inline section id ${id}`);
        pos += 1;
        const sizeAt = pos;
        const sizeRead = readU32Leb(file, sizeAt);
        const bodyLen = sizeRead.value;
        if (bodyLen > wasm.MAX_SECTION_BYTES) {
          throw new DiffError(sizeAt, `inline section size ${bodyLen} exceeds the ${wasm.MAX_SECTION_BYTES} byte ceiling`);
        }
        const bodyStart = sizeRead.next;
        const bodyEnd = bodyStart + bodyLen;
        if (bodyEnd > file.size) {
          throw new DiffError(sizeAt, `inline section declares ${bodyLen} bytes but only ${file.size - bodyStart} remain (truncated)`);
        }
        let name = null;
        if (id === 0) {
          name = readName(file, bodyStart, bodyEnd, 'custom section name').text;
        }
        instructions.push({
          index: i, op: 'inline', sectionId: id, name,
          idAt, sizeAt, bodyStart, bodyEnd, sectionStart: idAt, sectionEnd: bodyEnd,
          size: bodyEnd - idAt,
        });
        pos = bodyEnd;
      } else {
        throw new DiffError(opAt, `unknown diff instruction opcode 0x${op.toString(16)} (expected 0 or 1)`);
      }
    }
    if (pos !== file.size) {
      throw new DiffError(pos, `diff has ${file.size - pos} trailing byte(s); instruction stream must end exactly at EOF`);
    }
    return {
      size: file.size,
      baselineSha256: baseline.hex,
      targetSha256: target.hex,
      instructionCount: count,
      instructions,
    };
  } finally {
    file.close();
  }
}

/**
 * Restore a diff against an on-disk baseline, streaming the result into
 * `outFile`. The output hash is computed while writing and must equal the
 * embedded target digest. The restored module is then strictly decoded and
 * checked against the required exports. Nothing is buffered beyond 64 KiB.
 */
function restoreDiffFile(diffPath, baselinePath, outFile, opts = {}) {
  const requiredNames = opts.requiredNames || [];
  const meta = parseDiffFile(diffPath);
  const base = openFile(baselinePath);
  const diff = openFile(diffPath);
  let destFd;
  const instructions = [];
  try {
    const actualBaseDigest = hashSpan(base, 0, base.size);
    if (actualBaseDigest !== meta.baselineSha256) {
      throw new DiffError(8, `baseline digest mismatch: diff wants ${meta.baselineSha256.slice(0, 16)}… but file is ${actualBaseDigest.slice(0, 16)}…`);
    }
    const baseSections = scanSections(base);

    destFd = fs.openSync(outFile, 'w');
    const outHash = crypto.createHash('sha256');
    writeAll(destFd, WasmHeader);
    outHash.update(WasmHeader);
    let outPos = WasmHeader.length;

    for (const ins of meta.instructions) {
      if (ins.op === 'reuse') {
        if (ins.sectionIndex >= baseSections.length) {
          throw new DiffError(ins.lebAt, `reuse references baseline section ${ins.sectionIndex} but the baseline only has ${baseSections.length}`);
        }
        const s = baseSections[ins.sectionIndex];
        const before = outPos;
        pipeSpan(base, destFd, outHash, s.offset, s.bodyEnd);
        outPos += s.bodyEnd - s.offset;
        instructions.push({
          index: ins.index, op: 'reuse', sectionIndex: ins.sectionIndex,
          sectionId: s.id, name: s.name || null, bytes: s.bodyEnd - s.offset, outOffset: before,
        });
      } else {
        const before = outPos;
        pipeSpan(diff, destFd, outHash, ins.sectionStart, ins.sectionEnd);
        outPos += ins.sectionEnd - ins.sectionStart;
        instructions.push({
          index: ins.index, op: 'inline', sectionId: ins.sectionId, name: ins.name,
          bytes: ins.sectionEnd - ins.sectionStart, outOffset: before,
        });
      }
    }
    fs.fsyncSync(destFd);
    fs.closeSync(destFd);
    destFd = undefined;
    const restoredDigest = outHash.digest('hex');
    if (restoredDigest !== meta.targetSha256) {
      throw new DiffError(16, `restored digest ${restoredDigest} does not match the diff target digest ${meta.targetSha256}`);
    }

    // Independent strict decode of the bytes we just produced: full Wasm 1.0
    // structural rules plus the slot's mandatory export constraints. This is
    // the same streaming decoder the publish path uses, so a 32 MiB section
    // never gets buffered; engine-level validation is left to small test inputs.
    const analysis = wasm.analyzeFile(outFile, { requiredNames });
    wasm.checkRequired(analysis, requiredNames);
    const outSize = fs.statSync(outFile).size;
    return {
      ok: true,
      size: outSize,
      sha256: restoredDigest,
      baselineSha256: meta.baselineSha256,
      targetSha256: meta.targetSha256,
      instructionCount: meta.instructionCount,
      reuseCount: instructions.filter((x) => x.op === 'reuse').length,
      inlineCount: instructions.filter((x) => x.op === 'inline').length,
      instructions,
      sectionCount: analysis.sections.length,
      exportCount: analysis.exportCount,
      exports: analysis.exports.map((e) => ({ name: e.name, kind: e.kind, index: e.index })),
    };
  } catch (err) {
    if (destFd !== undefined) { try { fs.closeSync(destFd); } catch (_) { /* best effort */ } }
    // Failed restores are atomic: never leave a partial or non-conforming file.
    try { fs.unlinkSync(outFile); } catch (_) { /* may not have been created */ }
    throw err;
  } finally {
    base.close();
    diff.close();
  }
}

// ---------------------------------------------------------------------------
// u32 LEB128 writer (mirrors lib/build.js but kept local to the diff wire code)
// ---------------------------------------------------------------------------

function wasmU32Leb(value) {
  if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
    throw new RangeError(`u32 out of range: ${value}`);
  }
  const out = [];
  do {
    let b = value % 128;
    value = Math.floor(value / 128);
    if (value !== 0) b |= 0x80;
    out.push(b);
  } while (value !== 0);
  return out;
}

module.exports = {
  MAGIC,
  OP_REUSE,
  OP_INLINE,
  DIGEST_LEN,
  DiffError,
  buildDiffFile,
  parseDiffFile,
  restoreDiffFile,
  hashSpan,
  spansEqual,
  wasmU32Leb,
};
