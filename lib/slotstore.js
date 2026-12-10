'use strict';

/**
 * Publish slots and the idle-snapshot janitor.
 *
 * Model: a published module is an immutable "snapshot" file on disk.
 *  - Swapping the live slot is a pointer update; it never waits on a download.
 *  - An in-flight download takes a reference on the snapshot it opened. When a
 *    newer publish retires that snapshot, the file stays on disk until the
 *    last reference is released, so slow downloads keep the exact bytes they
 *    started with.
 *  - Snapshots with no references are reaped after an idle TTL (last access),
 *    including retired snapshots; unreferenced retired snapshots are deleted
 *    immediately unless idle reaping is configured.
 */

const crypto = require('crypto');
const fs = require('fs');

const DEFAULT_IDLE_MS = 15 * 60 * 1000;

class SlotError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'SlotError';
    this.code = code;
    this.status = extra.status || 400;
    Object.assign(this, extra);
  }
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

class SlotStore {
  constructor(opts) {
    this.dir = opts.dir;
    this.idleMs = opts.idleMs === undefined ? DEFAULT_IDLE_MS : opts.idleMs;
    this.log = opts.log || (() => {});
    this.slot = null; // live snapshot
    this.generation = 0;
    this.snapshots = new Map(); // id -> snapshot
    this.seq = 0;
    this.reaped = [];
    this.timer = null;
    fs.mkdirSync(this.dir, { recursive: true });
    for (const name of fs.readdirSync(this.dir)) {
      const file = `${this.dir}/${name}`;
      try {
        fs.unlinkSync(file);
      } catch (e) {
        this.log({ event: 'startup-cleanup-failed', file, error: e.message });
      }
    }
  }

  /**
   * Swap the live slot. Caller already validated + atomically placed the
   * trimmed file at `opts.file`.
   */
  publish(opts) {
    const snapshot = {
      id: `snap-${++this.seq}`,
      generation: (this.slot ? this.slot.generation : 0) + 1,
      file: opts.file,
      size: opts.size,
      sha256: opts.sha256,
      exports: opts.exports || [],
      retained: opts.retained || [],
      sourceSize: opts.sourceSize,
      createdAt: Date.now(),
      lastAccess: Date.now(),
      refs: 0,
      retired: false,
      pinned: false,
      reason: null,
    };
    this.snapshots.set(snapshot.id, snapshot);
    const previous = this.slot;
    this.slot = snapshot;
    this.generation = snapshot.generation;
    if (previous) this._retire(previous);
    return snapshot;
  }

  _retire(snapshot) {
    snapshot.retired = true;
    // Pinned generations stay on disk even after they leave the live slot;
    // unpinning re-evaluates retirement. In-flight readers (refs > 0) always
    // keep the file until their last release regardless of pin state.
    if (snapshot.pinned || snapshot.refs > 0) return;
    if (this.idleMs > 0) {
      snapshot.idleSince = Date.now();
    } else {
      snapshot.reason = 'retired';
      this._delete(snapshot);
    }
  }

  /** Pin (or report the state of) a generation so its bytes never leave disk. */
  pin(snapshotId) {
    const snapshot = this.snapshots.get(snapshotId);
    if (!snapshot) throw new SlotError('unknown-snapshot', `unknown snapshot ${snapshotId}`, { status: 404 });
    snapshot.pinned = true;
    this.log({ event: 'pinned', id: snapshot.id, generation: snapshot.generation });
    return this._describe(snapshot);
  }

  /**
   * Release the pin. A generation that is already retired and has no reader is
   * reclaimed immediately (or parked on the idle TTL); the live slot simply
   * returns to ordinary GC treatment.
   */
  unpin(snapshotId) {
    const snapshot = this.snapshots.get(snapshotId);
    if (!snapshot) throw new SlotError('unknown-snapshot', `unknown snapshot ${snapshotId}`, { status: 404 });
    snapshot.pinned = false;
    this.log({ event: 'unpinned', id: snapshot.id, generation: snapshot.generation });
    if (snapshot.retired && snapshot.refs === 0 && snapshot !== this.slot) {
      if (this.idleMs > 0) {
        snapshot.idleSince = snapshot.idleSince || Date.now();
      } else {
        snapshot.reason = 'unpinned-retired';
        this._delete(snapshot);
      }
    }
    return this._describe(snapshot);
  }

  /** Look up a snapshot by generation number (the API-facing identity). */
  byGeneration(generation) {
    for (const s of this.snapshots.values()) {
      if (s.generation === generation) return s;
    }
    return null;
  }

  /** Look up a snapshot by its content digest. */
  bySha(sha256) {
    for (const s of this.snapshots.values()) {
      if (s.sha256 === sha256) return s;
    }
    return null;
  }

  /**
   * Open a read handle on any in-library snapshot (live or retired-but-kept),
   * taking a reference so the bytes cannot be reaped mid-transfer.
   */
  acquireSnapshot(snapshot) {
    if (!this.snapshots.has(snapshot.id)) {
      throw new SlotError('unknown-snapshot', 'snapshot is no longer in the library', { status: 404 });
    }
    snapshot.refs += 1;
    snapshot.lastAccess = Date.now();
    let released = false;
    return {
      snapshot,
      release: () => {
        if (released) return;
        released = true;
        snapshot.refs -= 1;
        snapshot.lastAccess = Date.now();
        this._afterRelease(snapshot);
      },
    };
  }

  _afterRelease(snapshot) {
    if (snapshot.refs !== 0 || snapshot.pinned || snapshot === this.slot) return;
    if (!snapshot.retired) return;
    if (this.idleMs === 0) {
      snapshot.reason = 'retired';
      this._delete(snapshot);
    }
  }

  _delete(snapshot) {
    if (!this.snapshots.has(snapshot.id)) return;
    // Hard safety net: a pinned generation or an in-flight reader never loses
    // its bytes. Callers already filter these; this makes the invariant local.
    if (snapshot.pinned || snapshot.refs > 0) {
      this.log({ event: 'delete-skipped', id: snapshot.id, pinned: snapshot.pinned, refs: snapshot.refs });
      return;
    }
    this.snapshots.delete(snapshot.id);
    try {
      fs.unlinkSync(snapshot.file);
    } catch (e) {
      if (e.code !== 'ENOENT') this.log({ event: 'unlink-failed', file: snapshot.file, error: e.message });
    }
    this.reaped.push({
      id: snapshot.id, generation: snapshot.generation, size: snapshot.size,
      at: Date.now(), reason: snapshot.reason || 'retired', refs: snapshot.refs,
    });
    this.log({ event: 'reaped', id: snapshot.id, generation: snapshot.generation, reason: snapshot.reason || 'retired' });
  }

  /** Open a download handle against the live snapshot, taking a reference. */
  acquire() {
    const snapshot = this.slot;
    if (!snapshot) throw new SlotError('no-slot', 'no published slot', { status: 404 });
    snapshot.refs += 1;
    snapshot.lastAccess = Date.now();
    let released = false;
    return {
      snapshot,
      release: () => {
        if (released) return;
        released = true;
        snapshot.refs -= 1;
        snapshot.lastAccess = Date.now();
        this._afterRelease(snapshot);
      },
    };
  }

  snapshotInfo() {
    if (!this.slot) return null;
    return this._describe(this.slot);
  }

  _describe(s) {
    return {
      id: s.id,
      generation: s.generation,
      size: s.size,
      sha256: s.sha256,
      exports: s.exports,
      retained: s.retained,
      sourceSize: s.sourceSize,
      publishedAt: s.createdAt,
      openRequests: s.refs,
      pinned: !!s.pinned,
      retired: !!s.retired,
      failed: !!s.failed,
    };
  }

  blobInfo() {
    return [...this.snapshots.values()].map((s) => ({
      id: s.id,
      generation: s.generation,
      size: s.size,
      refs: s.refs,
      retired: s.retired,
      pinned: !!s.pinned,
      fileExists: fs.existsSync(s.file),
      file: s.file,
    }));
  }

  /** HTTP handler for a published snapshot (also exercised directly by tests). */
  handle(req, res) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.status(405).json({ ok: false, error: 'method not allowed' });
      return;
    }
    let handle;
    try {
      handle = this.acquire();
    } catch (e) {
      res.status(404).json({ ok: false, error: e.message });
      return;
    }
    const snapshot = handle.snapshot;
    let closed = false;
    const done = () => {
      if (closed) return;
      closed = true;
      handle.release();
    };
    try {
      res.setHeader('content-type', 'application/wasm');
      res.setHeader('content-length', String(snapshot.size));
      res.setHeader('x-slot-generation', String(snapshot.generation));
      res.setHeader('x-slot-sha256', snapshot.sha256);
      res.setHeader('cache-control', 'no-store');
      if (req.method === 'HEAD') {
        res.end();
        done();
        return;
      }
      // Backpressure-aware streaming: honour `response.write()`'s return value
      // so a slow client leaves reads suspended instead of piling bytes in
      // memory, and so the sink is never fully written for a client that has
      // stopped reading.
      if (!fs.existsSync(snapshot.file)) {
        snapshot.failed = true;
        this.log({ event: 'snapshot-missing', id: snapshot.id, file: snapshot.file });
        res.status(500).json({ ok: false, error: 'published snapshot missing from disk; republish required' });
        done();
        return;
      }
      const stream = fs.createReadStream(snapshot.file, { highWaterMark: 64 * 1024 });
      stream.on('error', (e) => {
        snapshot.failed = true;
        this.log({ event: 'read-error', id: snapshot.id, error: e.message });
        res.destroy(e);
        done();
      });
      res.once('close', done);
      res.once('finish', done);
      res.once('error', done);
      stream.on('data', (chunk) => {
        if (!res.write(chunk)) {
          stream.pause();
          res.once('drain', () => stream.resume());
        }
      });
      stream.on('end', () => res.end());
    } catch (e) {
      done();
      throw e;
    }
  }

  /** Reap idle snapshots. Referenced and pinned snapshots are never reaped. */
  _gcNow() {
    if (!this.idleMs) return;
    const now = Date.now();
    for (const snapshot of [...this.snapshots.values()]) {
      if (snapshot.refs > 0 || snapshot.pinned) continue;
      if (snapshot === this.slot) continue;
      if (snapshot.retired) {
        // retired and unreferenced: idle clock starts when it retired
        if (now - (snapshot.idleSince || snapshot.createdAt) >= this.idleMs) {
          snapshot.reason = 'retired-idle';
          this._delete(snapshot);
        }
      } else if (now - snapshot.lastAccess >= this.idleMs) {
        snapshot.reason = 'idle';
        this._delete(snapshot);
      }
    }
  }

  startJanitor(intervalMs) {
    if (this.timer || !this.idleMs) return;
    this.timer = setInterval(() => {
      try {
        this._gcNow();
      } catch (e) {
        this.log({ event: 'gc-error', error: e.message });
      }
    }, intervalMs || Math.max(1000, Math.min(this.idleMs, 60000)));
    if (this.timer.unref) this.timer.unref();
  }

  stopJanitor() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  close() {
    this.stopJanitor();
    for (const s of [...this.snapshots.values()]) {
      s.reason = 'shutdown';
      this._delete(s);
    }
    this.slot = null;
  }
}

module.exports = { SlotStore, SlotError, DEFAULT_IDLE_MS, sha256 };
