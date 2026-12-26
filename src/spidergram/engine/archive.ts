/**
 * Per-account encrypted message archive for Spidergram Desktop (A3).
 *
 * - Each Telegram account (ownerUid) gets its own random 256-bit archive key protected via
 *   Windows DPAPI (SecureStore: `archive_key_<ownerUid>`) and its own IndexedDB database
 *   (`spidergram-archive-<ownerUid>`).
 * - Every record payload is encrypted with AES-256-GCM bound to (ownerUid, wireId).
 * - Supports crash-safe atomic transactional import (for A4 restore & A2 transfer) and a
 *   fault-injectable WAL backend for deterministic crash tests.
 */
import {
  ARCHIVE_FLAG_IS_CHANNEL,
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_KEY_BYTES,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  ARCHIVE_WIRE_ID_BYTES,
  openArchiveRecord,
  sealArchiveRecord,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import { fromBase64, fromHex, toBase64, toHex } from '../core/bytes';
import { randomBytes } from '../core/crypto';
import type { SecureStoreBackend } from '../core/keys';

export interface StoredArchiveRow {
  wireHex: string;
  dialogId: string;
  isChannel: number;
  topicId: string;
  msgId: number;
  senderId: string;
  date: number;
  flags: number;
  blob: Uint8Array;
}

export interface BackfillDialogState {
  dialogId: string;
  minMid: number;
  done: boolean;
  updatedAt: number;
}

export interface ArchiveBackend {
  putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean): Promise<void>;
  getRow(ownerUid: bigint, wireHex: string): Promise<StoredArchiveRow | undefined>;
  getAllRows(ownerUid: bigint): Promise<StoredArchiveRow[]>;
  importRowsAtomic(ownerUid: bigint, rows: StoredArchiveRow[]): Promise<number>;
  deleteByWireHexes(ownerUid: bigint, wireHexes: string[]): Promise<void>;
  deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]): Promise<void>;
  deleteUpToMsgId(ownerUid: bigint, dialogId: bigint, maxMsgId: number): Promise<void>;
  deleteBySender(ownerUid: bigint, dialogId: bigint, senderId: bigint): Promise<void>;
  deleteDialog(ownerUid: bigint, dialogId: bigint): Promise<void>;
  deleteTopic(ownerUid: bigint, dialogId: bigint, topicId: bigint): Promise<void>;
  getBackfillState(ownerUid: bigint, dialogId: bigint): Promise<BackfillDialogState | undefined>;
  setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void>;
  getMeta(ownerUid: bigint, key: string): Promise<string | undefined>;
  setMeta(ownerUid: bigint, key: string, value: string): Promise<void>;
  wipeAccount(ownerUid: bigint): Promise<void>;
}

// ---- IndexedDB backend (ACID transactional storage inside WebView2 / Chromium) ----------------

const IDB_PREFIX = 'spidergram-archive-';
const IDB_VERSION = 1;
const STORE_RECORDS = 'records';
const STORE_BACKFILL = 'backfill';
const STORE_META = 'meta';

export class IndexedDbArchiveBackend implements ArchiveBackend {
  private readonly dbs = new Map<string, Promise<IDBDatabase>>();

  private openDb(ownerUid: bigint): Promise<IDBDatabase> {
    const key = ownerUid.toString();
    const existing = this.dbs.get(key);
    if (existing) return existing;
    const promise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(`${IDB_PREFIX}${key}`, IDB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_RECORDS)) {
          const store = db.createObjectStore(STORE_RECORDS, { keyPath: 'wireHex' });
          store.createIndex('by_dialog_msg', ['dialogId', 'msgId'], { unique: false });
          store.createIndex('by_dialog_date', ['dialogId', 'date'], { unique: false });
          store.createIndex('by_dialog_topic', ['dialogId', 'topicId'], { unique: false });
          store.createIndex('by_nonchan_msg', ['isChannel', 'msgId'], { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_BACKFILL)) {
          db.createObjectStore(STORE_BACKFILL, { keyPath: 'dialogId' });
        }
        if (!db.objectStoreNames.contains(STORE_META)) {
          db.createObjectStore(STORE_META, { keyPath: 'k' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('indexedDB open failed'));
    });
    this.dbs.set(key, promise);
    return promise;
  }

  async putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const store = tx.objectStore(STORE_RECORDS);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb tx failed'));
      tx.onabort = () => reject(tx.error ?? new Error('idb tx aborted'));

      if (replaceSameDialogMsg && row.msgId > 0) {
        const idx = store.index('by_dialog_msg');
        const range = IDBKeyRange.only([row.dialogId, row.msgId]);
        const cursorReq = idx.openCursor(range);
        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (cursor) {
            const val = cursor.value as StoredArchiveRow;
            if (val.wireHex !== row.wireHex) {
              cursor.delete();
            }
            cursor.continue();
          } else {
            store.put(row);
          }
        };
      } else {
        store.put(row);
      }
    });
  }

  async getRow(ownerUid: bigint, wireHex: string): Promise<StoredArchiveRow | undefined> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readonly');
      const req = tx.objectStore(STORE_RECORDS).get(wireHex);
      req.onsuccess = () => resolve(req.result as StoredArchiveRow | undefined);
      req.onerror = () => reject(req.error ?? new Error('idb get failed'));
    });
  }

  async getAllRows(ownerUid: bigint): Promise<StoredArchiveRow[]> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readonly');
      const req = tx.objectStore(STORE_RECORDS).getAll();
      req.onsuccess = () => resolve((req.result as StoredArchiveRow[]) ?? []);
      req.onerror = () => reject(req.error ?? new Error('idb getAll failed'));
    });
  }

  async importRowsAtomic(ownerUid: bigint, rows: StoredArchiveRow[]): Promise<number> {
    if (rows.length === 0) return 0;
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const store = tx.objectStore(STORE_RECORDS);
      let added = 0;
      tx.oncomplete = () => resolve(added);
      tx.onerror = () => reject(tx.error ?? new Error('idb import failed'));
      tx.onabort = () => reject(tx.error ?? new Error('idb import aborted'));

      for (const row of rows) {
        const getReq = store.get(row.wireHex);
        getReq.onsuccess = () => {
          if (!getReq.result) {
            store.put(row);
            added++;
          }
        };
      }
    });
  }

  async deleteByWireHexes(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    if (wireHexes.length === 0) return;
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const store = tx.objectStore(STORE_RECORDS);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb delete failed'));
      for (const hex of wireHexes) {
        store.delete(hex);
      }
    });
  }

  async deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]): Promise<void> {
    if (msgIds.length === 0) return;
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const store = tx.objectStore(STORE_RECORDS);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb deleteByMsgIds failed'));

      for (const mid of msgIds) {
        if (!Number.isInteger(mid) || mid <= 0) continue;
        const idx = dialogId !== undefined
          ? store.index('by_dialog_msg')
          : store.index('by_nonchan_msg');
        const range = dialogId !== undefined
          ? IDBKeyRange.only([dialogId.toString(), mid])
          : IDBKeyRange.only([0, mid]);
        const curReq = idx.openCursor(range);
        curReq.onsuccess = () => {
          const c = curReq.result;
          if (c) {
            c.delete();
            c.continue();
          }
        };
      }
    });
  }

  async deleteUpToMsgId(ownerUid: bigint, dialogId: bigint, maxMsgId: number): Promise<void> {
    if (maxMsgId <= 0) return;
    const db = await this.openDb(ownerUid);
    const didStr = dialogId.toString();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const idx = tx.objectStore(STORE_RECORDS).index('by_dialog_msg');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb deleteUpTo failed'));
      const range = IDBKeyRange.bound([didStr, 1], [didStr, maxMsgId]);
      const curReq = idx.openCursor(range);
      curReq.onsuccess = () => {
        const c = curReq.result;
        if (c) {
          c.delete();
          c.continue();
        }
      };
    });
  }

  async deleteBySender(ownerUid: bigint, dialogId: bigint, senderId: bigint): Promise<void> {
    const db = await this.openDb(ownerUid);
    const didStr = dialogId.toString();
    const senderStr = senderId.toString();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const idx = tx.objectStore(STORE_RECORDS).index('by_dialog_date');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb deleteBySender failed'));
      const range = IDBKeyRange.bound([didStr, -Infinity], [didStr, Infinity]);
      const curReq = idx.openCursor(range);
      curReq.onsuccess = () => {
        const c = curReq.result;
        if (c) {
          const val = c.value as StoredArchiveRow;
          if (val.senderId === senderStr) c.delete();
          c.continue();
        }
      };
    });
  }

  async deleteDialog(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const db = await this.openDb(ownerUid);
    const didStr = dialogId.toString();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const idx = tx.objectStore(STORE_RECORDS).index('by_dialog_date');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb deleteDialog failed'));
      const range = IDBKeyRange.bound([didStr, -Infinity], [didStr, Infinity]);
      const curReq = idx.openCursor(range);
      curReq.onsuccess = () => {
        const c = curReq.result;
        if (c) {
          c.delete();
          c.continue();
        }
      };
    });
  }

  async deleteTopic(ownerUid: bigint, dialogId: bigint, topicId: bigint): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const idx = tx.objectStore(STORE_RECORDS).index('by_dialog_topic');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb deleteTopic failed'));
      const range = IDBKeyRange.only([dialogId.toString(), topicId.toString()]);
      const curReq = idx.openCursor(range);
      curReq.onsuccess = () => {
        const c = curReq.result;
        if (c) {
          c.delete();
          c.continue();
        }
      };
    });
  }

  async getBackfillState(ownerUid: bigint, dialogId: bigint): Promise<BackfillDialogState | undefined> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_BACKFILL, 'readonly');
      const req = tx.objectStore(STORE_BACKFILL).get(dialogId.toString());
      req.onsuccess = () => resolve(req.result as BackfillDialogState | undefined);
      req.onerror = () => reject(req.error ?? new Error('idb getBackfill failed'));
    });
  }

  async setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_BACKFILL, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb setBackfill failed'));
      tx.objectStore(STORE_BACKFILL).put(state);
    });
  }

  async getMeta(ownerUid: bigint, key: string): Promise<string | undefined> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_META, 'readonly');
      const req = tx.objectStore(STORE_META).get(key);
      req.onsuccess = () => resolve((req.result as { k: string; v: string } | undefined)?.v);
      req.onerror = () => reject(req.error ?? new Error('idb getMeta failed'));
    });
  }

  async setMeta(ownerUid: bigint, key: string, value: string): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_META, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb setMeta failed'));
      tx.objectStore(STORE_META).put({ k: key, v: value });
    });
  }

  async wipeAccount(ownerUid: bigint): Promise<void> {
    const key = ownerUid.toString();
    const pending = this.dbs.get(key);
    this.dbs.delete(key);
    if (pending) {
      try {
        const db = await pending;
        db.close();
      } catch {
        // Ignore close errors
      }
    }
    await new Promise<void>((resolve) => {
      const req = indexedDB.deleteDatabase(`${IDB_PREFIX}${key}`);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      req.onblocked = () => resolve();
    });
  }
}

// ---- Crash-testable in-memory WAL backend (for deterministic fault-injection tests) -----------

export type CrashPointHook = (stage: string) => void;

export class MemoryWalArchiveBackend implements ArchiveBackend {
  private readonly durableRows = new Map<string, Map<string, StoredArchiveRow>>();
  private readonly backfill = new Map<string, Map<string, BackfillDialogState>>();
  private readonly meta = new Map<string, Map<string, string>>();
  private crashHook?: CrashPointHook;

  setCrashHook(hook?: CrashPointHook): void {
    this.crashHook = hook;
  }

  private hook(stage: string): void {
    this.crashHook?.(stage);
  }

  private mapOf(ownerUid: bigint): Map<string, StoredArchiveRow> {
    const k = ownerUid.toString();
    let m = this.durableRows.get(k);
    if (!m) {
      m = new Map();
      this.durableRows.set(k, m);
    }
    return m;
  }

  async putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean): Promise<void> {
    const m = this.mapOf(ownerUid);
    // Stage copy-on-write snapshot to mimic atomic WAL commit
    const staged = new Map(m);
    this.hook('before_wal_write');
    if (replaceSameDialogMsg && row.msgId > 0) {
      for (const [k, v] of staged.entries()) {
        if (v.dialogId === row.dialogId && v.msgId === row.msgId && k !== row.wireHex) {
          staged.delete(k);
        }
      }
    }
    this.hook('mid_wal_write');
    staged.set(row.wireHex, { ...row, blob: row.blob.slice() });
    this.hook('before_commit');
    this.durableRows.set(ownerUid.toString(), staged);
    this.hook('after_commit');
  }

  async getRow(ownerUid: bigint, wireHex: string): Promise<StoredArchiveRow | undefined> {
    const r = this.mapOf(ownerUid).get(wireHex);
    return r ? { ...r, blob: r.blob.slice() } : undefined;
  }

  async getAllRows(ownerUid: bigint): Promise<StoredArchiveRow[]> {
    return Array.from(this.mapOf(ownerUid).values()).map((r) => ({ ...r, blob: r.blob.slice() }));
  }

  async importRowsAtomic(ownerUid: bigint, rows: StoredArchiveRow[]): Promise<number> {
    const m = this.mapOf(ownerUid);
    const staged = new Map(m);
    let added = 0;
    this.hook('before_import_tx');
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      if (!staged.has(row.wireHex)) {
        staged.set(row.wireHex, { ...row, blob: row.blob.slice() });
        added++;
      }
      if (i === 0) this.hook('mid_import_tx');
    }
    this.hook('before_import_commit');
    this.durableRows.set(ownerUid.toString(), staged);
    this.hook('after_import_commit');
    return added;
  }

  async deleteByWireHexes(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    const m = this.mapOf(ownerUid);
    for (const h of wireHexes) m.delete(h);
  }

  async deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]): Promise<void> {
    const m = this.mapOf(ownerUid);
    const idSet = new Set(msgIds);
    const didStr = dialogId !== undefined ? dialogId.toString() : undefined;
    for (const [k, v] of m.entries()) {
      if (!idSet.has(v.msgId)) continue;
      if (didStr !== undefined ? v.dialogId === didStr : v.isChannel === 0) {
        m.delete(k);
      }
    }
  }

  async deleteUpToMsgId(ownerUid: bigint, dialogId: bigint, maxMsgId: number): Promise<void> {
    const m = this.mapOf(ownerUid);
    const didStr = dialogId.toString();
    for (const [k, v] of m.entries()) {
      if (v.dialogId === didStr && v.msgId > 0 && v.msgId <= maxMsgId) {
        m.delete(k);
      }
    }
  }

  async deleteBySender(ownerUid: bigint, dialogId: bigint, senderId: bigint): Promise<void> {
    const m = this.mapOf(ownerUid);
    const didStr = dialogId.toString();
    const sStr = senderId.toString();
    for (const [k, v] of m.entries()) {
      if (v.dialogId === didStr && v.senderId === sStr) {
        m.delete(k);
      }
    }
  }

  async deleteDialog(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const m = this.mapOf(ownerUid);
    const didStr = dialogId.toString();
    for (const [k, v] of m.entries()) {
      if (v.dialogId === didStr) m.delete(k);
    }
  }

  async deleteTopic(ownerUid: bigint, dialogId: bigint, topicId: bigint): Promise<void> {
    const m = this.mapOf(ownerUid);
    const didStr = dialogId.toString();
    const tidStr = topicId.toString();
    for (const [k, v] of m.entries()) {
      if (v.dialogId === didStr && v.topicId === tidStr) m.delete(k);
    }
  }

  async getBackfillState(ownerUid: bigint, dialogId: bigint): Promise<BackfillDialogState | undefined> {
    return this.backfill.get(ownerUid.toString())?.get(dialogId.toString());
  }

  async setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void> {
    const k = ownerUid.toString();
    let m = this.backfill.get(k);
    if (!m) {
      m = new Map();
      this.backfill.set(k, m);
    }
    m.set(state.dialogId, state);
  }

  async getMeta(ownerUid: bigint, key: string): Promise<string | undefined> {
    return this.meta.get(ownerUid.toString())?.get(key);
  }

  async setMeta(ownerUid: bigint, key: string, value: string): Promise<void> {
    const k = ownerUid.toString();
    let m = this.meta.get(k);
    if (!m) {
      m = new Map();
      this.meta.set(k, m);
    }
    m.set(key, value);
  }

  async wipeAccount(ownerUid: bigint): Promise<void> {
    const k = ownerUid.toString();
    this.durableRows.delete(k);
    this.backfill.delete(k);
    this.meta.delete(k);
  }
}

// ---- SpiderArchiveStore -----------------------------------------------------------------------

const KEY_PREFIX = 'archive_key_';

export class SpiderArchiveStore {
  private readonly keyCache = new Map<string, Uint8Array>();
  /** In-memory hot cache for synchronous lookup during message decryption in Web A main thread. */
  private readonly memCache = new Map<string, Map<string, SpiderArchiveRecord>>();
  private readonly loadedAccounts = new Set<string>();
  private readonly backend: ArchiveBackend;

  constructor(private readonly secureStore: SecureStoreBackend, backend?: ArchiveBackend) {
    this.backend = backend ?? (typeof indexedDB !== 'undefined' ? new IndexedDbArchiveBackend() : new MemoryWalArchiveBackend());
  }

  private async getOrCreateKey(ownerUid: bigint): Promise<Uint8Array> {
    const uidStr = ownerUid.toString();
    const cached = this.keyCache.get(uidStr);
    if (cached) return cached;
    const rawB64 = await this.secureStore.load(`${KEY_PREFIX}${uidStr}`);
    if (rawB64) {
      const decoded = fromBase64(rawB64);
      if (decoded.length === ARCHIVE_KEY_BYTES) {
        this.keyCache.set(uidStr, decoded);
        return decoded;
      }
    }
    const fresh = randomBytes(ARCHIVE_KEY_BYTES);
    await this.secureStore.save(`${KEY_PREFIX}${uidStr}`, toBase64(fresh));
    this.keyCache.set(uidStr, fresh);
    return fresh;
  }

  private memOf(ownerUid: bigint): Map<string, SpiderArchiveRecord> {
    const k = ownerUid.toString();
    let m = this.memCache.get(k);
    if (!m) {
      m = new Map();
      this.memCache.set(k, m);
    }
    return m;
  }

  /** Warms the in-memory decrypted map for synchronous reads inside decryptApiMessageInPlace. */
  async loadAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const uidStr = ownerUid.toString();
    if (this.loadedAccounts.has(uidStr)) return;
    const key = await this.getOrCreateKey(ownerUid);
    const rows = await this.backend.getAllRows(ownerUid);
    const m = this.memOf(ownerUid);
    m.clear();
    for (const row of rows) {
      const wireId = fromHex(row.wireHex);
      if (!wireId || wireId.length !== ARCHIVE_WIRE_ID_BYTES) continue;
      const rec = openArchiveRecord(key, ownerUid, wireId, row.blob);
      if (rec) {
        m.set(row.wireHex, rec);
      }
    }
    this.loadedAccounts.add(uidStr);
  }

  /** Synchronous read from warm cache (for decryptApiMessageInPlace). */
  getSync(ownerUid: bigint, wireHex: string): SpiderArchiveRecord | undefined {
    return this.memCache.get(ownerUid.toString())?.get(wireHex);
  }

  hasSync(ownerUid: bigint, wireHex: string): boolean {
    return Boolean(this.memCache.get(ownerUid.toString())?.has(wireHex));
  }

  async get(ownerUid: bigint, wireHex: string): Promise<SpiderArchiveRecord | undefined> {
    const cached = this.getSync(ownerUid, wireHex);
    if (cached) return cached;
    const key = await this.getOrCreateKey(ownerUid);
    const row = await this.backend.getRow(ownerUid, wireHex);
    if (!row) return undefined;
    const wireId = fromHex(wireHex);
    if (!wireId || wireId.length !== ARCHIVE_WIRE_ID_BYTES) return undefined;
    const rec = openArchiveRecord(key, ownerUid, wireId, row.blob);
    if (rec) {
      this.memOf(ownerUid).set(wireHex, rec);
    }
    return rec;
  }

  async put(ownerUid: bigint, record: SpiderArchiveRecord): Promise<void> {
    if (ownerUid === 0n || record.wireId.length !== ARCHIVE_WIRE_ID_BYTES) return;
    const key = await this.getOrCreateKey(ownerUid);
    const wireHex = toHex(record.wireId);
    const blob = sealArchiveRecord(key, ownerUid, record);
    const row: StoredArchiveRow = {
      wireHex,
      dialogId: record.dialogId.toString(),
      isChannel: (record.flags & ARCHIVE_FLAG_IS_CHANNEL) !== 0 ? 1 : 0,
      topicId: record.topicId.toString(),
      msgId: record.msgId,
      senderId: record.senderId.toString(),
      date: record.date,
      flags: record.flags,
      blob,
    };
    await this.backend.putRow(ownerUid, row, record.msgId > 0);
    const m = this.memOf(ownerUid);
    if (record.msgId > 0) {
      for (const [k, existing] of m.entries()) {
        if (existing.dialogId === record.dialogId && existing.msgId === record.msgId && k !== wireHex) {
          m.delete(k);
        }
      }
    }
    m.set(wireHex, record);
  }

  async updateMsgId(ownerUid: bigint, wireHex: string, dialogId: bigint, msgId: number): Promise<void> {
    if (ownerUid === 0n || msgId <= 0) return;
    const existing = await this.get(ownerUid, wireHex);
    if (!existing) return;
    if (existing.msgId === msgId && (existing.flags & ARCHIVE_FLAG_RELAY_ONLY) === 0) return;
    const updated: SpiderArchiveRecord = {
      ...existing,
      dialogId,
      msgId,
      flags: existing.flags & ~ARCHIVE_FLAG_RELAY_ONLY,
      lockKind: existing.lockKind === ARCHIVE_LOCK_RELAY_ONLY ? ARCHIVE_LOCK_TELEGRAM : existing.lockKind,
    };
    await this.put(ownerUid, updated);
  }

  async deleteByWireHexes(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    if (ownerUid === 0n || wireHexes.length === 0) return;
    await this.backend.deleteByWireHexes(ownerUid, wireHexes);
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      for (const h of wireHexes) m.delete(h);
    }
  }

  async deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]): Promise<void> {
    if (ownerUid === 0n || msgIds.length === 0) return;
    await this.backend.deleteByMsgIds(ownerUid, dialogId, msgIds);
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      const set = new Set(msgIds);
      for (const [k, v] of m.entries()) {
        if (!set.has(v.msgId)) continue;
        if (dialogId !== undefined ? v.dialogId === dialogId : (v.flags & ARCHIVE_FLAG_IS_CHANNEL) === 0) {
          m.delete(k);
        }
      }
    }
  }

  async deleteUpToMsgId(ownerUid: bigint, dialogId: bigint, maxMsgId: number): Promise<void> {
    if (ownerUid === 0n || maxMsgId <= 0) return;
    await this.backend.deleteUpToMsgId(ownerUid, dialogId, maxMsgId);
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      for (const [k, v] of m.entries()) {
        if (v.dialogId === dialogId && v.msgId > 0 && v.msgId <= maxMsgId) {
          m.delete(k);
        }
      }
    }
  }

  async deleteBySender(ownerUid: bigint, dialogId: bigint, senderId: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    await this.backend.deleteBySender(ownerUid, dialogId, senderId);
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      for (const [k, v] of m.entries()) {
        if (v.dialogId === dialogId && v.senderId === senderId) {
          m.delete(k);
        }
      }
    }
  }

  async deleteDialog(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    await this.backend.deleteDialog(ownerUid, dialogId);
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      for (const [k, v] of m.entries()) {
        if (v.dialogId === dialogId) m.delete(k);
      }
    }
  }

  async deleteTopic(ownerUid: bigint, dialogId: bigint, topicId: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    await this.backend.deleteTopic(ownerUid, dialogId, topicId);
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      for (const [k, v] of m.entries()) {
        if (v.dialogId === dialogId && v.topicId === topicId) m.delete(k);
      }
    }
  }

  async exportRecords(
    ownerUid: bigint,
    opts?: { dialogId?: bigint; sinceUnix?: number; excludedDialogs?: Set<bigint> },
  ): Promise<SpiderArchiveRecord[]> {
    await this.loadAccount(ownerUid);
    const m = this.memOf(ownerUid);
    const out: SpiderArchiveRecord[] = [];
    for (const r of m.values()) {
      if (opts?.dialogId !== undefined && r.dialogId !== opts.dialogId) continue;
      if (opts?.sinceUnix !== undefined && r.date < opts.sinceUnix) continue;
      if (opts?.excludedDialogs?.has(r.dialogId)) continue;
      out.push(r);
    }
    out.sort((a, b) => a.date - b.date || a.msgId - b.msgId);
    return out;
  }

  /** Atomic transactional merge-import without overwriting existing records. */
  async importRecordsAtomic(ownerUid: bigint, records: readonly SpiderArchiveRecord[]): Promise<number> {
    if (ownerUid === 0n || records.length === 0) return 0;
    const key = await this.getOrCreateKey(ownerUid);
    const rows: StoredArchiveRow[] = [];
    const byHex = new Map<string, SpiderArchiveRecord>();
    for (const r of records) {
      if (r.wireId.length !== ARCHIVE_WIRE_ID_BYTES) continue;
      const wireHex = toHex(r.wireId);
      if (byHex.has(wireHex)) continue;
      byHex.set(wireHex, r);
      rows.push({
        wireHex,
        dialogId: r.dialogId.toString(),
        isChannel: (r.flags & ARCHIVE_FLAG_IS_CHANNEL) !== 0 ? 1 : 0,
        topicId: r.topicId.toString(),
        msgId: r.msgId,
        senderId: r.senderId.toString(),
        date: r.date,
        flags: r.flags,
        blob: sealArchiveRecord(key, ownerUid, r),
      });
    }
    const added = await this.backend.importRowsAtomic(ownerUid, rows);
    const m = this.memOf(ownerUid);
    for (const [hex, rec] of byHex.entries()) {
      if (!m.has(hex)) {
        m.set(hex, rec);
      }
    }
    return added;
  }

  countSync(ownerUid: bigint): number {
    return this.memCache.get(ownerUid.toString())?.size ?? 0;
  }

  latestDateSync(ownerUid: bigint): number {
    const m = this.memCache.get(ownerUid.toString());
    if (!m) return 0;
    let max = 0;
    for (const r of m.values()) {
      if (r.date > max) max = r.date;
    }
    return max;
  }

  listRelayOnlyForDialogSync(ownerUid: bigint, dialogId: bigint): SpiderArchiveRecord[] {
    const m = this.memCache.get(ownerUid.toString());
    if (!m) return [];
    const out: SpiderArchiveRecord[] = [];
    for (const r of m.values()) {
      if (r.dialogId === dialogId && (r.flags & ARCHIVE_FLAG_RELAY_ONLY) !== 0) {
        out.push(r);
      }
    }
    out.sort((a, b) => a.date - b.date);
    return out;
  }

  async getBackfillState(ownerUid: bigint, dialogId: bigint): Promise<BackfillDialogState | undefined> {
    return this.backend.getBackfillState(ownerUid, dialogId);
  }

  async setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void> {
    await this.backend.setBackfillState(ownerUid, state);
  }

  async isBackfillComplete(ownerUid: bigint): Promise<boolean> {
    return (await this.backend.getMeta(ownerUid, 'backfill_complete')) === '1';
  }

  async setBackfillComplete(ownerUid: bigint, done: boolean): Promise<void> {
    await this.backend.setMeta(ownerUid, 'backfill_complete', done ? '1' : '0');
  }

  /** Logout wipe: erases IndexedDB archive database and DPAPI archive key. */
  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const uidStr = ownerUid.toString();
    const key = this.keyCache.get(uidStr);
    if (key) {
      key.fill(0);
      this.keyCache.delete(uidStr);
    }
    this.memCache.delete(uidStr);
    this.loadedAccounts.delete(uidStr);
    await this.backend.wipeAccount(ownerUid);
    await this.secureStore.remove(`${KEY_PREFIX}${uidStr}`);
  }
}
