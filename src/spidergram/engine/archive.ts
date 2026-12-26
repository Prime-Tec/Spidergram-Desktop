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
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_KEY_BYTES,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  ARCHIVE_WIRE_ID_BYTES,
  type DecryptedArchiveMedia,
  openArchiveMediaBlob,
  openArchiveRecord,
  recordChannelState,
  sealArchiveMediaBlob,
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
  putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean, replacesWireHex?: string): Promise<void>;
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
  getAllBackfillStates(ownerUid: bigint): Promise<BackfillDialogState[]>;
  setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void>;
  putMediaBlob(ownerUid: bigint, wireHex: string, blob: Uint8Array): Promise<void>;
  getMediaBlob(ownerUid: bigint, wireHex: string): Promise<Uint8Array | undefined>;
  hasMediaBlob(ownerUid: bigint, wireHex: string): Promise<boolean>;
  deleteMediaBlobs(ownerUid: bigint, wireHexes: string[]): Promise<void>;
  getMeta(ownerUid: bigint, key: string): Promise<string | undefined>;
  setMeta(ownerUid: bigint, key: string, value: string): Promise<void>;
  wipeAccount(ownerUid: bigint): Promise<void>;
}

// ---- IndexedDB backend (ACID transactional storage inside WebView2 / Chromium) ----------------

const IDB_PREFIX = 'spidergram-archive-';
const IDB_VERSION = 2;
const STORE_RECORDS = 'records';
const STORE_BACKFILL = 'backfill';
const STORE_META = 'meta';
const STORE_FILES = 'files';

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
        if (!db.objectStoreNames.contains(STORE_FILES)) {
          db.createObjectStore(STORE_FILES, { keyPath: 'wireHex' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('indexedDB open failed'));
    });
    this.dbs.set(key, promise);
    return promise;
  }

  async putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean, replacesWireHex?: string): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readwrite');
      const store = tx.objectStore(STORE_RECORDS);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb tx failed'));
      tx.onabort = () => reject(tx.error ?? new Error('idb tx aborted'));

      if (replacesWireHex && replacesWireHex !== row.wireHex) {
        store.delete(replacesWireHex);
      }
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

  async getAllBackfillStates(ownerUid: bigint): Promise<BackfillDialogState[]> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_BACKFILL, 'readonly');
      const req = tx.objectStore(STORE_BACKFILL).getAll();
      req.onsuccess = () => resolve((req.result as BackfillDialogState[]) ?? []);
      req.onerror = () => reject(req.error ?? new Error('idb getAllBackfillStates failed'));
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

  async putMediaBlob(ownerUid: bigint, wireHex: string, blob: Uint8Array): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_FILES, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb putMediaBlob failed'));
      tx.objectStore(STORE_FILES).put({ wireHex, blob });
    });
  }

  async getMediaBlob(ownerUid: bigint, wireHex: string): Promise<Uint8Array | undefined> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_FILES, 'readonly');
      const req = tx.objectStore(STORE_FILES).get(wireHex);
      req.onsuccess = () => {
        const res = req.result as { blob: Uint8Array } | undefined;
        resolve(res?.blob);
      };
      req.onerror = () => reject(req.error ?? new Error('idb getMediaBlob failed'));
    });
  }

  async hasMediaBlob(ownerUid: bigint, wireHex: string): Promise<boolean> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_FILES, 'readonly');
      const req = tx.objectStore(STORE_FILES).getKey(wireHex);
      req.onsuccess = () => resolve(req.result !== undefined);
      req.onerror = () => reject(req.error ?? new Error('idb hasMediaBlob failed'));
    });
  }

  async deleteMediaBlobs(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    if (wireHexes.length === 0) return;
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_FILES, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('idb deleteMediaBlobs failed'));
      const store = tx.objectStore(STORE_FILES);
      for (const h of wireHexes) store.delete(h);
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
  private readonly files = new Map<string, Map<string, Uint8Array>>();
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

  async putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean, replacesWireHex?: string): Promise<void> {
    const m = this.mapOf(ownerUid);
    // Stage copy-on-write snapshot to mimic atomic WAL commit
    const staged = new Map(m);
    this.hook('before_wal_write');
    if (replacesWireHex && replacesWireHex !== row.wireHex) {
      staged.delete(replacesWireHex);
    }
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

  async getAllBackfillStates(ownerUid: bigint): Promise<BackfillDialogState[]> {
    const m = this.backfill.get(ownerUid.toString());
    return m ? Array.from(m.values()) : [];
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

  async putMediaBlob(ownerUid: bigint, wireHex: string, blob: Uint8Array): Promise<void> {
    const k = ownerUid.toString();
    let m = this.files.get(k);
    if (!m) {
      m = new Map();
      this.files.set(k, m);
    }
    m.set(wireHex, blob.slice());
  }

  async getMediaBlob(ownerUid: bigint, wireHex: string): Promise<Uint8Array | undefined> {
    const b = this.files.get(ownerUid.toString())?.get(wireHex);
    return b ? b.slice() : undefined;
  }

  async hasMediaBlob(ownerUid: bigint, wireHex: string): Promise<boolean> {
    return Boolean(this.files.get(ownerUid.toString())?.has(wireHex));
  }

  async deleteMediaBlobs(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    const m = this.files.get(ownerUid.toString());
    if (!m) return;
    for (const h of wireHexes) m.delete(h);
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
    this.files.delete(k);
  }
}

// ---- SpiderArchiveStore -----------------------------------------------------------------------

const KEY_PREFIX = 'archive_key_';

export class SpiderArchiveStore {
  private readonly keyCache = new Map<string, Uint8Array>();
  /** In-memory hot cache for synchronous lookup during message decryption in Web A main thread. */
  private readonly memCache = new Map<string, Map<string, SpiderArchiveRecord>>();
  private readonly completedDialogs = new Map<string, Set<string>>();
  private readonly keyErrors = new Map<string, string>();
  private readonly writeErrors = new Map<string, string>();
  private readonly writeChains = new Map<string, Promise<unknown>>();
  private readonly loadedAccounts = new Set<string>();
  private readonly loadPromises = new Map<string, Promise<void>>();
  private readonly backend: ArchiveBackend;

  constructor(private readonly secureStore: SecureStoreBackend, backend?: ArchiveBackend) {
    this.backend = backend ?? (typeof indexedDB !== 'undefined' ? new IndexedDbArchiveBackend() : new MemoryWalArchiveBackend());
  }

  hasKeyError(ownerUid: bigint): boolean {
    return ownerUid !== 0n && this.keyErrors.has(ownerUid.toString());
  }

  keyErrorMessage(ownerUid: bigint): string | undefined {
    return ownerUid === 0n ? undefined : this.keyErrors.get(ownerUid.toString());
  }

  hasWriteError(ownerUid: bigint): boolean {
    return ownerUid !== 0n && this.writeErrors.has(ownerUid.toString());
  }

  lastWriteError(ownerUid: bigint): string | undefined {
    return ownerUid === 0n ? undefined : this.writeErrors.get(ownerUid.toString());
  }

  reportWriteError(ownerUid: bigint, err: unknown): void {
    if (ownerUid === 0n) return;
    const msg = err instanceof Error ? err.message : String(err ?? 'archive write error');
    this.writeErrors.set(ownerUid.toString(), msg);
  }

  /** Serialises all mutations for one account in strict FIFO order; a failed op never breaks the queue. */
  private enqueueWrite<T>(ownerUid: bigint, task: () => Promise<T>): Promise<T> {
    const uidStr = ownerUid.toString();
    const prev = this.writeChains.get(uidStr) ?? Promise.resolve();
    const next = prev.then(task, task);
    const tail = next.then(
      () => undefined,
      () => undefined,
    );
    this.writeChains.set(uidStr, tail);
    void tail.finally(() => {
      if (this.writeChains.get(uidStr) === tail) {
        this.writeChains.delete(uidStr);
      }
    });
    return next;
  }

  /** Waits for all queued writes of this account to finish; returns true if no key/write error is active. */
  async flush(ownerUid: bigint): Promise<boolean> {
    if (ownerUid === 0n || this.hasKeyError(ownerUid)) return false;
    const pending = this.writeChains.get(ownerUid.toString());
    if (pending) {
      await pending;
    }
    return !this.hasKeyError(ownerUid) && !this.hasWriteError(ownerUid);
  }

  private async getOrCreateKey(ownerUid: bigint): Promise<Uint8Array> {
    const uidStr = ownerUid.toString();
    const cached = this.keyCache.get(uidStr);
    if (cached) return cached;
    try {
      const rawB64 = await this.secureStore.load(`${KEY_PREFIX}${uidStr}`);
      if (rawB64 !== undefined) {
        const decoded = fromBase64(rawB64);
        if (decoded.length === ARCHIVE_KEY_BYTES) {
          this.keyCache.set(uidStr, decoded);
          this.keyErrors.delete(uidStr);
          return decoded;
        }
        // Existing DPAPI key slot was corrupted: surface error, do NOT silently rotate over old records!
        this.keyErrors.set(uidStr, 'Не удалось расшифровать ключ локального архива.');
        throw new Error('corrupt archive key');
      }
      const fresh = randomBytes(ARCHIVE_KEY_BYTES);
      await this.secureStore.save(`${KEY_PREFIX}${uidStr}`, toBase64(fresh));
      this.keyCache.set(uidStr, fresh);
      this.keyErrors.delete(uidStr);
      return fresh;
    } catch (err) {
      if (!this.keyErrors.has(uidStr)) {
        this.keyErrors.set(uidStr, 'Не удалось получить доступ к ключу локального архива.');
      }
      throw err;
    }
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

  /** Warms the in-memory decrypted map and per-chat backfill flags for synchronous reads. */
  async loadAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const uidStr = ownerUid.toString();
    if (this.loadedAccounts.has(uidStr)) return;
    const existing = this.loadPromises.get(uidStr);
    if (existing) return existing;
    const promise = (async () => {
      let key: Uint8Array;
      try {
        key = await this.getOrCreateKey(ownerUid);
      } catch {
        // Error is recorded in keyErrors so UI surfaces it and key pruning stays blocked.
        return;
      }
      const rows = await this.backend.getAllRows(ownerUid);
      const m = this.memOf(ownerUid);
      for (const row of rows) {
        if (m.has(row.wireHex)) continue;
        const wireId = fromHex(row.wireHex);
        if (!wireId || wireId.length !== ARCHIVE_WIRE_ID_BYTES) continue;
        const rec = openArchiveRecord(key, ownerUid, wireId, row.blob);
        if (rec) {
          m.set(row.wireHex, rec);
        }
      }
      const states = await this.backend.getAllBackfillStates(ownerUid);
      const doneSet = new Set<string>();
      for (const st of states) {
        if (st.done) doneSet.add(st.dialogId);
      }
      this.completedDialogs.set(uidStr, doneSet);
      this.loadedAccounts.add(uidStr);
    })().finally(() => {
      this.loadPromises.delete(uidStr);
    });
    this.loadPromises.set(uidStr, promise);
    return promise;
  }

  /** Synchronous read from warm cache (for decryptApiMessageInPlace). */
  getSync(ownerUid: bigint, wireHex: string): SpiderArchiveRecord | undefined {
    return this.memCache.get(ownerUid.toString())?.get(wireHex);
  }

  hasSync(ownerUid: bigint, wireHex: string): boolean {
    return Boolean(this.memCache.get(ownerUid.toString())?.has(wireHex));
  }

  async get(ownerUid: bigint, wireHex: string): Promise<SpiderArchiveRecord | undefined> {
    const pending = this.writeChains.get(ownerUid.toString());
    if (pending) await pending;
    return this.getUnlocked(ownerUid, wireHex);
  }

  private async getUnlocked(ownerUid: bigint, wireHex: string): Promise<SpiderArchiveRecord | undefined> {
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

  async findByDialogMsg(ownerUid: bigint, dialogId: bigint, msgId: number): Promise<SpiderArchiveRecord | undefined> {
    if (ownerUid === 0n || dialogId === 0n || msgId <= 0) return undefined;
    const pending = this.writeChains.get(ownerUid.toString());
    if (pending) await pending;
    const m = this.memCache.get(ownerUid.toString());
    if (m) {
      for (const rec of m.values()) {
        if (rec.dialogId === dialogId && rec.msgId === msgId) return rec;
      }
    }
    await this.loadAccount(ownerUid);
    const loaded = this.memCache.get(ownerUid.toString());
    if (loaded) {
      for (const rec of loaded.values()) {
        if (rec.dialogId === dialogId && rec.msgId === msgId) return rec;
      }
    }
    return undefined;
  }

  async put(ownerUid: bigint, record: SpiderArchiveRecord, opts?: { replacesWireHex?: string }): Promise<void> {
    if (ownerUid === 0n || record.wireId.length !== ARCHIVE_WIRE_ID_BYTES) return;
    return this.enqueueWrite(ownerUid, () => this.putUnlocked(ownerUid, record, opts?.replacesWireHex));
  }

  private async putUnlocked(ownerUid: bigint, record: SpiderArchiveRecord, replacesWireHex?: string): Promise<void> {
    try {
      const key = await this.getOrCreateKey(ownerUid);
      const wireHex = toHex(record.wireId);
      const normReplace = replacesWireHex && replacesWireHex !== wireHex ? replacesWireHex : undefined;
      const blob = sealArchiveRecord(key, ownerUid, record);
      const row: StoredArchiveRow = {
        wireHex,
        dialogId: record.dialogId.toString(),
        isChannel: recordChannelState(record),
        topicId: record.topicId.toString(),
        msgId: record.msgId,
        senderId: record.senderId.toString(),
        date: record.date,
        flags: record.flags,
        blob,
      };
      await this.backend.putRow(ownerUid, row, record.msgId > 0, normReplace);
      const m = this.memOf(ownerUid);
      if (normReplace) {
        m.delete(normReplace);
      }
      if (record.msgId > 0) {
        for (const [k, existing] of m.entries()) {
          if (existing.dialogId === record.dialogId && existing.msgId === record.msgId && k !== wireHex) {
            m.delete(k);
          }
        }
      }
      m.set(wireHex, record);
      this.writeErrors.delete(ownerUid.toString());
    } catch (err) {
      this.reportWriteError(ownerUid, err);
      throw err;
    }
  }

  async updateMsgId(ownerUid: bigint, wireHex: string, dialogId: bigint, msgId: number): Promise<void> {
    if (ownerUid === 0n || msgId <= 0) return;
    return this.enqueueWrite(ownerUid, async () => {
      const existing = await this.getUnlocked(ownerUid, wireHex);
      if (!existing) return;
      if (existing.msgId === msgId && (existing.flags & ARCHIVE_FLAG_RELAY_ONLY) === 0 && existing.dialogId === dialogId) return;
      const updated: SpiderArchiveRecord = {
        ...existing,
        dialogId,
        msgId,
        flags: existing.flags & ~ARCHIVE_FLAG_RELAY_ONLY,
        lockKind: existing.lockKind === ARCHIVE_LOCK_RELAY_ONLY ? ARCHIVE_LOCK_TELEGRAM : existing.lockKind,
      };
      await this.putUnlocked(ownerUid, updated);
    });
  }

  async deleteByWireHexes(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    if (ownerUid === 0n || wireHexes.length === 0) return;
    return this.enqueueWrite(ownerUid, async () => {
      await this.backend.deleteByWireHexes(ownerUid, wireHexes);
      await this.backend.deleteMediaBlobs(ownerUid, wireHexes);
      const m = this.memCache.get(ownerUid.toString());
      if (m) {
        for (const h of wireHexes) m.delete(h);
      }
    });
  }

  async deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]): Promise<void> {
    if (ownerUid === 0n || msgIds.length === 0) return;
    return this.enqueueWrite(ownerUid, async () => {
      const toDropFiles: string[] = [];
      const toDeleteKeys: string[] = [];
      const m = this.memCache.get(ownerUid.toString());
      if (m) {
        const set = new Set(msgIds);
        for (const [k, v] of m.entries()) {
          if (!set.has(v.msgId)) continue;
          // Item 12: when dialogId is undefined (DM/basic-group delete), ONLY touch confirmed non-channel (0).
          if (dialogId !== undefined ? v.dialogId === dialogId : recordChannelState(v) === 0) {
            toDeleteKeys.push(k);
            toDropFiles.push(k);
          }
        }
      }
      await this.backend.deleteByMsgIds(ownerUid, dialogId, msgIds);
      if (toDropFiles.length > 0) {
        await this.backend.deleteMediaBlobs(ownerUid, toDropFiles);
      }
      if (m) {
        for (const k of toDeleteKeys) m.delete(k);
      }
    });
  }

  async deleteUpToMsgId(ownerUid: bigint, dialogId: bigint, maxMsgId: number): Promise<void> {
    if (ownerUid === 0n || maxMsgId <= 0) return;
    return this.enqueueWrite(ownerUid, async () => {
      const toDropFiles: string[] = [];
      const toDeleteKeys: string[] = [];
      const m = this.memCache.get(ownerUid.toString());
      if (m) {
        for (const [k, v] of m.entries()) {
          if (v.dialogId === dialogId && v.msgId > 0 && v.msgId <= maxMsgId) {
            toDeleteKeys.push(k);
            toDropFiles.push(k);
          }
        }
      }
      await this.backend.deleteUpToMsgId(ownerUid, dialogId, maxMsgId);
      if (toDropFiles.length > 0) {
        await this.backend.deleteMediaBlobs(ownerUid, toDropFiles);
      }
      if (m) {
        for (const k of toDeleteKeys) m.delete(k);
      }
    });
  }

  async deleteBySender(ownerUid: bigint, dialogId: bigint, senderId: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    return this.enqueueWrite(ownerUid, async () => {
      const toDropFiles: string[] = [];
      const toDeleteKeys: string[] = [];
      const m = this.memCache.get(ownerUid.toString());
      if (m) {
        for (const [k, v] of m.entries()) {
          if (v.dialogId === dialogId && v.senderId === senderId) {
            toDeleteKeys.push(k);
            toDropFiles.push(k);
          }
        }
      }
      await this.backend.deleteBySender(ownerUid, dialogId, senderId);
      if (toDropFiles.length > 0) {
        await this.backend.deleteMediaBlobs(ownerUid, toDropFiles);
      }
      if (m) {
        for (const k of toDeleteKeys) m.delete(k);
      }
    });
  }

  async deleteDialog(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    return this.enqueueWrite(ownerUid, async () => {
      const toDropFiles: string[] = [];
      const toDeleteKeys: string[] = [];
      const m = this.memCache.get(ownerUid.toString());
      if (m) {
        for (const [k, v] of m.entries()) {
          if (v.dialogId === dialogId) {
            toDeleteKeys.push(k);
            toDropFiles.push(k);
          }
        }
      }
      await this.backend.deleteDialog(ownerUid, dialogId);
      if (toDropFiles.length > 0) {
        await this.backend.deleteMediaBlobs(ownerUid, toDropFiles);
      }
      if (m) {
        for (const k of toDeleteKeys) m.delete(k);
      }
    });
  }

  async deleteTopic(ownerUid: bigint, dialogId: bigint, topicId: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    return this.enqueueWrite(ownerUid, async () => {
      const toDropFiles: string[] = [];
      const toDeleteKeys: string[] = [];
      const m = this.memCache.get(ownerUid.toString());
      if (m) {
        for (const [k, v] of m.entries()) {
          if (v.dialogId === dialogId && v.topicId === topicId) {
            toDeleteKeys.push(k);
            toDropFiles.push(k);
          }
        }
      }
      await this.backend.deleteTopic(ownerUid, dialogId, topicId);
      if (toDropFiles.length > 0) {
        await this.backend.deleteMediaBlobs(ownerUid, toDropFiles);
      }
      if (m) {
        for (const k of toDeleteKeys) m.delete(k);
      }
    });
  }

  /** Persists a decrypted encrypted-chat attachment encrypted under the DPAPI archive key (Items 1 & 7). */
  async putMediaFile(
    ownerUid: bigint,
    wireHex: string,
    name: string,
    mimeType: string,
    data: Uint8Array,
  ): Promise<void> {
    if (ownerUid === 0n || !wireHex || data.length === 0) return;
    return this.enqueueWrite(ownerUid, async () => {
      const key = await this.getOrCreateKey(ownerUid);
      const sealed = sealArchiveMediaBlob(key, ownerUid, wireHex, name, mimeType, data);
      await this.backend.putMediaBlob(ownerUid, wireHex, sealed);
    });
  }

  async getMediaFile(ownerUid: bigint, wireHex: string): Promise<DecryptedArchiveMedia | undefined> {
    if (ownerUid === 0n || !wireHex) return undefined;
    const sealed = await this.backend.getMediaBlob(ownerUid, wireHex);
    if (!sealed) return undefined;
    const key = await this.getOrCreateKey(ownerUid);
    return openArchiveMediaBlob(key, ownerUid, wireHex, sealed);
  }

  async hasMediaFile(ownerUid: bigint, wireHex: string): Promise<boolean> {
    if (ownerUid === 0n || !wireHex) return false;
    return this.backend.hasMediaBlob(ownerUid, wireHex);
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

  /** Atomic transactional merge-import without overwriting existing records. Throws on storage/key errors. */
  async importRecordsAtomic(ownerUid: bigint, records: readonly SpiderArchiveRecord[]): Promise<number> {
    if (ownerUid === 0n) {
      throw new Error('account inactive');
    }
    if (records.length === 0) {
      if (this.hasKeyError(ownerUid)) throw new Error('archive key unavailable');
      return 0;
    }
    return this.enqueueWrite(ownerUid, async () => {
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
          isChannel: recordChannelState(r),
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
    });
  }

  async isRelayPlaced(ownerUid: bigint, wireHex: string): Promise<boolean> {
    return (await this.backend.getMeta(ownerUid, `placed_relay_${wireHex}`)) === '1';
  }

  async markRelayPlaced(ownerUid: bigint, wireHex: string): Promise<void> {
    return this.enqueueWrite(ownerUid, async () => {
      await this.backend.setMeta(ownerUid, `placed_relay_${wireHex}`, '1');
    });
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

  async getBackfillState(ownerUid: bigint, dialogId: bigint): Promise<BackfillDialogState | undefined> {
    return this.backend.getBackfillState(ownerUid, dialogId);
  }

  async setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void> {
    return this.enqueueWrite(ownerUid, async () => {
      await this.backend.setBackfillState(ownerUid, state);
      const uidStr = ownerUid.toString();
      let doneSet = this.completedDialogs.get(uidStr);
      if (!doneSet) {
        doneSet = new Set();
        this.completedDialogs.set(uidStr, doneSet);
      }
      if (state.done) {
        doneSet.add(state.dialogId);
      } else {
        doneSet.delete(state.dialogId);
      }
    });
  }

  /** Strictly per-dialog backfill completeness (false when archive has a DPAPI/storage key error). */
  isDialogBackfillCompleteSync(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n || this.hasKeyError(ownerUid)) return false;
    return Boolean(this.completedDialogs.get(ownerUid.toString())?.has(dialogId.toString()));
  }

  async setBackfillComplete(ownerUid: bigint, done: boolean): Promise<void> {
    return this.enqueueWrite(ownerUid, async () => {
      await this.backend.setMeta(ownerUid, 'backfill_complete', done ? '1' : '0');
    });
  }

  /** Logout wipe: erases IndexedDB archive database (incl. encrypted restored files) and DPAPI archive key. */
  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    return this.enqueueWrite(ownerUid, async () => {
      const uidStr = ownerUid.toString();
      const key = this.keyCache.get(uidStr);
      if (key) {
        key.fill(0);
        this.keyCache.delete(uidStr);
      }
      this.memCache.delete(uidStr);
      this.completedDialogs.delete(uidStr);
      this.keyErrors.delete(uidStr);
      this.writeErrors.delete(uidStr);
      this.loadedAccounts.delete(uidStr);
      await this.backend.wipeAccount(ownerUid);
      await this.secureStore.remove(`${KEY_PREFIX}${uidStr}`);
    });
  }
}
