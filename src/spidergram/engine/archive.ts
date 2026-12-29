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
  openStoreBlob,
  recordChannelState,
  sealArchiveMediaBlob,
  sealArchiveRecord,
  sealStoreBlob,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import {
  fromBase64, fromHex, toBase64, toHex, utf8Decode, utf8Encode,
} from '../core/bytes';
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

export interface StoredV2EpochKeyRow {
  pk: string;
  chatId: string;
  epochHex: string;
  kind: number;
  senderIdx: number;
  msgIndex: number;
  wireHex?: string;
  createdAt: number;
  blob?: Uint8Array;
}

export interface StoredV2SentCacheRow {
  cacheKey: string;
  dialogId: string;
  wireHex: string;
  epochHex?: string;
  createdAt: number;
  blob: Uint8Array;
}

export interface StoredV2PendingWireRow {
  pk: string;
  dialogId: string;
  msgId: number;
  wireHex: string;
  epochHex: string;
  senderId: string;
  date: number;
  viewOnce: boolean;
  createdAt: number;
  blob: Uint8Array;
}

export interface V2AtomicCommitPlan {
  stage: string;
  durability: 'FULL' | 'NORMAL';
  deviceBlob?: Uint8Array;
  putChats?: Array<{ chatId: string; blob: Uint8Array }>;
  deleteChats?: string[];
  putEpochKeys?: StoredV2EpochKeyRow[];
  deleteEpochKeyPks?: string[];
  putArchiveRows?: Array<{ row: StoredArchiveRow; replaceSameDialogMsg: boolean; replacesWireHex?: string }>;
  putSentCache?: StoredV2SentCacheRow[];
  deleteSentCacheKeys?: string[];
  putPendingWires?: StoredV2PendingWireRow[];
  deletePendingWirePks?: string[];
  putV2Meta?: Array<{ k: string; v: string }>;
  deleteV2MetaKeys?: string[];
}

export interface V2AccountSnapshot {
  deviceBlob?: Uint8Array;
  chats: Array<{ chatId: string; blob: Uint8Array }>;
  epochKeys: StoredV2EpochKeyRow[];
  sentCache: StoredV2SentCacheRow[];
  pendingWires: StoredV2PendingWireRow[];
  v2Meta: Array<{ k: string; v: string }>;
}

export interface ArchiveBackend {
  putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean, replacesWireHex?: string): Promise<void>;
  getRow(ownerUid: bigint, wireHex: string): Promise<StoredArchiveRow | undefined>;
  getAllRows(ownerUid: bigint): Promise<StoredArchiveRow[]>;
  countRows(ownerUid: bigint): Promise<number>;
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
  loadV2Snapshot(ownerUid: bigint): Promise<V2AccountSnapshot>;
  commitV2Atomic(ownerUid: bigint, plan: V2AtomicCommitPlan): Promise<void>;
  wipeAccount(ownerUid: bigint): Promise<boolean>;
  closeAccountHandle?(ownerUid: bigint): Promise<void>;
}

// ---- IndexedDB backend (ACID transactional storage inside WebView2 / Chromium) ----------------

const IDB_PREFIX = 'spidergram-archive-';
const IDB_VERSION = 3;
const STORE_RECORDS = 'records';
const STORE_BACKFILL = 'backfill';
const STORE_META = 'meta';
const STORE_FILES = 'files';
const STORE_V2_DEVICE = 'v2_device';
const STORE_V2_CHATS = 'v2_chats';
const STORE_V2_EPOCH_KEYS = 'v2_epoch_keys';
const STORE_V2_SENT_CACHE = 'v2_sent_cache';
const STORE_V2_PENDING_WIRE = 'v2_pending_wire';
const STORE_V2_META = 'v2_meta';
const V2_ALL_STORES = [
  STORE_RECORDS,
  STORE_V2_DEVICE,
  STORE_V2_CHATS,
  STORE_V2_EPOCH_KEYS,
  STORE_V2_SENT_CACHE,
  STORE_V2_PENDING_WIRE,
  STORE_V2_META,
] as const;

export class IndexedDbArchiveBackend implements ArchiveBackend {
  private readonly dbs = new Map<string, Promise<IDBDatabase>>();
  private blockedTimeoutMs = 1500;

  setBlockedTimeoutForTest(ms: number): void {
    this.blockedTimeoutMs = Math.max(10, ms);
  }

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
        if (!db.objectStoreNames.contains(STORE_V2_DEVICE)) {
          db.createObjectStore(STORE_V2_DEVICE, { keyPath: 'id' });
        }
        if (!db.objectStoreNames.contains(STORE_V2_CHATS)) {
          db.createObjectStore(STORE_V2_CHATS, { keyPath: 'chatId' });
        }
        if (!db.objectStoreNames.contains(STORE_V2_EPOCH_KEYS)) {
          const ek = db.createObjectStore(STORE_V2_EPOCH_KEYS, { keyPath: 'pk' });
          ek.createIndex('by_chat', 'chatId', { unique: false });
          ek.createIndex('by_chat_epoch', ['chatId', 'epochHex'], { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_V2_SENT_CACHE)) {
          db.createObjectStore(STORE_V2_SENT_CACHE, { keyPath: 'cacheKey' });
        }
        if (!db.objectStoreNames.contains(STORE_V2_PENDING_WIRE)) {
          const pw = db.createObjectStore(STORE_V2_PENDING_WIRE, { keyPath: 'pk' });
          pw.createIndex('by_dialog_epoch', ['dialogId', 'epochHex'], { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_V2_META)) {
          db.createObjectStore(STORE_V2_META, { keyPath: 'k' });
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        // Release DB handle immediately when a sibling window triggers deleteDatabase/upgrade
        db.onversionchange = () => {
          try { db.close(); } catch { /* ignore */ }
          if (this.dbs.get(key) === promise) this.dbs.delete(key);
        };
        db.onclose = () => {
          if (this.dbs.get(key) === promise) this.dbs.delete(key);
        };
        resolve(db);
      };
      req.onerror = () => {
        if (this.dbs.get(key) === promise) this.dbs.delete(key);
        reject(req.error ?? new Error('indexedDB open failed'));
      };
    });
    this.dbs.set(key, promise);
    return promise;
  }

  async closeAccountHandle(ownerUid: bigint): Promise<void> {
    const key = ownerUid.toString();
    const pending = this.dbs.get(key);
    this.dbs.delete(key);
    if (!pending) return;
    try {
      const db = await pending;
      db.close();
    } catch {
      // Ignore close errors
    }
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

  async countRows(ownerUid: bigint): Promise<number> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_RECORDS, 'readonly');
      const req = tx.objectStore(STORE_RECORDS).count();
      req.onsuccess = () => resolve(typeof req.result === 'number' ? req.result : 0);
      req.onerror = () => reject(req.error ?? new Error('idb count failed'));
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

  async loadV2Snapshot(ownerUid: bigint): Promise<V2AccountSnapshot> {
    const db = await this.openDb(ownerUid);
    return new Promise((resolve, reject) => {
      const tx = db.transaction(
        [STORE_V2_DEVICE, STORE_V2_CHATS, STORE_V2_EPOCH_KEYS, STORE_V2_SENT_CACHE, STORE_V2_PENDING_WIRE, STORE_V2_META],
        'readonly',
      );
      let deviceBlob: Uint8Array | undefined;
      let chats: Array<{ chatId: string; blob: Uint8Array }> = [];
      let epochKeys: StoredV2EpochKeyRow[] = [];
      let sentCache: StoredV2SentCacheRow[] = [];
      let pendingWires: StoredV2PendingWireRow[] = [];
      let v2Meta: Array<{ k: string; v: string }> = [];

      const rDev = tx.objectStore(STORE_V2_DEVICE).get(1);
      rDev.onsuccess = () => {
        const res = rDev.result as { id: number; blob: Uint8Array } | undefined;
        if (res?.blob) deviceBlob = new Uint8Array(res.blob);
      };
      const rChats = tx.objectStore(STORE_V2_CHATS).getAll();
      rChats.onsuccess = () => {
        chats = ((rChats.result as Array<{ chatId: string; blob: Uint8Array }>) ?? [])
          .map((c) => ({ chatId: c.chatId, blob: new Uint8Array(c.blob) }));
      };
      const rEk = tx.objectStore(STORE_V2_EPOCH_KEYS).getAll();
      rEk.onsuccess = () => {
        epochKeys = ((rEk.result as StoredV2EpochKeyRow[]) ?? [])
          .map((r) => ({ ...r, blob: r.blob ? new Uint8Array(r.blob) : undefined }));
      };
      const rSc = tx.objectStore(STORE_V2_SENT_CACHE).getAll();
      rSc.onsuccess = () => {
        sentCache = ((rSc.result as StoredV2SentCacheRow[]) ?? [])
          .map((r) => ({ ...r, blob: new Uint8Array(r.blob) }));
      };
      const rPw = tx.objectStore(STORE_V2_PENDING_WIRE).getAll();
      rPw.onsuccess = () => {
        pendingWires = ((rPw.result as StoredV2PendingWireRow[]) ?? [])
          .map((r) => ({ ...r, blob: new Uint8Array(r.blob) }));
      };
      const rMeta = tx.objectStore(STORE_V2_META).getAll();
      rMeta.onsuccess = () => {
        v2Meta = (rMeta.result as Array<{ k: string; v: string }>) ?? [];
      };

      tx.oncomplete = () => resolve({ deviceBlob, chats, epochKeys, sentCache, pendingWires, v2Meta });
      tx.onerror = () => reject(tx.error ?? new Error('idb loadV2Snapshot failed'));
      tx.onabort = () => reject(tx.error ?? new Error('idb loadV2Snapshot aborted'));
    });
  }

  /**
   * Executes an entire v2 commitBatch (chain step + CONSUMED + archive records + sent cache + meta)
   * inside ONE single IndexedDB readwrite transaction with ZERO foreign awaits inside the tx.
   */
  async commitV2Atomic(ownerUid: bigint, plan: V2AtomicCommitPlan): Promise<void> {
    const db = await this.openDb(ownerUid);
    await new Promise<void>((resolve, reject) => {
      let tx: IDBTransaction;
      const storeList = Array.from(V2_ALL_STORES);
      try {
        tx = db.transaction(storeList, 'readwrite', {
          durability: plan.durability === 'FULL' ? 'strict' : 'relaxed',
        } as IDBTransactionOptions);
      } catch {
        tx = db.transaction(storeList, 'readwrite');
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error(`idb commitV2Atomic(${plan.stage}) failed`));
      tx.onabort = () => reject(tx.error ?? new Error(`idb commitV2Atomic(${plan.stage}) aborted`));

      if (plan.deviceBlob) {
        tx.objectStore(STORE_V2_DEVICE).put({ id: 1, blob: plan.deviceBlob });
      }
      if (plan.putChats) {
        const s = tx.objectStore(STORE_V2_CHATS);
        for (const c of plan.putChats) s.put(c);
      }
      if (plan.deleteChats) {
        const s = tx.objectStore(STORE_V2_CHATS);
        for (const cid of plan.deleteChats) s.delete(cid);
      }
      if (plan.deleteEpochKeyPks) {
        const s = tx.objectStore(STORE_V2_EPOCH_KEYS);
        for (const pk of plan.deleteEpochKeyPks) s.delete(pk);
      }
      if (plan.putEpochKeys) {
        const s = tx.objectStore(STORE_V2_EPOCH_KEYS);
        for (const row of plan.putEpochKeys) s.put(row);
      }
      if (plan.putArchiveRows) {
        const recStore = tx.objectStore(STORE_RECORDS);
        for (const item of plan.putArchiveRows) {
          if (item.replacesWireHex && item.replacesWireHex !== item.row.wireHex) {
            recStore.delete(item.replacesWireHex);
          }
          if (item.replaceSameDialogMsg && item.row.msgId > 0) {
            const idx = recStore.index('by_dialog_msg');
            const range = IDBKeyRange.only([item.row.dialogId, item.row.msgId]);
            const curReq = idx.openCursor(range);
            curReq.onsuccess = () => {
              const cursor = curReq.result;
              if (cursor) {
                const val = cursor.value as StoredArchiveRow;
                if (val.wireHex !== item.row.wireHex) cursor.delete();
                cursor.continue();
              } else {
                recStore.put(item.row);
              }
            };
          } else {
            recStore.put(item.row);
          }
        }
      }
      if (plan.putSentCache) {
        const s = tx.objectStore(STORE_V2_SENT_CACHE);
        for (const row of plan.putSentCache) s.put(row);
      }
      if (plan.deleteSentCacheKeys) {
        const s = tx.objectStore(STORE_V2_SENT_CACHE);
        for (const k of plan.deleteSentCacheKeys) s.delete(k);
      }
      if (plan.putPendingWires) {
        const s = tx.objectStore(STORE_V2_PENDING_WIRE);
        for (const row of plan.putPendingWires) s.put(row);
      }
      if (plan.deletePendingWirePks) {
        const s = tx.objectStore(STORE_V2_PENDING_WIRE);
        for (const pk of plan.deletePendingWirePks) s.delete(pk);
      }
      if (plan.putV2Meta) {
        const s = tx.objectStore(STORE_V2_META);
        for (const row of plan.putV2Meta) s.put(row);
      }
      if (plan.deleteV2MetaKeys) {
        const s = tx.objectStore(STORE_V2_META);
        for (const k of plan.deleteV2MetaKeys) s.delete(k);
      }
    });
  }

  async wipeAccount(ownerUid: bigint): Promise<boolean> {
    const key = ownerUid.toString();
    await this.closeAccountHandle(ownerUid);
    return new Promise<boolean>((resolve) => {
      let settled = false;
      let blockedTimer: ReturnType<typeof setTimeout> | undefined;
      const done = (ok: boolean) => {
        if (settled) return;
        settled = true;
        if (blockedTimer !== undefined) {
          clearTimeout(blockedTimer);
          blockedTimer = undefined;
        }
        resolve(ok);
      };
      const req = indexedDB.deleteDatabase(`${IDB_PREFIX}${key}`);
      req.onsuccess = () => done(true);
      req.onerror = () => done(false);
      // Blocked deletion is NOT success: wait briefly for sibling onversionchange, otherwise report false
      req.onblocked = () => {
        if (blockedTimer === undefined) {
          blockedTimer = setTimeout(() => done(false), this.blockedTimeoutMs);
        }
      };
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
  private readonly v2Device = new Map<string, Uint8Array>();
  private readonly v2Chats = new Map<string, Map<string, Uint8Array>>();
  private readonly v2EpochKeys = new Map<string, Map<string, StoredV2EpochKeyRow>>();
  private readonly v2SentCache = new Map<string, Map<string, StoredV2SentCacheRow>>();
  private readonly v2PendingWires = new Map<string, Map<string, StoredV2PendingWireRow>>();
  private readonly v2Meta = new Map<string, Map<string, string>>();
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

  async countRows(ownerUid: bigint): Promise<number> {
    return this.mapOf(ownerUid).size;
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

  async loadV2Snapshot(ownerUid: bigint): Promise<V2AccountSnapshot> {
    const k = ownerUid.toString();
    const dev = this.v2Device.get(k);
    const chatsMap = this.v2Chats.get(k);
    const ekMap = this.v2EpochKeys.get(k);
    const scMap = this.v2SentCache.get(k);
    const pwMap = this.v2PendingWires.get(k);
    const mMap = this.v2Meta.get(k);
    return {
      deviceBlob: dev ? dev.slice() : undefined,
      chats: chatsMap ? Array.from(chatsMap.entries(), ([chatId, blob]) => ({ chatId, blob: blob.slice() })) : [],
      epochKeys: ekMap ? Array.from(ekMap.values(), (r) => ({ ...r, blob: r.blob ? r.blob.slice() : undefined })) : [],
      sentCache: scMap ? Array.from(scMap.values(), (r) => ({ ...r, blob: r.blob.slice() })) : [],
      pendingWires: pwMap ? Array.from(pwMap.values(), (r) => ({ ...r, blob: r.blob.slice() })) : [],
      v2Meta: mMap ? Array.from(mMap.entries(), ([mk, v]) => ({ k: mk, v })) : [],
    };
  }

  async commitV2Atomic(ownerUid: bigint, plan: V2AtomicCommitPlan): Promise<void> {
    const k = ownerUid.toString();
    const nextRows = new Map(this.mapOf(ownerUid));
    let nextDevice = this.v2Device.get(k);
    const nextChats = new Map(this.v2Chats.get(k) ?? []);
    const nextEk = new Map(this.v2EpochKeys.get(k) ?? []);
    const nextSc = new Map(this.v2SentCache.get(k) ?? []);
    const nextPw = new Map(this.v2PendingWires.get(k) ?? []);
    const nextMeta = new Map(this.v2Meta.get(k) ?? []);

    this.hook(`v2_before:${plan.stage}`);

    if (plan.deviceBlob) {
      nextDevice = plan.deviceBlob.slice();
    }
    if (plan.putChats) {
      for (const c of plan.putChats) nextChats.set(c.chatId, c.blob.slice());
    }
    if (plan.deleteChats) {
      for (const cid of plan.deleteChats) nextChats.delete(cid);
    }
    if (plan.deleteEpochKeyPks) {
      for (const pk of plan.deleteEpochKeyPks) nextEk.delete(pk);
    }
    if (plan.putEpochKeys) {
      for (const row of plan.putEpochKeys) {
        nextEk.set(row.pk, { ...row, blob: row.blob ? row.blob.slice() : undefined });
      }
    }
    if (plan.putArchiveRows) {
      for (const item of plan.putArchiveRows) {
        if (item.replacesWireHex && item.replacesWireHex !== item.row.wireHex) {
          nextRows.delete(item.replacesWireHex);
        }
        if (item.replaceSameDialogMsg && item.row.msgId > 0) {
          for (const [rk, rv] of nextRows.entries()) {
            if (rv.dialogId === item.row.dialogId && rv.msgId === item.row.msgId && rk !== item.row.wireHex) {
              nextRows.delete(rk);
            }
          }
        }
        nextRows.set(item.row.wireHex, { ...item.row, blob: item.row.blob.slice() });
      }
    }
    if (plan.putSentCache) {
      for (const row of plan.putSentCache) nextSc.set(row.cacheKey, { ...row, blob: row.blob.slice() });
    }
    if (plan.deleteSentCacheKeys) {
      for (const ck of plan.deleteSentCacheKeys) nextSc.delete(ck);
    }
    if (plan.putPendingWires) {
      for (const row of plan.putPendingWires) nextPw.set(row.pk, { ...row, blob: row.blob.slice() });
    }
    if (plan.deletePendingWirePks) {
      for (const pk of plan.deletePendingWirePks) nextPw.delete(pk);
    }
    if (plan.putV2Meta) {
      for (const row of plan.putV2Meta) nextMeta.set(row.k, row.v);
    }
    if (plan.deleteV2MetaKeys) {
      for (const mk of plan.deleteV2MetaKeys) nextMeta.delete(mk);
    }

    this.hook(`v2_before_commit:${plan.stage}`);
    this.durableRows.set(k, nextRows);
    if (nextDevice) this.v2Device.set(k, nextDevice);
    this.v2Chats.set(k, nextChats);
    this.v2EpochKeys.set(k, nextEk);
    this.v2SentCache.set(k, nextSc);
    this.v2PendingWires.set(k, nextPw);
    this.v2Meta.set(k, nextMeta);
    this.hook(`v2_after:${plan.stage}`);
  }

  async wipeAccount(ownerUid: bigint): Promise<boolean> {
    const k = ownerUid.toString();
    this.durableRows.delete(k);
    this.backfill.delete(k);
    this.meta.delete(k);
    this.files.delete(k);
    this.v2Device.delete(k);
    this.v2Chats.delete(k);
    this.v2EpochKeys.delete(k);
    this.v2SentCache.delete(k);
    this.v2PendingWires.delete(k);
    this.v2Meta.delete(k);
    return true;
  }
}

// ---- SpiderArchiveStore -----------------------------------------------------------------------

const KEY_PREFIX = 'archive_key_';
const WIPE_PENDING_PREFIX = 'archive_wipe_pending_';
const DEFAULT_FORGET_DRAIN_TIMEOUT_MS = 500;

async function waitForWithTimeout(promise: Promise<unknown>, timeoutMs: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let settled = false;
  const waited = promise.then(
    () => {
      settled = true;
      return true;
    },
    () => {
      settled = true;
      return true;
    },
  );
  const timeout = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), timeoutMs);
  });
  try {
    return await Promise.race([waited, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (!settled) void waited;
  }
}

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
  private readonly accountGen = new Map<string, number>();
  private readonly forgottenAccounts = new Set<string>();
  private forgetDrainTimeoutMs = DEFAULT_FORGET_DRAIN_TIMEOUT_MS;
  private readonly backend: ArchiveBackend;

  /** Wire ids of messages whose time has not come: they are not part of the history. */
  private waitingWires: (ownerUid: bigint) => ReadonlySet<string> = () => new Set();

  constructor(private readonly secureStore: SecureStoreBackend, backend?: ArchiveBackend) {
    this.backend = backend ?? (typeof indexedDB !== 'undefined' ? new IndexedDbArchiveBackend() : new MemoryWalArchiveBackend());
  }

  setForgetDrainTimeoutForTest(ms: number): void {
    this.forgetDrainTimeoutMs = Math.max(10, ms);
  }

  private genOf(uidStr: string): number {
    return this.accountGen.get(uidStr) ?? 0;
  }

  private isLoggedOut(uidStr: string, expectedGen?: number): boolean {
    return this.forgottenAccounts.has(uidStr)
      || (expectedGen !== undefined && this.genOf(uidStr) !== expectedGen);
  }

  /** Re-enables storage for an account upon a fresh explicit login. */
  allowAccount(ownerUid: bigint): void {
    if (ownerUid === 0n) return;
    const uidStr = ownerUid.toString();
    this.forgottenAccounts.delete(uidStr);
    this.accountGen.set(uidStr, this.genOf(uidStr) + 1);
  }

  /** Marks an account as logging out immediately so queued work stops before the wipe runs. */
  markAccountForgotten(ownerUid: bigint): void {
    if (ownerUid === 0n) return;
    const uidStr = ownerUid.toString();
    this.forgottenAccounts.add(uidStr);
    this.accountGen.set(uidStr, this.genOf(uidStr) + 1);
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

  setWaitingWires(waitingWires: (ownerUid: bigint) => ReadonlySet<string>): void {
    this.waitingWires = waitingWires;
  }

  /** Keeps a small text under the archive key. It is erased together with the archive, and never creates the key anew. */
  async putSecretText(ownerUid: bigint, name: string, text: string): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) throw new Error('account logged out');
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) throw new Error('account logged out');
      const key = await this.findArchiveKey(ownerUid);
      if (!key || this.isLoggedOut(uidStr, gen)) throw new Error('no archive key');
      const sealed = sealStoreBlob(key, name, ownerUid, undefined, utf8Encode(text));
      await this.backend.setMeta(ownerUid, name, toBase64(sealed));
    });
  }

  /** Undefined if there is none; throws if it cannot be opened, so that nobody writes over it. */
  async getSecretText(ownerUid: bigint, name: string): Promise<string | undefined> {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    const key = await this.findArchiveKey(ownerUid);
    if (!key || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    const sealed = await this.backend.getMeta(ownerUid, name);
    if (!sealed || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    const plain = openStoreBlob(key, name, ownerUid, undefined, fromBase64(sealed));
    if (!plain) throw new Error(`cannot open ${name}`);
    return utf8Decode(plain);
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

  /** Exposes underlying backend for atomic v2 transactions sharing the same per-account IndexedDB. */
  getBackend(): ArchiveBackend {
    return this.backend;
  }

  /** Serialises an external storage operation (e.g. v2 commitBatch) onto this account's FIFO queue. */
  enqueueAccountOp<T>(ownerUid: bigint, task: () => Promise<T>): Promise<T> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) {
      return Promise.reject(new Error('account logged out'));
    }
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) throw new Error('account logged out');
      return task();
    });
  }

  /** Ensures and returns this account's 32-byte DPAPI archive key. */
  async ensureArchiveKey(ownerUid: bigint): Promise<Uint8Array> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) {
      throw new Error('account logged out');
    }
    return this.getOrCreateKey(ownerUid, this.genOf(uidStr));
  }

  /** Returns the archive key without creating one, so that it is safe in a window that does not own the account. */
  async findArchiveKey(ownerUid: bigint): Promise<Uint8Array | undefined> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) return undefined;
    return this.keyCache.get(uidStr) ?? this.readKey(ownerUid, this.genOf(uidStr));
  }

  /** Returns the cached archive key synchronously (undefined until loadAccount/ensureArchiveKey runs). */
  getArchiveKeySync(ownerUid: bigint): Uint8Array | undefined {
    const uidStr = ownerUid.toString();
    if (this.forgottenAccounts.has(uidStr)) return undefined;
    return this.keyCache.get(uidStr);
  }

  /** Applies archive records already committed atomically by SpiderV2Store into the hot RAM cache. */
  applyCommittedArchiveRecordsSync(
    ownerUid: bigint,
    added: ReadonlyArray<{ record: SpiderArchiveRecord; replacesWireHex?: string }>,
  ): void {
    if (this.forgottenAccounts.has(ownerUid.toString())) return;
    const m = this.memOf(ownerUid);
    for (const { record, replacesWireHex } of added) {
      const wireHex = toHex(record.wireId);
      if (replacesWireHex && replacesWireHex !== wireHex) {
        m.delete(replacesWireHex);
      }
      if (record.msgId > 0) {
        for (const [k, existing] of m.entries()) {
          if (existing.dialogId === record.dialogId && existing.msgId === record.msgId && k !== wireHex) {
            if (existing.editDate > record.editDate) {
              continue;
            }
            m.delete(k);
          }
        }
      }
      m.set(wireHex, record);
    }
    this.writeErrors.delete(ownerUid.toString());
  }

  /** Checks whether a record for (dialogId, msgId) already exists with a strictly newer editDate. */
  hasNewerEditSync(ownerUid: bigint, dialogId: bigint, msgId: number, incomingEditDate: number): boolean {
    if (ownerUid === 0n || dialogId === 0n || msgId <= 0) return false;
    const m = this.memCache.get(ownerUid.toString());
    if (!m) return false;
    for (const existing of m.values()) {
      if (existing.dialogId === dialogId && existing.msgId === msgId && existing.editDate > incomingEditDate) {
        return true;
      }
    }
    return false;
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

  /** Closes local DB handle immediately (e.g. when a sibling window initiates account logout). */
  async closeLocalHandle(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    await this.backend.closeAccountHandle?.(ownerUid).catch(() => undefined);
  }

  /** Completes any interrupted/blocked logout wipe BEFORE opening the database or creating keys. */
  private async ensurePendingWipeCompleted(ownerUid: bigint, expectedGen?: number): Promise<void> {
    const uidStr = ownerUid.toString();
    const pending = await this.secureStore.load(`${WIPE_PENDING_PREFIX}${uidStr}`).catch(() => undefined);
    if (pending !== '1') return;
    if (this.isLoggedOut(uidStr, expectedGen)) return;
    const wiped = await this.backend.wipeAccount(ownerUid).catch(() => false);
    if (!wiped) {
      const msg = 'Не удалось завершить очистку предыдущей сессии локального архива.';
      this.keyErrors.set(uidStr, msg);
      throw new Error(msg);
    }
    const prevKey = this.keyCache.get(uidStr);
    if (prevKey) {
      prevKey.fill(0);
      this.keyCache.delete(uidStr);
    }
    this.memCache.delete(uidStr);
    this.completedDialogs.delete(uidStr);
    this.loadedAccounts.delete(uidStr);
    await this.secureStore.remove(`${KEY_PREFIX}${uidStr}`).catch(() => undefined);
    await this.secureStore.remove(`${WIPE_PENDING_PREFIX}${uidStr}`).catch(() => undefined);
  }

  private async readKey(ownerUid: bigint, expectedGen?: number): Promise<Uint8Array | undefined> {
    const uidStr = ownerUid.toString();
    const gen = expectedGen ?? this.genOf(uidStr);
    if (this.isLoggedOut(uidStr, gen)) return undefined;
    await this.ensurePendingWipeCompleted(ownerUid, gen);
    if (this.isLoggedOut(uidStr, gen)) return undefined;
    let errorText = 'Не удалось получить доступ к ключу локального архива.';
    try {
      const rawB64 = await this.secureStore.load(`${KEY_PREFIX}${uidStr}`);
      if (this.isLoggedOut(uidStr, gen)) return undefined;
      if (rawB64 === undefined) return undefined;
      errorText = 'Не удалось расшифровать ключ локального архива.';
      const key = fromBase64(rawB64);
      if (key.length !== ARCHIVE_KEY_BYTES) throw new Error('corrupt archive key');
      if (this.isLoggedOut(uidStr, gen)) return undefined;
      this.keyCache.set(uidStr, key);
      this.keyErrors.delete(uidStr);
      return key;
    } catch (err) {
      if (!this.isLoggedOut(uidStr, gen)) {
        this.keyErrors.set(uidStr, errorText);
      }
      throw err;
    }
  }

  private async getOrCreateKey(ownerUid: bigint, expectedGen?: number): Promise<Uint8Array> {
    const uidStr = ownerUid.toString();
    const gen = expectedGen ?? this.genOf(uidStr);
    if (this.isLoggedOut(uidStr, gen)) throw new Error('account logged out');
    const existing = await this.findArchiveKey(ownerUid);
    if (this.isLoggedOut(uidStr, gen)) throw new Error('account logged out');
    if (existing) return existing;
    return this.createKey(ownerUid, gen);
  }

  private async createKey(ownerUid: bigint, expectedGen?: number): Promise<Uint8Array> {
    const uidStr = ownerUid.toString();
    const gen = expectedGen ?? this.genOf(uidStr);
    if (this.isLoggedOut(uidStr, gen)) throw new Error('account logged out');
    const fresh = randomBytes(ARCHIVE_KEY_BYTES);
    try {
      await this.secureStore.save(`${KEY_PREFIX}${uidStr}`, toBase64(fresh));
    } catch (err) {
      if (!this.isLoggedOut(uidStr, gen)) {
        this.keyErrors.set(uidStr, 'Не удалось получить доступ к ключу локального архива.');
      }
      throw err;
    }
    if (this.isLoggedOut(uidStr, gen)) {
      fresh.fill(0);
      await this.secureStore.remove(`${KEY_PREFIX}${uidStr}`).catch(() => undefined);
      throw new Error('account logged out');
    }
    this.keyCache.set(uidStr, fresh);
    this.keyErrors.delete(uidStr);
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

  /** Warms the in-memory decrypted map and per-chat backfill flags for synchronous reads. */
  async loadAccount(ownerUid: bigint): Promise<void> {
    return this.loadAccountOnce(ownerUid, false);
  }

  /** Same as `loadAccount`, but never writes: neither an archive key nor backfill flags. */
  async loadAccountReadOnly(ownerUid: bigint): Promise<void> {
    return this.loadAccountOnce(ownerUid, true);
  }

  private async loadAccountOnce(ownerUid: bigint, isReadOnly: boolean): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr) || this.loadedAccounts.has(uidStr)) return undefined;
    const existing = this.loadPromises.get(uidStr);
    if (existing) return existing;
    const gen = this.genOf(uidStr);
    const promise = this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      let key: Uint8Array | undefined;
      try {
        key = isReadOnly ? await this.findArchiveKey(ownerUid) : await this.getOrCreateKey(ownerUid, gen);
      } catch {
        // Error is recorded in keyErrors so UI surfaces it and key pruning stays blocked.
      }
      if (key && !this.isLoggedOut(uidStr, gen)) await this.loadAccountLocked(ownerUid, key, isReadOnly, gen);
    }).finally(() => {
      if (this.loadPromises.get(uidStr) === promise) {
        this.loadPromises.delete(uidStr);
      }
    });
    this.loadPromises.set(uidStr, promise);
    return promise;
  }

  /** Rereads the archive key, records and backfill flags. The previous state stays when the disk cannot be read. */
  async reloadAccount(ownerUid: bigint, isReadOnly = false): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) return undefined;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      const key = await this.readKey(ownerUid, gen) ?? (isReadOnly ? undefined : await this.createKey(ownerUid, gen));
      if (key && !this.isLoggedOut(uidStr, gen)) await this.loadAccountLocked(ownerUid, key, isReadOnly, gen);
    });
  }

  private async loadAccountLocked(ownerUid: bigint, key: Uint8Array, isReadOnly: boolean, expectedGen?: number): Promise<void> {
    const uidStr = ownerUid.toString();
    const gen = expectedGen ?? this.genOf(uidStr);
    if (this.isLoggedOut(uidStr, gen)) return;
    const rows = await this.backend.getAllRows(ownerUid);
    if (this.isLoggedOut(uidStr, gen)) return;
    const mem = new Map<string, SpiderArchiveRecord>();
    for (const row of rows) {
      const wireId = fromHex(row.wireHex);
      if (!wireId || wireId.length !== ARCHIVE_WIRE_ID_BYTES) continue;
      const rec = openArchiveRecord(key, ownerUid, wireId, row.blob);
      if (rec) {
        mem.set(row.wireHex, rec);
      }
    }
    const states = await this.backend.getAllBackfillStates(ownerUid);
    if (this.isLoggedOut(uidStr, gen)) return;
    const doneSet = new Set<string>();
    const backfillFixed = await this.backend.getMeta(ownerUid, 'backfill_v2_fixed');
    if (this.isLoggedOut(uidStr, gen)) return;
    if (backfillFixed !== '1' && !isReadOnly) {
      // One-time migration: older Desktop builds could mark backfill complete without
      // paging GetHistory; reset existing markers once so 90-day backfill runs cleanly.
      const nowSec = Math.floor(Date.now() / 1000);
      for (const st of states) {
        if (this.isLoggedOut(uidStr, gen)) return;
        if (st.done || st.minMid > 0) {
          await this.backend.setBackfillState(ownerUid, {
            dialogId: st.dialogId,
            minMid: 0,
            done: false,
            updatedAt: nowSec,
          });
        }
      }
      if (this.isLoggedOut(uidStr, gen)) return;
      await this.backend.setMeta(ownerUid, 'backfill_complete', '0');
      if (this.isLoggedOut(uidStr, gen)) return;
      await this.backend.setMeta(ownerUid, 'backfill_v2_fixed', '1');
    } else if (backfillFixed === '1') {
      for (const st of states) {
        if (st.done) doneSet.add(st.dialogId);
      }
    }
    if (this.isLoggedOut(uidStr, gen)) return;
    this.memCache.set(uidStr, mem);
    this.completedDialogs.set(uidStr, doneSet);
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
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    const pending = this.writeChains.get(ownerUid.toString());
    if (pending) await pending;
    return this.getUnlocked(ownerUid, wireHex);
  }

  private async getUnlocked(ownerUid: bigint, wireHex: string): Promise<SpiderArchiveRecord | undefined> {
    const uidStr = ownerUid.toString();
    if (this.forgottenAccounts.has(uidStr)) return undefined;
    const cached = this.getSync(ownerUid, wireHex);
    if (cached) return cached;
    const gen = this.genOf(uidStr);
    const key = await this.findArchiveKey(ownerUid);
    if (!key || this.isLoggedOut(uidStr, gen)) return undefined;
    const row = await this.backend.getRow(ownerUid, wireHex);
    if (!row || this.isLoggedOut(uidStr, gen)) return undefined;
    const wireId = fromHex(wireHex);
    if (!wireId || wireId.length !== ARCHIVE_WIRE_ID_BYTES) return undefined;
    const rec = openArchiveRecord(key, ownerUid, wireId, row.blob);
    if (rec && !this.isLoggedOut(uidStr, gen)) {
      this.memOf(ownerUid).set(wireHex, rec);
    }
    return rec;
  }

  async findByDialogMsg(ownerUid: bigint, dialogId: bigint, msgId: number): Promise<SpiderArchiveRecord | undefined> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || dialogId === 0n || msgId <= 0 || this.forgottenAccounts.has(uidStr)) return undefined;
    const pending = this.writeChains.get(uidStr);
    if (pending) await pending;
    if (this.forgottenAccounts.has(uidStr)) return undefined;
    const m = this.memCache.get(uidStr);
    if (m) {
      for (const rec of m.values()) {
        if (rec.dialogId === dialogId && rec.msgId === msgId) return rec;
      }
    }
    await this.loadAccountReadOnly(ownerUid);
    if (this.forgottenAccounts.has(uidStr)) return undefined;
    const loaded = this.memCache.get(uidStr);
    if (loaded) {
      for (const rec of loaded.values()) {
        if (rec.dialogId === dialogId && rec.msgId === msgId) return rec;
      }
    }
    return undefined;
  }

  async put(ownerUid: bigint, record: SpiderArchiveRecord, opts?: { replacesWireHex?: string }): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || record.wireId.length !== ARCHIVE_WIRE_ID_BYTES || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, () => this.putUnlocked(ownerUid, record, opts?.replacesWireHex, gen));
  }

  private async putUnlocked(
    ownerUid: bigint,
    record: SpiderArchiveRecord,
    replacesWireHex?: string,
    expectedGen?: number,
  ): Promise<void> {
    const uidStr = ownerUid.toString();
    const gen = expectedGen ?? this.genOf(uidStr);
    if (this.isLoggedOut(uidStr, gen)) return;
    try {
      const key = await this.getOrCreateKey(ownerUid, gen);
      if (this.isLoggedOut(uidStr, gen)) return;
      const wireHex = toHex(record.wireId);
      if (record.msgId > 0 && this.hasNewerEditSync(ownerUid, record.dialogId, record.msgId, record.editDate)) {
        return;
      }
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
      if (this.isLoggedOut(uidStr, gen)) return;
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
      this.writeErrors.delete(uidStr);
    } catch (err) {
      if (this.isLoggedOut(uidStr, gen)) return;
      this.reportWriteError(ownerUid, err);
      throw err;
    }
  }

  async updateMsgId(ownerUid: bigint, wireHex: string, dialogId: bigint, msgId: number): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || msgId <= 0 || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      const existing = await this.getUnlocked(ownerUid, wireHex);
      if (!existing || this.isLoggedOut(uidStr, gen)) return;
      if (existing.msgId === msgId && (existing.flags & ARCHIVE_FLAG_RELAY_ONLY) === 0 && existing.dialogId === dialogId) return;
      const updated: SpiderArchiveRecord = {
        ...existing,
        dialogId,
        msgId,
        flags: existing.flags & ~ARCHIVE_FLAG_RELAY_ONLY,
        lockKind: existing.lockKind === ARCHIVE_LOCK_RELAY_ONLY ? ARCHIVE_LOCK_TELEGRAM : existing.lockKind,
      };
      await this.putUnlocked(ownerUid, updated, undefined, gen);
    });
  }

  /** My message for later has gone out from the mailbox server, which only its author's devices archive beforehand. */
  async markRelayOnly(ownerUid: bigint, wireHex: string, date: number): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      const existing = await this.getUnlocked(ownerUid, wireHex);
      if (!existing || existing.msgId > 0 || this.isLoggedOut(uidStr, gen)) return;
      await this.putUnlocked(ownerUid, {
        ...existing,
        date,
        flags: existing.flags | ARCHIVE_FLAG_RELAY_ONLY,
        lockKind: existing.lockKind === ARCHIVE_LOCK_TELEGRAM ? ARCHIVE_LOCK_RELAY_ONLY : existing.lockKind,
      }, undefined, gen);
    });
  }

  async deleteByWireHexes(ownerUid: bigint, wireHexes: string[]): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || wireHexes.length === 0 || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      await this.backend.deleteByWireHexes(ownerUid, wireHexes);
      await this.backend.deleteMediaBlobs(ownerUid, wireHexes);
      const m = this.memCache.get(uidStr);
      if (m) {
        for (const h of wireHexes) m.delete(h);
      }
    });
  }

  async deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || msgIds.length === 0 || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      const toDropFiles: string[] = [];
      const toDeleteKeys: string[] = [];
      const m = this.memCache.get(uidStr);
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
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || !wireHex || data.length === 0 || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      const key = await this.getOrCreateKey(ownerUid, gen);
      if (this.isLoggedOut(uidStr, gen)) return;
      const sealed = sealArchiveMediaBlob(key, ownerUid, wireHex, name, mimeType, data);
      await this.backend.putMediaBlob(ownerUid, wireHex, sealed);
    });
  }

  async getMediaFile(ownerUid: bigint, wireHex: string): Promise<DecryptedArchiveMedia | undefined> {
    if (ownerUid === 0n || !wireHex || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    const sealed = await this.backend.getMediaBlob(ownerUid, wireHex);
    if (!sealed || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    const key = await this.findArchiveKey(ownerUid);
    if (!key) return undefined;
    return openArchiveMediaBlob(key, ownerUid, wireHex, sealed);
  }

  async hasMediaFile(ownerUid: bigint, wireHex: string): Promise<boolean> {
    if (ownerUid === 0n || !wireHex || this.forgottenAccounts.has(ownerUid.toString())) return false;
    return this.backend.hasMediaBlob(ownerUid, wireHex);
  }

  /** Counts stored archive rows for this account without reading or decrypting any record blobs. */
  async countRecordsFast(ownerUid: bigint): Promise<number> {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return 0;
    const mem = this.memCache.get(ownerUid.toString());
    if (mem && mem.size > 0) return mem.size;
    return this.backend.countRows(ownerUid).catch(() => 0);
  }

  async exportRecords(
    ownerUid: bigint,
    opts?: { dialogId?: bigint; sinceUnix?: number; excludedDialogs?: Set<bigint> },
  ): Promise<SpiderArchiveRecord[]> {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return [];
    await this.loadAccountReadOnly(ownerUid);
    if (this.forgottenAccounts.has(ownerUid.toString())) return [];
    const m = this.memOf(ownerUid);
    const out: SpiderArchiveRecord[] = [];
    const waiting = this.waitingWires(ownerUid);
    for (const [wireHex, r] of m) {
      if (waiting.has(wireHex)) continue;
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
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) {
      throw new Error('account inactive');
    }
    if (records.length === 0) {
      if (this.hasKeyError(ownerUid)) throw new Error('archive key unavailable');
      return 0;
    }
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) throw new Error('account inactive');
      const key = await this.getOrCreateKey(ownerUid, gen);
      if (this.isLoggedOut(uidStr, gen)) throw new Error('account inactive');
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
      if (this.isLoggedOut(uidStr, gen)) return 0;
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
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return false;
    return (await this.backend.getMeta(ownerUid, `placed_relay_${wireHex}`)) === '1';
  }

  async markRelayPlaced(ownerUid: bigint, wireHex: string): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      await this.backend.setMeta(ownerUid, `placed_relay_${wireHex}`, '1');
    });
  }

  countSync(ownerUid: bigint): number {
    return this.memCache.get(ownerUid.toString())?.size ?? 0;
  }

  latestDateSync(ownerUid: bigint): number {
    const m = this.memCache.get(ownerUid.toString());
    if (!m) return 0;
    const waiting = this.waitingWires(ownerUid);
    let max = 0;
    for (const [wireHex, r] of m) {
      if (r.date > max && !waiting.has(wireHex)) max = r.date;
    }
    return max;
  }

  async getBackfillState(ownerUid: bigint, dialogId: bigint): Promise<BackfillDialogState | undefined> {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return undefined;
    return this.backend.getBackfillState(ownerUid, dialogId);
  }

  async setBackfillState(ownerUid: bigint, state: BackfillDialogState): Promise<void> {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      await this.backend.setBackfillState(ownerUid, state);
      if (this.isLoggedOut(uidStr, gen)) return;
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
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr)) return;
    const gen = this.genOf(uidStr);
    return this.enqueueWrite(ownerUid, async () => {
      if (this.isLoggedOut(uidStr, gen)) return;
      await this.backend.setMeta(ownerUid, 'backfill_complete', done ? '1' : '0');
    });
  }

  /** Logout wipe: erases IndexedDB archive database (incl. encrypted restored files) and DPAPI archive key. */
  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const uidStr = ownerUid.toString();
    const wipeGen = this.genOf(uidStr) + 1;
    this.accountGen.set(uidStr, wipeGen);
    this.forgottenAccounts.add(uidStr);

    const clearMemory = () => {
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
      this.loadPromises.delete(uidStr);
    };

    clearMemory();
    const prev = this.writeChains.get(uidStr);
    this.writeChains.delete(uidStr);
    const drained = prev ? await waitForWithTimeout(prev, this.forgetDrainTimeoutMs) : true;

    clearMemory();
    let wipeDone = false;
    const markPending = this.secureStore.save(`${WIPE_PENDING_PREFIX}${uidStr}`, '1').then(() => {
      if (wipeDone && this.genOf(uidStr) === wipeGen && this.forgottenAccounts.has(uidStr)) {
        void this.secureStore.remove(`${WIPE_PENDING_PREFIX}${uidStr}`).catch(() => undefined);
      }
    }).catch(() => undefined);
    await waitForWithTimeout(markPending, this.forgetDrainTimeoutMs);
    const wiped = await this.backend.wipeAccount(ownerUid).catch(() => false);
    if (wiped) {
      wipeDone = true;
      // Delete archive key ONLY AFTER database deletion has actually succeeded
      await this.secureStore.remove(`${KEY_PREFIX}${uidStr}`).catch(() => undefined);
      await this.secureStore.remove(`${WIPE_PENDING_PREFIX}${uidStr}`).catch(() => undefined);
    }

    if (!drained && prev) {
      void prev.finally(() => {
        if (this.genOf(uidStr) === wipeGen && this.forgottenAccounts.has(uidStr)) {
          clearMemory();
          void this.backend.wipeAccount(ownerUid).then((ok) => {
            if (ok && this.genOf(uidStr) === wipeGen && this.forgottenAccounts.has(uidStr)) {
              void this.secureStore.remove(`${KEY_PREFIX}${uidStr}`).catch(() => undefined);
              void this.secureStore.remove(`${WIPE_PENDING_PREFIX}${uidStr}`).catch(() => undefined);
            }
          }).catch(() => undefined);
        }
      });
    }
  }
}
