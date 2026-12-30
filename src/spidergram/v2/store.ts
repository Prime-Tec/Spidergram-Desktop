/**
 * SpiderV2Store for Desktop: unified transactional persistence over the per-account IndexedDB
 * (`spidergram-archive-<ownerUid>` v3) + per-prekey Windows DPAPI slots (`v2_pk_<uid>_<id>`).
 *
 * Key guarantees:
 * 1. All engine mutations (`SaveChatMeta` + `PutEpochKey`/`DeleteEpochKey` + `PutArchive` into
 *    `records` + `v2_sent_cache`) execute in ONE single IndexedDB `readwrite` transaction with
 *    ZERO foreign `await` inside the transaction (`durability: 'strict'` for `FULL`).
 * 2. All blobs are encrypted synchronously via `@noble/ciphers` AES-256-GCM BEFORE the IDB
 *    transaction opens.
 * 3. Pre-key private material is stored exclusively in separate DPAPI slots (`v2_pk_<uid>_<id>`)
 *    and physically zeroed & unlinked on `deletePreKey`, never written into IndexedDB LevelDB.
 * 4. Callers serialize operations through `withCommit()` so NO wire ever leaves to network before
 *    `tx.oncomplete` finishes, and any aborted/failed tx rolls back RAM cache immediately.
 */
import {
  ARCHIVE_FLAG_ADMIN_TRANSFERRED,
  ARCHIVE_FLAG_CHANNEL_KNOWN,
  ARCHIVE_FLAG_FORWARDED,
  ARCHIVE_FLAG_IS_CHANNEL,
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_LEGACY_FORMAT,
  ARCHIVE_FLAG_OUT,
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_FLAG_UNTRUSTED_LOCK,
  ARCHIVE_LOCK_FORWARDED,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  ARCHIVE_LOCK_V2_VERIFIED,
  openStoreBlob,
  recordChannelState,
  sealArchiveRecord,
  sealStoreBlob,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import { quarantineCorruptSlot } from '../core/accountSlots';
import { be32, be64, concatBytes, fromBase64, fromHex, toBase64, toHex } from '../core/bytes';
import type { SecureStoreBackend } from '../core/keys';
import { wireIdHex } from '../core/relayCodec';
import {
  type SpiderArchiveStore,
  type StoredArchiveRow,
  type StoredV2EpochKeyRow,
  type StoredV2PendingWireRow,
  type StoredV2SentCacheRow,
  type V2AtomicCommitPlan,
} from '../engine/archive';
import { EPOCH_ID_BYTES, extractV2AuthDeviceId } from './codec';
import {
  decodeDeviceState,
  decodePreKeySecret,
  type V2ArchiveEntry,
  type V2Durability,
  type V2EpochKeyRow,
  type V2Storage,
  type V2WriteOp,
} from './engine';

export interface V2ArchiveWriteContext {
  dialogId: bigint;
  topicId?: bigint;
  msgId?: number;
  date?: number;
  editDate?: number;
  replyToMsgId?: number;
  groupedId?: bigint;
  replyWire?: Uint8Array;
  relayObjectId?: Uint8Array;
  relayObjectSize?: bigint;
  out?: boolean;
  forwarded?: boolean;
  relayOnly?: boolean;
  /** 1 = channel/supergroup, 0 = DM/basic group, -1 = unknown */
  channelState?: 1 | 0 | -1;
  replacesWireHex?: string;
  sentCacheKey?: string;
  sentWire?: string;
  sentEpochHex?: string;
  adminTransferred?: boolean;
}

export interface V2PendingWire {
  dialogId: bigint;
  msgId: number;
  wireHex: string;
  epochHex: string;
  senderId: bigint;
  date: number;
  viewOnce: boolean;
  createdAt: number;
  wire: string;
}

export interface V2HeldAdminControl {
  readonly senderId: bigint;
  readonly wire: string;
  readonly messageDate: number;
  readonly fromRelay: boolean;
  readonly sourceRelayKey?: Uint8Array;
  /** Server time in seconds when it was put aside. */
  readonly heldAt?: number;
}

export interface V2TgPendingKeyPacket {
  readonly epochHex: string;
  readonly epochSeq: number;
  readonly createdAt: number;
  readonly wire: string;
}

export type V2StoreCrashHook = (stage: string, afterCommit: boolean) => void;

interface PendingBatchRecord {
  plan: V2AtomicCommitPlan;
  preKeySaves: Array<{ preKeyId: number; data: Uint8Array }>;
  preKeyDeletes: number[];
  preKeyBuffersToZero: Uint8Array[];
  sentCachePending: Array<{
    cacheKey: string;
    entry: { dialogId: bigint; wire: string; epochHex?: string; createdAt: number };
  }>;
  archiveAdded: Array<{ record: SpiderArchiveRecord; replacesWireHex?: string }>;
  onApplied: () => void;
  onRollback: () => void;
}

function epochKeyPk(chatId: bigint, epochHex: string, kind: number, senderIdx: number, msgIndex: number): string {
  return `${chatId.toString()}:${epochHex}:${kind}:${senderIdx}:${msgIndex}`;
}

function epochKeyScope(chatId: bigint, epochId: Uint8Array, kind: number, senderIdx: number, msgIndex: number): Uint8Array {
  return concatBytes(be64(chatId), epochId, new Uint8Array([kind & 0xff]), be32(senderIdx), be32(msgIndex));
}

function preKeySlotName(ownerUid: bigint, preKeyId: number): string {
  return `v2_pk_${ownerUid.toString()}_${preKeyId}`;
}

function preKeySlotPrefix(ownerUid: bigint): string {
  return `v2_pk_${ownerUid.toString()}_`;
}

export class SpiderV2Store implements V2Storage {
  private archiveKey?: Uint8Array;

  // Committed hot RAM mirrors (loaded once from IndexedDB + DPAPI on init)
  private deviceMeta?: Uint8Array;
  private preKeys = new Map<number, Uint8Array>();
  private chats = new Map<string, Uint8Array>();
  private epochKeys = new Map<string, V2EpochKeyRow>();
  private sentCache = new Map<string, { dialogId: bigint; wire: string; epochHex?: string; createdAt: number }>();
  private pendingWires = new Map<string, V2PendingWire>();
  private meta = new Map<string, string>();

  // Per-call archive context + pending sync->async commit batches
  private singleContext?: V2ArchiveWriteContext;
  private readonly batchContexts = new Map<string, V2ArchiveWriteContext>();
  private readonly pendingBatches: PendingBatchRecord[] = [];
  private crashHook?: V2StoreCrashHook;
  private forceArchiveFail = false;
  private forgotten = false;

  constructor(
    readonly ownerUid: bigint,
    private readonly archive: SpiderArchiveStore,
    private readonly secureStore: SecureStoreBackend,
    private readonly wireChatIdOf: (ownerUid: bigint, dialogId: bigint) => bigint,
  ) {}

  markForgotten(): void {
    this.forgotten = true;
    this.pendingBatches.length = 0;
  }

  setCrashHook(hook?: V2StoreCrashHook): void {
    this.crashHook = hook;
  }

  /** Test-only fault injection to exercise pre_send_archive_fallback & recv_archive_fallback. */
  setForceArchiveFailForTest(fail: boolean): void {
    this.forceArchiveFail = fail;
  }

  setSingleArchiveContext(ctx?: V2ArchiveWriteContext): void {
    this.singleContext = ctx;
  }

  putBatchArchiveContext(wireHex: string, ctx: V2ArchiveWriteContext): void {
    this.batchContexts.set(wireHex, ctx);
  }

  clearBatchArchiveContexts(): void {
    this.batchContexts.clear();
  }

  /** Reloads all v2 state from IndexedDB and DPAPI. The previous state stays when any part cannot be read. */
  async reloadFromDisk(isReadOnly = false): Promise<void> {
    if (this.forgotten) return;
    const key = isReadOnly
      ? await this.archive.findArchiveKey(this.ownerUid)
      : await this.archive.ensureArchiveKey(this.ownerUid);
    // The leader has not created the account storage yet
    if (!key || this.forgotten) return;
    const snap = await this.archive.getBackend().loadV2Snapshot(this.ownerUid);
    if (this.forgotten) return;

    let nextDeviceMeta: Uint8Array | undefined;
    const nextPreKeys = new Map<number, Uint8Array>();
    const nextChats = new Map<string, Uint8Array>();
    const nextEpochKeys = new Map<string, V2EpochKeyRow>();
    const nextSentCache = new Map<string, { dialogId: bigint; wire: string; epochHex?: string; createdAt: number }>();
    const nextPendingWires = new Map<string, V2PendingWire>();
    const nextMeta = new Map<string, string>();

    let deviceCorrupt = false;
    if (snap.deviceBlob) {
      const plain = openStoreBlob(key, 'device', this.ownerUid, undefined, snap.deviceBlob);
      // Continuing without the device state would create a new device in place of this one
      if (!plain || !decodeDeviceState(plain)) {
        deviceCorrupt = true;
      } else {
        nextDeviceMeta = plain;
      }
    }

    for (const c of snap.chats) {
      try {
        const cid = BigInt(c.chatId);
        const plain = openStoreBlob(key, 'chat', this.ownerUid, be64(cid), c.blob);
        if (plain) nextChats.set(c.chatId, plain);
      } catch {
        // Ignore corrupt chat id
      }
    }
    if (deviceCorrupt) {
      // Preserve loaded chat metadata so encrypted chats remain recognized while blocking new device creation
      this.chats = nextChats;
      throw new Error('corrupt v2 device state');
    }

    for (const r of snap.epochKeys) {
      try {
        const cid = BigInt(r.chatId);
        const epId = fromHex(r.epochHex);
        if (!epId || epId.length !== EPOCH_ID_BYTES) continue;
        let msgKey: Uint8Array | undefined;
        if (r.blob && r.blob.length > 0) {
          const scope = epochKeyScope(cid, epId, r.kind, r.senderIdx, r.msgIndex);
          msgKey = openStoreBlob(key, 'ek', this.ownerUid, scope, r.blob);
          if (!msgKey) continue;
        }
        const wireId = r.wireHex ? fromHex(r.wireHex) : undefined;
        nextEpochKeys.set(r.pk, {
          chatId: cid,
          epochId: epId,
          kind: r.kind,
          senderIdx: r.senderIdx,
          msgIndex: r.msgIndex,
          msgKey,
          wireId,
          createdAt: BigInt(r.createdAt),
        });
      } catch {
        // Ignore corrupt row
      }
    }

    const dec = new TextDecoder();
    for (const sc of snap.sentCache) {
      const scope = new TextEncoder().encode(sc.cacheKey);
      const plain = openStoreBlob(key, 'sent_cache', this.ownerUid, scope, sc.blob);
      if (plain) {
        nextSentCache.set(sc.cacheKey, {
          dialogId: BigInt(sc.dialogId),
          wire: dec.decode(plain),
          epochHex: sc.epochHex,
          createdAt: sc.createdAt,
        });
      }
    }

    for (const pw of snap.pendingWires) {
      const scope = new TextEncoder().encode(`${pw.dialogId}:${pw.wireHex}`);
      const plain = openStoreBlob(key, 'pending_wire', this.ownerUid, scope, pw.blob);
      if (plain) {
        nextPendingWires.set(pw.pk, {
          dialogId: BigInt(pw.dialogId),
          msgId: pw.msgId,
          wireHex: pw.wireHex,
          epochHex: pw.epochHex,
          senderId: BigInt(pw.senderId),
          date: pw.date,
          viewOnce: pw.viewOnce,
          createdAt: pw.createdAt,
          wire: dec.decode(plain),
        });
      }
    }

    for (const m of snap.v2Meta) {
      nextMeta.set(m.k, m.v);
    }

    // Load all per-prekey DPAPI slots for this account (skip & quarantine individual corrupt pre-keys)
    const prefix = preKeySlotPrefix(this.ownerUid);
    if (this.secureStore.listPrefix) {
      const slots = await this.secureStore.listPrefix(prefix);
      for (const slot of slots) {
        const idNum = Number(slot.slice(prefix.length));
        if (!Number.isInteger(idNum) || idNum <= 0) continue;
        let raw: string | undefined;
        try {
          raw = await this.secureStore.load(slot);
        } catch {
          raw = undefined;
          continue;
        }
        if (!raw) continue;
        try {
          const decoded = fromBase64(raw);
          if (!decodePreKeySecret(decoded)) throw new Error('corrupt pre-key blob');
          nextPreKeys.set(idNum, decoded);
        } catch {
          if (!isReadOnly) {
            await quarantineCorruptSlot(this.secureStore, slot, raw);
          }
        }
      }
    }

    if (this.forgotten) return;
    this.archiveKey = key;
    this.deviceMeta = nextDeviceMeta;
    this.preKeys = nextPreKeys;
    this.chats = nextChats;
    this.epochKeys = nextEpochKeys;
    this.sentCache = nextSentCache;
    this.pendingWires = nextPendingWires;
    this.meta = nextMeta;
  }

  /**
   * Flushes all staged `commitBatch` plans durably to DPAPI + ONE single IndexedDB readwrite
   * transaction per batch. Throws if crash hook or IDB transaction fails (rolling back RAM!).
   */
  async flushPendingCommits(): Promise<void> {
    while (this.pendingBatches.length > 0) {
      const batch = this.pendingBatches.shift()!;
      const writtenPreKeySlots: string[] = [];
      try {
        if (this.forgotten) throw new Error('account logged out');
        // Step 1: Write new DPAPI pre-key files FIRST (atomic .tmp -> rename).
        // If crash happens before IDB commit, orphan DPAPI file is unreferenced and swept later.
        for (const pk of batch.preKeySaves) {
          if (this.forgotten) throw new Error('account logged out');
          const slot = preKeySlotName(this.ownerUid, pk.preKeyId);
          await this.secureStore.save(slot, toBase64(pk.data));
          writtenPreKeySlots.push(slot);
          if (this.forgotten) throw new Error('account logged out');
        }

        // Step 2: Crash hook BEFORE single IDB commit
        this.crashHook?.(batch.plan.stage, false);

        // Step 3: Commit ALL IDB writes in ONE single transaction (ZERO awaits inside tx!)
        if (this.forgotten) throw new Error('account logged out');
        await this.archive.enqueueAccountOp(this.ownerUid, async () => {
          if (this.forgotten) throw new Error('account logged out');
          await this.archive.getBackend().commitV2Atomic(this.ownerUid, batch.plan);
        });
        if (this.forgotten) throw new Error('account logged out');

        // Step 4: Promote archive records, reveal committed sent_cache, and zero deleted pre-key RAM buffers
        if (batch.archiveAdded.length > 0) {
          this.archive.applyCommittedArchiveRecordsSync(this.ownerUid, batch.archiveAdded);
        }
        for (const sc of batch.sentCachePending) {
          this.sentCache.set(sc.cacheKey, sc.entry);
        }
        for (const buf of batch.preKeyBuffersToZero) {
          buf.fill(0);
        }
        batch.onApplied();
      } catch (err) {
        if (this.forgotten) {
          for (const slot of writtenPreKeySlots) {
            await this.secureStore.remove(slot).catch(() => undefined);
          }
        }
        batch.onRollback();
        // Roll back any remaining queued batches too
        while (this.pendingBatches.length > 0) {
          this.pendingBatches.shift()!.onRollback();
        }
        throw err;
      }

      // Step 5: Physically zero & delete removed DPAPI pre-key slots AFTER durable IDB commit.
      // A post-commit file-delete failure (e.g. antivirus EBUSY) never rolls back RAM or fails
      // the already-committed operation; remaining slots are swept on next startup.
      for (const delId of batch.preKeyDeletes) {
        try {
          await this.secureStore.remove(preKeySlotName(this.ownerUid, delId));
        } catch {
          // Will be swept by sweepOrphanPreKeys() on next startup
        }
      }

      // Step 6: Crash hook AFTER durable commit
      this.crashHook?.(batch.plan.stage, true);
    }
  }

  /**
   * Sweeps DPAPI pre-key files (`v2_pk_<uid>_<id>`) on disk that are no longer referenced
   * by committed DeviceState (e.g. after crash between IDB commit and unlink, or EBUSY).
   */
  async sweepOrphanPreKeys(livePreKeyIds: ReadonlySet<number>): Promise<number> {
    const prefix = preKeySlotPrefix(this.ownerUid);
    if (!this.secureStore.listPrefix) return 0;
    const slots = await this.secureStore.listPrefix(prefix);
    let swept = 0;
    for (const slot of slots) {
      const idNum = Number(slot.slice(prefix.length));
      if (!Number.isInteger(idNum) || idNum <= 0) continue;
      if (livePreKeyIds.has(idNum)) continue;
      const buf = this.preKeys.get(idNum);
      if (buf) {
        buf.fill(0);
        this.preKeys.delete(idNum);
      }
      try {
        await this.secureStore.remove(slot);
        swept++;
      } catch {
        // Retry on next startup
      }
    }
    return swept;
  }

  /** Wipes all in-memory state and all DPAPI pre-key slots of this account (IDB wiped by SpiderArchiveStore.forgetAccount). */
  async wipePreKeysAndMemory(): Promise<void> {
    this.forgotten = true;
    for (const buf of this.preKeys.values()) buf.fill(0);
    this.preKeys.clear();
    if (this.deviceMeta) this.deviceMeta.fill(0);
    this.deviceMeta = undefined;
    for (const buf of this.chats.values()) buf.fill(0);
    this.chats.clear();
    for (const row of this.epochKeys.values()) row.msgKey?.fill(0);
    this.epochKeys.clear();
    this.sentCache.clear();
    this.pendingWires.clear();
    this.meta.clear();
    this.pendingBatches.length = 0;

    const prefix = preKeySlotPrefix(this.ownerUid);
    if (this.secureStore.listPrefix) {
      const slots = await this.secureStore.listPrefix(prefix);
      for (const s of slots) {
        await this.secureStore.remove(s).catch(() => undefined);
      }
    }
  }

  // ---- V2Storage synchronous contract (backed by hot RAM cache + staged atomic IDB commit) ----

  loadDeviceMeta(): Uint8Array | undefined {
    return this.deviceMeta ? this.deviceMeta.slice() : undefined;
  }

  loadPreKey(preKeyId: number): Uint8Array | undefined {
    const b = this.preKeys.get(preKeyId);
    return b ? b.slice() : undefined;
  }

  loadChatMeta(chatId: bigint): Uint8Array | undefined {
    const b = this.chats.get(chatId.toString());
    return b ? b.slice() : undefined;
  }

  listChatIds(): bigint[] {
    const out: bigint[] = [];
    for (const k of this.chats.keys()) {
      try {
        out.push(BigInt(k));
      } catch {
        // Skip invalid
      }
    }
    return out;
  }

  getEpochKey(chatId: bigint, epochId: Uint8Array, kind: number, senderIdx: number, msgIndex: number): V2EpochKeyRow | undefined {
    const pk = epochKeyPk(chatId, toHex(epochId), kind, senderIdx, msgIndex);
    const r = this.epochKeys.get(pk);
    return r ? cloneEpochKeyRow(r) : undefined;
  }

  findEpochKeyByWireId(chatId: bigint, kind: number, wireId: Uint8Array): V2EpochKeyRow | undefined {
    const wantHex = toHex(wireId);
    for (const r of this.epochKeys.values()) {
      if (r.chatId === chatId && r.kind === kind && r.wireId && toHex(r.wireId) === wantHex) {
        return cloneEpochKeyRow(r);
      }
    }
    return undefined;
  }

  listEpochKeys(chatId: bigint, epochId?: Uint8Array, kind?: number): V2EpochKeyRow[] {
    const wantEpHex = epochId ? toHex(epochId) : undefined;
    const out: V2EpochKeyRow[] = [];
    for (const r of this.epochKeys.values()) {
      if (r.chatId !== chatId) continue;
      if (wantEpHex && toHex(r.epochId) !== wantEpHex) continue;
      if (kind !== undefined && kind > 0 && r.kind !== kind) continue;
      out.push(cloneEpochKeyRow(r));
    }
    return out;
  }

  getArchive(wireId: Uint8Array): V2ArchiveEntry | undefined {
    const rec = this.archive.getSync(this.ownerUid, toHex(wireId));
    if (!rec) return undefined;
    const wChat = this.wireChatIdOf(this.ownerUid, rec.dialogId);
    const devId = rec.v2Auth ? (extractV2AuthDeviceId(rec.v2Auth) ?? 0n) : 0n;
    return {
      wireId: rec.wireId.slice(),
      chatId: wChat,
      senderUserId: rec.senderId,
      senderDeviceId: devId,
      date: BigInt(rec.date),
      body: rec.body.slice(),
      isMedia: (rec.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0,
      v2Auth: rec.v2Auth ? rec.v2Auth.slice() : undefined,
      legacyFormat: (rec.flags & ARCHIVE_FLAG_LEGACY_FORMAT) !== 0,
      trustedLock: (rec.flags & ARCHIVE_FLAG_UNTRUSTED_LOCK) === 0,
      forwarded: (rec.flags & ARCHIVE_FLAG_FORWARDED) !== 0,
    };
  }

  isDialogBackfillComplete(chatId: bigint): boolean {
    const dialogId = this.resolveDialogIdForWireChat(chatId);
    return dialogId !== 0n && this.archive.isDialogBackfillCompleteSync(this.ownerUid, dialogId);
  }

  commitBatch(stage: string, durability: V2Durability, ops: readonly V2WriteOp[]): boolean {
    if (ops.length === 0) return true;
    const key = this.archiveKey ?? this.archive.getArchiveKeySync(this.ownerUid);
    if (!key || this.archive.hasKeyError(this.ownerUid)) {
      return false;
    }

    if (this.forceArchiveFail && ops.some((op) => op.type === 'putArchive')) {
      return false;
    }

    const plan: V2AtomicCommitPlan = {
      stage,
      durability,
      putChats: [],
      putEpochKeys: [],
      deleteEpochKeyPks: [],
      putArchiveRows: [],
      putSentCache: [],
    };
    const preKeySaves: Array<{ preKeyId: number; data: Uint8Array }> = [];
    const preKeyDeletes: number[] = [];
    const preKeyBuffersToZero: Uint8Array[] = [];
    const sentCachePending: Array<{
      cacheKey: string;
      entry: { dialogId: bigint; wire: string; epochHex?: string; createdAt: number };
    }> = [];
    const archiveAdded: Array<{ record: SpiderArchiveRecord; replacesWireHex?: string }> = [];

    // Save rollback snapshots for optimistic RAM updates
    const prevDevice = this.deviceMeta;
    const prevChats = new Map<string, Uint8Array | undefined>();
    const prevPreKeys = new Map<number, Uint8Array | undefined>();
    const prevEks = new Map<string, V2EpochKeyRow | undefined>();

    const savePrevChat = (cidStr: string) => {
      if (!prevChats.has(cidStr)) prevChats.set(cidStr, this.chats.get(cidStr));
    };
    const savePrevPk = (id: number) => {
      if (!prevPreKeys.has(id)) prevPreKeys.set(id, this.preKeys.get(id));
    };
    const savePrevEk = (pk: string) => {
      if (!prevEks.has(pk)) prevEks.set(pk, this.epochKeys.get(pk));
    };

    const singleCtx = this.singleContext;
    try {
      for (const op of ops) {
        switch (op.type) {
          case 'saveDeviceMeta': {
            plan.deviceBlob = sealStoreBlob(key, 'device', this.ownerUid, undefined, op.data);
            this.deviceMeta = op.data.slice();
            break;
          }
          case 'savePreKey': {
            savePrevPk(op.preKeyId);
            const copy = op.blob.slice();
            preKeySaves.push({ preKeyId: op.preKeyId, data: copy });
            this.preKeys.set(op.preKeyId, copy);
            break;
          }
          case 'deletePreKey': {
            savePrevPk(op.preKeyId);
            preKeyDeletes.push(op.preKeyId);
            const old = this.preKeys.get(op.preKeyId);
            if (old) preKeyBuffersToZero.push(old);
            this.preKeys.delete(op.preKeyId);
            break;
          }
          case 'saveChatMeta': {
            const cidStr = op.chatId.toString();
            savePrevChat(cidStr);
            const blob = sealStoreBlob(key, 'chat', this.ownerUid, be64(op.chatId), op.data);
            plan.putChats!.push({ chatId: cidStr, blob });
            this.chats.set(cidStr, op.data.slice());
            break;
          }
          case 'putEpochKey': {
            const row = op.row;
            const epHex = toHex(row.epochId);
            const pk = epochKeyPk(row.chatId, epHex, row.kind, row.senderIdx, row.msgIndex);
            savePrevEk(pk);
            let blob: Uint8Array | undefined;
            if (row.msgKey && row.msgKey.length > 0) {
              const scope = epochKeyScope(row.chatId, row.epochId, row.kind, row.senderIdx, row.msgIndex);
              blob = sealStoreBlob(key, 'ek', this.ownerUid, scope, row.msgKey);
            }
            plan.putEpochKeys!.push({
              pk,
              chatId: row.chatId.toString(),
              epochHex: epHex,
              kind: row.kind,
              senderIdx: row.senderIdx,
              msgIndex: row.msgIndex,
              wireHex: row.wireId ? toHex(row.wireId) : undefined,
              createdAt: Number(row.createdAt),
              blob,
            });
            this.epochKeys.set(pk, cloneEpochKeyRow(row));
            break;
          }
          case 'deleteEpochKey': {
            const epHex = toHex(op.epochId);
            const pk = epochKeyPk(op.chatId, epHex, op.kind, op.senderIdx, op.msgIndex);
            savePrevEk(pk);
            plan.deleteEpochKeyPks!.push(pk);
            this.epochKeys.delete(pk);
            break;
          }
          case 'deleteAllEpochKeys': {
            const epHex = toHex(op.epochId);
            const prefix = `${op.chatId.toString()}:${epHex}:`;
            for (const pk of Array.from(this.epochKeys.keys())) {
              if (pk.startsWith(prefix)) {
                savePrevEk(pk);
                plan.deleteEpochKeyPks!.push(pk);
                this.epochKeys.delete(pk);
              }
            }
            break;
          }
          case 'putArchive': {
            const e = op.entry;
            const wireHex = toHex(e.wireId);
            const ctx = this.batchContexts.get(wireHex) ?? singleCtx;
            const rec = this.buildArchiveRecord(e, ctx);
            if (rec.msgId > 0 && this.archive.hasNewerEditSync(this.ownerUid, rec.dialogId, rec.msgId, rec.editDate)) {
              break;
            }
            const blob = sealArchiveRecord(key, this.ownerUid, rec);
            const storedRow: StoredArchiveRow = {
              wireHex,
              dialogId: rec.dialogId.toString(),
              isChannel: recordChannelState(rec),
              topicId: rec.topicId.toString(),
              msgId: rec.msgId,
              senderId: rec.senderId.toString(),
              date: rec.date,
              flags: rec.flags,
              blob,
            };
            const replacesWireHex = ctx?.replacesWireHex && ctx.replacesWireHex !== wireHex
              ? ctx.replacesWireHex
              : undefined;
            plan.putArchiveRows!.push({
              row: storedRow,
              replaceSameDialogMsg: rec.msgId > 0,
              replacesWireHex,
            });
            archiveAdded.push({ record: rec, replacesWireHex });
            break;
          }
        }
      }

      // Atomically persist outgoing wire cache inside pre_send_commit FULL transaction.
      // Revealed in RAM (this.sentCache) ONLY after IndexedDB commit completes!
      if (
        singleCtx?.sentCacheKey
        && singleCtx.sentWire
        && (stage === 'pre_send_commit' || stage === 'pre_send_archive_fallback')
      ) {
        const ck = singleCtx.sentCacheKey;
        const wireBytes = new TextEncoder().encode(singleCtx.sentWire);
        const scope = new TextEncoder().encode(ck);
        const blob = sealStoreBlob(key, 'sent_cache', this.ownerUid, scope, wireBytes);
        const nowSec = Math.floor(Date.now() / 1000);
        plan.putSentCache!.push({
          cacheKey: ck,
          dialogId: singleCtx.dialogId.toString(),
          wireHex: wireIdHex(singleCtx.sentWire),
          epochHex: singleCtx.sentEpochHex,
          createdAt: nowSec,
          blob,
        });
        sentCachePending.push({
          cacheKey: ck,
          entry: {
            dialogId: singleCtx.dialogId,
            wire: singleCtx.sentWire,
            epochHex: singleCtx.sentEpochHex,
            createdAt: nowSec,
          },
        });
      }
    } catch {
      // Restore RAM synchronously on pre-commit serialization failure
      this.deviceMeta = prevDevice;
      for (const [k, v] of prevChats) {
        if (v === undefined) this.chats.delete(k); else this.chats.set(k, v);
      }
      for (const [k, v] of prevPreKeys) {
        if (v === undefined) this.preKeys.delete(k); else this.preKeys.set(k, v);
      }
      for (const [k, v] of prevEks) {
        if (v === undefined) this.epochKeys.delete(k); else this.epochKeys.set(k, v);
      }
      return false;
    }

    this.pendingBatches.push({
      plan,
      preKeySaves,
      preKeyDeletes,
      preKeyBuffersToZero,
      sentCachePending,
      archiveAdded,
      onApplied: () => undefined,
      onRollback: () => {
        this.deviceMeta = prevDevice;
        for (const [k, v] of prevChats) {
          if (v === undefined) this.chats.delete(k); else this.chats.set(k, v);
        }
        for (const [k, v] of prevPreKeys) {
          if (v === undefined) this.preKeys.delete(k); else this.preKeys.set(k, v);
        }
        for (const [k, v] of prevEks) {
          if (v === undefined) this.epochKeys.delete(k); else this.epochKeys.set(k, v);
        }
      },
    });
    return true;
  }

  /**
   * Injects a `v2_sent_cache` row into the most recently staged pending batch (`pre_send_commit`
   * or `pre_send_archive_fallback`) so sendChain + CONSUMED + archive + sent_cache all commit
   * in ONE single FULL IndexedDB transaction. Visible in RAM ONLY after tx.oncomplete!
   */
  attachSentCacheToLastPendingBatch(
    cacheKey: string,
    dialogId: bigint,
    wire: string,
    epochHex: string | undefined,
    nowSec: number,
  ): void {
    const last = this.pendingBatches[this.pendingBatches.length - 1];
    const key = this.archiveKey ?? this.archive.getArchiveKeySync(this.ownerUid);
    if (!last || !key) return;
    const blob = sealStoreBlob(key, 'sent_cache', this.ownerUid, new TextEncoder().encode(cacheKey), new TextEncoder().encode(wire));
    last.plan.putSentCache = last.plan.putSentCache ?? [];
    last.plan.putSentCache.push({
      cacheKey,
      dialogId: dialogId.toString(),
      wireHex: wireIdHex(wire),
      epochHex,
      createdAt: nowSec,
      blob,
    });
    last.sentCachePending.push({
      cacheKey,
      entry: { dialogId, wire, epochHex, createdAt: nowSec },
    });
  }

  // ---- Sent cache, pending wires, metadata & dialogId <-> wireChatId mapping ------------------

  getSentCache(cacheKey: string): string | undefined {
    return this.sentCache.get(cacheKey)?.wire;
  }

  async putSentCache(cacheKey: string, dialogId: bigint, wire: string, epochHex?: string, nowSec = Math.floor(Date.now() / 1000)): Promise<void> {
    if (this.forgotten) return;
    const key = this.archiveKey ?? await this.archive.ensureArchiveKey(this.ownerUid);
    if (this.forgotten) return;
    const blob = sealStoreBlob(key, 'sent_cache', this.ownerUid, new TextEncoder().encode(cacheKey), new TextEncoder().encode(wire));
    const row: StoredV2SentCacheRow = {
      cacheKey,
      dialogId: dialogId.toString(),
      wireHex: wireIdHex(wire),
      epochHex,
      createdAt: nowSec,
      blob,
    };
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'put_sent_cache',
        durability: 'NORMAL',
        putSentCache: [row],
      });
    });
    if (!this.forgotten) {
      this.sentCache.set(cacheKey, { dialogId, wire, epochHex, createdAt: nowSec });
    }
  }

  async removeSentCache(cacheKey: string): Promise<void> {
    if (this.forgotten || !this.sentCache.has(cacheKey)) return;
    this.sentCache.delete(cacheKey);
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'remove_sent_cache',
        durability: 'NORMAL',
        deleteSentCacheKeys: [cacheKey],
      });
    });
  }

  async pruneSentCache(olderThanUnix: number): Promise<void> {
    if (this.forgotten) return;
    const toDel: string[] = [];
    for (const [k, v] of this.sentCache.entries()) {
      if (v.createdAt < olderThanUnix) toDel.push(k);
    }
    if (toDel.length === 0) return;
    for (const k of toDel) this.sentCache.delete(k);
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'prune_sent_cache',
        durability: 'NORMAL',
        deleteSentCacheKeys: toDel,
      });
    });
  }

  async putPendingWire(entry: V2PendingWire): Promise<void> {
    if (this.forgotten) return;
    const key = this.archiveKey ?? await this.archive.ensureArchiveKey(this.ownerUid);
    if (this.forgotten) return;
    const pk = `${entry.dialogId.toString()}:${entry.wireHex}`;
    const scope = new TextEncoder().encode(pk);
    const blob = sealStoreBlob(key, 'pending_wire', this.ownerUid, scope, new TextEncoder().encode(entry.wire));
    const row: StoredV2PendingWireRow = {
      pk,
      dialogId: entry.dialogId.toString(),
      msgId: entry.msgId,
      wireHex: entry.wireHex,
      epochHex: entry.epochHex,
      senderId: entry.senderId.toString(),
      date: entry.date,
      viewOnce: entry.viewOnce,
      createdAt: entry.createdAt,
      blob,
    };
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'put_pending_wire',
        durability: 'NORMAL',
        putPendingWires: [row],
      });
    });
    if (!this.forgotten) {
      this.pendingWires.set(pk, entry);
    }
  }

  async takePendingWiresForEpoch(dialogId: bigint, epochHex: string): Promise<V2PendingWire[]> {
    if (this.forgotten) return [];
    const out: V2PendingWire[] = [];
    const pks: string[] = [];
    for (const [pk, pw] of this.pendingWires.entries()) {
      if (pw.dialogId === dialogId && pw.epochHex === epochHex) {
        out.push(pw);
        pks.push(pk);
      }
    }
    if (pks.length === 0) return [];
    out.sort((a, b) => a.date - b.date || a.msgId - b.msgId);
    for (const pk of pks) this.pendingWires.delete(pk);
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'take_pending_wires',
        durability: 'NORMAL',
        deletePendingWirePks: pks,
      });
    });
    return out;
  }

  async prunePendingWires(olderThanUnix: number): Promise<void> {
    if (this.forgotten) return;
    const pks: string[] = [];
    for (const [pk, pw] of this.pendingWires.entries()) {
      if (pw.createdAt < olderThanUnix) pks.push(pk);
    }
    if (pks.length === 0) return;
    for (const pk of pks) this.pendingWires.delete(pk);
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'prune_pending_wires',
        durability: 'NORMAL',
        deletePendingWirePks: pks,
      });
    });
  }

  getMeta(k: string): string | undefined {
    return this.meta.get(k);
  }

  listMetaByPrefix(prefix: string): Map<string, string> {
    const out = new Map<string, string>();
    for (const [k, v] of this.meta.entries()) {
      if (k.startsWith(prefix)) out.set(k, v);
    }
    return out;
  }

  async putMeta(k: string, v: string): Promise<void> {
    if (this.forgotten || this.meta.get(k) === v) return;
    this.meta.set(k, v);
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'put_v2_meta',
        durability: 'NORMAL',
        putV2Meta: [{ k, v }],
      });
    });
  }

  async deleteMeta(k: string): Promise<void> {
    if (this.forgotten || !this.meta.has(k)) return;
    this.meta.delete(k);
    await this.archive.enqueueAccountOp(this.ownerUid, async () => {
      if (this.forgotten) return;
      await this.archive.getBackend().commitV2Atomic(this.ownerUid, {
        stage: 'delete_v2_meta',
        durability: 'NORMAL',
        deleteV2MetaKeys: [k],
      });
    });
  }

  async rememberDialogMapping(wireChatId: bigint, dialogId: bigint): Promise<void> {
    if (wireChatId === 0n || dialogId === 0n) return;
    const k = `dlg:${wireChatId.toString()}`;
    const v = dialogId.toString();
    if (this.meta.get(k) !== v) {
      await this.putMeta(k, v);
    }
  }

  resolveDialogIdForWireChat(wireChatId: bigint): bigint {
    if (wireChatId === 0n) return 0n;
    const v = this.meta.get(`dlg:${wireChatId.toString()}`);
    if (v) {
      try {
        return BigInt(v);
      } catch {
        // Ignore
      }
    }
    return wireChatId < 0n ? wireChatId : 0n;
  }

  listMappedDialogIds(): bigint[] {
    const set = new Set<bigint>();
    for (const [k, v] of this.meta.entries()) {
      if (k.startsWith('dlg:')) {
        try {
          const d = BigInt(v);
          if (d !== 0n) set.add(d);
        } catch {
          // Ignore
        }
      }
    }
    for (const cid of this.listChatIds()) {
      if (cid < 0n) set.add(cid);
    }
    return Array.from(set);
  }

  loadHeldAdminControls(dialogId: bigint): V2HeldAdminControl[] {
    const raw = this.meta.get(`held_admin:${dialogId.toString()}`);
    if (!raw) return [];
    const key = this.archiveKey ?? this.archive.getArchiveKeySync(this.ownerUid);
    if (!key) return [];
    try {
      const plain = openStoreBlob(key, 'held_admin', this.ownerUid, be64(dialogId), fromBase64(raw));
      if (!plain) return [];
      const parsed = JSON.parse(new TextDecoder().decode(plain)) as Array<{
        s: string; w: string; d: number; r: boolean; k?: string; h?: number;
      }>;
      if (!Array.isArray(parsed)) return [];
      const out: V2HeldAdminControl[] = [];
      for (const item of parsed) {
        if (!item || typeof item.w !== 'string' || typeof item.s !== 'string') continue;
        out.push({
          senderId: BigInt(item.s),
          wire: item.w,
          messageDate: typeof item.d === 'number' ? item.d : 0,
          fromRelay: Boolean(item.r),
          sourceRelayKey: typeof item.k === 'string' && item.k.length > 0 ? fromBase64(item.k) : undefined,
          heldAt: typeof item.h === 'number' ? item.h : undefined,
        });
      }
      return out;
    } catch {
      return [];
    }
  }

  listHeldAdminDialogIds(): bigint[] {
    const out: bigint[] = [];
    for (const k of this.meta.keys()) {
      if (!k.startsWith('held_admin:')) continue;
      try {
        const d = BigInt(k.slice('held_admin:'.length));
        if (d !== 0n) out.push(d);
      } catch {
        // Ignore malformed key
      }
    }
    return out;
  }

  async saveHeldAdminControls(dialogId: bigint, items: readonly V2HeldAdminControl[]): Promise<void> {
    if (this.forgotten) return;
    const metaKey = `held_admin:${dialogId.toString()}`;
    if (items.length === 0) {
      await this.deleteMeta(metaKey);
      return;
    }
    const key = this.archiveKey ?? await this.archive.ensureArchiveKey(this.ownerUid);
    if (!key || this.forgotten) return;
    const encoded = new TextEncoder().encode(JSON.stringify(items.map((it) => ({
      s: it.senderId.toString(),
      w: it.wire,
      d: it.messageDate,
      r: it.fromRelay,
      k: it.sourceRelayKey ? toBase64(it.sourceRelayKey) : undefined,
      h: it.heldAt,
    }))));
    const blob = sealStoreBlob(key, 'held_admin', this.ownerUid, be64(dialogId), encoded);
    await this.putMeta(metaKey, toBase64(blob));
  }

  loadTgPendingKeyPackets(dialogId: bigint): V2TgPendingKeyPacket[] {
    const raw = this.meta.get(`tg_key_outbox:${dialogId.toString()}`);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as Array<{ e: string; s: number; c: number; w: string }>;
      if (!Array.isArray(parsed)) return [];
      return parsed
        .filter((it) => it && typeof it.e === 'string' && typeof it.w === 'string')
        .map((it) => ({ epochHex: it.e, epochSeq: Number(it.s) || 0, createdAt: Number(it.c) || 0, wire: it.w }));
    } catch {
      return [];
    }
  }

  listTgPendingKeyDialogIds(): bigint[] {
    const out: bigint[] = [];
    for (const k of this.meta.keys()) {
      if (!k.startsWith('tg_key_outbox:')) continue;
      try {
        const d = BigInt(k.slice('tg_key_outbox:'.length));
        if (d !== 0n) out.push(d);
      } catch {
        // Ignore
      }
    }
    return out;
  }

  async saveTgPendingKeyPackets(dialogId: bigint, items: readonly V2TgPendingKeyPacket[]): Promise<void> {
    if (this.forgotten) return;
    const metaKey = `tg_key_outbox:${dialogId.toString()}`;
    if (items.length === 0) {
      await this.deleteMeta(metaKey);
      return;
    }
    await this.putMeta(metaKey, JSON.stringify(items.map((it) => ({
      e: it.epochHex,
      s: it.epochSeq,
      c: it.createdAt,
      w: it.wire,
    }))));
  }

  private buildArchiveRecord(e: V2ArchiveEntry, ctx?: V2ArchiveWriteContext): SpiderArchiveRecord {
    const dialogId = ctx?.dialogId && ctx.dialogId !== 0n
      ? ctx.dialogId
      : this.resolveDialogIdForWireChat(e.chatId);
    const msgId = ctx?.msgId && ctx.msgId > 0 ? ctx.msgId : 0;
    const date = ctx?.date && ctx.date > 0 ? ctx.date : Number(e.date);
    const editDate = ctx?.editDate ?? 0;

    let flags = 0;
    if (ctx?.out) flags |= ARCHIVE_FLAG_OUT;
    if (ctx?.forwarded) flags |= ARCHIVE_FLAG_FORWARDED;
    if (e.isMedia) flags |= ARCHIVE_FLAG_IS_MEDIA;
    if (ctx?.relayOnly || (ctx?.relayObjectId && msgId === 0)) flags |= ARCHIVE_FLAG_RELAY_ONLY;
    if (e.legacyFormat) flags |= ARCHIVE_FLAG_LEGACY_FORMAT;
    if (e.trustedLock === false) flags |= ARCHIVE_FLAG_UNTRUSTED_LOCK;
    if (ctx?.adminTransferred) flags |= ARCHIVE_FLAG_ADMIN_TRANSFERRED;

    const chState = ctx?.channelState ?? (dialogId > 0n ? 0 : -1);
    if (chState === 1) flags |= ARCHIVE_FLAG_CHANNEL_KNOWN | ARCHIVE_FLAG_IS_CHANNEL;
    else if (chState === 0) flags |= ARCHIVE_FLAG_CHANNEL_KNOWN;

    let lockKind = ARCHIVE_LOCK_TELEGRAM;
    if (ctx?.forwarded) {
      lockKind = ARCHIVE_LOCK_FORWARDED;
    } else if (ctx?.relayOnly) {
      lockKind = ARCHIVE_LOCK_RELAY_ONLY;
    } else if (e.v2Auth && e.v2Auth.length > 0 && e.trustedLock !== false) {
      lockKind = ARCHIVE_LOCK_V2_VERIFIED;
    }

    return {
      wireId: e.wireId.slice(),
      dialogId,
      topicId: ctx?.topicId ?? 0n,
      msgId,
      senderId: e.senderUserId,
      date,
      editDate,
      replyToMsgId: ctx?.replyToMsgId ?? 0,
      groupedId: ctx?.groupedId ?? 0n,
      replyWire: ctx?.replyWire ? ctx.replyWire.slice() : undefined,
      relayObjectId: ctx?.relayObjectId ? ctx.relayObjectId.slice() : undefined,
      relayObjectSize: ctx?.relayObjectSize,
      lockKind,
      flags,
      body: e.body.slice(),
      v2Auth: e.v2Auth ? e.v2Auth.slice() : undefined,
    };
  }
}

function cloneEpochKeyRow(r: V2EpochKeyRow): V2EpochKeyRow {
  return {
    chatId: r.chatId,
    epochId: r.epochId.slice(),
    kind: r.kind,
    senderIdx: r.senderIdx,
    msgIndex: r.msgIndex,
    msgKey: r.msgKey ? r.msgKey.slice() : undefined,
    wireId: r.wireId ? r.wireId.slice() : undefined,
    createdAt: r.createdAt,
  };
}
