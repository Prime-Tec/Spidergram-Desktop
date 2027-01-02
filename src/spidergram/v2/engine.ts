/**
 * SpiderV2Engine: pure, platform-agnostic v2 protocol state machine (TypeScript).
 * Mirrors Android SpiderV2Engine.java 1:1 in behaviour, state transitions, and binary serialization.
 *
 * Security invariants enforced directly by the engine:
 *  - Own chain exists ONLY as sendChain (myIdx is never placed in recvChains).
 *  - Pre-keys are erased upon ACK of all active peers (+24h) and strictly within <=7d after rotate / <=14d from creation.
 *  - Skipped keys are stored row-by-row with capacity >= MAX_CHAIN_INDEX (no destructive eviction on reverse history load).
 *  - Active send epoch dynamically checks current peer trust (rejected/untrusted/removed devices never receive new sends).
 *  - Messages from rejected devices never get a trusted lock (existing archived messages remain untouched).
 *  - KEYS_V2 enforces creator membership in D and respects confirmNewDevices even before ANNOUNCE_V2.
 *  - Outgoing KEYS_V2 packets are committed atomically with the epoch (pendingKeyPackets) until confirmed sent.
 *  - Incoming KEYS_V2 expiry and seenEpochIds retention are measured relative to min(now, lastSyncedAt).
 *  - Legacy v1 messages in flight / in history still open while v1 keys exist; post-upgrade new v1 gets no trusted lock.
 *  - draftKey / callKey of superseded epochs expire in 24h / 1h (max 8d overall).
 *  - v2Auth verification checks the pinned Ed25519 key for (senderUserId, senderDeviceId).
 *  - v2 upgrade requires both CAPS_LEVEL_V2 and a valid pre-key for every active trusted peer.
 *  - viewOnce messages retain mk until explicit consumeViewOnce() (max 7d), never touching the archive.
 *  - All state + row-level epoch keys + archive writes commit atomically via V2Storage.commitBatch().
 */
import {
  BeReader,
  BeWriter,
  bytesEqual,
  fromHex,
  toHex,
  utf8Decode,
  utf8Encode,
} from '../core/bytes';
import {
  CONTEXT_CALL,
  CONTEXT_DRAFT,
  CONTEXT_FORWARD,
  envelopeKind,
  openEnvelopeAny,
  parseEnvelope,
  SPIDER_VERSION,
  unwrapBytes,
} from '../core/codec';
import { KEY_BYTES, randomBytes } from '../core/crypto';
import {
  ED25519_PUBLIC_BYTES,
  ed25519Generate,
  isValidMlKemPublic,
  isValidX25519Public,
  MLKEM_PUBLIC_BYTES,
  mlKemGenerate,
  X25519_BYTES,
  x25519Generate,
} from '../core/pq';
import { wireIdBytes } from '../core/relayCodec';
import {
  ANNOUNCE_FLAG_NEED_EPOCH,
  buildAnnounceV2,
  buildKeysV2Packets,
  buildVouchV2,
  canonicalMembers,
  CAPS_LEVEL_V2,
  compareEpochIdUnsigned,
  computeEpochId,
  computeMembersHash,
  deriveChainKey0,
  deriveMsgKey,
  deriveNextChainKey,
  deriveServiceKeys,
  EPOCH_ID_BYTES,
  extractV2AuthDeviceId,
  isCanonicalOrder,
  MAX_CHAIN_INDEX,
  MEMBERS_HASH_BYTES,
  openMessageV2,
  openServiceV2,
  parseAnnounceV2,
  parseKeysV2,
  parseMembersV2,
  parseMessageV2,
  parseVouchV2,
  sealMessageV2,
  sealServiceV2,
  V2AuthVerifyResult,
  V2Member,
  V2PreKeySecret,
  V2RecipientPreKey,
  VERDICT_APPROVE,
  VERDICT_REJECT,
  verifyV2Auth,
  VERSION_MSG_V2,
  VERSION_SVC_V2,
  v2IdentityHash,
} from './codec';

// ---- Protocol timing & bounds constants (matching SpiderV2Engine.java) ------------------------

export const PREKEY_ROTATE_SECONDS = 7n * 86400n;
export const PREKEY_KEEP_AFTER_ROTATE_SECONDS = 7n * 86400n;
export const PREKEY_MAX_LIFETIME_SECONDS = 14n * 86400n;
export const PREKEY_ACK_GRACE_SECONDS = 24n * 3600n;
export const PREKEY_WAKEUP_GRACE_SECONDS = 24n * 3600n;

export const EPOCH_ROTATE_SECONDS = 7n * 86400n;
export const EPOCH_ROTATE_MESSAGES = 4096;
export const EPOCH_KEEP_SECONDS = 30n * 86400n;

export const DRAFT_KEY_KEEP_AFTER_SUPERSEDE_SECONDS = 24n * 3600n;
export const CALL_KEY_KEEP_AFTER_SUPERSEDE_SECONDS = 3600n;
export const SERVICE_KEY_MAX_LIFETIME_SECONDS = 8n * 86400n;

export const VIEW_ONCE_MAX_KEEP_SECONDS = 7n * 86400n;
export const V1_IN_FLIGHT_GRACE_SECONDS = 300n;

export const SEEN_EPOCHS_KEEP_SECONDS = 45n * 86400n;
export const MIN_SEEN_EPOCHS = 512;

export const MAX_SKIP_AHEAD = MAX_CHAIN_INDEX;
export const BAD_JUMP_THRESHOLD = 256;
export const BAD_JUMP_LIMIT_PER_MIN = 5;
export const MAX_EPOCH_SEQ_JUMP = 256;
export const V2_UPGRADE_GRACE_SECONDS = 7n * 86400n;
export const SILENT_DEVICE_PATIENCE_SECONDS = 10n * 86400n;
export const MAX_ROTATIONS_PER_DAY = 8;
export const MAX_CLOCK_SKEW_SECONDS = 600n;
export const VOUCH_FUTURE_SKEW_SECONDS = 300n;
export const MAX_DECISIONS_PER_CHAT = 256;
export const MAX_HELD_KEYS_PER_CHAT = 32;
export const MAX_PENDING_MEMBERS_PER_CHAT = 16;
export const PENDING_MEMBERS_TTL_SECONDS = 24n * 3600n;
export const V2_NOT_SAVED = 'not_saved';

export const KEY_KIND_SKIPPED = 1;
export const KEY_KIND_PENDING_ARCHIVE = 2;
export const KEY_KIND_VIEW_ONCE = 3;
export const KEY_KIND_CONSUMED = 4;

const STATE_MAGIC = utf8Encode('SPV2');
const STATE_VERSION = 2;
const KIND_DEVICE = 1;
const KIND_CHAT = 2;
const KIND_PREKEY = 3;
const TAIL_MAGIC_0 = 0x54; // 'T'
const TAIL_MAGIC_1 = 0x32; // '2'
/** The same tail without `sentAt` of a decision and `doubtAt` of a person. */
const TAIL_MAGIC_1_OLD = 0x31; // '1'

// ---- Unified transactional storage & archive interfaces ---------------------------------------

export type V2Durability = 'FULL' | 'NORMAL';

export interface V2ArchiveEntry {
  readonly wireId: Uint8Array;
  readonly chatId: bigint;
  readonly senderUserId: bigint;
  readonly senderDeviceId: bigint;
  readonly date: bigint;
  readonly body: Uint8Array;
  readonly isMedia: boolean;
  readonly v2Auth?: Uint8Array;
  readonly legacyFormat?: boolean;
  readonly trustedLock?: boolean;
  readonly forwarded?: boolean;
}

export interface V2EpochKeyRow {
  readonly chatId: bigint;
  readonly epochId: Uint8Array;
  readonly kind: number; // KEY_KIND_*
  readonly senderIdx: number;
  readonly msgIndex: number;
  readonly msgKey?: Uint8Array; // absent for KEY_KIND_CONSUMED
  readonly wireId?: Uint8Array; // set for PENDING_ARCHIVE, VIEW_ONCE, CONSUMED
  readonly createdAt: bigint;
}

export type V2WriteOp =
  | { readonly type: 'saveDeviceMeta'; readonly data: Uint8Array }
  | { readonly type: 'savePreKey'; readonly preKeyId: number; readonly blob: Uint8Array }
  | { readonly type: 'deletePreKey'; readonly preKeyId: number }
  | { readonly type: 'saveChatMeta'; readonly chatId: bigint; readonly data: Uint8Array }
  | { readonly type: 'putEpochKey'; readonly row: V2EpochKeyRow }
  | {
    readonly type: 'deleteEpochKey';
    readonly chatId: bigint;
    readonly epochId: Uint8Array;
    readonly kind: number;
    readonly senderIdx: number;
    readonly msgIndex: number;
  }
  | { readonly type: 'deleteAllEpochKeys'; readonly chatId: bigint; readonly epochId: Uint8Array }
  | { readonly type: 'putArchive'; readonly entry: V2ArchiveEntry };

/**
 * Single transactional storage + archive interface for SQLite (Android, secure_delete=ON)
 * and IndexedDB (Desktop, single readwrite transaction).
 */
export interface V2Storage {
  loadDeviceMeta(): Uint8Array | undefined;
  loadPreKey(preKeyId: number): Uint8Array | undefined;
  loadChatMeta(chatId: bigint): Uint8Array | undefined;
  listChatIds(): bigint[];
  getEpochKey(chatId: bigint, epochId: Uint8Array, kind: number, senderIdx: number, msgIndex: number): V2EpochKeyRow | undefined;
  findEpochKeyByWireId(chatId: bigint, kind: number, wireId: Uint8Array): V2EpochKeyRow | undefined;
  listEpochKeys(chatId: bigint, epochId?: Uint8Array, kind?: number): V2EpochKeyRow[];
  getArchive(wireId: Uint8Array): V2ArchiveEntry | undefined;
  isDialogBackfillComplete(chatId: bigint): boolean;
  /**
   * Executes all operations atomically in a single DB transaction (all succeed or all roll back).
   * Returns false if the transaction cannot be committed (e.g. archive disk full / key error).
   * Durability 'FULL' requires fsync / strict durability before returning (used before network send).
   */
  commitBatch(stage: string, durability: V2Durability, ops: readonly V2WriteOp[]): boolean;
}

export type V2Clock = () => bigint;

// ---- State data structures --------------------------------------------------------------------

export interface V2PreKeyMeta {
  readonly preKeyId: number;
  readonly createdAt: bigint;
  replacedAt: bigint;
  readonly x25519Pub: Uint8Array;
  readonly mlkemPub: Uint8Array;
}

export interface V2DeviceState {
  readonly ownerUid: bigint;
  readonly deviceId: bigint;
  readonly ed25519Pub: Uint8Array;
  readonly ed25519Priv: Uint8Array;
  currentPreKeyId: number;
  lastSyncedAt: bigint;
  readonly preKeys: Map<number, V2PreKeyMeta>;
}

export interface V2PeerDevice {
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly ed25519Pub: Uint8Array;
  trusted: boolean;
  rejected: boolean;
  rejectedAt: bigint;
  verified: boolean;
  capsLevel: number;
  highestPreKeyId: number;
  preKeyCreated: bigint;
  x25519Pub?: Uint8Array;
  mlkemPub?: Uint8Array;
  ackedMyPreKeyId: number;
  readonly firstSeenAt: bigint;
}

export interface V2ChainState {
  nextIndex: number;
  chainKey: Uint8Array;
  badJumpCount: number;
  badJumpWindowAt: bigint;
}

export interface V2EpochState {
  readonly epochId: Uint8Array;
  readonly epochSeq: number;
  readonly createdAt: bigint;
  readonly installedAt: bigint;
  supersededAt: bigint;
  readonly creatorUserId: bigint;
  readonly creatorDeviceId: bigint;
  readonly membersHash: Uint8Array;
  readonly members: V2Member[];
  readOnly: boolean;
  readonly myIdx: number;
  readonly sendChain: V2ChainState;
  /** Strictly for peer indices idx !== myIdx. Own chain NEVER resides here. */
  readonly recvChains: Map<number, V2ChainState>;
  readonly relayKey: Uint8Array;
  readonly relayItemKey: Uint8Array;
  draftKey?: Uint8Array;
  callKey?: Uint8Array;
  /** Ready signed KEYS_V2/MEMBERS_V2 wire packets persisted atomically until confirmEpochPacketsSent(). */
  pendingKeyPackets: string[];
}

export interface V2DeviceDecision {
  readonly userId: bigint;
  readonly deviceId: bigint;
  verdict: number;
  decidedAt: bigint;
  /** When it was sent as far as this device can tell: that, and not the clock of its author, is compared with a departure. */
  sentAt: bigint;
  local: boolean;
  targetIdentityHash: Uint8Array;
}

/**
 * What Telegram has said about a person of a group: the last departure that is certain, the last time they were certainly
 * in it, and a departure read somewhere (in old history, too) that the server has to be asked about. Server times, 0 if none.
 */
export interface V2Presence {
  removedAt: bigint;
  joinedAt: bigint;
  doubtAt: bigint;
}

/** What `noteLeft`, `noteJoined` and `onServerSays` ask for. */
export interface V2PresenceTodo {
  /** The server has to be asked whether they are in the group. */
  readonly ask: boolean;
  /** Somebody who was in the group is out: the chat needs a new key. */
  readonly newKey: boolean;
  /** Nothing stands in the way of this person any more: what waited for that is looked at again. */
  readonly cleared: boolean;
}

export interface V2AnnounceContext {
  readonly transportSenderUid?: bigint;
  /** It came through the mailbox: whoever has its keys can write any name there. */
  readonly fromRelay?: boolean;
  /** The date of the message in Telegram, 0 if there is none. */
  readonly messageDate?: bigint;
}

/** The server is being asked whether somebody is still in the group. */
export const V2_MEMBER_CHECK = 'member_check';
/** A new device in the mailbox: only its copy in Telegram says whose it is. */
export const V2_UNPROVEN = 'unproven';
/**
 * What the server says about a person. `nothing`: it does not tell (the list of the group is hidden), so they are trusted again
 * only when somebody approves them. `nothing_but_wrote`: the same, but since the departure Telegram has brought an
 * announcement of theirs.
 */
export type V2ServerAnswer = 'present' | 'absent' | 'nothing' | 'nothing_but_wrote';
const MAX_JOINS_PER_CHAT = 256;
const NOTHING_TO_DO: V2PresenceTodo = { ask: false, newKey: false, cleared: false };
const ASK_ONLY: V2PresenceTodo = { ask: true, newKey: false, cleared: false };

export interface V2HeldKeyEntry {
  readonly wire: string;
  readonly senderUserId: bigint;
  readonly senderDeviceId: bigint;
  readonly receivedAt: bigint;
  readonly isDm: boolean;
  readonly dmPeerUid: bigint;
  readonly senderIsAdmin: boolean;
  readonly members?: V2Member[];
  readonly fromRelay?: boolean;
}

export interface V2VouchContext {
  readonly fromRelay?: boolean;
  readonly messageDate?: bigint;
  readonly transportSenderUid?: bigint;
  readonly isDm?: boolean;
  readonly dmPeerUid?: bigint;
  readonly adminsKnown?: boolean;
  readonly authorIsAdmin?: boolean;
  readonly targetIsAdmin?: boolean;
}

export interface V2KeysContext {
  readonly fromRelay?: boolean;
  readonly transportSenderUid?: bigint;
  readonly isDm?: boolean;
  readonly dmPeerUid?: bigint;
  readonly adminsKnown?: boolean;
  readonly senderIsAdmin?: boolean;
  readonly hasExternalV1Keys?: boolean;
}

export interface V2MembersContext {
  readonly fromRelay?: boolean;
  readonly transportSenderUid?: bigint;
  readonly isDm?: boolean;
  readonly dmPeerUid?: bigint;
  readonly adminsKnown?: boolean;
  readonly senderIsAdmin?: boolean;
  readonly hasExternalV1Keys?: boolean;
}

export interface V2ChatState {
  readonly chatId: bigint;
  protocolVersion: number;
  confirmNewDevices: boolean;
  v2ReadySince: bigint;
  v2UpgradedAt: bigint;
  maxEpochSeq: number;
  hasTrustTail: boolean;
  migratedToChatId: bigint;
  readonly legacyV1Keys: Map<number, Uint8Array>;
  readonly seenEpochIds: Map<string, bigint>;
  rotationTimestamps: bigint[];
  readonly knownDevices: Map<string, V2PeerDevice>;
  readonly decisions: Map<string, V2DeviceDecision>;
  readonly presence: Map<bigint, V2Presence>;
  /** Who is out according to `presence`, with the time of the departure; kept in step by `refreshOut`. */
  readonly excludedUsers: Map<bigint, bigint>;
  readonly heldKeys: V2HeldKeyEntry[];
  readonly pendingMembers: Map<string, V2Member[]>;
  readonly pendingMembersAt: Map<string, bigint>;
  readonly epochs: Map<string, V2EpochState>;
}

// ---- Operation result types -------------------------------------------------------------------

export interface V2ControlResult {
  readonly accepted: boolean;
  readonly reason: string;
  readonly needRotation: boolean;
  readonly preKeyExpired: boolean;
  readonly epochId?: Uint8Array;
  /** Nothing is wrong with the packet, but it has to wait on disk: for the server, the list of admins or a decision. */
  readonly hold?: boolean;
}

function controlRefused(reason: string, epochId?: Uint8Array): V2ControlResult {
  return { accepted: false, reason, needRotation: false, preKeyExpired: false, epochId };
}

function controlWaits(reason: string, epochId?: Uint8Array): V2ControlResult {
  return { accepted: false, reason, needRotation: false, preKeyExpired: false, epochId, hold: true };
}

export interface V2RotateResult {
  readonly ok: boolean;
  readonly reason: string;
  readonly epochId?: Uint8Array;
  readonly epochSeq: number;
  readonly packets: string[];
  readonly skippedDevicesWithoutPreKey: string[];
}

export interface V2PendingEpochOutbox {
  readonly epochId: Uint8Array;
  readonly epochSeq: number;
  readonly packets: string[];
}

export interface V2SendResult {
  readonly ok: boolean;
  readonly error?: string;
  readonly wire?: string;
  readonly wireId?: Uint8Array;
  readonly epochId?: Uint8Array;
  readonly senderIdx: number;
  readonly msgIndex: number;
  readonly v2Auth?: Uint8Array;
  readonly archiveSaved: boolean;
  readonly needRotation: boolean;
  readonly rotationPackets: string[];
}

export type V2RecvStatus =
  | 'OK'
  | 'FROM_ARCHIVE'
  | 'OK_LEGACY_V1'
  | 'DOWNGRADE_LEGACY_V1'
  | 'DOWNGRADE_REJECTED'
  | 'SENDER_REJECTED'
  | 'UNKNOWN_EPOCH'
  | 'EXPIRED_KEY'
  | 'KEY_ERASED'
  | 'SKIP_LIMIT_EXCEEDED'
  | 'RATE_LIMITED'
  | 'DECRYPT_FAILED'
  | 'INVALID_SIGNATURE'
  | 'MALFORMED';

export interface V2RecvResult {
  readonly status: V2RecvStatus;
  readonly body?: Uint8Array;
  readonly isMedia: boolean;
  readonly senderUserId: bigint;
  readonly senderDeviceId: bigint;
  readonly epochId?: Uint8Array;
  readonly msgIndex: number;
  readonly v2Auth?: Uint8Array;
  readonly archiveFailed: boolean;
  readonly needRotation: boolean;
  readonly snapshotRollbackDetected: boolean;
  readonly duplicateIndexAnomaly: boolean;
  readonly trustedLock: boolean;
  readonly legacyFormat: boolean;
  readonly forwarded?: boolean;
  readonly authorUnverified?: boolean;
}

export interface V2BatchRecvItem {
  readonly context: number;
  readonly wire: string;
  readonly transportSenderUid: bigint;
  readonly viewOnce: boolean;
  readonly messageDate?: bigint;
}

// ---- Reference InMemoryV2Storage (for tests & simulation) -------------------------------------

function epochKeyMapId(chatId: bigint, epochIdHex: string, kind: number, senderIdx: number, msgIndex: number): string {
  return `${chatId}|${epochIdHex}|${kind}|${senderIdx}|${msgIndex}`;
}

export class InMemoryV2Storage implements V2Storage {
  deviceMeta?: Uint8Array;
  readonly preKeys = new Map<number, Uint8Array>();
  readonly chatMetas = new Map<string, Uint8Array>();
  readonly epochKeys = new Map<string, V2EpochKeyRow>();
  readonly archive = new Map<string, V2ArchiveEntry>();
  readonly backfillComplete = new Set<string>();
  /** 0=ok, 1=failNextArchiveCommit, 2=alwaysFailArchiveCommit */
  archiveFailMode = 0;
  /** Optional crash injection hooks (stage name) */
  crashBeforeStage?: string;
  crashAfterStage?: string;
  crashFactory: (stage: string) => Error = (stage) => new Error(`SIGKILL@${stage}`);
  readonly commitLog: { stage: string; durability: V2Durability; opCount: number }[] = [];

  snapshotCopy(): InMemoryV2Storage {
    const c = new InMemoryV2Storage();
    c.deviceMeta = this.deviceMeta ? this.deviceMeta.slice() : undefined;
    for (const [k, v] of this.preKeys) c.preKeys.set(k, v.slice());
    for (const [k, v] of this.chatMetas) c.chatMetas.set(k, v.slice());
    for (const [k, v] of this.epochKeys) c.epochKeys.set(k, cloneKeyRow(v));
    for (const [k, v] of this.archive) c.archive.set(k, cloneArchiveEntry(v));
    for (const k of this.backfillComplete) c.backfillComplete.add(k);
    return c;
  }

  restoreFrom(snap: InMemoryV2Storage): void {
    this.deviceMeta = snap.deviceMeta ? snap.deviceMeta.slice() : undefined;
    this.preKeys.clear();
    for (const [k, v] of snap.preKeys) this.preKeys.set(k, v.slice());
    this.chatMetas.clear();
    for (const [k, v] of snap.chatMetas) this.chatMetas.set(k, v.slice());
    this.epochKeys.clear();
    for (const [k, v] of snap.epochKeys) this.epochKeys.set(k, cloneKeyRow(v));
    this.archive.clear();
    for (const [k, v] of snap.archive) this.archive.set(k, cloneArchiveEntry(v));
    this.backfillComplete.clear();
    for (const k of snap.backfillComplete) this.backfillComplete.add(k);
  }

  loadDeviceMeta(): Uint8Array | undefined {
    return this.deviceMeta ? this.deviceMeta.slice() : undefined;
  }

  loadPreKey(preKeyId: number): Uint8Array | undefined {
    const b = this.preKeys.get(preKeyId);
    return b ? b.slice() : undefined;
  }

  loadChatMeta(chatId: bigint): Uint8Array | undefined {
    const b = this.chatMetas.get(chatId.toString());
    return b ? b.slice() : undefined;
  }

  listChatIds(): bigint[] {
    return Array.from(this.chatMetas.keys(), (k) => BigInt(k));
  }

  getEpochKey(chatId: bigint, epochId: Uint8Array, kind: number, senderIdx: number, msgIndex: number): V2EpochKeyRow | undefined {
    const row = this.epochKeys.get(epochKeyMapId(chatId, toHex(epochId), kind, senderIdx, msgIndex));
    return row ? cloneKeyRow(row) : undefined;
  }

  findEpochKeyByWireId(chatId: bigint, kind: number, wireId: Uint8Array): V2EpochKeyRow | undefined {
    for (const row of this.epochKeys.values()) {
      if (row.chatId === chatId && row.kind === kind && row.wireId && bytesEqual(row.wireId, wireId)) {
        return cloneKeyRow(row);
      }
    }
    return undefined;
  }

  listEpochKeys(chatId: bigint, epochId?: Uint8Array, kind?: number): V2EpochKeyRow[] {
    const out: V2EpochKeyRow[] = [];
    for (const row of this.epochKeys.values()) {
      if (row.chatId !== chatId) continue;
      if (epochId && !bytesEqual(row.epochId, epochId)) continue;
      if (kind !== undefined && kind > 0 && row.kind !== kind) continue;
      out.push(cloneKeyRow(row));
    }
    return out;
  }

  getArchive(wireId: Uint8Array): V2ArchiveEntry | undefined {
    const e = this.archive.get(toHex(wireId));
    return e ? cloneArchiveEntry(e) : undefined;
  }

  isDialogBackfillComplete(chatId: bigint): boolean {
    return this.backfillComplete.has(chatId.toString());
  }

  commitBatch(stage: string, durability: V2Durability, ops: readonly V2WriteOp[]): boolean {
    if (this.crashBeforeStage && (this.crashBeforeStage === stage || this.crashBeforeStage === '*')) {
      const s = stage;
      this.crashBeforeStage = undefined;
      throw this.crashFactory(`before:${s}`);
    }
    const hasArchiveWrite = ops.some((op) => op.type === 'putArchive');
    if (hasArchiveWrite) {
      if (this.archiveFailMode === 2) return false;
      if (this.archiveFailMode === 1) {
        this.archiveFailMode = 0;
        return false;
      }
    }
    for (const op of ops) {
      switch (op.type) {
        case 'saveDeviceMeta':
          this.deviceMeta = op.data.slice();
          break;
        case 'savePreKey':
          this.preKeys.set(op.preKeyId, op.blob.slice());
          break;
        case 'deletePreKey':
          this.preKeys.delete(op.preKeyId);
          break;
        case 'saveChatMeta':
          this.chatMetas.set(op.chatId.toString(), op.data.slice());
          break;
        case 'putEpochKey':
          this.epochKeys.set(
            epochKeyMapId(op.row.chatId, toHex(op.row.epochId), op.row.kind, op.row.senderIdx, op.row.msgIndex),
            cloneKeyRow(op.row),
          );
          break;
        case 'deleteEpochKey':
          this.epochKeys.delete(
            epochKeyMapId(op.chatId, toHex(op.epochId), op.kind, op.senderIdx, op.msgIndex),
          );
          break;
        case 'deleteAllEpochKeys': {
          const prefix = `${op.chatId}|${toHex(op.epochId)}|`;
          for (const k of Array.from(this.epochKeys.keys())) {
            if (k.startsWith(prefix)) this.epochKeys.delete(k);
          }
          break;
        }
        case 'putArchive':
          this.archive.set(toHex(op.entry.wireId), cloneArchiveEntry(op.entry));
          break;
      }
    }
    this.commitLog.push({ stage, durability, opCount: ops.length });
    if (this.crashAfterStage && (this.crashAfterStage === stage || this.crashAfterStage === '*')) {
      const s = stage;
      this.crashAfterStage = undefined;
      throw this.crashFactory(`after:${s}`);
    }
    return true;
  }
}

function cloneKeyRow(r: V2EpochKeyRow): V2EpochKeyRow {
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

function cloneArchiveEntry(e: V2ArchiveEntry): V2ArchiveEntry {
  return {
    wireId: e.wireId.slice(),
    chatId: e.chatId,
    senderUserId: e.senderUserId,
    senderDeviceId: e.senderDeviceId,
    date: e.date,
    body: e.body.slice(),
    isMedia: e.isMedia,
    v2Auth: e.v2Auth ? e.v2Auth.slice() : undefined,
    legacyFormat: e.legacyFormat,
    trustedLock: e.trustedLock,
    forwarded: e.forwarded,
  };
}

// ---- Engine -----------------------------------------------------------------------------------

export class SpiderV2Engine {
  private readonly ownerUid: bigint;
  private readonly storage: V2Storage;
  private readonly clock: V2Clock;
  private device?: V2DeviceState;
  private readonly chats = new Map<string, V2ChatState>();

  constructor(ownerUid: bigint, storage: V2Storage, clock: V2Clock) {
    this.ownerUid = ownerUid;
    this.storage = storage;
    this.clock = clock;
  }

  // ---- Device identity & pre-key lifecycle ----------------------------------------------------

  ensureInitialized(
    explicitDeviceId?: bigint,
    existingEd25519?: { readonly publicKey: Uint8Array; readonly privateKey: Uint8Array },
  ): V2DeviceState {
    if (this.device) return this.device;
    const raw = this.storage.loadDeviceMeta();
    if (raw) {
      const loaded = decodeDeviceState(raw);
      if (loaded && loaded.ownerUid === this.ownerUid) {
        this.device = loaded;
        return this.device;
      }
    }
    const devId = explicitDeviceId && explicitDeviceId > 0n ? explicitDeviceId : randomPositiveInt64();
    const ed = existingEd25519
      && existingEd25519.publicKey.length === ED25519_PUBLIC_BYTES
      && existingEd25519.privateKey.length === 32
      ? { publicKey: existingEd25519.publicKey.slice(), privateKey: existingEd25519.privateKey.slice() }
      : ed25519Generate();
    const x = x25519Generate();
    const kem = mlKemGenerate();
    const now = this.clock();

    const preKeys = new Map<number, V2PreKeyMeta>();
    preKeys.set(1, {
      preKeyId: 1,
      createdAt: now,
      replacedAt: 0n,
      x25519Pub: x.publicKey,
      mlkemPub: kem.publicKey,
    });
    const st: V2DeviceState = {
      ownerUid: this.ownerUid,
      deviceId: devId,
      ed25519Pub: ed.publicKey,
      ed25519Priv: ed.privateKey,
      currentPreKeyId: 1,
      lastSyncedAt: now,
      preKeys,
    };
    const pkBlob = encodePreKeySecret(x.privateKey, kem.privateKey);
    x.privateKey.fill(0);
    kem.privateKey.fill(0);
    this.commitOrClearDevice('device_init', 'FULL', [
      { type: 'savePreKey', preKeyId: 1, blob: pkBlob },
      { type: 'saveDeviceMeta', data: encodeDeviceState(st) },
    ]);
    this.device = st;
    return st;
  }

  deviceState(): V2DeviceState {
    return this.ensureInitialized();
  }

  currentPreKeyMeta(): V2PreKeyMeta {
    const d = this.ensureInitialized();
    const pk = d.preKeys.get(d.currentPreKeyId);
    if (!pk) throw new Error('missing current pre-key');
    return pk;
  }

  /**
   * Marks that this device finished catching up with network history:
   * updates lastSyncedAt, rotates the active pre-key if >= PREKEY_ROTATE_SECONDS old,
   * and immediately prunes superseded pre-keys past their <=7d/<=14d/ACK retention limits.
   */
  markSynced(): number {
    const d = this.ensureInitialized();
    const now = this.clock();
    if (now > d.lastSyncedAt) {
      d.lastSyncedAt = now;
      this.commitOrClearDevice('mark_synced', 'NORMAL', [
        { type: 'saveDeviceMeta', data: encodeDeviceState(d) },
      ]);
    }
    this.maybeRotatePreKey(false);
    const allChatIds = new Set<string>();
    for (const cid of this.storage.listChatIds()) allChatIds.add(cid.toString());
    for (const cid of this.chats.keys()) allChatIds.add(cid);
    for (const cidStr of allChatIds) {
      this.maintenance(BigInt(cidStr));
    }
    return this.pruneExpiredPreKeys(true);
  }

  maybeRotatePreKey(force = false): boolean {
    const d = this.ensureInitialized();
    const now = this.clock();
    const cur = d.preKeys.get(d.currentPreKeyId);
    if (!force && cur && now - cur.createdAt < PREKEY_ROTATE_SECONDS) {
      return false;
    }
    const nextId = d.currentPreKeyId + 1;
    const x = x25519Generate();
    const kem = mlKemGenerate();
    if (cur && cur.replacedAt === 0n) {
      cur.replacedAt = now;
    }
    d.preKeys.set(nextId, {
      preKeyId: nextId,
      createdAt: now,
      replacedAt: 0n,
      x25519Pub: x.publicKey,
      mlkemPub: kem.publicKey,
    });
    d.currentPreKeyId = nextId;
    const pkBlob = encodePreKeySecret(x.privateKey, kem.privateKey);
    x.privateKey.fill(0);
    kem.privateKey.fill(0);
    this.commitOrClearDevice('prekey_rotate', 'NORMAL', [
      { type: 'savePreKey', preKeyId: nextId, blob: pkBlob },
      { type: 'saveDeviceMeta', data: encodeDeviceState(d) },
    ]);
    return true;
  }

  /**
   * Prunes superseded pre-keys ONLY when synced == true (never while catching up after offline).
   * A superseded pre-key is deleted as soon as ANY of these holds:
   *   1) all active trusted peers across loaded chats have ACKed >= currentPreKeyId AND >= 24h elapsed since replacement;
   *   2) >= 7 days elapsed since replacement (PREKEY_KEEP_AFTER_ROTATE_SECONDS);
   *   3) >= 14 days elapsed since creation (PREKEY_MAX_LIFETIME_SECONDS).
   */
  pruneExpiredPreKeys(synced: boolean): number {
    if (!synced) return 0;
    const d = this.ensureInitialized();
    const now = this.clock();
    let updatedSync = false;
    if (now > d.lastSyncedAt) {
      d.lastSyncedAt = now;
      updatedSync = true;
    }
    const allAcked = this.allActiveTrustedPeersAckedPreKey(d.currentPreKeyId);
    const toDelete: number[] = [];
    for (const pk of d.preKeys.values()) {
      if (pk.preKeyId === d.currentPreKeyId) continue;
      if (pk.replacedAt <= 0n) continue;
      const pastRotateKeep = now - pk.replacedAt >= PREKEY_KEEP_AFTER_ROTATE_SECONDS;
      const pastMaxLife = now - pk.createdAt >= PREKEY_MAX_LIFETIME_SECONDS;
      const ackedAndGraced = allAcked && now - pk.replacedAt >= PREKEY_ACK_GRACE_SECONDS;
      if (pastRotateKeep || pastMaxLife || ackedAndGraced) {
        toDelete.push(pk.preKeyId);
      }
    }
    if (toDelete.length === 0) {
      if (updatedSync) {
        this.commitOrClearDevice('prekey_sync_ts', 'NORMAL', [
          { type: 'saveDeviceMeta', data: encodeDeviceState(d) },
        ]);
      }
      return 0;
    }
    const ops: V2WriteOp[] = [];
    for (const id of toDelete) {
      d.preKeys.delete(id);
      ops.push({ type: 'deletePreKey', preKeyId: id });
    }
    ops.push({ type: 'saveDeviceMeta', data: encodeDeviceState(d) });
    this.commitOrClearDevice('prekey_prune', 'NORMAL', ops);
    return toDelete.length;
  }

  private allActiveTrustedPeersAckedPreKey(targetPreKeyId: number): boolean {
    let sawAnyPeer = false;
    const seen = new Set<string>();
    for (const cid of this.storage.listChatIds()) seen.add(cid.toString());
    for (const cid of this.chats.keys()) seen.add(cid);
    for (const cidStr of seen) {
      const st = this.chat(BigInt(cidStr));
      if (st.protocolVersion < 2) continue;
      for (const p of st.knownDevices.values()) {
        if (!p.trusted || p.rejected) continue;
        sawAnyPeer = true;
        if (p.ackedMyPreKeyId < targetPreKeyId) return false;
      }
    }
    return sawAnyPeer;
  }

  buildAnnounce(chatId: bigint, needEpoch = false): string {
    const d = this.ensureInitialized();
    const pk = this.currentPreKeyMeta();
    return buildAnnounceV2({
      chatId,
      userId: d.ownerUid,
      deviceId: d.deviceId,
      created: this.clock(),
      capsLevel: CAPS_LEVEL_V2,
      flags: needEpoch ? ANNOUNCE_FLAG_NEED_EPOCH : 0,
      ed25519Pub: d.ed25519Pub,
      preKeyId: pk.preKeyId,
      preKeyCreated: pk.createdAt,
      x25519Pub: pk.x25519Pub,
      mlkemPub: pk.mlkemPub,
      ed25519Priv: d.ed25519Priv,
    });
  }

  buildVouch(chatId: bigint, verdict: number, targetUserId: bigint, targetDeviceId: bigint, targetEd25519: Uint8Array): string {
    const d = this.ensureInitialized();
    return buildVouchV2({
      chatId,
      userId: d.ownerUid,
      deviceId: d.deviceId,
      ed25519Pub: d.ed25519Pub,
      ed25519Priv: d.ed25519Priv,
      verdict,
      targetUserId,
      targetDeviceId,
      targetEd25519Pub: targetEd25519,
      created: this.clock(),
    });
  }

  // ---- Chat initialization & v1 -> v2 upgrade -------------------------------------------------

  chat(chatId: bigint): V2ChatState {
    const k = chatId.toString();
    let st = this.chats.get(k);
    if (st) return st;
    const raw = this.storage.loadChatMeta(chatId);
    if (raw) {
      const loaded = decodeChatState(raw);
      if (loaded && loaded.chatId === chatId) {
        this.chats.set(k, loaded);
        return loaded;
      }
    }
    st = {
      chatId,
      protocolVersion: 1,
      confirmNewDevices: false,
      v2ReadySince: 0n,
      v2UpgradedAt: 0n,
      maxEpochSeq: 0,
      hasTrustTail: true,
      migratedToChatId: 0n,
      legacyV1Keys: new Map(),
      seenEpochIds: new Map(),
      rotationTimestamps: [],
      knownDevices: new Map(),
      decisions: new Map(),
      excludedUsers: new Map(),
      presence: new Map(),
      heldKeys: [],
      pendingMembers: new Map(),
      pendingMembersAt: new Map(),
      epochs: new Map(),
    };
    this.chats.set(k, st);
    return st;
  }

  /**
   * Rebuilds trust for legacy v2 chat state saved without the T1 trust tail:
   * restores trust from v1 peers, moves unknown peers to pending, keeps rejections.
   */
  rebuildTrustFromV1IfLegacy(chatId: bigint, v1Peers: readonly V2PeerDevice[]): boolean {
    const st = this.chat(chatId);
    if (st.hasTrustTail) return false;
    const now = this.clock();
    const v1ByKey = new Map<string, V2PeerDevice>();
    for (const vp of v1Peers) {
      v1ByKey.set(`${vp.userId}:${vp.deviceId}`, vp);
    }
    for (const [k, p] of st.knownDevices.entries()) {
      const vp = v1ByKey.get(k);
      const matchesV1 = Boolean(vp && bytesEqual(vp.ed25519Pub, p.ed25519Pub));
      if (p.rejected || (matchesV1 && vp!.rejected)) {
        p.trusted = false;
        p.rejected = true;
        if (p.rejectedAt === 0n) p.rejectedAt = (matchesV1 && vp!.rejectedAt > 0n) ? vp!.rejectedAt : now;
        st.decisions.set(k, {
          userId: p.userId,
          deviceId: p.deviceId,
          verdict: VERDICT_REJECT,
          decidedAt: p.rejectedAt,
          sentAt: p.rejectedAt,
          local: true,
          targetIdentityHash: v2IdentityHash(p.userId, p.deviceId, p.ed25519Pub),
        });
      } else if (matchesV1 && vp!.trusted) {
        p.trusted = true;
        p.rejected = false;
      } else {
        p.trusted = false;
        p.rejected = false;
      }
    }
    pruneDecisions(st);
    st.hasTrustTail = true;
    return this.commitOrClearChat(chatId, 'rebuild_legacy_trust', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  initV1Chat(
    chatId: bigint,
    v1KeyId: number,
    v1Secret: Uint8Array,
    existingPeers?: readonly V2PeerDevice[],
    confirmNewDevices = false,
  ): void {
    this.ensureInitialized();
    const st = this.chat(chatId);
    if (st.protocolVersion < 2) {
      st.protocolVersion = 1;
      st.v2UpgradedAt = 0n;
    }
    st.confirmNewDevices = confirmNewDevices;
    if (v1Secret.length === KEY_BYTES) {
      st.legacyV1Keys.set(v1KeyId, v1Secret.slice());
    }
    if (existingPeers) {
      for (const p of existingPeers) {
        if (st.excludedUsers.has(p.userId)) continue;
        const pk = `${p.userId}:${p.deviceId}`;
        const cur = st.knownDevices.get(pk);
        if (!cur) {
          st.knownDevices.set(pk, { ...p });
        } else if (bytesEqual(cur.ed25519Pub, p.ed25519Pub)) {
          cur.trusted = p.trusted;
          cur.rejected = p.rejected;
          if (p.rejected && cur.rejectedAt === 0n) cur.rejectedAt = p.rejectedAt;
          cur.verified = cur.verified || p.verified;
          cur.capsLevel = Math.max(cur.capsLevel, p.capsLevel);
        }
      }
    }
    this.commitOrClearChat(chatId, 'chat_init_v1', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  initFreshV2Chat(chatId: bigint, confirmNewDevices = false): void {
    this.ensureInitialized();
    const st = this.chat(chatId);
    st.protocolVersion = 2;
    if (st.v2UpgradedAt === 0n) st.v2UpgradedAt = this.clock();
    st.confirmNewDevices = confirmNewDevices;
    this.commitOrClearChat(chatId, 'chat_init_v2', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  setConfirmNewDevices(chatId: bigint, enabled: boolean): void {
    const st = this.chat(chatId);
    st.confirmNewDevices = enabled;
    this.commitOrClearChat(chatId, 'set_confirm', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  /**
   * Records a peer's advertised capsLevel (e.g. from relay TYPE_HELLO) before its ANNOUNCE_V2 arrives.
   * This allows testing and handling peers that advertise level 4 without yet having a v2 pre-key.
   */
  notePeerCapsLevel(
    chatId: bigint,
    userId: bigint,
    deviceId: bigint,
    capsLevel: number,
    ed25519Pub?: Uint8Array,
    trusted = true,
  ): void {
    const d = this.ensureInitialized();
    if (userId === d.ownerUid && deviceId === d.deviceId) return;
    const st = this.chat(chatId);
    const k = `${userId}:${deviceId}`;
    const existing = st.knownDevices.get(k);
    if (existing) {
      if (capsLevel > existing.capsLevel) {
        existing.capsLevel = capsLevel;
        this.commitOrClearChat(chatId, 'note_peer_caps', 'NORMAL', [
          { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
        ]);
      }
      return;
    }
    if (!ed25519Pub || ed25519Pub.length !== ED25519_PUBLIC_BYTES || st.excludedUsers.has(userId)) return;
    st.knownDevices.set(k, {
      userId,
      deviceId,
      ed25519Pub: ed25519Pub.slice(),
      trusted: trusted && !st.confirmNewDevices && st.protocolVersion < 2,
      rejected: false,
      rejectedAt: 0n,
      verified: false,
      capsLevel,
      highestPreKeyId: 0,
      preKeyCreated: 0n,
      ackedMyPreKeyId: 0,
      firstSeenAt: this.clock(),
    });
    this.commitOrClearChat(chatId, 'note_peer_caps', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  /**
   * Evaluates v1 -> v2 upgrade: decoupled from archive backfill completeness,
   * but STRICTLY requires BOTH capsLevel >= CAPS_LEVEL_V2 AND a valid pre-key
   * on every active trusted peer so no device is silently excluded on upgrade.
   */
  checkV2Upgrade(chatId: bigint): boolean {
    const st = this.chat(chatId);
    if (st.protocolVersion >= 2) return true;
    let trustedCount = 0;
    for (const p of st.knownDevices.values()) {
      if (!p.trusted || p.rejected || st.excludedUsers.has(p.userId)) continue;
      trustedCount++;
      const hasPreKey = p.highestPreKeyId > 0
        && p.x25519Pub !== undefined
        && p.mlkemPub !== undefined
        && isValidX25519Public(p.x25519Pub)
        && isValidMlKemPublic(p.mlkemPub);
      if (p.capsLevel < CAPS_LEVEL_V2 || !hasPreKey) {
        if (st.v2ReadySince !== 0n) {
          st.v2ReadySince = 0n;
          this.commitOrClearChat(chatId, 'v2_ready_reset', 'NORMAL', [
            { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
          ]);
        }
        return false;
      }
    }
    if (trustedCount === 0) return false;
    const now = this.clock();
    if (st.v2ReadySince === 0n) {
      st.v2ReadySince = now;
      this.commitOrClearChat(chatId, 'v2_ready_timer', 'NORMAL', [
        { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
      ]);
    }
    if (now - st.v2ReadySince >= V2_UPGRADE_GRACE_SECONDS) {
      st.protocolVersion = 2;
      st.v2UpgradedAt = now;
      this.commitOrClearChat(chatId, 'v2_upgrade', 'NORMAL', [
        { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
      ]);
      return true;
    }
    return false;
  }

  /** Erases legacy v1 keys for this chat ONLY when already on v2 AND local archive backfill is complete. */
  maybePruneLegacyV1Keys(chatId: bigint): boolean {
    const st = this.chat(chatId);
    if (st.protocolVersion < 2 || st.legacyV1Keys.size === 0) return false;
    if (!this.storage.isDialogBackfillComplete(chatId)) return false;
    for (const k of st.legacyV1Keys.values()) k.fill(0);
    st.legacyV1Keys.clear();
    this.commitOrClearChat(chatId, 'prune_v1_keys', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
    return true;
  }

  /** Sending v1 is permanently disabled once protocolVersion >= 2. */
  canSendV1(chatId: bigint): boolean {
    return this.chat(chatId).protocolVersion < 2;
  }

  // ---- Control handlers -----------------------------------------------------------------------

  onAnnounceV2(chatId: bigint, wire: string, isDm: boolean, ctx: V2AnnounceContext = {}): V2ControlResult {
    const d = this.ensureInitialized();
    const ann = parseAnnounceV2(wire);
    if (!ann || ann.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_or_wrong_chat', needRotation: false, preKeyExpired: false };
    }
    if (ann.userId === d.ownerUid && ann.deviceId === d.deviceId) {
      return { accepted: true, reason: 'self', needRotation: false, preKeyExpired: false };
    }
    const st = this.chat(chatId);
    const now = this.clock();
    const k = `${ann.userId}:${ann.deviceId}`;
    const exAt = st.excludedUsers.get(ann.userId);
    if (exAt !== undefined) {
      // Telegram's word that they are back may still be on its way.
      return sentAtOf(ctx, ann.created, now) > exAt ? controlWaits('sender_excluded') : controlRefused('sender_excluded');
    }
    const seen = st.knownDevices.get(k);
    if (inDoubt(st, ann.userId) && !seen?.rejected) return controlWaits(V2_MEMBER_CHECK);
    if (ctx.fromRelay && !seen?.trusted && !seen?.rejected) {
      // Nothing is changed by it, or its copy in Telegram could not say who the device is any more.
      return controlRefused(V2_UNPROVEN);
    }
    const autoTrust = isDm && provenBy(ctx, ann.userId);
    const annIdHash = v2IdentityHash(ann.userId, ann.deviceId, ann.ed25519Pub);
    const dec = st.decisions.get(k);
    const decMatches = Boolean(dec && bytesEqual(dec.targetIdentityHash, annIdHash));
    const existing = st.knownDevices.get(k);
    if (existing) {
      if (!bytesEqual(existing.ed25519Pub, ann.ed25519Pub)) {
        return { accepted: false, reason: 'ed25519_pin_mismatch', needRotation: false, preKeyExpired: false };
      }
      if (existing.rejected || (decMatches && dec!.verdict === VERDICT_REJECT)) {
        if (!existing.rejected) {
          existing.trusted = false;
          existing.rejected = true;
          existing.rejectedAt = dec!.decidedAt;
          this.commitOrClearChat(chatId, 'announce_decision_reject', 'NORMAL', [
            { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
          ]);
        }
        return { accepted: false, reason: 'device_rejected', needRotation: false, preKeyExpired: false };
      }
      if (ann.preKeyId < existing.highestPreKeyId) {
        return { accepted: false, reason: 'prekey_rollback', needRotation: false, preKeyExpired: false };
      }
      if (ann.preKeyId === existing.highestPreKeyId) {
        if (existing.x25519Pub && (!bytesEqual(existing.x25519Pub, ann.x25519Pub) || !bytesEqual(existing.mlkemPub!, ann.mlkemPub))) {
          return { accepted: false, reason: 'prekey_mismatch_same_id', needRotation: false, preKeyExpired: false };
        }
      }
      let trustChanged = false;
      if (!existing.trusted) {
        if (decMatches && dec!.verdict === VERDICT_APPROVE) {
          existing.trusted = true;
          trustChanged = true;
        } else if (!decMatches && autoTrust && !st.confirmNewDevices) {
          existing.trusted = true;
          trustChanged = true;
        }
      }
      const upgraded = trustChanged
        || ann.preKeyId > existing.highestPreKeyId
        || ann.capsLevel > existing.capsLevel
        || !existing.x25519Pub;
      existing.highestPreKeyId = Math.max(existing.highestPreKeyId, ann.preKeyId);
      existing.preKeyCreated = ann.preKeyCreated;
      existing.x25519Pub = ann.x25519Pub.slice();
      existing.mlkemPub = ann.mlkemPub.slice();
      existing.capsLevel = Math.max(existing.capsLevel, ann.capsLevel);
      if (trustChanged) {
        this.drainHeldKeysForDeviceLocked(st, chatId, existing.userId, existing.deviceId);
      }
      const needsEpochFlag = (ann.flags & ANNOUNCE_FLAG_NEED_EPOCH) !== 0;
      const needRot = existing.trusted && (trustChanged || needsEpochFlag || !this.isInActiveEpoch(st, ann.userId, ann.deviceId, now));
      if (upgraded || needRot) {
        if (!this.commitOrClearChat(chatId, 'announce_update', 'NORMAL', [
          { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
        ])) {
          return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false };
        }
      }
      return { accepted: true, reason: 'updated', needRotation: needRot, preKeyExpired: false };
    }

    if (decMatches && dec!.verdict === VERDICT_REJECT) {
      const rejectedPeer: V2PeerDevice = {
        userId: ann.userId,
        deviceId: ann.deviceId,
        ed25519Pub: ann.ed25519Pub.slice(),
        trusted: false,
        rejected: true,
        rejectedAt: dec!.decidedAt,
        verified: false,
        capsLevel: ann.capsLevel,
        highestPreKeyId: ann.preKeyId,
        preKeyCreated: ann.preKeyCreated,
        x25519Pub: ann.x25519Pub.slice(),
        mlkemPub: ann.mlkemPub.slice(),
        ackedMyPreKeyId: 0,
        firstSeenAt: now,
      };
      st.knownDevices.set(k, rejectedPeer);
      if (!this.commitOrClearChat(chatId, 'announce_rejected_by_decision', 'NORMAL', [
        { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
      ])) {
        return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false };
      }
      return { accepted: false, reason: 'device_rejected', needRotation: false, preKeyExpired: false };
    }

    const trustedNew = decMatches
      ? dec!.verdict === VERDICT_APPROVE
      : (autoTrust && !st.confirmNewDevices);
    const fresh: V2PeerDevice = {
      userId: ann.userId,
      deviceId: ann.deviceId,
      ed25519Pub: ann.ed25519Pub.slice(),
      trusted: trustedNew,
      rejected: false,
      rejectedAt: 0n,
      verified: false,
      capsLevel: ann.capsLevel,
      highestPreKeyId: ann.preKeyId,
      preKeyCreated: ann.preKeyCreated,
      x25519Pub: ann.x25519Pub.slice(),
      mlkemPub: ann.mlkemPub.slice(),
      ackedMyPreKeyId: 0,
      firstSeenAt: now,
    };
    st.knownDevices.set(k, fresh);
    if (!this.commitOrClearChat(chatId, 'announce_new', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ])) {
      return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false };
    }
    return { accepted: true, reason: 'new_device', needRotation: fresh.trusted, preKeyExpired: false };
  }

  onVouchV2(chatId: bigint, wire: string, ctxOrAdmin: boolean | V2VouchContext): V2ControlResult {
    const d = this.ensureInitialized();
    const v = parseVouchV2(wire);
    if (!v || v.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_or_wrong_chat', needRotation: false, preKeyExpired: false };
    }
    const ctx: V2VouchContext = typeof ctxOrAdmin === 'boolean'
      ? { isDm: chatId > 0n, authorIsAdmin: chatId < 0n && ctxOrAdmin, targetIsAdmin: false }
      : ctxOrAdmin;

    // 1. Transport sender must match vouch author when known
    if (ctx.transportSenderUid !== undefined && ctx.transportSenderUid > 0n && v.userId !== ctx.transportSenderUid) {
      return { accepted: false, reason: 'sender_mismatch', needRotation: false, preKeyExpired: false };
    }
    // 2. Author and target cannot be the same device; target cannot be this device (both verdicts)
    if (v.userId === v.targetUserId && v.deviceId === v.targetDeviceId) {
      return { accepted: false, reason: 'self_vouch', needRotation: false, preKeyExpired: false };
    }
    if (v.targetUserId === d.ownerUid && v.targetDeviceId === d.deviceId) {
      return { accepted: false, reason: 'target_is_self', needRotation: false, preKeyExpired: false };
    }

    const st = this.chat(chatId);
    // Excluded author cannot vouch
    if (st.excludedUsers.has(v.userId)) {
      return { accepted: false, reason: 'author_excluded', needRotation: false, preKeyExpired: false };
    }

    // 3. Author MUST be a known, trusted, non-rejected device with matching pinned Ed25519 key (no exceptions)
    const sender = st.knownDevices.get(`${v.userId}:${v.deviceId}`);
    if (sender?.rejected) return controlRefused('untrusted_voucher');
    if (inDoubt(st, v.userId)) return controlWaits(V2_MEMBER_CHECK);
    if (ctx.fromRelay && !sender?.trusted) return controlWaits('held_untrusted_sender');
    if (!sender || !bytesEqual(sender.ed25519Pub, v.ed25519Pub) || !sender.trusted || sender.rejected) {
      return { accepted: false, reason: 'untrusted_voucher', needRotation: false, preKeyExpired: false };
    }

    const tk = `${v.targetUserId}:${v.targetDeviceId}`;
    const target = st.knownDevices.get(tk);
    if (target) {
      const expectedHash = v2IdentityHash(target.userId, target.deviceId, target.ed25519Pub);
      if (!bytesEqual(expectedHash, v.targetIdentityHash)) {
        return { accepted: false, reason: 'target_hash_mismatch', needRotation: false, preKeyExpired: false };
      }
    }

    // 4. Role & age authorization
    const isDm = ctx.isDm ?? (chatId > 0n);
    if (!isDm && ctx.adminsKnown === false) {
      const needsAdminRole = v.verdict === VERDICT_APPROVE || v.targetUserId !== v.userId;
      if (needsAdminRole) {
        return controlWaits('need_admin_role');
      }
    }
    const notOlderThanAuthor = !target || target.firstSeenAt >= sender.firstSeenAt;
    let authorized = false;
    if (isDm) {
      const validDmTarget = !ctx.dmPeerUid || ctx.dmPeerUid <= 0n
        || v.targetUserId === d.ownerUid || v.targetUserId === ctx.dmPeerUid;
      if (validDmTarget) {
        if (v.userId === d.ownerUid) {
          if (v.verdict === VERDICT_APPROVE) {
            authorized = true;
          } else {
            authorized = v.targetUserId !== d.ownerUid || notOlderThanAuthor;
          }
        } else if (v.targetUserId === v.userId) {
          authorized = v.verdict === VERDICT_APPROVE || notOlderThanAuthor;
        }
      }
    } else if (ctx.authorIsAdmin) {
      if (v.verdict === VERDICT_APPROVE) {
        authorized = true;
      } else {
        authorized = !ctx.targetIsAdmin || notOlderThanAuthor;
      }
    } else if (v.verdict === VERDICT_REJECT) {
      authorized = v.targetUserId === v.userId && notOlderThanAuthor;
    }

    if (!authorized) {
      return { accepted: false, reason: 'unauthorized_voucher', needRotation: false, preKeyExpired: false };
    }

    // 5. Timestamp validation & decision precedence
    const now = this.clock();
    if (v.created > now + VOUCH_FUTURE_SKEW_SECONDS) {
      return { accepted: false, reason: 'future_timestamp', needRotation: false, preKeyExpired: false };
    }

    const prev = st.decisions.get(tk);
    const approves = v.verdict === VERDICT_APPROVE;
    const sentAt = sentAtOf(ctx, v.created, now);
    const sameAgain = Boolean(prev && !ctx.fromRelay && !prev.local && prev.decidedAt === v.created && prev.verdict === v.verdict
      && bytesEqual(prev.targetIdentityHash, v.targetIdentityHash));
    if (approves && sentAt <= (st.presence.get(v.targetUserId)?.removedAt ?? 0n)) {
      if (!sameAgain) return controlRefused('stale_pre_removal_approval');
      // The mailbox could not tell how old it is
      st.decisions.delete(tk);
      const lost = Boolean(target?.trusted);
      if (target) target.trusted = false;
      if (!this.saveChat(st, 'vouch_burnt', 'FULL')) return controlRefused(V2_NOT_SAVED);
      return { accepted: true, reason: 'stale_pre_removal_approval', needRotation: lost, preKeyExpired: false };
    }
    if (approves && st.excludedUsers.has(v.targetUserId)) return controlWaits('target_excluded');
    if (approves && inDoubt(st, v.targetUserId)) return controlWaits(V2_MEMBER_CHECK);
    if (sameAgain && prev!.sentAt !== sentAt) {
      prev!.sentAt = sentAt;
      if (!this.saveChat(st, 'vouch_date', 'NORMAL')) return controlRefused(V2_NOT_SAVED);
    }
    if (prev && prev.local && prev.verdict === VERDICT_REJECT && v.verdict === VERDICT_APPROVE) {
      return { accepted: false, reason: 'local_reject_overrides', needRotation: false, preKeyExpired: false };
    }
    if (prev) {
      if (v.created < prev.decidedAt) {
        return { accepted: false, reason: 'stale_decision', needRotation: false, preKeyExpired: false };
      }
      if (v.created === prev.decidedAt) {
        if (!(v.verdict === VERDICT_REJECT && prev.verdict === VERDICT_APPROVE)) {
          return { accepted: false, reason: 'stale_decision', needRotation: false, preKeyExpired: false };
        }
      }
    }

    const keepLocalReject = Boolean(prev && prev.local && prev.verdict === VERDICT_REJECT && v.verdict === VERDICT_REJECT);
    st.decisions.set(tk, {
      userId: v.targetUserId,
      deviceId: v.targetDeviceId,
      verdict: v.verdict,
      decidedAt: v.created,
      sentAt,
      local: keepLocalReject,
      targetIdentityHash: v.targetIdentityHash.slice(),
    });
    pruneDecisions(st);

    if (v.verdict === VERDICT_APPROVE) {
      if (target) {
        target.trusted = true;
        target.rejected = false;
        target.rejectedAt = 0n;
        this.drainHeldKeysForDeviceLocked(st, chatId, target.userId, target.deviceId);
      }
      if (!this.commitOrClearChat(chatId, 'vouch_approve', 'NORMAL', [
        { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
      ])) {
        return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false };
      }
      return {
        accepted: true,
        reason: target ? 'approved' : 'approved_pending_device',
        needRotation: Boolean(target),
        preKeyExpired: false,
      };
    }

    if (target) {
      target.trusted = false;
      target.rejected = true;
      target.rejectedAt = v.created;
    }
    this.dropHeldKeysForDevice(st, v.targetUserId, v.targetDeviceId);
    if (!this.commitOrClearChat(chatId, 'vouch_reject', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ])) {
      return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false };
    }
    return {
      accepted: true,
      reason: target ? 'rejected' : 'rejected_pending_device',
      needRotation: Boolean(target),
      preKeyExpired: false,
    };
  }

  approveDevice(chatId: bigint, userId: bigint, deviceId: bigint, expectedEd25519?: Uint8Array): boolean {
    const st = this.chat(chatId);
    if (st.excludedUsers.has(userId)) return false;
    const k = `${userId}:${deviceId}`;
    const p = st.knownDevices.get(k);
    if (!p || (expectedEd25519 && !bytesEqual(p.ed25519Pub, expectedEd25519))) return false;
    const now = this.clock();
    p.trusted = true;
    p.rejected = false;
    p.rejectedAt = 0n;
    st.decisions.set(k, {
      userId,
      deviceId,
      verdict: VERDICT_APPROVE,
      decidedAt: now,
      sentAt: now,
      local: true,
      targetIdentityHash: v2IdentityHash(userId, deviceId, p.ed25519Pub),
    });
    pruneDecisions(st);
    this.drainHeldKeysForDeviceLocked(st, chatId, userId, deviceId);
    return this.commitOrClearChat(chatId, 'approve_local', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  /** Marks or clears local safety-code verification for a pinned v2 device, optionally requiring exact Ed25519 match. */
  setDeviceVerified(
    chatId: bigint,
    userId: bigint,
    deviceId: bigint,
    verified: boolean,
    expectedEd25519?: Uint8Array,
  ): boolean {
    const st = this.chat(chatId);
    const p = st.knownDevices.get(`${userId}:${deviceId}`);
    if (!p || p.rejected) return false;
    if (expectedEd25519 && !bytesEqual(p.ed25519Pub, expectedEd25519)) return false;
    if (p.verified === verified) return true;
    p.verified = verified;
    return this.commitOrClearChat(chatId, 'verify_local', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  rejectDevice(chatId: bigint, userId: bigint, deviceId: bigint): boolean {
    const st = this.chat(chatId);
    const k = `${userId}:${deviceId}`;
    const p = st.knownDevices.get(k);
    if (!p) return false;
    const now = this.clock();
    p.trusted = false;
    p.rejected = true;
    p.rejectedAt = now;
    st.decisions.set(k, {
      userId,
      deviceId,
      verdict: VERDICT_REJECT,
      decidedAt: now,
      sentAt: now,
      local: true,
      targetIdentityHash: v2IdentityHash(userId, deviceId, p.ed25519Pub),
    });
    pruneDecisions(st);
    this.dropHeldKeysForDevice(st, userId, deviceId);
    return this.commitOrClearChat(chatId, 'reject_local', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  /** Removes a device that left the chat/group so existing epochs containing it are no longer sendable. */
  removeDevice(chatId: bigint, userId: bigint, deviceId: bigint): boolean {
    const st = this.chat(chatId);
    if (!st.knownDevices.delete(`${userId}:${deviceId}`)) return false;
    this.dropHeldKeysForDevice(st, userId, deviceId);
    return this.commitOrClearChat(chatId, 'remove_device', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  /**
   * Telegram says this person left the group or was taken out at that time. The message may be old and the one about their
   * return not read yet, so nothing is taken from them before the server has answered, see `onServerSays`.
   */
  noteLeft(chatId: bigint, userId: bigint, at: bigint): V2PresenceTodo {
    const d = this.ensureInitialized();
    if (userId <= 0n || userId === d.ownerUid || at <= 0n) return NOTHING_TO_DO;
    const st = this.chat(chatId);
    const cur = st.presence.get(userId);
    if (cur && (at < cur.joinedAt || at <= cur.removedAt || at <= cur.doubtAt)) return isDoubtful(cur) ? ASK_ONLY : NOTHING_TO_DO;
    const p = presenceOf(st, userId);
    let todo: V2PresenceTodo;
    if (at === p.joinedAt) { // which was first cannot be told
      p.doubtAt = 0n;
      todo = { ask: true, newKey: takeOut(st, userId, p, at), cleared: false };
    } else if (hasSomethingOf(st, userId)) {
      p.doubtAt = at;
      todo = ASK_ONLY;
    } else {
      takeOut(st, userId, p, at); // there is nothing to lose
      todo = NOTHING_TO_DO;
    }
    return this.saveChat(st, 'user_left', 'FULL') ? todo : ASK_ONLY;
  }

  /** Telegram says this person joined at that time. */
  noteJoined(chatId: bigint, userId: bigint, at: bigint): V2PresenceTodo {
    if (userId <= 0n || at <= 0n) return NOTHING_TO_DO;
    const st = this.chat(chatId);
    const p = presenceOf(st, userId);
    if (at <= p.joinedAt) return NOTHING_TO_DO;
    const stood = isOut(p) || isDoubtful(p);
    p.joinedAt = at;
    let ask = false;
    let newKey = false;
    if (p.doubtAt === at) { // which was first cannot be told
      p.doubtAt = 0n;
      newKey = takeOut(st, userId, p, at);
      ask = true;
    } else if (p.doubtAt < at) {
      p.doubtAt = 0n;
    }
    refreshOut(st, userId);
    trimJoins(st, userId);
    const saved = this.saveChat(st, 'user_joined', 'NORMAL');
    return { ask, newKey, cleared: saved && stood && !isOut(p) && !isDoubtful(p) };
  }

  /**
   * The answer of the server to the question whether this person is in the group. What counts is when it was asked: an
   * answer that was on its way when they left says nothing.
   */
  onServerSays(chatId: bigint, userId: bigint, answer: V2ServerAnswer, askedAt: bigint): V2PresenceTodo {
    const d = this.ensureInitialized();
    if (userId <= 0n || userId === d.ownerUid || askedAt <= 0n) return NOTHING_TO_DO;
    const st = this.chat(chatId);
    const p = st.presence.get(userId);
    if (!p || (!isOut(p) && !isDoubtful(p))) return NOTHING_TO_DO;
    if (askedAt <= p.removedAt || askedAt <= p.doubtAt) return ASK_ONLY;
    let newKey = false;
    if (answer === 'present') {
      if (askedAt > p.joinedAt) p.joinedAt = askedAt;
      p.doubtAt = 0n;
      refreshOut(st, userId);
    } else if (answer === 'nothing_but_wrote' || (answer === 'nothing' && isDoubtful(p))) {
      const at = p.doubtAt > p.removedAt ? p.doubtAt : p.removedAt;
      p.removedAt = at;
      p.joinedAt = at + 1n;
      p.doubtAt = 0n;
      refreshOut(st, userId);
      newKey = dropTrust(st, userId, at);
    } else if (isDoubtful(p)) {
      const at = p.doubtAt;
      p.doubtAt = 0n;
      newKey = takeOut(st, userId, p, at);
    } else {
      return NOTHING_TO_DO;
    }
    return this.saveChat(st, 'server_says', 'FULL') ? { ask: false, newKey, cleared: true } : ASK_ONLY;
  }

  /** True if the server did not say whether they are in the group and nothing is known since. */
  isUserUnsaid(chatId: bigint, userId: bigint): boolean {
    const p = this.chat(chatId).presence.get(userId);
    return Boolean(p && p.removedAt > 0n && p.joinedAt === p.removedAt + 1n);
  }

  /** People the server has to be asked about. While there are any, nothing is sent and no key is made. */
  usersInDoubt(chatId: bigint): bigint[] {
    return usersInDoubt(this.chat(chatId));
  }

  /** True if somebody who may read this chat has no key for sending: a new one is due. */
  needsNewEpoch(chatId: bigint): boolean {
    const d = this.ensureInitialized();
    const st = this.chat(chatId);
    if (st.protocolVersion < 2) return false;
    const now = this.clock();
    let others = false;
    let missing = false;
    for (const p of st.knownDevices.values()) {
      if (!p.trusted || p.rejected || p.highestPreKeyId <= 0 || !p.x25519Pub) continue;
      if (p.userId !== d.ownerUid) others = true;
      if (!this.isInActiveEpoch(st, p.userId, p.deviceId, now)) missing = true;
    }
    return others && missing;
  }

  private saveChat(st: V2ChatState, label: string, durability: 'NORMAL' | 'FULL'): boolean {
    return this.commitOrClearChat(st.chatId, label, durability, [
      { type: 'saveChatMeta', chatId: st.chatId, data: encodeChatState(st) },
    ]);
  }

  /** True if this person has devices or approvals here, so that something would be lost with them. */
  hasSomethingOf(chatId: bigint, userId: bigint): boolean {
    return hasSomethingOf(this.chat(chatId), userId);
  }

  isUserExcluded(chatId: bigint, userId: bigint): bigint | undefined {
    return this.chat(chatId).excludedUsers.get(userId);
  }

  /** One-time atomic migration of a v2 basic group to a supergroup (merges stricter trust, preserves traces/decisions). */
  migrateGroupToSupergroup(fromChatId: bigint, toChatId: bigint): { migrated: boolean; shouldRotate: boolean } {
    const d = this.ensureInitialized();
    if (fromChatId >= 0n || toChatId >= 0n || fromChatId === toChatId) {
      return { migrated: false, shouldRotate: false };
    }
    const oldCs = this.chat(fromChatId);
    if (oldCs.migratedToChatId !== 0n || oldCs.protocolVersion < 2) {
      return { migrated: false, shouldRotate: false };
    }
    const now = this.clock();
    const newCs = this.chat(toChatId);
    newCs.protocolVersion = 2;
    if (newCs.v2UpgradedAt === 0n) newCs.v2UpgradedAt = now;
    newCs.confirmNewDevices = newCs.confirmNewDevices || oldCs.confirmNewDevices;

    // 1. Merge what Telegram said about people: the later of each
    for (const [uid, old] of oldCs.presence.entries()) {
      const p = presenceOf(newCs, uid);
      if (old.joinedAt > p.joinedAt) p.joinedAt = old.joinedAt;
      if (old.removedAt > p.removedAt) p.removedAt = old.removedAt;
      if (old.doubtAt > p.doubtAt) p.doubtAt = old.doubtAt;
      if (!isDoubtful(p)) p.doubtAt = 0n;
      if (isOut(p)) takeOut(newCs, uid, p, p.removedAt);
      else refreshOut(newCs, uid);
    }

    // 2. Merge decisions (stricter / local reject wins)
    for (const [k, dec] of oldCs.decisions.entries()) {
      if (newCs.excludedUsers.has(dec.userId) && dec.verdict !== VERDICT_REJECT) continue;
      const cur = newCs.decisions.get(k);
      if (!cur) {
        newCs.decisions.set(k, {
          userId: dec.userId,
          deviceId: dec.deviceId,
          verdict: dec.verdict,
          decidedAt: dec.decidedAt,
          sentAt: dec.sentAt,
          local: dec.local,
          targetIdentityHash: dec.targetIdentityHash.slice(),
        });
      } else if (cur.verdict === VERDICT_REJECT && dec.verdict === VERDICT_APPROVE) {
        // Keep stricter rejection in new group
      } else if (dec.verdict === VERDICT_REJECT && cur.verdict !== VERDICT_REJECT) {
        newCs.decisions.set(k, {
          userId: dec.userId,
          deviceId: dec.deviceId,
          verdict: dec.verdict,
          decidedAt: dec.decidedAt > cur.decidedAt ? dec.decidedAt : cur.decidedAt,
          sentAt: dec.sentAt > cur.sentAt ? dec.sentAt : cur.sentAt,
          local: cur.local || dec.local,
          targetIdentityHash: dec.targetIdentityHash.slice(),
        });
      } else if (dec.decidedAt > cur.decidedAt || (dec.local && !cur.local && dec.verdict === cur.verdict)) {
        newCs.decisions.set(k, {
          userId: dec.userId,
          deviceId: dec.deviceId,
          verdict: dec.verdict,
          decidedAt: dec.decidedAt,
          sentAt: dec.sentAt > cur.sentAt ? dec.sentAt : cur.sentAt,
          local: cur.local || dec.local,
          targetIdentityHash: dec.targetIdentityHash.slice(),
        });
      }
    }
    pruneDecisions(newCs);

    // 3. Merge devices: add missing; on conflict stricter wins (excluded > rejected > pending > trusted)
    for (const [k, oldP] of oldCs.knownDevices.entries()) {
      if (oldP.userId === d.ownerUid && oldP.deviceId === d.deviceId) continue;
      if (newCs.excludedUsers.has(oldP.userId)) continue;
      const dec = newCs.decisions.get(k);
      const decMatches = Boolean(dec && bytesEqual(dec.targetIdentityHash, v2IdentityHash(oldP.userId, oldP.deviceId, oldP.ed25519Pub)));
      const cur = newCs.knownDevices.get(k);
      if (!cur) {
        const isRej = oldP.rejected || (decMatches && dec!.verdict === VERDICT_REJECT);
        newCs.knownDevices.set(k, {
          userId: oldP.userId,
          deviceId: oldP.deviceId,
          ed25519Pub: oldP.ed25519Pub.slice(),
          trusted: !isRej && oldP.trusted,
          rejected: isRej,
          rejectedAt: isRej ? (oldP.rejectedAt || dec?.decidedAt || now) : 0n,
          verified: !isRej && oldP.verified,
          capsLevel: oldP.capsLevel,
          highestPreKeyId: oldP.highestPreKeyId,
          preKeyCreated: oldP.preKeyCreated,
          x25519Pub: oldP.x25519Pub?.slice(),
          mlkemPub: oldP.mlkemPub?.slice(),
          ackedMyPreKeyId: 0,
          firstSeenAt: oldP.firstSeenAt,
        });
      } else if (bytesEqual(cur.ed25519Pub, oldP.ed25519Pub)) {
        const mergedRej = cur.rejected || oldP.rejected || (decMatches && dec!.verdict === VERDICT_REJECT);
        const mergedTrusted = !mergedRej && cur.trusted && oldP.trusted;
        cur.rejected = mergedRej;
        cur.trusted = mergedTrusted;
        if (mergedRej && cur.rejectedAt === 0n) {
          cur.rejectedAt = oldP.rejectedAt || dec?.decidedAt || now;
        }
        cur.capsLevel = Math.max(cur.capsLevel, oldP.capsLevel);
        if (oldP.highestPreKeyId > cur.highestPreKeyId && oldP.x25519Pub && oldP.mlkemPub) {
          cur.highestPreKeyId = oldP.highestPreKeyId;
          cur.preKeyCreated = oldP.preKeyCreated;
          cur.x25519Pub = oldP.x25519Pub.slice();
          cur.mlkemPub = oldP.mlkemPub.slice();
        }
      }
    }

    // A rejection holds for the device whichever of the two groups it was known in
    for (const [k, p] of newCs.knownDevices.entries()) {
      const dec = newCs.decisions.get(k);
      if (p.rejected || !dec || dec.verdict !== VERDICT_REJECT) continue;
      if (!bytesEqual(dec.targetIdentityHash, v2IdentityHash(p.userId, p.deviceId, p.ed25519Pub))) continue;
      p.trusted = false;
      p.rejected = true;
      p.rejectedAt = dec.decidedAt;
    }

    // 4. Write migratedTo marker and copied new group state in ONE atomic transaction
    oldCs.migratedToChatId = toChatId;
    let ok = false;
    try {
      ok = this.storage.commitBatch('supergroup_migrate_v2', 'FULL', [
        { type: 'saveChatMeta', chatId: fromChatId, data: encodeChatState(oldCs) },
        { type: 'saveChatMeta', chatId: toChatId, data: encodeChatState(newCs) },
      ]);
    } catch (err) {
      this.chats.delete(fromChatId.toString());
      this.chats.delete(toChatId.toString());
      throw err;
    }
    if (!ok) {
      this.chats.delete(fromChatId.toString());
      this.chats.delete(toChatId.toString());
      return { migrated: false, shouldRotate: false };
    }
    const shouldRotate = !this.hasSendableOrPendingCleanEpoch(toChatId);
    return { migrated: true, shouldRotate };
  }

  onMembersV2(chatId: bigint, wire: string, ctx?: V2MembersContext): V2ControlResult {
    const d = this.ensureInitialized();
    const pkt = parseMembersV2(wire);
    if (!pkt || pkt.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_members', needRotation: false, preKeyExpired: false };
    }
    if (ctx?.transportSenderUid !== undefined && ctx.transportSenderUid > 0n && pkt.senderUserId !== ctx.transportSenderUid) {
      return { accepted: false, reason: 'sender_mismatch', needRotation: false, preKeyExpired: false };
    }
    const st = this.chat(chatId);
    if (st.excludedUsers.has(pkt.senderUserId)) {
      return { accepted: false, reason: 'sender_excluded', needRotation: false, preKeyExpired: false };
    }
    const isDm = ctx?.isDm ?? (chatId > 0n);
    if (isDm && !areValidDmMembers(pkt.members, d.ownerUid, ctx?.dmPeerUid)) {
      return { accepted: false, reason: 'dm_foreign_member', needRotation: false, preKeyExpired: false };
    }
    const isSelfSender = pkt.senderUserId === d.ownerUid && pkt.senderDeviceId === d.deviceId;
    if (!isSelfSender) {
      const sk = `${pkt.senderUserId}:${pkt.senderDeviceId}`;
      const sender = st.knownDevices.get(sk);
      const dec = st.decisions.get(sk);
      const decMatches = Boolean(dec && bytesEqual(dec.targetIdentityHash, v2IdentityHash(pkt.senderUserId, pkt.senderDeviceId, pkt.senderEd25519)));
      if (sender && !bytesEqual(sender.ed25519Pub, pkt.senderEd25519)) {
        return { accepted: false, reason: 'sender_pin_mismatch', needRotation: false, preKeyExpired: false };
      }
      if ((sender && sender.rejected) || (decMatches && dec!.verdict === VERDICT_REJECT)) {
        return { accepted: false, reason: 'sender_rejected', needRotation: false, preKeyExpired: false };
      }
      if (inDoubt(st, pkt.senderUserId)) return controlWaits(V2_MEMBER_CHECK, pkt.epochId);
      const isTrusted = Boolean((sender && sender.trusted && !sender.rejected) || (decMatches && dec!.verdict === VERDICT_APPROVE));
      if (ctx?.fromRelay && !sender?.trusted) return controlWaits('held_untrusted_sender', pkt.epochId);
      if (!isTrusted) {
        const hasAnyChatKey = st.legacyV1Keys.size > 0 || Boolean(ctx?.hasExternalV1Keys)
          || st.epochs.size > 0 || st.seenEpochIds.size > 0 || st.maxEpochSeq > 0;
        if (isDm) {
          const validDmSender = !ctx?.dmPeerUid || ctx.dmPeerUid <= 0n
            || pkt.senderUserId === d.ownerUid || pkt.senderUserId === ctx.dmPeerUid;
          if (!validDmSender || st.confirmNewDevices) {
            return { accepted: false, reason: 'untrusted_sender', needRotation: false, preKeyExpired: false };
          }
        } else {
          if (ctx?.adminsKnown === false && !hasAnyChatKey && !st.confirmNewDevices) {
            return controlWaits('need_admin_role');
          }
          const allowedFirstAdmin = Boolean(ctx?.senderIsAdmin) && !hasAnyChatKey && !st.confirmNewDevices;
          if (!allowedFirstAdmin) {
            return { accepted: false, reason: 'untrusted_sender', needRotation: false, preKeyExpired: false };
          }
        }
      }
    }

    const now = this.clock();
    // Prune expired entries (> 24h)
    for (const [h, ts] of Array.from(st.pendingMembersAt.entries())) {
      if (now - ts > PENDING_MEMBERS_TTL_SECONDS) {
        st.pendingMembersAt.delete(h);
        st.pendingMembers.delete(h);
      }
    }
    const mHashHex = toHex(pkt.membersHash);
    st.pendingMembers.set(mHashHex, pkt.members);
    st.pendingMembersAt.set(mHashHex, now);
    while (st.pendingMembers.size > MAX_PENDING_MEMBERS_PER_CHAT) {
      let oldestKey: string | undefined;
      let oldestTs = 0n;
      for (const h of st.pendingMembers.keys()) {
        const ts = st.pendingMembersAt.get(h) ?? 0n;
        if (oldestKey === undefined || ts < oldestTs) {
          oldestKey = h;
          oldestTs = ts;
        }
      }
      if (!oldestKey) break;
      st.pendingMembers.delete(oldestKey);
      st.pendingMembersAt.delete(oldestKey);
    }
    if (!this.commitOrClearChat(chatId, 'members_buffer', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ])) {
      return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    return { accepted: true, reason: 'buffered', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
  }

  // ---- Epoch rotation, atomic outbox & reception ----------------------------------------------

  rotateEpoch(chatId: bigint, bypassRateLimit = false, isSelfChat = false): V2RotateResult {
    const d = this.ensureInitialized();
    const st = this.chat(chatId);
    if (st.protocolVersion < 2) {
      return { ok: false, reason: 'not_on_v2', epochSeq: 0, packets: [], skippedDevicesWithoutPreKey: [] };
    }
    const now = this.clock();
    st.rotationTimestamps = st.rotationTimestamps.filter((ts) => now - ts <= 86400n);
    if (usersInDoubt(st).length > 0) {
      return { ok: false, reason: V2_MEMBER_CHECK, epochSeq: 0, packets: [], skippedDevicesWithoutPreKey: [] };
    }
    if (!bypassRateLimit && st.rotationTimestamps.length >= MAX_ROTATIONS_PER_DAY) {
      return { ok: false, reason: 'rate_limited', epochSeq: 0, packets: [], skippedDevicesWithoutPreKey: [] };
    }

    const membersList: V2Member[] = [this.selfMember()];
    const recipients: V2RecipientPreKey[] = [];
    const skippedNoPk: string[] = [];
    let hasOtherUserRecipient = false;
    for (const p of st.knownDevices.values()) {
      if (!p.trusted || p.rejected || st.excludedUsers.has(p.userId)) continue;
      if (p.userId === d.ownerUid && p.deviceId === d.deviceId) continue;
      if (p.highestPreKeyId <= 0 || !p.x25519Pub || !p.mlkemPub) {
        skippedNoPk.push(`${p.userId}:${p.deviceId}`);
        continue;
      }
      membersList.push({ userId: p.userId, deviceId: p.deviceId, ed25519Pub: p.ed25519Pub });
      recipients.push({
        userId: p.userId,
        deviceId: p.deviceId,
        preKeyId: p.highestPreKeyId,
        x25519Pub: p.x25519Pub,
        mlkemPub: p.mlkemPub,
      });
      if (p.userId !== d.ownerUid) hasOtherUserRecipient = true;
    }
    if (!isSelfChat && !hasOtherUserRecipient) {
      return {
        ok: false,
        reason: 'no_trusted_recipients',
        epochSeq: 0,
        packets: [],
        skippedDevicesWithoutPreKey: skippedNoPk,
      };
    }
    const canonical = canonicalMembers(membersList);
    const newSeq = st.maxEpochSeq + 1;
    const epochSecret = randomBytes(KEY_BYTES);
    const myPk = this.currentPreKeyMeta();
    const membersHash = computeMembersHash(canonical);
    const epochId = computeEpochId(chatId, newSeq, now, d.ownerUid, d.deviceId, membersHash, epochSecret);

    const packets = buildKeysV2Packets({
      chatId,
      senderUserId: d.ownerUid,
      senderDeviceId: d.deviceId,
      senderEd25519Pub: d.ed25519Pub,
      senderEd25519Priv: d.ed25519Priv,
      senderCapsLevel: CAPS_LEVEL_V2,
      senderPreKeyId: myPk.preKeyId,
      senderPreKeyCreated: myPk.createdAt,
      senderX25519Pub: myPk.x25519Pub,
      senderMlKemPub: myPk.mlkemPub,
      epochSeq: newSeq,
      epochCreated: now,
      epochSecret,
      canonicalMembers: canonical,
      recipients,
    });

    const ep = this.buildEpochState(
      chatId, epochId, newSeq, now, now, d.ownerUid, d.deviceId, membersHash, canonical, epochSecret, false, packets,
    );
    epochSecret.fill(0);

    installEpochLocked(st, ep, now);
    st.rotationTimestamps.push(now);
    if (!this.commitOrClearChat(chatId, 'epoch_rotate', 'FULL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ])) {
      return {
        ok: false,
        reason: 'storage_commit_failed',
        epochSeq: 0,
        packets: [],
        skippedDevicesWithoutPreKey: skippedNoPk,
      };
    }
    return {
      ok: true,
      reason: 'ok',
      epochId,
      epochSeq: newSeq,
      packets,
      skippedDevicesWithoutPreKey: skippedNoPk,
    };
  }

  /** Returns all epochs in this chat whose KEYS_V2 packets have not yet been confirmed sent. */
  pendingEpochPackets(chatId: bigint): V2PendingEpochOutbox[] {
    const st = this.chat(chatId);
    const out: V2PendingEpochOutbox[] = [];
    for (const ep of st.epochs.values()) {
      if (ep.pendingKeyPackets.length > 0) {
        out.push({ epochId: ep.epochId.slice(), epochSeq: ep.epochSeq, packets: [...ep.pendingKeyPackets] });
      }
    }
    out.sort((a, b) => a.epochSeq - b.epochSeq);
    return out;
  }

  /** Removes ONE confirmed MEMBERS_V2 / KEYS_V2 packet from pendingKeyPackets; epoch activates only once empty. */
  confirmEpochPacketSent(chatId: bigint, epochId: Uint8Array, packetWire: string): boolean {
    if (!packetWire) return false;
    const st = this.chat(chatId);
    const ep = st.epochs.get(toHex(epochId));
    if (!ep || ep.pendingKeyPackets.length === 0) return false;
    const idx = ep.pendingKeyPackets.indexOf(packetWire);
    if (idx < 0) return false;
    ep.pendingKeyPackets.splice(idx, 1);
    return this.commitOrClearChat(chatId, 'epoch_packet_sent', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ]);
  }

  onKeysV2(chatId: bigint, wire: string, allowTofuOrCtx: boolean | V2KeysContext): V2ControlResult {
    const st = this.chat(chatId);
    const ctx: V2KeysContext = typeof allowTofuOrCtx === 'boolean'
      ? { isDm: chatId > 0n, senderIsAdmin: chatId < 0n && allowTofuOrCtx }
      : allowTofuOrCtx;
    return this.applyKeysV2Locked(st, chatId, wire, ctx, undefined, true);
  }

  private applyKeysV2Locked(
    st: V2ChatState,
    chatId: bigint,
    wire: string,
    ctx: V2KeysContext,
    preloadedMembers: V2Member[] | undefined,
    commitNow: boolean,
  ): V2ControlResult {
    const d = this.ensureInitialized();
    const pkt = parseKeysV2(wire, d.ownerUid, d.deviceId, (id) => this.loadPreKeySecret(id));
    if (!pkt || pkt.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_or_wrong_chat', needRotation: false, preKeyExpired: false };
    }
    if (ctx.transportSenderUid !== undefined && ctx.transportSenderUid > 0n && pkt.senderUserId !== ctx.transportSenderUid) {
      pkt.epochSecretForMe?.fill(0);
      return { accepted: false, reason: 'sender_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (st.excludedUsers.has(pkt.senderUserId)) {
      pkt.epochSecretForMe?.fill(0);
      return { accepted: false, reason: 'sender_excluded', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }

    const now = this.clock();
    const isDm = ctx.isDm ?? (chatId > 0n);
    const sk = `${pkt.senderUserId}:${pkt.senderDeviceId}`;
    const isSelfSender = pkt.senderUserId === d.ownerUid && pkt.senderDeviceId === d.deviceId;
    const senderIdHash = v2IdentityHash(pkt.senderUserId, pkt.senderDeviceId, pkt.senderEd25519);
    const senderDec = st.decisions.get(sk);
    const senderDecMatches = Boolean(senderDec && bytesEqual(senderDec.targetIdentityHash, senderIdHash));
    let senderPeer = !isSelfSender ? st.knownDevices.get(sk) : undefined;

    if (!isSelfSender) {
      if (senderPeer) {
        if (!bytesEqual(senderPeer.ed25519Pub, pkt.senderEd25519)) {
          pkt.epochSecretForMe?.fill(0);
          return { accepted: false, reason: 'sender_pin_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
        if (senderPeer.rejected || (senderDecMatches && senderDec!.verdict === VERDICT_REJECT)) {
          pkt.epochSecretForMe?.fill(0);
          return { accepted: false, reason: 'sender_rejected', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
      } else if (senderDecMatches && senderDec!.verdict === VERDICT_REJECT) {
        pkt.epochSecretForMe?.fill(0);
        return { accepted: false, reason: 'sender_rejected', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
      }
      if (inDoubt(st, pkt.senderUserId)) {
        pkt.epochSecretForMe?.fill(0);
        return controlWaits(V2_MEMBER_CHECK, pkt.epochId);
      }
    }

    const epHex = toHex(pkt.epochId);
    if (st.seenEpochIds.has(epHex)) {
      pkt.epochSecretForMe?.fill(0);
      return { accepted: false, reason: 'epoch_replay', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    // Expiry is checked against min(now, lastSyncedAt) so a phone offline >= 31 days still accepts epochs sealed to its surviving pre-key!
    const refTime = d.lastSyncedAt < now ? d.lastSyncedAt : now;
    if (refTime - pkt.epochCreated > EPOCH_KEEP_SECONDS) {
      pkt.epochSecretForMe?.fill(0);
      return { accepted: false, reason: 'epoch_expired', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (st.maxEpochSeq > 0 && pkt.epochSeq > st.maxEpochSeq + MAX_EPOCH_SEQ_JUMP) {
      pkt.epochSecretForMe?.fill(0);
      return { accepted: false, reason: 'epoch_seq_jump', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (!pkt.myEntryFound) {
      pkt.epochSecretForMe?.fill(0);
      return { accepted: false, reason: 'not_for_me', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (!pkt.epochSecretForMe) {
      const missingPreKey = !d.preKeys.has(pkt.matchedPreKeyId);
      return {
        accepted: false,
        reason: missingPreKey ? 'prekey_expired' : 'unwrap_failed',
        needRotation: missingPreKey,
        preKeyExpired: missingPreKey,
        epochId: pkt.epochId,
      };
    }

    const members = pkt.inlineMembers ?? preloadedMembers ?? st.pendingMembers.get(toHex(pkt.membersHash));
    if (!members) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'missing_members_list', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (!isCanonicalOrder(members) || !bytesEqual(computeMembersHash(members), pkt.membersHash)) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'members_hash_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (isDm && !areValidDmMembers(members, d.ownerUid, ctx.dmPeerUid)) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'dm_foreign_member', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }

    const myIdx = findMemberIndex(members, d.ownerUid, d.deviceId, d.ed25519Pub);
    if (myIdx < 0) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'self_not_in_D', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    // CRITICAL: epoch creator MUST appear in D with the exact same Ed25519 key!
    const creatorIdx = findMemberIndex(members, pkt.senderUserId, pkt.senderDeviceId, pkt.senderEd25519);
    if (creatorIdx < 0) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'creator_not_in_D', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }

    // Validate member pins BEFORE mutating st.knownDevices
    for (const m of members) {
      if (m.userId === d.ownerUid && m.deviceId === d.deviceId) continue;
      const known = st.knownDevices.get(`${m.userId}:${m.deviceId}`);
      if (known && !bytesEqual(known.ed25519Pub, m.ed25519Pub)) {
        pkt.epochSecretForMe.fill(0);
        return { accepted: false, reason: 'member_pin_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
      }
    }

    const creatorWasPreviouslyTrusted = isSelfSender
      || Boolean(senderPeer && senderPeer.trusted && !senderPeer.rejected);
    // The mailbox does not say who a packet is from: a device that is not trusted yet does not become trusted by it
    const hasApprovedDecision = !ctx.fromRelay && Boolean(senderDecMatches && senderDec!.verdict === VERDICT_APPROVE);
    const hadLegacyV1 = st.legacyV1Keys.size > 0 || Boolean(ctx.hasExternalV1Keys);
    const hasAnyChatKey = hadLegacyV1 || st.epochs.size > 0 || st.seenEpochIds.size > 0 || st.maxEpochSeq > 0;
    let hadOtherTrustedBefore = false;
    for (const p of st.knownDevices.values()) {
      if (p.trusted && !p.rejected) {
        hadOtherTrustedBefore = true;
        break;
      }
    }

    // Decide whether admin role is required before accepting/holding in a group
    if (!isDm && ctx.adminsKnown === false && (creatorWasPreviouslyTrusted || !ctx.fromRelay)) {
      const needsFirstJoinAdminCheck = !creatorWasPreviouslyTrusted && !hasApprovedDecision
        && !hasAnyChatKey && !st.confirmNewDevices;
      let hasUnknownForeignMember = false;
      if (creatorWasPreviouslyTrusted || hasApprovedDecision) {
        for (const m of members) {
          if (m.userId === d.ownerUid || st.excludedUsers.has(m.userId)) continue;
          const mk = `${m.userId}:${m.deviceId}`;
          if (st.knownDevices.has(mk)) continue;
          const mDec = st.decisions.get(mk);
          const mDecMatches = Boolean(mDec && bytesEqual(mDec.targetIdentityHash, v2IdentityHash(m.userId, m.deviceId, m.ed25519Pub)));
          if (!mDecMatches) {
            hasUnknownForeignMember = true;
            break;
          }
        }
      }
      if (needsFirstJoinAdminCheck || hasUnknownForeignMember) {
        pkt.epochSecretForMe.fill(0);
        return controlWaits('need_admin_role', pkt.epochId);
      }
    }

    // Decide whether the sender is trusted to install this epoch immediately, or must be held pending approval
    let creatorAutoTrusted = false;
    if (!creatorWasPreviouslyTrusted && !ctx.fromRelay) {
      if (hasApprovedDecision) {
        creatorAutoTrusted = true;
      } else if (isDm) {
        creatorAutoTrusted = !st.confirmNewDevices && provenBy(ctx, pkt.senderUserId);
      } else {
        // Group: unknown/pending admin device accepted without prompt ONLY on first join (no v1/v2 keys yet)
        creatorAutoTrusted = Boolean(ctx.senderIsAdmin) && !hasAnyChatKey && !st.confirmNewDevices;
      }
    }

    if (!creatorWasPreviouslyTrusted && !creatorAutoTrusted) {
      // Register sender as pending (if not already known) and hold the KEYS_V2 packet until approved
      pkt.epochSecretForMe.fill(0);
      if (ctx.fromRelay) {
        // Nothing is changed by it: the device itself is known only from Telegram
      } else if (!senderPeer) {
        st.knownDevices.set(sk, {
          userId: pkt.senderUserId,
          deviceId: pkt.senderDeviceId,
          ed25519Pub: pkt.senderEd25519.slice(),
          trusted: false,
          rejected: false,
          rejectedAt: 0n,
          verified: false,
          capsLevel: pkt.senderCapsLevel,
          highestPreKeyId: pkt.senderPreKeyId,
          preKeyCreated: pkt.senderPreKeyCreated,
          x25519Pub: pkt.senderX25519.slice(),
          mlkemPub: pkt.senderMlKem.slice(),
          ackedMyPreKeyId: pkt.matchedPreKeyId > 0 ? pkt.matchedPreKeyId : 0,
          firstSeenAt: now,
        });
      } else {
        if (pkt.senderPreKeyId > senderPeer.highestPreKeyId) {
          senderPeer.highestPreKeyId = pkt.senderPreKeyId;
          senderPeer.preKeyCreated = pkt.senderPreKeyCreated;
          senderPeer.x25519Pub = pkt.senderX25519.slice();
          senderPeer.mlkemPub = pkt.senderMlKem.slice();
        }
        senderPeer.capsLevel = Math.max(senderPeer.capsLevel, pkt.senderCapsLevel);
        if (pkt.matchedPreKeyId > senderPeer.ackedMyPreKeyId) {
          senderPeer.ackedMyPreKeyId = pkt.matchedPreKeyId;
        }
      }
      if (!st.heldKeys.some((h) => h.wire === wire)) {
        st.heldKeys.push({
          wire,
          senderUserId: pkt.senderUserId,
          senderDeviceId: pkt.senderDeviceId,
          receivedAt: now,
          isDm,
          dmPeerUid: ctx.dmPeerUid ?? 0n,
          senderIsAdmin: Boolean(ctx.senderIsAdmin),
          fromRelay: Boolean(ctx.fromRelay),
          members: pkt.inlineMembers ? undefined : members.map((m) => ({
            userId: m.userId,
            deviceId: m.deviceId,
            ed25519Pub: m.ed25519Pub.slice(),
          })),
        });
        while (st.heldKeys.length > MAX_HELD_KEYS_PER_CHAT) {
          st.heldKeys.shift();
        }
      }
      if (commitNow && !this.commitOrClearChat(chatId, 'keys_held_untrusted', 'NORMAL', [
        { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
      ])) {
        return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
      }
      return { accepted: false, reason: 'held_untrusted_sender', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }

    // Apply sender updates now that packet integrity, authorization, and member pins are verified
    if (!isSelfSender) {
      if (!senderPeer) {
        senderPeer = {
          userId: pkt.senderUserId,
          deviceId: pkt.senderDeviceId,
          ed25519Pub: pkt.senderEd25519.slice(),
          trusted: true,
          rejected: false,
          rejectedAt: 0n,
          verified: false,
          capsLevel: pkt.senderCapsLevel,
          highestPreKeyId: pkt.senderPreKeyId,
          preKeyCreated: pkt.senderPreKeyCreated,
          x25519Pub: pkt.senderX25519.slice(),
          mlkemPub: pkt.senderMlKem.slice(),
          ackedMyPreKeyId: pkt.matchedPreKeyId > 0 ? pkt.matchedPreKeyId : 0,
          firstSeenAt: now,
        };
        st.knownDevices.set(sk, senderPeer);
      } else {
        if (creatorAutoTrusted) {
          senderPeer.trusted = true;
          senderPeer.rejected = false;
        }
        if (pkt.senderPreKeyId > senderPeer.highestPreKeyId) {
          senderPeer.highestPreKeyId = pkt.senderPreKeyId;
          senderPeer.preKeyCreated = pkt.senderPreKeyCreated;
          senderPeer.x25519Pub = pkt.senderX25519.slice();
          senderPeer.mlkemPub = pkt.senderMlKem.slice();
        }
        senderPeer.capsLevel = Math.max(senderPeer.capsLevel, pkt.senderCapsLevel);
        if (pkt.matchedPreKeyId > senderPeer.ackedMyPreKeyId) {
          senderPeer.ackedMyPreKeyId = pkt.matchedPreKeyId;
        }
      }
    }

    const creatorTrusted = isSelfSender || Boolean(senderPeer && senderPeer.trusted && !senderPeer.rejected);
    let hasUnconfirmed = !creatorTrusted;
    for (const m of members) {
      if (m.userId === d.ownerUid && m.deviceId === d.deviceId) continue;
      if (st.excludedUsers.has(m.userId)) {
        // Excluded user's trace is never cleared by a peer's member list; epoch stays readOnly
        hasUnconfirmed = true;
        continue;
      }
      const mk = `${m.userId}:${m.deviceId}`;
      const known = st.knownDevices.get(mk);
      if (known) {
        if (known.rejected || !known.trusted) hasUnconfirmed = true;
      } else {
        const mHash = v2IdentityHash(m.userId, m.deviceId, m.ed25519Pub);
        const mDec = st.decisions.get(mk);
        const mDecMatches = Boolean(mDec && bytesEqual(mDec.targetIdentityHash, mHash));
        if (mDecMatches && mDec!.verdict === VERDICT_REJECT) {
          st.knownDevices.set(mk, {
            userId: m.userId,
            deviceId: m.deviceId,
            ed25519Pub: m.ed25519Pub.slice(),
            trusted: false,
            rejected: true,
            rejectedAt: mDec!.decidedAt,
            verified: false,
            capsLevel: CAPS_LEVEL_V2,
            highestPreKeyId: 0,
            preKeyCreated: 0n,
            ackedMyPreKeyId: 0,
            firstSeenAt: now,
          });
          hasUnconfirmed = true;
          continue;
        }
        let autoTrustMember = false;
        if (mDecMatches && mDec!.verdict === VERDICT_APPROVE) {
          autoTrustMember = true;
        } else if (isDm) {
          // DM: unknown member trusted only if author trusted, confirm off, and member belongs to author's userId
          autoTrustMember = creatorTrusted && !st.confirmNewDevices && m.userId === pkt.senderUserId;
        } else {
          // Group: unknown member from trusted admin is trusted, except own account devices (and excluded/rejected above)
          autoTrustMember = creatorTrusted && Boolean(ctx.senderIsAdmin) && m.userId !== d.ownerUid;
        }
        st.knownDevices.set(mk, {
          userId: m.userId,
          deviceId: m.deviceId,
          ed25519Pub: m.ed25519Pub.slice(),
          trusted: autoTrustMember,
          rejected: false,
          rejectedAt: 0n,
          verified: false,
          capsLevel: CAPS_LEVEL_V2,
          highestPreKeyId: 0,
          preKeyCreated: 0n,
          ackedMyPreKeyId: 0,
          firstSeenAt: now,
        });
        if (!autoTrustMember) hasUnconfirmed = true;
      }
    }

    const ep = this.buildEpochState(
      chatId, pkt.epochId, pkt.epochSeq, pkt.epochCreated, now,
      pkt.senderUserId, pkt.senderDeviceId, pkt.membersHash, members, pkt.epochSecretForMe, hasUnconfirmed, [],
    );
    pkt.epochSecretForMe.fill(0);

    if (st.protocolVersion < 2 && creatorTrusted) {
      let canUpgrade = false;
      if (!hadLegacyV1 && !hadOtherTrustedBefore) {
        // Fresh chat with no legacy v1 keys: valid v2 epoch upgrades protocol version to v2 even if epoch has pending members
        canUpgrade = true;
      } else if (!hasUnconfirmed && creatorWasPreviouslyTrusted) {
        canUpgrade = true;
        const memberKeySet = new Set<string>();
        for (const m of members) {
          memberKeySet.add(`${m.userId}:${m.deviceId}`);
        }
        for (const p of st.knownDevices.values()) {
          if (!p.trusted || p.rejected) continue;
          const hasValidPreKey = p.highestPreKeyId > 0 && Boolean(p.x25519Pub) && Boolean(p.mlkemPub);
          if (p.capsLevel < CAPS_LEVEL_V2 || (!hasValidPreKey && !memberKeySet.has(`${p.userId}:${p.deviceId}`))) {
            canUpgrade = false;
            break;
          }
        }
      }
      if (canUpgrade) {
        st.protocolVersion = 2;
        st.v2UpgradedAt = now;
      }
    }
    installEpochLocked(st, ep, now);
    const mhHex = toHex(pkt.membersHash);
    st.pendingMembers.delete(mhHex);
    st.pendingMembersAt.delete(mhHex);
    if (commitNow && !this.commitOrClearChat(chatId, 'epoch_install', 'NORMAL', [
      { type: 'saveChatMeta', chatId, data: encodeChatState(st) },
    ])) {
      return { accepted: false, reason: V2_NOT_SAVED, needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    return { accepted: true, reason: 'installed', needRotation: hasUnconfirmed, preKeyExpired: false, epochId: pkt.epochId };
  }

  private drainHeldKeysForDeviceLocked(st: V2ChatState, chatId: bigint, userId: bigint, deviceId: bigint): void {
    const remaining: V2HeldKeyEntry[] = [];
    const toReplay: V2HeldKeyEntry[] = [];
    for (const h of st.heldKeys) {
      if (h.senderUserId === userId && h.senderDeviceId === deviceId) {
        toReplay.push(h);
      } else {
        remaining.push(h);
      }
    }
    if (toReplay.length === 0) return;
    st.heldKeys.length = 0;
    st.heldKeys.push(...remaining);
    for (const h of toReplay) {
      this.applyKeysV2Locked(
        st,
        chatId,
        h.wire,
        {
          transportSenderUid: h.senderUserId,
          isDm: h.isDm,
          dmPeerUid: h.dmPeerUid > 0n ? h.dmPeerUid : undefined,
          senderIsAdmin: h.senderIsAdmin,
          fromRelay: h.fromRelay,
        },
        h.members,
        false,
      );
    }
  }

  private dropHeldKeysForDevice(st: V2ChatState, userId: bigint, deviceId: bigint): void {
    for (let i = st.heldKeys.length - 1; i >= 0; i--) {
      if (st.heldKeys[i].senderUserId === userId && st.heldKeys[i].senderDeviceId === deviceId) {
        st.heldKeys.splice(i, 1);
      }
    }
  }

  // ---- Sending v2 messages (single FULL atomic transaction) -----------------------------------

  sendMessage(
    chatId: bigint,
    context: number,
    body: Uint8Array,
    isMedia: boolean,
    viewOnce: boolean,
    autoRotate: boolean,
  ): V2SendResult {
    const d = this.ensureInitialized();
    const st = this.chat(chatId);
    if (st.protocolVersion < 2) {
      return sendFail('chat_not_on_v2', false);
    }
    if (usersInDoubt(st).length > 0) return sendFail(V2_MEMBER_CHECK, false);
    const now = this.clock();
    scrubExpiredServiceKeys(st, now);
    let ep = this.selectSendEpoch(st, now, true);
    let rotPackets: string[] = [];

    // Collect any pending unconfirmed epoch packets so the caller can deliver them
    const pendingClean = this.selectSendEpoch(st, now, false);
    if (ep && pendingClean && !bytesEqual(ep.epochId, pendingClean.epochId) && pendingClean.pendingKeyPackets.length > 0) {
      rotPackets = [...pendingClean.pendingKeyPackets];
    }

    const needsFresh = !ep
      || ep.sendChain.nextIndex >= EPOCH_ROTATE_MESSAGES
      || now - ep.createdAt >= EPOCH_ROTATE_SECONDS;

    if (needsFresh) {
      if (autoRotate) {
        if (pendingClean && pendingClean.pendingKeyPackets.length > 0
          && pendingClean.sendChain.nextIndex < EPOCH_ROTATE_MESSAGES
          && now - pendingClean.createdAt < EPOCH_ROTATE_SECONDS) {
          ep = pendingClean;
          rotPackets = [...pendingClean.pendingKeyPackets];
        } else {
          const rr = this.rotateEpoch(chatId, true);
          if (rr.ok && rr.epochId) {
            rotPackets = rr.packets;
            ep = st.epochs.get(toHex(rr.epochId));
          }
        }
      } else if (!ep) {
        if (pendingClean && pendingClean.pendingKeyPackets.length > 0) {
          return {
            ok: false,
            error: 'epoch_keys_pending',
            senderIdx: -1,
            msgIndex: -1,
            archiveSaved: false,
            needRotation: false,
            rotationPackets: [...pendingClean.pendingKeyPackets],
          };
        }
        return sendFail('no_sendable_epoch', true);
      }
    }

    if (!ep) return sendFail('no_sendable_epoch', true);
    if (ep.sendChain.nextIndex >= MAX_CHAIN_INDEX) return sendFail('chain_exhausted', true);

    const i = ep.sendChain.nextIndex;
    const oldCk = ep.sendChain.chainKey.slice();
    const mk = deriveMsgKey(oldCk, chatId, ep.epochId, ep.myIdx, i);
    const nextCk = deriveNextChainKey(oldCk, chatId, ep.epochId, ep.myIdx, i);
    const me = ep.members[ep.myIdx];
    const sealed = sealMessageV2({
      msgKey: mk,
      senderEd25519Priv: d.ed25519Priv,
      context,
      chatId,
      epochId: ep.epochId,
      epochSeq: ep.epochSeq,
      membersHash: ep.membersHash,
      sender: me,
      senderIdx: ep.myIdx,
      msgIndex: i,
      body,
      isMedia,
      canPack: true,
    });

    // Advance sendChain in memory before serializing ChatMeta
    ep.sendChain.nextIndex = i + 1;
    ep.sendChain.chainKey = nextCk;

    const consumedRow: V2EpochKeyRow = {
      chatId,
      epochId: ep.epochId.slice(),
      kind: KEY_KIND_CONSUMED,
      senderIdx: ep.myIdx,
      msgIndex: i,
      wireId: sealed.wireId.slice(),
      createdAt: now,
    };

    const metaBytes = encodeChatState(st);
    const primaryOps: V2WriteOp[] = [
      { type: 'saveChatMeta', chatId, data: metaBytes },
      { type: 'putEpochKey', row: consumedRow },
    ];
    if (!viewOnce) {
      primaryOps.push({
        type: 'putArchive',
        entry: {
          wireId: sealed.wireId,
          chatId,
          senderUserId: d.ownerUid,
          senderDeviceId: d.deviceId,
          date: now,
          body,
          isMedia,
          v2Auth: sealed.v2Auth,
          legacyFormat: false,
          trustedLock: true,
        },
      });
    }

    let archived = false;
    try {
      archived = this.storage.commitBatch('pre_send_commit', 'FULL', primaryOps);
    } catch (err) {
      this.chats.delete(chatId.toString());
      mk.fill(0);
      oldCk.fill(0);
      throw err;
    }

    if (!archived && !viewOnce) {
      // Archive failed: STILL advance sendChain atomically with FULL durability and park mk in PENDING_ARCHIVE!
      const fallbackOps: V2WriteOp[] = [
        { type: 'saveChatMeta', chatId, data: metaBytes },
        { type: 'putEpochKey', row: consumedRow },
        {
          type: 'putEpochKey',
          row: {
            chatId,
            epochId: ep.epochId.slice(),
            kind: KEY_KIND_PENDING_ARCHIVE,
            senderIdx: ep.myIdx,
            msgIndex: i,
            msgKey: mk.slice(),
            wireId: sealed.wireId.slice(),
            createdAt: now,
          },
        },
      ];
      let fbOk = false;
      try {
        fbOk = this.storage.commitBatch('pre_send_archive_fallback', 'FULL', fallbackOps);
      } catch (err) {
        this.chats.delete(chatId.toString());
        mk.fill(0);
        oldCk.fill(0);
        throw err;
      }
      if (!fbOk) {
        // Storage completely unavailable: revert in-memory sendChain and clear cache to reload exact disk state!
        ep.sendChain.nextIndex = i;
        ep.sendChain.chainKey = oldCk;
        this.chats.delete(chatId.toString());
        mk.fill(0);
        return sendFail('storage_commit_failed', false);
      }
    } else if (!archived && viewOnce) {
      ep.sendChain.nextIndex = i;
      ep.sendChain.chainKey = oldCk;
      this.chats.delete(chatId.toString());
      mk.fill(0);
      return sendFail('storage_commit_failed', false);
    }

    oldCk.fill(0);
    mk.fill(0);

    return {
      ok: true,
      wire: sealed.wire,
      wireId: sealed.wireId,
      epochId: ep.epochId.slice(),
      senderIdx: ep.myIdx,
      msgIndex: i,
      v2Auth: sealed.v2Auth,
      archiveSaved: viewOnce ? true : archived,
      needRotation: ep.sendChain.nextIndex >= EPOCH_ROTATE_MESSAGES,
      rotationPackets: rotPackets,
    };
  }

  // ---- Receiving messages (single & batch atomic transaction) ---------------------------------

  receiveMessage(
    chatId: bigint,
    expectedContext: number,
    wire: string,
    transportSenderUid: bigint,
    viewOnce: boolean,
    messageDate = 0n,
  ): V2RecvResult {
    this.ensureInitialized();
    const ops: V2WriteOp[] = [];
    const overlay = new Map<string, V2EpochKeyRow | null>();
    const res = this.receiveInternal(chatId, expectedContext, wire, transportSenderUid, viewOnce, messageDate, ops, overlay, true);
    return res;
  }

  /**
   * Processes a batch of incoming messages in ONE atomic DB transaction (collapsing intermediate
   * skipped keys added & immediately consumed within the same batch — fast for reverse-order history!).
   * Falls back cleanly to per-message commits if the batch archive commit fails.
   */
  receiveMessageBatch(chatId: bigint, items: readonly V2BatchRecvItem[]): V2RecvResult[] {
    this.ensureInitialized();
    if (items.length === 0) return [];
    if (items.length === 1) {
      const it = items[0];
      return [this.receiveMessage(chatId, it.context, it.wire, it.transportSenderUid, it.viewOnce, it.messageDate ?? 0n)];
    }

    const st = this.chat(chatId);
    const snapshotBefore = encodeChatState(st);
    const ops: V2WriteOp[] = [];
    const overlay = new Map<string, V2EpochKeyRow | null>();
    const results: V2RecvResult[] = [];
    let stateMutated = false;

    for (const it of items) {
      const prevLen = ops.length;
      const r = this.receiveInternal(
        chatId, it.context, it.wire, it.transportSenderUid, it.viewOnce, it.messageDate ?? 0n, ops, overlay, false,
      );
      if (ops.length > prevLen) stateMutated = true;
      results.push(r);
    }

    if (!stateMutated) return results;

    const collapsed = collapseBatchOps(chatId, encodeChatState(st), ops);
    let ok = false;
    try {
      ok = this.storage.commitBatch('recv_batch', 'NORMAL', collapsed);
    } catch (err) {
      this.chats.delete(chatId.toString());
      throw err;
    }
    if (ok) return results;

    // Batch failed (e.g. archive write error on one record): restore snapshot and process per-item!
    const restored = decodeChatState(snapshotBefore);
    if (restored) this.chats.set(chatId.toString(), restored);
    else this.chats.delete(chatId.toString());
    return items.map((it) =>
      this.receiveMessage(chatId, it.context, it.wire, it.transportSenderUid, it.viewOnce, it.messageDate ?? 0n),
    );
  }

  /**
   * Explicitly consumes (erases) the decryption key of a view-once message after the user views it.
   */
  consumeViewOnce(chatId: bigint, wireId: Uint8Array): boolean {
    this.ensureInitialized();
    const row = this.storage.findEpochKeyByWireId(chatId, KEY_KIND_VIEW_ONCE, wireId);
    if (!row) return false;
    const ops: V2WriteOp[] = [
      {
        type: 'deleteEpochKey',
        chatId,
        epochId: row.epochId,
        kind: KEY_KIND_VIEW_ONCE,
        senderIdx: row.senderIdx,
        msgIndex: row.msgIndex,
      },
      {
        type: 'putEpochKey',
        row: {
          chatId,
          epochId: row.epochId.slice(),
          kind: KEY_KIND_CONSUMED,
          senderIdx: row.senderIdx,
          msgIndex: row.msgIndex,
          wireId: wireId.slice(),
          createdAt: this.clock(),
        },
      },
    ];
    return this.storage.commitBatch('view_once_consume', 'NORMAL', ops);
  }

  /** Verifies an imported/backed-up message's v2Auth against the locally pinned sender Ed25519 key. */
  verifyImportedAuth(
    chatId: bigint,
    senderUserId: bigint,
    body: Uint8Array,
    isMedia: boolean,
    v2Auth: Uint8Array | undefined,
  ): V2AuthVerifyResult {
    const d = this.ensureInitialized();
    const senderDeviceId = extractV2AuthDeviceId(v2Auth);
    if (senderDeviceId === undefined) {
      return { status: 'INVALID', senderDeviceId: 0n, epochSeq: 0, senderIdx: -1, msgIndex: -1 };
    }
    let pinnedEd: Uint8Array | undefined;
    if (senderUserId === d.ownerUid && senderDeviceId === d.deviceId) {
      pinnedEd = d.ed25519Pub;
    } else {
      const peer = this.chat(chatId).knownDevices.get(`${senderUserId}:${senderDeviceId}`);
      if (peer) pinnedEd = peer.ed25519Pub;
    }
    return verifyV2Auth(chatId, senderUserId, body, isMedia, v2Auth, pinnedEd);
  }

  private receiveInternal(
    chatId: bigint,
    expectedContext: number,
    wire: string,
    transportSenderUid: bigint,
    viewOnce: boolean,
    messageDate: bigint,
    batchOps: V2WriteOp[],
    overlay: Map<string, V2EpochKeyRow | null>,
    commitNow: boolean,
  ): V2RecvResult {
    if (!wire) return recvOf('MALFORMED');
    const wireId = wireIdBytes(wire);
    const now = this.clock();

    // 1. Archive-first lookup (already-read messages remain readable even if sender was later rejected!)
    const cached = this.storage.getArchive(wireId);
    if (cached && (cached.chatId === chatId || (cached.forwarded && expectedContext === CONTEXT_FORWARD))) {
      const isForwardedRec = Boolean(cached.forwarded) || expectedContext === CONTEXT_FORWARD;
      // R5: Archive answer is valid ONLY if Telegram sender matches stored author (except forwarded) and context matches
      const senderMismatch = !isForwardedRec
        && transportSenderUid > 0n
        && cached.senderUserId > 0n
        && cached.senderUserId !== transportSenderUid;
      if (senderMismatch) {
        return {
          status: 'INVALID_SIGNATURE',
          isMedia: false,
          senderUserId: transportSenderUid,
          senderDeviceId: 0n,
          msgIndex: -1,
          archiveFailed: false,
          needRotation: false,
          snapshotRollbackDetected: false,
          duplicateIndexAnomaly: false,
          trustedLock: false,
          legacyFormat: false,
          authorUnverified: true,
        };
      }
      const pending = this.storage.findEpochKeyByWireId(chatId, KEY_KIND_PENDING_ARCHIVE, wireId);
      if (pending) {
        const delOp: V2WriteOp = {
          type: 'deleteEpochKey',
          chatId,
          epochId: pending.epochId,
          kind: KEY_KIND_PENDING_ARCHIVE,
          senderIdx: pending.senderIdx,
          msgIndex: pending.msgIndex,
        };
        if (commitNow) {
          this.storage.commitBatch('cleanup_pending_archive', 'NORMAL', [delOp]);
        } else {
          batchOps.push(delOp);
        }
      }
      return {
        status: 'FROM_ARCHIVE',
        body: cached.body,
        isMedia: cached.isMedia,
        senderUserId: cached.senderUserId,
        senderDeviceId: cached.senderDeviceId,
        msgIndex: -1,
        v2Auth: cached.v2Auth,
        archiveFailed: false,
        needRotation: false,
        snapshotRollbackDetected: false,
        duplicateIndexAnomaly: false,
        trustedLock: cached.trustedLock ?? true,
        legacyFormat: cached.legacyFormat ?? false,
        forwarded: Boolean(cached.forwarded),
      };
    }

    const st = this.chat(chatId);
    const kind = envelopeKind(wire);

    // 2. Legacy v1 envelope handling (in-flight / history / post-upgrade warning without lock)
    if (kind === SPIDER_VERSION) {
      const exAtV1 = transportSenderUid > 0n ? st.excludedUsers.get(transportSenderUid) : undefined;
      if (exAtV1 !== undefined) {
        const effDateV1 = messageDate > 0n ? messageDate : now;
        if (effDateV1 > exAtV1) {
          return {
            status: 'SENDER_REJECTED',
            isMedia: false,
            senderUserId: transportSenderUid,
            senderDeviceId: 0n,
            msgIndex: -1,
            archiveFailed: false,
            needRotation: false,
            snapshotRollbackDetected: false,
            duplicateIndexAnomaly: false,
            trustedLock: false,
            legacyFormat: true,
          };
        }
      }
      const env = parseEnvelope(wire);
      if (env) {
        const v1Key = st.legacyV1Keys.get(env.keyId);
        if (v1Key) {
          try {
            const openedV1 = openEnvelopeAny(env, v1Key, expectedContext, chatId, transportSenderUid);
            const effDate = messageDate > 0n ? messageDate : now;
            const isHistoricalOrInFlight = st.protocolVersion < 2
              || (st.v2UpgradedAt > 0n && effDate <= st.v2UpgradedAt + V1_IN_FLIGHT_GRACE_SECONDS);
            const status: V2RecvStatus = isHistoricalOrInFlight ? 'OK_LEGACY_V1' : 'DOWNGRADE_LEGACY_V1';
            const trustedLock = isHistoricalOrInFlight;
            let archiveFailed = false;
            if (!viewOnce) {
              const arcOp: V2WriteOp = {
                type: 'putArchive',
                entry: {
                  wireId,
                  chatId,
                  senderUserId: transportSenderUid,
                  senderDeviceId: 0n,
                  date: effDate,
                  body: openedV1.body,
                  isMedia: openedV1.media,
                  legacyFormat: true,
                  trustedLock,
                },
              };
              if (commitNow) {
                archiveFailed = !this.storage.commitBatch('recv_legacy_v1', 'NORMAL', [arcOp]);
              } else {
                batchOps.push(arcOp);
              }
            }
            return {
              status,
              body: openedV1.body,
              isMedia: openedV1.media,
              senderUserId: transportSenderUid,
              senderDeviceId: 0n,
              msgIndex: -1,
              archiveFailed,
              needRotation: false,
              snapshotRollbackDetected: false,
              duplicateIndexAnomaly: false,
              trustedLock,
              legacyFormat: true,
            };
          } catch {
            // fall through to downgrade / decrypt failed
          }
        }
      }
      return st.protocolVersion >= 2 ? recvOf('DOWNGRADE_REJECTED') : recvOf('DECRYPT_FAILED');
    }

    if (kind !== VERSION_MSG_V2) return recvOf('MALFORMED');

    const parsed = parseMessageV2(wire);
    if (!parsed) return recvOf('MALFORMED');
    const epHex = toHex(parsed.epochId);
    const ep = st.epochs.get(epHex);
    if (!ep) {
      return st.seenEpochIds.has(epHex) ? recvOf('EXPIRED_KEY') : recvOf('UNKNOWN_EPOCH');
    }
    if (parsed.senderIdx < 0 || parsed.senderIdx >= ep.members.length) return recvOf('MALFORMED');
    const sender = ep.members[parsed.senderIdx];
    if (transportSenderUid > 0n && sender.userId !== transportSenderUid) {
      return recvOf('INVALID_SIGNATURE');
    }

    // 3. Reject NEW messages from a rejected device or excluded user with date > excludedAt
    const isOwnSender = parsed.senderIdx === ep.myIdx;
    if (!isOwnSender) {
      const exAt = st.excludedUsers.get(sender.userId);
      const effDateCheck = messageDate > 0n ? messageDate : now;
      const excludedAfter = exAt !== undefined && effDateCheck > exAt;
      const peer = st.knownDevices.get(`${sender.userId}:${sender.deviceId}`);
      if (excludedAfter || (peer && peer.rejected)) {
        return {
          status: 'SENDER_REJECTED',
          isMedia: false,
          senderUserId: sender.userId,
          senderDeviceId: sender.deviceId,
          epochId: parsed.epochId,
          msgIndex: parsed.msgIndex,
          archiveFailed: false,
          needRotation: false,
          snapshotRollbackDetected: false,
          duplicateIndexAnomaly: false,
          trustedLock: false,
          legacyFormat: false,
        };
      }
    }

    // Helpers that consult batch overlay before storage
    const getRow = (k: number, sIdx: number, mIdx: number): V2EpochKeyRow | undefined => {
      const ok = epochKeyMapId(chatId, epHex, k, sIdx, mIdx);
      if (overlay.has(ok)) return overlay.get(ok) ?? undefined;
      return this.storage.getEpochKey(chatId, ep.epochId, k, sIdx, mIdx);
    };
    const putOverlay = (row: V2EpochKeyRow) => {
      overlay.set(epochKeyMapId(chatId, epHex, row.kind, row.senderIdx, row.msgIndex), row);
    };
    const delOverlay = (k: number, sIdx: number, mIdx: number) => {
      overlay.set(epochKeyMapId(chatId, epHex, k, sIdx, mIdx), null);
    };

    let candidateMk: Uint8Array;
    let sourceKind = 0; // 0=chain, KEY_KIND_PENDING_ARCHIVE, KEY_KIND_VIEW_ONCE, KEY_KIND_SKIPPED
    let nextCkCandidate: Uint8Array | undefined;
    let newSkipped: V2EpochKeyRow[] = [];
    let jump = 0;
    let rollbackDetected = false;

    const pendingArc = getRow(KEY_KIND_PENDING_ARCHIVE, parsed.senderIdx, parsed.msgIndex);
    const pendingVo = !pendingArc ? getRow(KEY_KIND_VIEW_ONCE, parsed.senderIdx, parsed.msgIndex) : undefined;
    const skippedRow = !pendingArc && !pendingVo ? getRow(KEY_KIND_SKIPPED, parsed.senderIdx, parsed.msgIndex) : undefined;

    if (pendingArc && pendingArc.msgKey) {
      candidateMk = pendingArc.msgKey.slice();
      sourceKind = KEY_KIND_PENDING_ARCHIVE;
    } else if (pendingVo && pendingVo.msgKey) {
      candidateMk = pendingVo.msgKey.slice();
      sourceKind = KEY_KIND_VIEW_ONCE;
    } else if (skippedRow && skippedRow.msgKey) {
      candidateMk = skippedRow.msgKey.slice();
      sourceKind = KEY_KIND_SKIPPED;
    } else if (isOwnSender) {
      // Own chain exists ONLY as sendChain (myIdx is NEVER in recvChains!)
      if (parsed.msgIndex < ep.sendChain.nextIndex) {
        const cons = getRow(KEY_KIND_CONSUMED, parsed.senderIdx, parsed.msgIndex);
        const dupAnomaly = Boolean(cons && cons.wireId && !bytesEqual(cons.wireId, wireId));
        return {
          status: 'KEY_ERASED',
          isMedia: false,
          senderUserId: sender.userId,
          senderDeviceId: sender.deviceId,
          epochId: parsed.epochId,
          msgIndex: parsed.msgIndex,
          archiveFailed: false,
          needRotation: dupAnomaly,
          snapshotRollbackDetected: false,
          duplicateIndexAnomaly: dupAnomaly,
          trustedLock: false,
          legacyFormat: false,
        };
      }
      // Echo of our own message ahead of sendChain -> verify forward from sendChain to detect snapshot rollback!
      jump = parsed.msgIndex - ep.sendChain.nextIndex;
      if (jump > MAX_SKIP_AHEAD) return recvOf('SKIP_LIMIT_EXCEEDED');
      rollbackDetected = true;
      let tmpCk: Uint8Array = ep.sendChain.chainKey.slice();
      newSkipped = [];
      for (let idx = ep.sendChain.nextIndex; idx < parsed.msgIndex; idx++) {
        const skMk = deriveMsgKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, idx);
        const next = deriveNextChainKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, idx);
        tmpCk.fill(0);
        tmpCk = next;
        newSkipped.push({
          chatId,
          epochId: ep.epochId.slice(),
          kind: KEY_KIND_SKIPPED,
          senderIdx: parsed.senderIdx,
          msgIndex: idx,
          msgKey: skMk,
          createdAt: now,
        });
      }
      candidateMk = deriveMsgKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, parsed.msgIndex);
      nextCkCandidate = deriveNextChainKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, parsed.msgIndex);
      tmpCk.fill(0);
    } else {
      const recvChain = ep.recvChains.get(parsed.senderIdx);
      if (!recvChain) return recvOf('MALFORMED');
      if (parsed.msgIndex < recvChain.nextIndex) {
        const cons = getRow(KEY_KIND_CONSUMED, parsed.senderIdx, parsed.msgIndex);
        const dupAnomaly = Boolean(cons && cons.wireId && !bytesEqual(cons.wireId, wireId));
        return {
          status: 'KEY_ERASED',
          isMedia: false,
          senderUserId: sender.userId,
          senderDeviceId: sender.deviceId,
          epochId: parsed.epochId,
          msgIndex: parsed.msgIndex,
          archiveFailed: false,
          needRotation: dupAnomaly,
          snapshotRollbackDetected: false,
          duplicateIndexAnomaly: dupAnomaly,
          trustedLock: false,
          legacyFormat: false,
        };
      }
      jump = parsed.msgIndex - recvChain.nextIndex;
      if (jump > MAX_SKIP_AHEAD) return recvOf('SKIP_LIMIT_EXCEEDED');
      if (jump > BAD_JUMP_THRESHOLD) {
        if (now - recvChain.badJumpWindowAt > 60n) {
          recvChain.badJumpWindowAt = now;
          recvChain.badJumpCount = 0;
        }
        if (recvChain.badJumpCount >= BAD_JUMP_LIMIT_PER_MIN) return recvOf('RATE_LIMITED');
      }
      let tmpCk: Uint8Array = recvChain.chainKey.slice();
      newSkipped = [];
      for (let idx = recvChain.nextIndex; idx < parsed.msgIndex; idx++) {
        const skMk = deriveMsgKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, idx);
        const next = deriveNextChainKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, idx);
        tmpCk.fill(0);
        tmpCk = next;
        newSkipped.push({
          chatId,
          epochId: ep.epochId.slice(),
          kind: KEY_KIND_SKIPPED,
          senderIdx: parsed.senderIdx,
          msgIndex: idx,
          msgKey: skMk,
          createdAt: now,
        });
      }
      candidateMk = deriveMsgKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, parsed.msgIndex);
      nextCkCandidate = deriveNextChainKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, parsed.msgIndex);
      tmpCk.fill(0);
    }

    // 4. Verify BOTH AEAD and Ed25519 BEFORE mutating any chain or erasing any key!
    const opened = openMessageV2({
      parsed,
      msgKey: candidateMk,
      expectedContext,
      expectedChatId: chatId,
      epochSeq: ep.epochSeq,
      membersHash: ep.membersHash,
      sender,
    });
    if (opened.status !== 'OK' || !opened.body) {
      candidateMk.fill(0);
      nextCkCandidate?.fill(0);
      for (const sm of newSkipped) sm.msgKey?.fill(0);
      if (!isOwnSender && opened.status === 'DECRYPT_FAILED' && jump > BAD_JUMP_THRESHOLD) {
        const rc = ep.recvChains.get(parsed.senderIdx);
        if (rc) {
          rc.badJumpCount++;
          rc.badJumpWindowAt = now;
        }
      }
      return {
        status: opened.status === 'INVALID_SIGNATURE' ? 'INVALID_SIGNATURE' : 'DECRYPT_FAILED',
        isMedia: false,
        senderUserId: sender.userId,
        senderDeviceId: sender.deviceId,
        epochId: parsed.epochId,
        msgIndex: parsed.msgIndex,
        archiveFailed: false,
        needRotation: false,
        snapshotRollbackDetected: false,
        duplicateIndexAnomaly: false,
        trustedLock: false,
        legacyFormat: false,
      };
    }

    // 5. Build atomic transaction ops: archive + key erase + chain advance + new skipped keys
    const itemOps: V2WriteOp[] = [];
    const effDate = messageDate > 0n ? messageDate : now;

    // Save old chain in case of rollback on total storage failure
    const targetChain = isOwnSender ? ep.sendChain : ep.recvChains.get(parsed.senderIdx)!;
    const prevNextIdx = targetChain.nextIndex;
    const prevChainKey = targetChain.chainKey.slice();
    const prevBadJump = targetChain.badJumpCount;
    let chainAdvanced = false;

    if (sourceKind === 0) {
      targetChain.chainKey.fill(0);
      targetChain.chainKey = nextCkCandidate!;
      targetChain.nextIndex = parsed.msgIndex + 1;
      targetChain.badJumpCount = 0;
      chainAdvanced = true;
      for (const sm of newSkipped) {
        itemOps.push({ type: 'putEpochKey', row: sm });
        putOverlay(sm);
      }
    }

    if (viewOnce) {
      // View-once: NEVER write to archive; retain mk in VIEW_ONCE until explicit consumeViewOnce()!
      if (sourceKind === KEY_KIND_SKIPPED) {
        itemOps.push({
          type: 'deleteEpochKey',
          chatId,
          epochId: ep.epochId.slice(),
          kind: KEY_KIND_SKIPPED,
          senderIdx: parsed.senderIdx,
          msgIndex: parsed.msgIndex,
        });
        delOverlay(KEY_KIND_SKIPPED, parsed.senderIdx, parsed.msgIndex);
      }
      if (sourceKind !== KEY_KIND_VIEW_ONCE) {
        const voRow: V2EpochKeyRow = {
          chatId,
          epochId: ep.epochId.slice(),
          kind: KEY_KIND_VIEW_ONCE,
          senderIdx: parsed.senderIdx,
          msgIndex: parsed.msgIndex,
          msgKey: candidateMk.slice(),
          wireId: wireId.slice(),
          createdAt: now,
        };
        itemOps.push({ type: 'putEpochKey', row: voRow });
        putOverlay(voRow);
      }
      if (chainAdvanced) {
        itemOps.push({ type: 'saveChatMeta', chatId, data: encodeChatState(st) });
      }
      candidateMk.fill(0);
      prevChainKey.fill(0);

      if (commitNow && itemOps.length > 0) {
        try {
          this.storage.commitBatch('recv_view_once', 'NORMAL', itemOps);
        } catch (err) {
          this.chats.delete(chatId.toString());
          throw err;
        }
      } else {
        batchOps.push(...itemOps);
      }

      return {
        status: 'OK',
        body: opened.body,
        isMedia: opened.isMedia,
        senderUserId: sender.userId,
        senderDeviceId: sender.deviceId,
        epochId: parsed.epochId,
        msgIndex: parsed.msgIndex,
        v2Auth: opened.v2Auth,
        archiveFailed: false,
        needRotation: rollbackDetected,
        snapshotRollbackDetected: rollbackDetected,
        duplicateIndexAnomaly: false,
        trustedLock: true,
        legacyFormat: false,
      };
    }

    // Regular message: PutArchive + erase mk + update chain in ONE atomic transaction!
    const archiveOp: V2WriteOp = {
      type: 'putArchive',
      entry: {
        wireId,
        chatId,
        senderUserId: sender.userId,
        senderDeviceId: sender.deviceId,
        date: effDate,
        body: opened.body,
        isMedia: opened.isMedia,
        v2Auth: opened.v2Auth,
        legacyFormat: false,
        trustedLock: true,
      },
    };
    const consumedRow: V2EpochKeyRow = {
      chatId,
      epochId: ep.epochId.slice(),
      kind: KEY_KIND_CONSUMED,
      senderIdx: parsed.senderIdx,
      msgIndex: parsed.msgIndex,
      wireId: wireId.slice(),
      createdAt: now,
    };

    const primaryOps: V2WriteOp[] = [...itemOps, archiveOp, { type: 'putEpochKey', row: consumedRow }];
    if (sourceKind === KEY_KIND_SKIPPED || sourceKind === KEY_KIND_PENDING_ARCHIVE || sourceKind === KEY_KIND_VIEW_ONCE) {
      primaryOps.push({
        type: 'deleteEpochKey',
        chatId,
        epochId: ep.epochId.slice(),
        kind: sourceKind,
        senderIdx: parsed.senderIdx,
        msgIndex: parsed.msgIndex,
      });
    }
    if (chainAdvanced) {
      primaryOps.push({ type: 'saveChatMeta', chatId, data: encodeChatState(st) });
    }

    if (!commitNow) {
      if (sourceKind === KEY_KIND_SKIPPED || sourceKind === KEY_KIND_PENDING_ARCHIVE || sourceKind === KEY_KIND_VIEW_ONCE) {
        delOverlay(sourceKind, parsed.senderIdx, parsed.msgIndex);
      }
      putOverlay(consumedRow);
      batchOps.push(...primaryOps);
      candidateMk.fill(0);
      prevChainKey.fill(0);
      return {
        status: 'OK',
        body: opened.body,
        isMedia: opened.isMedia,
        senderUserId: sender.userId,
        senderDeviceId: sender.deviceId,
        epochId: parsed.epochId,
        msgIndex: parsed.msgIndex,
        v2Auth: opened.v2Auth,
        archiveFailed: false,
        needRotation: rollbackDetected,
        snapshotRollbackDetected: rollbackDetected,
        duplicateIndexAnomaly: false,
        trustedLock: true,
        legacyFormat: false,
      };
    }

    let committed = false;
    try {
      committed = this.storage.commitBatch('recv_commit', 'NORMAL', primaryOps);
    } catch (err) {
      this.chats.delete(chatId.toString());
      candidateMk.fill(0);
      prevChainKey.fill(0);
      throw err;
    }

    if (!committed) {
      // Archive write failed: advance chain & save skipped keys, but NEVER erase mk -> park in PENDING_ARCHIVE!
      const fallbackOps: V2WriteOp[] = [...itemOps, { type: 'putEpochKey', row: consumedRow }];
      if (sourceKind === KEY_KIND_SKIPPED) {
        fallbackOps.push({
          type: 'deleteEpochKey',
          chatId,
          epochId: ep.epochId.slice(),
          kind: KEY_KIND_SKIPPED,
          senderIdx: parsed.senderIdx,
          msgIndex: parsed.msgIndex,
        });
      }
      if (sourceKind !== KEY_KIND_PENDING_ARCHIVE) {
        fallbackOps.push({
          type: 'putEpochKey',
          row: {
            chatId,
            epochId: ep.epochId.slice(),
            kind: KEY_KIND_PENDING_ARCHIVE,
            senderIdx: parsed.senderIdx,
            msgIndex: parsed.msgIndex,
            msgKey: candidateMk.slice(),
            wireId: wireId.slice(),
            createdAt: now,
          },
        });
      }
      if (chainAdvanced) {
        fallbackOps.push({ type: 'saveChatMeta', chatId, data: encodeChatState(st) });
      }
      let fbOk = false;
      try {
        fbOk = this.storage.commitBatch('recv_archive_fallback', 'NORMAL', fallbackOps);
      } catch (err) {
        this.chats.delete(chatId.toString());
        candidateMk.fill(0);
        prevChainKey.fill(0);
        throw err;
      }
      if (!fbOk) {
        targetChain.nextIndex = prevNextIdx;
        targetChain.chainKey = prevChainKey;
        targetChain.badJumpCount = prevBadJump;
        candidateMk.fill(0);
        return recvOf('DECRYPT_FAILED');
      }
    }

    candidateMk.fill(0);
    prevChainKey.fill(0);
    return {
      status: 'OK',
      body: opened.body,
      isMedia: opened.isMedia,
      senderUserId: sender.userId,
      senderDeviceId: sender.deviceId,
      epochId: parsed.epochId,
      msgIndex: parsed.msgIndex,
      v2Auth: opened.v2Auth,
      archiveFailed: !committed,
      needRotation: rollbackDetected,
      snapshotRollbackDetected: rollbackDetected,
      duplicateIndexAnomaly: false,
      trustedLock: true,
      legacyFormat: false,
    };
  }

  // ---- Service messages: drafts & group voice calls (short TTL keys) --------------------------

  sealDraft(chatId: bigint, body: Uint8Array): string | undefined {
    const d = this.ensureInitialized();
    const now = this.clock();
    const ep = this.activeSendEpoch(chatId);
    if (!ep || !ep.draftKey || now - ep.createdAt >= SERVICE_KEY_MAX_LIFETIME_SECONDS) return undefined;
    return sealServiceV2({
      svcKey: ep.draftKey,
      subtype: CONTEXT_DRAFT,
      epochId: ep.epochId,
      scopeId: chatId,
      senderId: d.ownerUid,
      body,
      canPack: true,
    });
  }

  openDraft(chatId: bigint, wire: string): Uint8Array | undefined {
    const d = this.ensureInitialized();
    const epId = extractServiceEpochId(wire, CONTEXT_DRAFT);
    if (!epId) return undefined;
    const ep = this.chat(chatId).epochs.get(toHex(epId));
    if (!ep || !ep.draftKey) return undefined;
    if (isDraftKeyExpired(ep, this.clock())) return undefined;
    return openServiceV2({
      wire,
      svcKey: ep.draftKey,
      expectedSubtype: CONTEXT_DRAFT,
      expectedEpochId: ep.epochId,
      expectedScopeId: chatId,
      expectedSenderId: d.ownerUid,
    });
  }

  sealCallMessage(chatId: bigint, scopeId: bigint, senderId: bigint, body: Uint8Array): string | undefined {
    const now = this.clock();
    const ep = this.activeSendEpoch(chatId);
    if (!ep || !ep.callKey || now - ep.createdAt >= SERVICE_KEY_MAX_LIFETIME_SECONDS) return undefined;
    return sealServiceV2({
      svcKey: ep.callKey,
      subtype: CONTEXT_CALL,
      epochId: ep.epochId,
      scopeId,
      senderId,
      body,
      canPack: true,
    });
  }

  openCallMessage(chatId: bigint, scopeId: bigint, senderId: bigint, wire: string): Uint8Array | undefined {
    const epId = extractServiceEpochId(wire, CONTEXT_CALL);
    if (!epId) return undefined;
    const ep = this.chat(chatId).epochs.get(toHex(epId));
    if (!ep || !ep.callKey) return undefined;
    if (isCallKeyExpired(ep, this.clock())) return undefined;
    return openServiceV2({
      wire,
      svcKey: ep.callKey,
      expectedSubtype: CONTEXT_CALL,
      expectedEpochId: ep.epochId,
      expectedScopeId: scopeId,
      expectedSenderId: senderId,
    });
  }

  // ---- Maintenance & key expiration -----------------------------------------------------------

  maintenance(chatId: bigint): boolean {
    const d = this.ensureInitialized();
    const st = this.chat(chatId);
    const now = this.clock();
    const refTime = d.lastSyncedAt < now ? d.lastSyncedAt : now;
    let metaChanged = false;
    const ops: V2WriteOp[] = [];

    for (const [epHex, ep] of Array.from(st.epochs.entries())) {
      // Short TTL for draftKey (24h after supersede / 8d max) & callKey (1h after supersede / 8d max)
      if (ep.draftKey && isDraftKeyExpired(ep, now)) {
        ep.draftKey.fill(0);
        ep.draftKey = undefined;
        metaChanged = true;
      }
      if (ep.callKey && isCallKeyExpired(ep, now)) {
        ep.callKey.fill(0);
        ep.callKey = undefined;
        metaChanged = true;
      }

      // Expire superseded epoch only after it has been installed and superseded for EPOCH_KEEP_SECONDS
      if (ep.supersededAt > 0n
        && now - ep.supersededAt >= EPOCH_KEEP_SECONDS
        && now - ep.installedAt >= EPOCH_KEEP_SECONDS) {
        zeroizeEpoch(ep);
        st.epochs.delete(epHex);
        ops.push({ type: 'deleteAllEpochKeys', chatId, epochId: ep.epochId.slice() });
        metaChanged = true;
      }
    }

    // Expire old row-level keys (SKIPPED > 30d, VIEW_ONCE > 7d)
    for (const row of this.storage.listEpochKeys(chatId)) {
      if (!st.epochs.has(toHex(row.epochId))) continue;
      if (row.kind === KEY_KIND_SKIPPED && now - row.createdAt >= EPOCH_KEEP_SECONDS) {
        ops.push({
          type: 'deleteEpochKey',
          chatId,
          epochId: row.epochId,
          kind: row.kind,
          senderIdx: row.senderIdx,
          msgIndex: row.msgIndex,
        });
      } else if (row.kind === KEY_KIND_VIEW_ONCE && now - row.createdAt >= VIEW_ONCE_MAX_KEEP_SECONDS) {
        ops.push({
          type: 'deleteEpochKey',
          chatId,
          epochId: row.epochId,
          kind: row.kind,
          senderIdx: row.senderIdx,
          msgIndex: row.msgIndex,
        });
      }
    }

    // Prune seenEpochIds relative to min(now, lastSyncedAt) while keeping at least MIN_SEEN_EPOCHS
    if (st.seenEpochIds.size > MIN_SEEN_EPOCHS) {
      const entries = Array.from(st.seenEpochIds.entries()).sort((a, b) => Number(a[1] - b[1]));
      for (const [epHex, seenAt] of entries) {
        if (st.seenEpochIds.size <= MIN_SEEN_EPOCHS) break;
        if (!st.epochs.has(epHex) && refTime - seenAt > SEEN_EPOCHS_KEEP_SECONDS) {
          st.seenEpochIds.delete(epHex);
          metaChanged = true;
        }
      }
    }

    if (metaChanged) {
      ops.push({ type: 'saveChatMeta', chatId, data: encodeChatState(st) });
    }
    if (ops.length > 0) {
      this.commitOrClearChat(chatId, 'maintenance', 'NORMAL', ops);
      return true;
    }
    return false;
  }

  /** Returns the current sendable epoch (dynamically checking current trust & confirmed KEYS_V2). */
  activeSendEpoch(chatId: bigint): V2EpochState | undefined {
    return this.selectSendEpoch(this.chat(chatId), this.clock(), true);
  }

  /** True if this v2 chat currently has a clean epoch that is sendable now or awaiting key confirmation. */
  hasSendableOrPendingCleanEpoch(chatId: bigint): boolean {
    const st = this.chat(chatId);
    if (st.protocolVersion < 2) return false;
    return this.selectSendEpoch(st, this.clock(), false) !== undefined;
  }

  // ---- Internal helpers -----------------------------------------------------------------------

  private selectSendEpoch(st: V2ChatState, now: bigint, requireConfirmedKeys: boolean): V2EpochState | undefined {
    const d = this.ensureInitialized();
    // Never roll back sending to an older superseded epoch once a higher non-readOnly epoch was confirmed!
    let maxConfirmedSeq = 0;
    for (const ep of st.epochs.values()) {
      if (!ep.readOnly && ep.pendingKeyPackets.length === 0 && ep.epochSeq > maxConfirmedSeq) {
        maxConfirmedSeq = ep.epochSeq;
      }
    }
    let best: V2EpochState | undefined;
    for (const ep of st.epochs.values()) {
      if (ep.epochSeq < maxConfirmedSeq) continue;
      if (!isEpochSendable(st, ep, d.ownerUid, d.deviceId, now, requireConfirmedKeys)) continue;
      if (!best || compareEpochPrecedence(ep, best, now) > 0) {
        best = ep;
      }
    }
    return best;
  }

  private isInActiveEpoch(st: V2ChatState, userId: bigint, deviceId: bigint, now: bigint): boolean {
    const active = this.selectSendEpoch(st, now, false);
    if (!active) return false;
    return active.members.some((m) => m.userId === userId && m.deviceId === deviceId);
  }

  private commitOrClearDevice(stage: string, durability: V2Durability, ops: readonly V2WriteOp[]): boolean {
    try {
      const ok = this.storage.commitBatch(stage, durability, ops);
      if (!ok) this.device = undefined;
      return ok;
    } catch (err) {
      this.device = undefined;
      throw err;
    }
  }

  private commitOrClearChat(chatId: bigint, stage: string, durability: V2Durability, ops: readonly V2WriteOp[]): boolean {
    try {
      const ok = this.storage.commitBatch(stage, durability, ops);
      if (!ok) this.chats.delete(chatId.toString());
      return ok;
    } catch (err) {
      this.chats.delete(chatId.toString());
      throw err;
    }
  }

  private selfMember(): V2Member {
    const d = this.ensureInitialized();
    return { userId: d.ownerUid, deviceId: d.deviceId, ed25519Pub: d.ed25519Pub };
  }

  private loadPreKeySecret(preKeyId: number): V2PreKeySecret | undefined {
    const d = this.ensureInitialized();
    const meta = d.preKeys.get(preKeyId);
    const blob = this.storage.loadPreKey(preKeyId);
    if (!meta || !blob) return undefined;
    return decodePreKeySecret(blob, preKeyId, meta.x25519Pub, meta.mlkemPub);
  }

  private buildEpochState(
    chatId: bigint,
    epochId: Uint8Array,
    epochSeq: number,
    createdAt: bigint,
    installedAt: bigint,
    creatorUserId: bigint,
    creatorDeviceId: bigint,
    membersHash: Uint8Array,
    members: V2Member[],
    epochSecret: Uint8Array,
    readOnly: boolean,
    pendingKeyPackets: string[],
  ): V2EpochState {
    const d = this.ensureInitialized();
    const myIdx = findMemberIndex(members, d.ownerUid, d.deviceId, d.ed25519Pub);
    if (myIdx < 0) throw new Error('self missing in epoch members');
    const svc = deriveServiceKeys(epochSecret, chatId, epochId);
    let draftKey: Uint8Array | undefined = svc.draftKey;
    let callKey: Uint8Array | undefined = svc.callKey;
    if (installedAt - createdAt >= SERVICE_KEY_MAX_LIFETIME_SECONDS) {
      draftKey.fill(0);
      callKey.fill(0);
      draftKey = undefined;
      callKey = undefined;
    }
    const recvChains = new Map<number, V2ChainState>();
    let sendChain: V2ChainState | undefined;
    for (let idx = 0; idx < members.length; idx++) {
      const ck0 = deriveChainKey0(epochSecret, chatId, epochId, epochSeq, membersHash, members[idx], idx);
      if (idx === myIdx) {
        // CRITICAL: own chain is ONLY sendChain — NEVER stored in recvChains!
        sendChain = { nextIndex: 0, chainKey: ck0, badJumpCount: 0, badJumpWindowAt: 0n };
      } else {
        recvChains.set(idx, { nextIndex: 0, chainKey: ck0, badJumpCount: 0, badJumpWindowAt: 0n });
      }
    }
    return {
      epochId: epochId.slice(),
      epochSeq,
      createdAt,
      installedAt,
      supersededAt: 0n,
      creatorUserId,
      creatorDeviceId,
      membersHash: membersHash.slice(),
      members: [...members],
      readOnly,
      myIdx,
      sendChain: sendChain!,
      recvChains,
      relayKey: svc.relayKey,
      relayItemKey: svc.relayItemKey,
      draftKey,
      callKey,
      pendingKeyPackets: [...pendingKeyPackets],
    };
  }
}

// ---- Policy helpers ---------------------------------------------------------------------------

function findMemberIndex(members: readonly V2Member[], userId: bigint, deviceId: bigint, ed25519Pub: Uint8Array): number {
  for (let i = 0; i < members.length; i++) {
    const m = members[i];
    if (m.userId === userId && m.deviceId === deviceId && bytesEqual(m.ed25519Pub, ed25519Pub)) return i;
  }
  return -1;
}

function extractServiceEpochId(wire: string, expectedSubtype: number): Uint8Array | undefined {
  const raw = unwrapBytes(wire);
  if (!raw || raw.length < 2 + EPOCH_ID_BYTES || raw[0] !== VERSION_SVC_V2 || raw[1] !== expectedSubtype) return undefined;
  return raw.slice(2, 2 + EPOCH_ID_BYTES);
}

function isDraftKeyExpired(ep: V2EpochState, now: bigint): boolean {
  if (now - ep.createdAt >= SERVICE_KEY_MAX_LIFETIME_SECONDS) return true;
  if (ep.supersededAt > 0n && now - ep.supersededAt >= DRAFT_KEY_KEEP_AFTER_SUPERSEDE_SECONDS) return true;
  return false;
}

function isCallKeyExpired(ep: V2EpochState, now: bigint): boolean {
  if (now - ep.createdAt >= SERVICE_KEY_MAX_LIFETIME_SECONDS) return true;
  if (ep.supersededAt > 0n && now - ep.supersededAt >= CALL_KEY_KEEP_AFTER_SUPERSEDE_SECONDS) return true;
  return false;
}

function scrubExpiredServiceKeys(st: V2ChatState, now: bigint): boolean {
  let changed = false;
  for (const ep of st.epochs.values()) {
    if (ep.draftKey && isDraftKeyExpired(ep, now)) {
      ep.draftKey.fill(0);
      ep.draftKey = undefined;
      changed = true;
    }
    if (ep.callKey && isCallKeyExpired(ep, now)) {
      ep.callKey.fill(0);
      ep.callKey = undefined;
      changed = true;
    }
  }
  return changed;
}

function isOut(p: V2Presence): boolean {
  return p.removedAt > 0n && p.removedAt >= p.joinedAt;
}

function isDoubtful(p: V2Presence): boolean {
  return p.doubtAt > p.removedAt && p.doubtAt > p.joinedAt;
}

function inDoubt(st: V2ChatState, userId: bigint): boolean {
  const p = st.presence.get(userId);
  return Boolean(p && isDoubtful(p));
}

function usersInDoubt(st: V2ChatState): bigint[] {
  const out: bigint[] = [];
  for (const [uid, p] of st.presence.entries()) {
    if (isDoubtful(p)) out.push(uid);
  }
  return out;
}

function presenceOf(st: V2ChatState, userId: bigint): V2Presence {
  let p = st.presence.get(userId);
  if (!p) {
    p = { removedAt: 0n, joinedAt: 0n, doubtAt: 0n };
    st.presence.set(userId, p);
  }
  return p;
}

function refreshOut(st: V2ChatState, userId: bigint): void {
  const p = st.presence.get(userId);
  if (p && isOut(p)) st.excludedUsers.set(userId, p.removedAt);
  else st.excludedUsers.delete(userId);
}

function hasSomethingOf(st: V2ChatState, userId: bigint): boolean {
  for (const p of st.knownDevices.values()) {
    if (p.userId === userId) return true;
  }
  for (const d of st.decisions.values()) {
    if (d.userId === userId && d.verdict !== VERDICT_REJECT) return true;
  }
  return false;
}

/** Their devices go, and nothing of theirs is accepted until they join again. True if a device went. */
function takeOut(st: V2ChatState, userId: bigint, p: V2Presence, at: bigint): boolean {
  if (at > p.removedAt) p.removedAt = at;
  refreshOut(st, userId);
  if (!isOut(p)) return false;
  let gone = false;
  for (const [k, dev] of Array.from(st.knownDevices.entries())) {
    if (dev.userId !== userId) continue;
    const dec = st.decisions.get(k);
    if (dev.rejected && dec?.verdict !== VERDICT_REJECT) {
      st.decisions.set(k, {
        userId,
        deviceId: dev.deviceId,
        verdict: VERDICT_REJECT,
        decidedAt: dev.rejectedAt,
        sentAt: dev.rejectedAt,
        local: false,
        targetIdentityHash: v2IdentityHash(dev.userId, dev.deviceId, dev.ed25519Pub),
      });
    }
    st.knownDevices.delete(k);
    gone = true;
  }
  for (let i = st.heldKeys.length - 1; i >= 0; i--) {
    if (st.heldKeys[i].senderUserId === userId) st.heldKeys.splice(i, 1);
  }
  burnApprovals(st, userId, p.removedAt);
  return gone;
}

/** Whatever made this person trusted until then does not hold any more; the devices stay and wait. True if one was trusted. */
function dropTrust(st: V2ChatState, userId: bigint, at: bigint): boolean {
  let lost = false;
  for (const p of st.knownDevices.values()) {
    if (p.userId !== userId) continue;
    if (p.trusted) lost = true;
    p.trusted = false;
    p.verified = false;
  }
  burnApprovals(st, userId, at);
  return lost;
}

function burnApprovals(st: V2ChatState, userId: bigint, at: bigint): void {
  for (const [k, dec] of Array.from(st.decisions.entries())) {
    if (dec.userId === userId && dec.verdict !== VERDICT_REJECT && dec.sentAt <= at) st.decisions.delete(k);
  }
}

/** Who only joined and never left is of no use for long; what is known of a departure is never forgotten. */
function trimJoins(st: V2ChatState, keep: bigint): void {
  let n = 0;
  let oldest: bigint | undefined;
  for (const [uid, p] of st.presence.entries()) {
    if (p.removedAt !== 0n || p.doubtAt !== 0n || hasSomethingOf(st, uid)) continue;
    n++;
    if (uid !== keep && (oldest === undefined || p.joinedAt < st.presence.get(oldest)!.joinedAt)) oldest = uid;
  }
  if (n > MAX_JOINS_PER_CHAT && oldest !== undefined) st.presence.delete(oldest);
}

/** When a packet was sent: the date of Telegram, or what its author says, but not later than now. */
function sentAtOf(ctx: V2AnnounceContext, created: bigint, now: bigint): bigint {
  if (!ctx.fromRelay && ctx.messageDate !== undefined && ctx.messageDate > 0n) return ctx.messageDate;
  return created < now ? created : now;
}

/** Telegram itself says that this person has sent it. */
function provenBy(ctx: V2AnnounceContext, userId: bigint): boolean {
  return !ctx.fromRelay && (ctx.transportSenderUid === undefined || ctx.transportSenderUid === userId);
}

function isEpochSendable(
  st: V2ChatState,
  ep: V2EpochState,
  myUid: bigint,
  myDid: bigint,
  now: bigint,
  requireConfirmedKeys: boolean,
): boolean {
  if (ep.readOnly) return false;
  if (now - ep.createdAt >= EPOCH_KEEP_SECONDS) return false;
  if (requireConfirmedKeys && ep.pendingKeyPackets.length > 0) return false;
  // Dynamically verify CURRENT trust for every member in D (handles post-epoch rejection, exclusion & concurrent rotation race!)
  for (const m of ep.members) {
    if (m.userId === myUid && m.deviceId === myDid) continue;
    if (st.excludedUsers.has(m.userId)) return false;
    const known = st.knownDevices.get(`${m.userId}:${m.deviceId}`);
    if (!known || !known.trusted || known.rejected) return false;
    if (!bytesEqual(known.ed25519Pub, m.ed25519Pub)) return false;
  }
  return true;
}

function areValidDmMembers(members: readonly V2Member[], myUid: bigint, dmPeerUid?: bigint): boolean {
  if (dmPeerUid !== undefined && dmPeerUid > 0n) {
    for (const m of members) {
      if (m.userId !== myUid && m.userId !== dmPeerUid) return false;
    }
    return true;
  }
  const uids = new Set<bigint>();
  for (const m of members) {
    uids.add(m.userId);
    if (uids.size > 2) return false;
  }
  return uids.has(myUid);
}

function pruneDecisions(st: V2ChatState): void {
  while (st.decisions.size > MAX_DECISIONS_PER_CHAT) {
    let oldestKey: string | undefined;
    let oldestTs = 0n;
    for (const [k, dec] of st.decisions.entries()) {
      if (dec.verdict !== VERDICT_APPROVE) continue;
      if (oldestKey === undefined || dec.decidedAt < oldestTs || (dec.decidedAt === oldestTs && k < oldestKey)) {
        oldestKey = k;
        oldestTs = dec.decidedAt;
      }
    }
    if (!oldestKey) break;
    st.decisions.delete(oldestKey);
  }
}

function installEpochLocked(st: V2ChatState, ep: V2EpochState, now: bigint): void {
  const epHex = toHex(ep.epochId);
  st.epochs.set(epHex, ep);
  st.seenEpochIds.set(epHex, now);
  if (ep.epochSeq > st.maxEpochSeq) st.maxEpochSeq = ep.epochSeq;
  // Determine best overall epoch (among non-readOnly) to mark losers as superseded
  let winner: V2EpochState | undefined;
  for (const cand of st.epochs.values()) {
    if (cand.readOnly) continue;
    if (!winner || compareEpochPrecedence(cand, winner, now) > 0) winner = cand;
  }
  for (const cand of st.epochs.values()) {
    if (cand === winner) {
      cand.supersededAt = 0n;
    } else if (cand.supersededAt === 0n) {
      cand.supersededAt = now;
    }
  }
  scrubExpiredServiceKeys(st, now);
}

function compareEpochPrecedence(a: V2EpochState, b: V2EpochState, now: bigint): number {
  if (a.epochSeq !== b.epochSeq) return a.epochSeq > b.epochSeq ? 1 : -1;
  const maxAllowed = now + MAX_CLOCK_SKEW_SECONDS;
  const ac = a.createdAt < maxAllowed ? a.createdAt : maxAllowed;
  const bc = b.createdAt < maxAllowed ? b.createdAt : maxAllowed;
  if (ac !== bc) return ac > bc ? 1 : -1;
  return compareEpochIdUnsigned(a.epochId, b.epochId);
}

function collapseBatchOps(chatId: bigint, finalMetaBytes: Uint8Array, rawOps: readonly V2WriteOp[]): V2WriteOp[] {
  const keyState = new Map<string, V2WriteOp>();
  const archiveOps: V2WriteOp[] = [];
  for (const op of rawOps) {
    if (op.type === 'putArchive') {
      archiveOps.push(op);
    } else if (op.type === 'putEpochKey') {
      const k = epochKeyMapId(op.row.chatId, toHex(op.row.epochId), op.row.kind, op.row.senderIdx, op.row.msgIndex);
      keyState.set(k, op);
    } else if (op.type === 'deleteEpochKey') {
      const k = epochKeyMapId(op.chatId, toHex(op.epochId), op.kind, op.senderIdx, op.msgIndex);
      const prev = keyState.get(k);
      if (prev && prev.type === 'putEpochKey') {
        // Added and consumed in the exact same batch -> zero DB traffic for this transient key!
        keyState.delete(k);
      } else {
        keyState.set(k, op);
      }
    }
  }
  return [
    ...archiveOps,
    ...keyState.values(),
    { type: 'saveChatMeta', chatId, data: finalMetaBytes },
  ];
}

function zeroizeEpoch(ep: V2EpochState): void {
  ep.sendChain.chainKey.fill(0);
  for (const c of ep.recvChains.values()) c.chainKey.fill(0);
  ep.relayKey.fill(0);
  ep.relayItemKey.fill(0);
  ep.draftKey?.fill(0);
  ep.callKey?.fill(0);
  ep.draftKey = undefined;
  ep.callKey = undefined;
  ep.pendingKeyPackets = [];
}

function sendFail(error: string, needRotation: boolean): V2SendResult {
  return {
    ok: false,
    error,
    senderIdx: -1,
    msgIndex: -1,
    archiveSaved: false,
    needRotation,
    rotationPackets: [],
  };
}

function recvOf(status: V2RecvStatus): V2RecvResult {
  return {
    status,
    isMedia: false,
    senderUserId: 0n,
    senderDeviceId: 0n,
    msgIndex: -1,
    archiveFailed: false,
    needRotation: false,
    snapshotRollbackDetected: false,
    duplicateIndexAnomaly: false,
    trustedLock: false,
    legacyFormat: false,
  };
}

function randomPositiveInt64(): bigint {
  const b = randomBytes(8);
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[i]);
  v &= 0x7fffffffffffffffn;
  return v === 0n ? 1n : v;
}

// ---- Cross-platform binary serialization (SPV2 v2, byte-identical to SpiderV2Engine.java) -----

export function encodePreKeySecret(x25519Priv: Uint8Array, mlkemPriv: Uint8Array): Uint8Array {
  const w = new BeWriter(STATE_MAGIC.length + 2 + 4 + x25519Priv.length + 4 + mlkemPriv.length);
  w.putBytes(STATE_MAGIC).putByte(STATE_VERSION).putByte(KIND_PREKEY)
    .putInt32(x25519Priv.length).putBytes(x25519Priv)
    .putInt32(mlkemPriv.length).putBytes(mlkemPriv);
  return w.array();
}

export function decodePreKeySecret(
  raw: Uint8Array,
  preKeyId = 0,
  x25519Pub: Uint8Array = new Uint8Array(X25519_BYTES),
  mlkemPub: Uint8Array = new Uint8Array(MLKEM_PUBLIC_BYTES),
): V2PreKeySecret | undefined {
  if (raw.length < 14 || !hasMagic(raw, KIND_PREKEY)) return undefined;
  const r = new BeReader(raw, 6);
  const xl = r.getInt32();
  if (xl !== X25519_BYTES || r.remaining < xl + 4) return undefined;
  const x = r.take(xl);
  const ml = r.getInt32();
  if (ml <= 0 || r.remaining !== ml) return undefined;
  const m = r.take(ml);
  return { preKeyId, x25519Priv: x, x25519Pub, mlkemPriv: m, mlkemPub };
}

export function encodeDeviceState(d: V2DeviceState): Uint8Array {
  const pks = Array.from(d.preKeys.values()).sort((a, b) => a.preKeyId - b.preKeyId);
  const pkEntryBytes = 4 + 8 + 8 + X25519_BYTES + MLKEM_PUBLIC_BYTES;
  const size = 6 + 8 + 8 + ED25519_PUBLIC_BYTES + ED25519_PUBLIC_BYTES + 4 + 8 + 4 + pks.length * pkEntryBytes;
  const w = new BeWriter(size);
  w.putBytes(STATE_MAGIC).putByte(STATE_VERSION).putByte(KIND_DEVICE)
    .putInt64(d.ownerUid).putInt64(d.deviceId)
    .putBytes(d.ed25519Pub).putBytes(d.ed25519Priv)
    .putInt32(d.currentPreKeyId)
    .putInt64(d.lastSyncedAt)
    .putInt32(pks.length);
  for (const pk of pks) {
    w.putInt32(pk.preKeyId).putInt64(pk.createdAt).putInt64(pk.replacedAt)
      .putBytes(pk.x25519Pub).putBytes(pk.mlkemPub);
  }
  return w.array();
}

export function decodeDeviceState(raw: Uint8Array): V2DeviceState | undefined {
  if (raw.length < 6 + 16 + 64 + 4 + 8 + 4 || !hasMagic(raw, KIND_DEVICE)) return undefined;
  const r = new BeReader(raw, 6);
  const ownerUid = r.getInt64();
  const deviceId = r.getInt64();
  const edPub = r.take(ED25519_PUBLIC_BYTES);
  const edPriv = r.take(ED25519_PUBLIC_BYTES);
  const curId = r.getInt32();
  const lastSyncedAt = r.getInt64();
  const n = r.getInt32();
  const preKeys = new Map<number, V2PreKeyMeta>();
  for (let i = 0; i < n; i++) {
    const id = r.getInt32();
    const cr = r.getInt64();
    const rep = r.getInt64();
    const xp = r.take(X25519_BYTES);
    const mp = r.take(MLKEM_PUBLIC_BYTES);
    preKeys.set(id, { preKeyId: id, createdAt: cr, replacedAt: rep, x25519Pub: xp, mlkemPub: mp });
  }
  return { ownerUid, deviceId, ed25519Pub: edPub, ed25519Priv: edPriv, currentPreKeyId: curId, lastSyncedAt, preKeys };
}

export function encodeChatState(st: V2ChatState): Uint8Array {
  const chunks: Uint8Array[] = [];
  const push = (b: Uint8Array) => chunks.push(b);

  push(new BeWriter(6 + 8 + 1 + 1 + 8 + 8 + 4)
    .putBytes(STATE_MAGIC).putByte(STATE_VERSION).putByte(KIND_CHAT)
    .putInt64(st.chatId).putByte(st.protocolVersion).putByte(st.confirmNewDevices ? 1 : 0)
    .putInt64(st.v2ReadySince).putInt64(st.v2UpgradedAt).putInt32(st.maxEpochSeq).array());

  // legacyV1Keys
  const v1s = Array.from(st.legacyV1Keys.entries()).sort((a, b) => a[0] - b[0]);
  const wV1 = new BeWriter(4 + v1s.length * (4 + KEY_BYTES));
  wV1.putInt32(v1s.length);
  for (const [kid, sec] of v1s) wV1.putInt32(kid).putBytes(sec);
  push(wV1.array());

  // seenEpochIds
  const seen = Array.from(st.seenEpochIds.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  const wSeen = new BeWriter(4 + seen.length * (EPOCH_ID_BYTES + 8));
  wSeen.putInt32(seen.length);
  for (const [hex, ts] of seen) wSeen.putBytes(fromHex(hex)!).putInt64(ts);
  push(wSeen.array());

  // rotationTimestamps
  const wRot = new BeWriter(4 + st.rotationTimestamps.length * 8);
  wRot.putInt32(st.rotationTimestamps.length);
  for (const ts of st.rotationTimestamps) wRot.putInt64(ts);
  push(wRot.array());

  // knownDevices
  const peers = Array.from(st.knownDevices.values()).sort((a, b) =>
    a.userId !== b.userId ? (a.userId < b.userId ? -1 : 1) : (a.deviceId < b.deviceId ? -1 : 1),
  );
  push(new BeWriter(4).putInt32(peers.length).array());
  for (const p of peers) {
    const hasPk = Boolean(p.x25519Pub && p.mlkemPub);
    const flags = (p.trusted ? 1 : 0) | (p.rejected ? 2 : 0) | (p.verified ? 4 : 0) | (hasPk ? 8 : 0);
    const w = new BeWriter(16 + ED25519_PUBLIC_BYTES + 1 + 8 + 2 + 4 + 8 + 4 + 8 + (hasPk ? X25519_BYTES + MLKEM_PUBLIC_BYTES : 0));
    w.putInt64(p.userId).putInt64(p.deviceId).putBytes(p.ed25519Pub).putByte(flags)
      .putInt64(p.rejectedAt)
      .putByte((p.capsLevel >>> 8) & 0xff).putByte(p.capsLevel & 0xff)
      .putInt32(p.highestPreKeyId).putInt64(p.preKeyCreated)
      .putInt32(p.ackedMyPreKeyId).putInt64(p.firstSeenAt);
    if (hasPk) w.putBytes(p.x25519Pub!).putBytes(p.mlkemPub!);
    push(w.array());
  }

  // pendingMembers
  const pmEntries = Array.from(st.pendingMembers.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  push(new BeWriter(4).putInt32(pmEntries.length).array());
  for (const [mHashHex, list] of pmEntries) {
    const w = new BeWriter(MEMBERS_HASH_BYTES + 2 + list.length * (16 + ED25519_PUBLIC_BYTES));
    w.putBytes(fromHex(mHashHex)!).putByte((list.length >>> 8) & 0xff).putByte(list.length & 0xff);
    for (const m of list) w.putInt64(m.userId).putInt64(m.deviceId).putBytes(m.ed25519Pub);
    push(w.array());
  }

  // epochs (compact metadata ONLY — row-level keys live in v2_epoch_keys!)
  const eps = Array.from(st.epochs.values()).sort((a, b) => toHex(a.epochId).localeCompare(toHex(b.epochId)));
  push(new BeWriter(4).putInt32(eps.length).array());
  for (const ep of eps) {
    const rcs = Array.from(ep.recvChains.entries()).sort((a, b) => a[0] - b[0]);
    const headLen = EPOCH_ID_BYTES + 4 + 8 + 8 + 8 + 16 + MEMBERS_HASH_BYTES + 1 + 2 + 2
      + ep.members.length * (16 + ED25519_PUBLIC_BYTES)
      + 4 + KEY_BYTES + 2 + rcs.length * (2 + 4 + KEY_BYTES + 4 + 8)
      + KEY_BYTES * 2
      + 1 + (ep.draftKey ? KEY_BYTES : 0)
      + 1 + (ep.callKey ? KEY_BYTES : 0)
      + 2;
    const w = new BeWriter(headLen);
    w.putBytes(ep.epochId).putInt32(ep.epochSeq)
      .putInt64(ep.createdAt).putInt64(ep.installedAt).putInt64(ep.supersededAt)
      .putInt64(ep.creatorUserId).putInt64(ep.creatorDeviceId)
      .putBytes(ep.membersHash).putByte(ep.readOnly ? 1 : 0)
      .putByte((ep.myIdx >>> 8) & 0xff).putByte(ep.myIdx & 0xff)
      .putByte((ep.members.length >>> 8) & 0xff).putByte(ep.members.length & 0xff);
    for (const m of ep.members) w.putInt64(m.userId).putInt64(m.deviceId).putBytes(m.ed25519Pub);
    w.putInt32(ep.sendChain.nextIndex).putBytes(ep.sendChain.chainKey);
    w.putByte((rcs.length >>> 8) & 0xff).putByte(rcs.length & 0xff);
    for (const [idx, c] of rcs) {
      w.putByte((idx >>> 8) & 0xff).putByte(idx & 0xff)
        .putInt32(c.nextIndex).putBytes(c.chainKey).putInt32(c.badJumpCount).putInt64(c.badJumpWindowAt);
    }
    w.putBytes(ep.relayKey).putBytes(ep.relayItemKey);
    if (ep.draftKey) w.putByte(1).putBytes(ep.draftKey);
    else w.putByte(0);
    if (ep.callKey) w.putByte(1).putBytes(ep.callKey);
    else w.putByte(0);
    w.putByte((ep.pendingKeyPackets.length >>> 8) & 0xff).putByte(ep.pendingKeyPackets.length & 0xff);
    push(w.array());
    for (const pkt of ep.pendingKeyPackets) {
      const pb = utf8Encode(pkt);
      push(new BeWriter(4 + pb.length).putInt32(pb.length).putBytes(pb).array());
    }
  }

  // Local T1 trust tail (byte-identical to SpiderV2Engine.java; skipped by legacy decoders that stop after epochs)
  const decs = Array.from(st.decisions.values()).sort((a, b) => (
    toHex(a.targetIdentityHash).localeCompare(toHex(b.targetIdentityHash))
  ));
  const people = Array.from(st.presence.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pms = Array.from(st.pendingMembersAt.entries()).sort((a, b) => a[0].localeCompare(b[0]));

  const wTail = new BeWriter(
    2 + 4 + decs.length * (32 + 8 + 8 + 1 + 1 + 8 + 8)
    + 4 + people.length * 32
    + 8
    + 4 + pms.length * (MEMBERS_HASH_BYTES + 8),
  );
  wTail.putByte(TAIL_MAGIC_0).putByte(TAIL_MAGIC_1);
  wTail.putInt32(decs.length);
  for (const dec of decs) {
    wTail.putBytes(dec.targetIdentityHash)
      .putInt64(dec.userId).putInt64(dec.deviceId)
      .putByte(dec.verdict).putByte(dec.local ? 1 : 0)
      .putInt64(dec.decidedAt).putInt64(dec.sentAt);
  }
  wTail.putInt32(people.length);
  for (const uid of people) {
    const p = st.presence.get(uid)!;
    wTail.putInt64(uid).putInt64(p.removedAt).putInt64(p.joinedAt).putInt64(p.doubtAt);
  }
  wTail.putInt64(st.migratedToChatId);
  wTail.putInt32(pms.length);
  for (const [h, ts] of pms) {
    wTail.putBytes(fromHex(h)!).putInt64(ts);
  }
  push(wTail.array());

  if (st.heldKeys.length > 0) {
    push(new BeWriter(6).putByte(0x48).putByte(0x31).putInt32(st.heldKeys.length).array());
    for (const hk of st.heldKeys) {
      const wb = utf8Encode(hk.wire);
      const mc = hk.members ? hk.members.length : 0;
      const hw = new BeWriter(4 + wb.length + 8 + 8 + 8 + 1 + 8 + 2 + mc * (16 + ED25519_PUBLIC_BYTES));
      hw.putInt32(wb.length).putBytes(wb)
        .putInt64(hk.senderUserId).putInt64(hk.senderDeviceId).putInt64(hk.receivedAt)
        .putByte((hk.isDm ? 1 : 0) | (hk.senderIsAdmin ? 2 : 0) | (hk.fromRelay ? 4 : 0))
        .putInt64(hk.dmPeerUid)
        .putByte((mc >>> 8) & 0xff).putByte(mc & 0xff);
      if (hk.members) {
        for (const m of hk.members) {
          hw.putInt64(m.userId).putInt64(m.deviceId).putBytes(m.ed25519Pub);
        }
      }
      push(hw.array());
    }
  }

  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

export function decodeChatState(raw: Uint8Array): V2ChatState | undefined {
  if (raw.length < 36 || !hasMagic(raw, KIND_CHAT)) return undefined;
  const r = new BeReader(raw, 6);
  const chatId = r.getInt64();
  const protocolVersion = r.getByte();
  const confirmNewDevices = r.getByte() !== 0;
  const v2ReadySince = r.getInt64();
  const v2UpgradedAt = r.getInt64();
  const maxEpochSeq = r.getInt32();

  const st: V2ChatState = {
    chatId,
    protocolVersion,
    confirmNewDevices,
    v2ReadySince,
    v2UpgradedAt,
    maxEpochSeq,
    hasTrustTail: false,
    migratedToChatId: 0n,
    legacyV1Keys: new Map(),
    seenEpochIds: new Map(),
    rotationTimestamps: [],
    knownDevices: new Map(),
    decisions: new Map(),
    excludedUsers: new Map(),
    presence: new Map(),
    heldKeys: [],
    pendingMembers: new Map(),
    pendingMembersAt: new Map(),
    epochs: new Map(),
  };

  const v1n = r.getInt32();
  for (let i = 0; i < v1n; i++) st.legacyV1Keys.set(r.getInt32(), r.take(KEY_BYTES));

  const sn = r.getInt32();
  for (let i = 0; i < sn; i++) st.seenEpochIds.set(toHex(r.take(EPOCH_ID_BYTES)), r.getInt64());

  const rn = r.getInt32();
  for (let i = 0; i < rn; i++) st.rotationTimestamps.push(r.getInt64());

  const kn = r.getInt32();
  for (let i = 0; i < kn; i++) {
    const uid = r.getInt64();
    const did = r.getInt64();
    const ed = r.take(ED25519_PUBLIC_BYTES);
    const fl = r.getByte();
    const rejectedAt = r.getInt64();
    const caps = (r.getByte() << 8) | r.getByte();
    const hp = r.getInt32();
    const pc = r.getInt64();
    const acked = r.getInt32();
    const fs = r.getInt64();
    const xp = (fl & 8) !== 0 ? r.take(X25519_BYTES) : undefined;
    const mp = (fl & 8) !== 0 ? r.take(MLKEM_PUBLIC_BYTES) : undefined;
    st.knownDevices.set(`${uid}:${did}`, {
      userId: uid,
      deviceId: did,
      ed25519Pub: ed,
      trusted: (fl & 1) !== 0,
      rejected: (fl & 2) !== 0,
      rejectedAt,
      verified: (fl & 4) !== 0,
      capsLevel: caps,
      highestPreKeyId: hp,
      preKeyCreated: pc,
      x25519Pub: xp,
      mlkemPub: mp,
      ackedMyPreKeyId: acked,
      firstSeenAt: fs,
    });
  }

  const pmn = r.getInt32();
  for (let i = 0; i < pmn; i++) {
    const mh = toHex(r.take(MEMBERS_HASH_BYTES));
    const mc = (r.getByte() << 8) | r.getByte();
    const list: V2Member[] = [];
    for (let j = 0; j < mc; j++) {
      list.push({ userId: r.getInt64(), deviceId: r.getInt64(), ed25519Pub: r.take(ED25519_PUBLIC_BYTES) });
    }
    st.pendingMembers.set(mh, list);
  }

  const en = r.getInt32();
  for (let i = 0; i < en; i++) {
    const epochId = r.take(EPOCH_ID_BYTES);
    const epochSeq = r.getInt32();
    const createdAt = r.getInt64();
    const installedAt = r.getInt64();
    const supersededAt = r.getInt64();
    const creatorUid = r.getInt64();
    const creatorDid = r.getInt64();
    const membersHash = r.take(MEMBERS_HASH_BYTES);
    const readOnly = r.getByte() !== 0;
    const myIdx = (r.getByte() << 8) | r.getByte();
    const mc = (r.getByte() << 8) | r.getByte();
    const members: V2Member[] = [];
    for (let j = 0; j < mc; j++) {
      members.push({ userId: r.getInt64(), deviceId: r.getInt64(), ed25519Pub: r.take(ED25519_PUBLIC_BYTES) });
    }
    const sendChain: V2ChainState = {
      nextIndex: r.getInt32(),
      chainKey: r.take(KEY_BYTES),
      badJumpCount: 0,
      badJumpWindowAt: 0n,
    };
    const recvChains = new Map<number, V2ChainState>();
    const rcn = (r.getByte() << 8) | r.getByte();
    for (let j = 0; j < rcn; j++) {
      const idx = (r.getByte() << 8) | r.getByte();
      recvChains.set(idx, {
        nextIndex: r.getInt32(),
        chainKey: r.take(KEY_BYTES),
        badJumpCount: r.getInt32(),
        badJumpWindowAt: r.getInt64(),
      });
    }
    const relayKey = r.take(KEY_BYTES);
    const relayItemKey = r.take(KEY_BYTES);
    const hasDraft = r.getByte() !== 0;
    const draftKey = hasDraft ? r.take(KEY_BYTES) : undefined;
    const hasCall = r.getByte() !== 0;
    const callKey = hasCall ? r.take(KEY_BYTES) : undefined;
    const pktCount = (r.getByte() << 8) | r.getByte();
    const pendingKeyPackets: string[] = [];
    for (let j = 0; j < pktCount; j++) {
      const plen = r.getInt32();
      pendingKeyPackets.push(utf8Decode(r.take(plen)));
    }
    st.epochs.set(toHex(epochId), {
      epochId,
      epochSeq,
      createdAt,
      installedAt,
      supersededAt,
      creatorUserId: creatorUid,
      creatorDeviceId: creatorDid,
      membersHash,
      members,
      readOnly,
      myIdx,
      sendChain,
      recvChains,
      relayKey,
      relayItemKey,
      draftKey,
      callKey,
      pendingKeyPackets,
    });
  }

  if (r.remaining >= 2) {
    const t0 = r.getByte();
    const t1 = r.getByte();
    if (t0 === TAIL_MAGIC_0 && (t1 === TAIL_MAGIC_1 || t1 === TAIL_MAGIC_1_OLD)) {
      const older = t1 === TAIL_MAGIC_1_OLD;
      st.hasTrustTail = true;
      try {
        if (r.remaining >= 4) {
          const dn = r.getInt32();
          for (let i = 0; i < dn; i++) {
            const hash = r.take(32);
            const uid = r.getInt64();
            const did = r.getInt64();
            const verdict = r.getByte();
            const flags = r.getByte();
            const decidedAt = r.getInt64();
            const sentAt = older ? decidedAt : r.getInt64();
            st.decisions.set(`${uid}:${did}`, {
              userId: uid,
              deviceId: did,
              verdict,
              decidedAt,
              sentAt,
              local: (flags & 1) !== 0,
              targetIdentityHash: hash,
            });
          }
        }
        if (r.remaining >= 4) {
          const pn = r.getInt32();
          for (let i = 0; i < pn; i++) {
            const uid = r.getInt64();
            const removedAt = r.getInt64();
            const joinedAt = r.getInt64();
            const doubtAt = older ? 0n : r.getInt64();
            st.presence.set(uid, { removedAt, joinedAt, doubtAt });
            refreshOut(st, uid);
          }
        }
        if (r.remaining >= 8) {
          st.migratedToChatId = r.getInt64();
        }
        if (r.remaining >= 4) {
          const pmN = r.getInt32();
          for (let i = 0; i < pmN; i++) st.pendingMembersAt.set(toHex(r.take(MEMBERS_HASH_BYTES)), r.getInt64());
        }
        if (r.remaining >= 6) {
          const h0 = r.getByte();
          const h1 = r.getByte();
          if (h0 === 0x48 && h1 === 0x31) {
            const hkn = r.getInt32();
            for (let i = 0; i < hkn; i++) {
              const wlen = r.getInt32();
              const wire = utf8Decode(r.take(wlen));
              const sUid = r.getInt64();
              const sDid = r.getInt64();
              const recvAt = r.getInt64();
              const hFlags = r.getByte();
              const dmPeerUid = r.getInt64();
              const mc = (r.getByte() << 8) | r.getByte();
              let hMembers: V2Member[] | undefined;
              if (mc > 0) {
                hMembers = [];
                for (let j = 0; j < mc; j++) {
                  hMembers.push({ userId: r.getInt64(), deviceId: r.getInt64(), ed25519Pub: r.take(ED25519_PUBLIC_BYTES) });
                }
              }
              st.heldKeys.push({
                wire,
                senderUserId: sUid,
                senderDeviceId: sDid,
                receivedAt: recvAt,
                isDm: (hFlags & 1) !== 0,
                senderIsAdmin: (hFlags & 2) !== 0,
                fromRelay: (hFlags & 4) !== 0,
                dmPeerUid,
                members: hMembers,
              });
            }
          }
        }
      } catch {
        // Ignore truncated optional tail fields beyond what was parsed
      }
    }
  }

  return st;
}

function hasMagic(raw: Uint8Array, kind: number): boolean {
  return raw.length >= 6
    && raw[0] === STATE_MAGIC[0]
    && raw[1] === STATE_MAGIC[1]
    && raw[2] === STATE_MAGIC[2]
    && raw[3] === STATE_MAGIC[3]
    && raw[4] === STATE_VERSION
    && raw[5] === kind;
}
