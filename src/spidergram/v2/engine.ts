/**
 * Spidergram v2: pure state machine & key lifecycle engine (B1, B2, B3, B5).
 * Pure TypeScript (no Web A / DOM / Telegram dependencies), behaviour- and wire-identical to Android SpiderV2Engine.java.
 */
import {
  BeReader,
  bytesEqual,
  readBe64,
  toHex,
  utf8Decode,
  utf8Encode,
} from '../core/bytes';
import {
  CONTEXT_CALL,
  CONTEXT_DRAFT,
  envelopeKind,
  SPIDER_VERSION,
} from '../core/codec';
import { KEY_BYTES, randomBytes } from '../core/crypto';
import { ed25519Generate, mlKemGenerate, x25519Generate } from '../core/pq';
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
  isCanonicalOrder,
  MAX_CHAIN_INDEX,
  openMessageV2,
  openServiceV2,
  parseAnnounceV2,
  parseKeysV2,
  parseMembersV2,
  parseMessageV2,
  parseVouchV2,
  peekServiceEpochId,
  sealMessageV2,
  sealServiceV2,
  v2IdentityHash,
  type V2Member,
  type V2PreKeySecret,
  type V2RecipientPreKey,
  VERDICT_APPROVE,
  VERSION_MSG_V2,
} from './codec';

export const PREKEY_ROTATE_SECONDS = 7n * 86400n;
export const PREKEY_KEEP_SECONDS = 30n * 86400n;
export const PREKEY_WAKEUP_GRACE_SECONDS = 24n * 3600n;
export const EPOCH_ROTATE_SECONDS = 7n * 86400n;
export const EPOCH_ROTATE_MESSAGES = 4096;
export const EPOCH_KEEP_SECONDS = 30n * 86400n;
export const SEEN_EPOCHS_KEEP_SECONDS = 45n * 86400n;
export const MIN_SEEN_EPOCHS_KEPT = 512;
export const MAX_SKIP_AHEAD = 8192;
export const MAX_STORED_SKIPPED_PER_CHAIN = 2048;
export const MAX_STORED_SKIPPED_PER_CHAT = 8192;
export const MAX_EPOCH_SEQ_JUMP = 256;
export const V2_UPGRADE_GRACE_SECONDS = 7n * 86400n;
export const SILENT_DEVICE_PATIENCE_SECONDS = 10n * 86400n;
export const MAX_ROTATIONS_PER_DAY = 8;
export const MAX_CONSUMED_PER_EPOCH = 256;
export const MAX_CLOCK_SKEW_SECONDS = 600n;
export const BAD_JUMP_THRESHOLD = 256;
export const BAD_JUMP_LIMIT_PER_MIN = 4;

const STATE_MAGIC = 0x53505632; // "SPV2"
const STATE_VERSION = 1;

// ---- External pluggable interfaces ------------------------------------------------------------

export type V2Clock = () => bigint;

export interface V2Storage {
  loadDeviceState(): Uint8Array | undefined;
  saveDeviceState(stage: string, data: Uint8Array): void;
  loadChatState(chatId: bigint): Uint8Array | undefined;
  saveChatState(chatId: bigint, stage: string, data: Uint8Array): void;
  loadPreKey(preKeyId: number): Uint8Array | undefined;
  savePreKey(preKeyId: number, secretBlob: Uint8Array): void;
  deletePreKey(preKeyId: number): void;
}

export interface V2ArchiveEntry {
  readonly wireId: Uint8Array;
  readonly chatId: bigint;
  readonly senderUserId: bigint;
  readonly senderDeviceId: bigint;
  readonly date: bigint;
  readonly body: Uint8Array;
  readonly isMedia: boolean;
  readonly v2Auth?: Uint8Array;
}

export interface V2ArchiveSink {
  putDurable(entry: V2ArchiveEntry): boolean;
  get(wireId: Uint8Array): V2ArchiveEntry | undefined;
  isDialogBackfillComplete(chatId: bigint): boolean;
}

// ---- Result types -----------------------------------------------------------------------------

export type V2RecvStatus =
  | 'OK'
  | 'FROM_ARCHIVE'
  | 'INVALID_SIGNATURE'
  | 'DECRYPT_FAILED'
  | 'UNKNOWN_EPOCH'
  | 'EXPIRED_KEY'
  | 'KEY_ERASED'
  | 'SKIP_LIMIT_EXCEEDED'
  | 'RATE_LIMITED'
  | 'DOWNGRADE_REJECTED'
  | 'MALFORMED';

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
}

export interface V2ControlResult {
  readonly accepted: boolean;
  readonly reason: string;
  readonly needRotation: boolean;
  readonly preKeyExpired: boolean;
  readonly epochId?: Uint8Array;
}

export interface V2RotateResult {
  readonly ok: boolean;
  readonly reason: string;
  readonly epochId?: Uint8Array;
  readonly epochSeq: number;
  readonly packets: string[];
}

// ---- State models -----------------------------------------------------------------------------

export interface V2PreKeyMeta {
  preKeyId: number;
  createdAt: bigint;
  replacedAt: bigint;
  x25519Pub: Uint8Array;
  mlkemPub: Uint8Array;
}

export interface V2DeviceState {
  ownerUid: bigint;
  deviceId: bigint;
  ed25519Pub: Uint8Array;
  ed25519Priv: Uint8Array;
  currentPreKeyId: number;
  lastOnlineAt: bigint;
  preKeys: Map<number, V2PreKeyMeta>;
}

export interface V2PeerDevice {
  userId: bigint;
  deviceId: bigint;
  ed25519Pub: Uint8Array;
  trusted: boolean;
  rejected: boolean;
  verified: boolean;
  capsLevel: number;
  highestPreKeyId: number;
  preKeyCreated: bigint;
  x25519Pub?: Uint8Array;
  mlkemPub?: Uint8Array;
  firstSeenAt: bigint;
}

export interface V2ChainState {
  nextIndex: number;
  chainKey: Uint8Array;
  badJumpCount: number;
  badJumpWindowAt: bigint;
}

export interface V2StoredMsgKey {
  readonly senderIdx: number;
  readonly msgIndex: number;
  readonly msgKey: Uint8Array;
  readonly wireId?: Uint8Array;
  readonly createdAt: bigint;
}

export interface V2EpochState {
  epochId: Uint8Array;
  epochSeq: number;
  createdAt: bigint;
  supersededAt: bigint;
  creatorUserId: bigint;
  creatorDeviceId: bigint;
  membersHash: Uint8Array;
  members: V2Member[];
  readOnly: boolean;
  myIdx: number;
  sendChain: V2ChainState;
  recvChains: Map<number, V2ChainState>;
  skippedKeys: Map<string, V2StoredMsgKey>;
  pendingArchiveKeys: Map<string, V2StoredMsgKey>;
  consumedIndices: Map<string, string>;
  relayKey: Uint8Array;
  relayItemKey: Uint8Array;
  draftKey: Uint8Array;
  callKey: Uint8Array;
}

export interface V2ChatState {
  chatId: bigint;
  protocolVersion: number;
  v2ReadySince: bigint;
  maxEpochSeq: number;
  confirmNewDevices: boolean;
  seenEpochIds: Map<string, bigint>;
  knownDevices: Map<string, V2PeerDevice>;
  epochs: Map<string, V2EpochState>;
  rotationTimestamps: bigint[];
  legacyV1Keys: Map<number, Uint8Array>;
  pendingMembers: Map<string, V2Member[]>;
}

// ---- Engine -----------------------------------------------------------------------------------

export class SpiderV2Engine {
  private device?: V2DeviceState;
  private readonly chats = new Map<string, V2ChatState>();

  constructor(
    private readonly ownerUid: bigint,
    private readonly storage: V2Storage,
    private readonly archive: V2ArchiveSink,
    private readonly clock: V2Clock,
  ) {
    const rawDev = storage.loadDeviceState();
    if (rawDev) {
      this.device = decodeDeviceState(rawDev);
    }
  }

  ensureInitialized(explicitDeviceId = 0n): V2DeviceState {
    if (this.device) return this.device;
    const now = this.clock();
    const ed = ed25519Generate();
    let did = explicitDeviceId > 0n
      ? explicitDeviceId
      : (readBe64(randomBytes(8), 0) & 0x7fffffffffffffffn);
    if (did === 0n) did = 1n;

    const x = x25519Generate();
    const kem = mlKemGenerate();
    this.storage.savePreKey(1, encodePreKeySecret(1, x.privateKey, x.publicKey, kem.privateKey, kem.publicKey));
    const ds: V2DeviceState = {
      ownerUid: this.ownerUid,
      deviceId: did,
      ed25519Pub: ed.publicKey,
      ed25519Priv: ed.privateKey,
      currentPreKeyId: 1,
      lastOnlineAt: now,
      preKeys: new Map([[1, {
        preKeyId: 1,
        createdAt: now,
        replacedAt: 0n,
        x25519Pub: x.publicKey,
        mlkemPub: kem.publicKey,
      }]]),
    };
    this.storage.saveDeviceState('init_device', encodeDeviceState(ds));
    this.device = ds;
    return ds;
  }

  deviceState(): V2DeviceState | undefined {
    return this.device;
  }

  selfMember(): V2Member {
    const d = this.ensureInitialized();
    return { userId: d.ownerUid, deviceId: d.deviceId, ed25519Pub: d.ed25519Pub };
  }

  currentPreKeyMeta(): V2PreKeyMeta | undefined {
    return this.device?.preKeys.get(this.device.currentPreKeyId);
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
    this.storage.savePreKey(nextId, encodePreKeySecret(nextId, x.privateKey, x.publicKey, kem.privateKey, kem.publicKey));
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
    d.lastOnlineAt = now;
    this.storage.saveDeviceState('prekey_rotate', encodeDeviceState(d));
    return true;
  }

  pruneExpiredPreKeys(syncedSinceWakeup: boolean): number {
    const d = this.device;
    if (!d) return 0;
    const now = this.clock();
    const offlineGap = d.lastOnlineAt > 0n && now > d.lastOnlineAt ? now - d.lastOnlineAt : 0n;
    const protectRecentWakeup = !syncedSinceWakeup && offlineGap > PREKEY_KEEP_SECONDS;

    let latestReplacedId = -1;
    for (const pk of d.preKeys.values()) {
      if (pk.preKeyId !== d.currentPreKeyId && pk.preKeyId > latestReplacedId) {
        latestReplacedId = pk.preKeyId;
      }
    }

    const toRemove: number[] = [];
    for (const pk of d.preKeys.values()) {
      if (pk.preKeyId === d.currentPreKeyId) continue;
      if (protectRecentWakeup && pk.preKeyId === latestReplacedId) continue;
      const refTime = pk.replacedAt > 0n ? pk.replacedAt : pk.createdAt;
      if (now - refTime > PREKEY_KEEP_SECONDS) {
        toRemove.push(pk.preKeyId);
      }
    }
    if (toRemove.length === 0) {
      if (syncedSinceWakeup) {
        d.lastOnlineAt = now;
        this.storage.saveDeviceState('online_mark', encodeDeviceState(d));
      }
      return 0;
    }
    for (const id of toRemove) {
      d.preKeys.delete(id);
      this.storage.deletePreKey(id);
    }
    if (syncedSinceWakeup) d.lastOnlineAt = now;
    this.storage.saveDeviceState('prekey_prune', encodeDeviceState(d));
    return toRemove.length;
  }

  buildAnnounce(chatId: bigint, needEpoch = false): string {
    const d = this.ensureInitialized();
    const pk = d.preKeys.get(d.currentPreKeyId)!;
    return buildAnnounceV2({
      chatId,
      userId: d.ownerUid,
      deviceId: d.deviceId,
      created: this.clock(),
      capsLevel: CAPS_LEVEL_V2,
      flags: needEpoch ? ANNOUNCE_FLAG_NEED_EPOCH : 0,
      ed25519Pub: d.ed25519Pub,
      ed25519Priv: d.ed25519Priv,
      preKeyId: pk.preKeyId,
      preKeyCreated: pk.createdAt,
      x25519Pub: pk.x25519Pub,
      mlkemPub: pk.mlkemPub,
    });
  }

  buildVouch(
    chatId: bigint,
    verdict: number,
    targetUserId: bigint,
    targetDeviceId: bigint,
    targetEd25519Pub: Uint8Array,
  ): string {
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
      targetEd25519Pub,
      created: this.clock(),
    });
  }

  // ---- Chat state & v1 -> v2 upgrade ----------------------------------------------------------

  chat(chatId: bigint): V2ChatState {
    const ck = chatId.toString();
    const existing = this.chats.get(ck);
    if (existing) return existing;
    const raw = this.storage.loadChatState(chatId);
    const st: V2ChatState = raw ? (decodeChatState(raw) ?? emptyChatState(chatId)) : emptyChatState(chatId);
    this.chats.set(ck, st);
    return st;
  }

  initV1Chat(
    chatId: bigint,
    legacyKeyId: number,
    legacySecret: Uint8Array | undefined,
    initialPeers: readonly V2PeerDevice[] | undefined,
    confirmNewDevices: boolean,
  ): void {
    this.ensureInitialized();
    const st = this.chat(chatId);
    st.confirmNewDevices = confirmNewDevices;
    if (legacySecret && legacySecret.length === KEY_BYTES) {
      st.legacyV1Keys.set(legacyKeyId, legacySecret.slice());
    }
    if (initialPeers) {
      for (const p of initialPeers) {
        st.knownDevices.set(`${p.userId}:${p.deviceId}`, {
          ...p,
          ed25519Pub: p.ed25519Pub.slice(),
          x25519Pub: p.x25519Pub?.slice(),
          mlkemPub: p.mlkemPub?.slice(),
        });
      }
    }
    this.storage.saveChatState(chatId, 'init_v1', encodeChatState(st));
  }

  initFreshV2Chat(chatId: bigint, confirmNewDevices = false): void {
    this.ensureInitialized();
    const st = this.chat(chatId);
    st.protocolVersion = 2;
    st.confirmNewDevices = confirmNewDevices;
    this.storage.saveChatState(chatId, 'init_v2', encodeChatState(st));
  }

  setConfirmNewDevices(chatId: bigint, enabled: boolean): void {
    const st = this.chat(chatId);
    st.confirmNewDevices = enabled;
    this.storage.saveChatState(chatId, 'confirm_flag', encodeChatState(st));
  }

  /** Upgrading protocolVersion 1->2 depends ONLY on device versions + 7 days, NEVER on archive completeness. */
  checkV2Upgrade(chatId: bigint): boolean {
    const d = this.ensureInitialized();
    const st = this.chat(chatId);
    if (st.protocolVersion >= 2) return true;
    const now = this.clock();
    for (const p of st.knownDevices.values()) {
      if (!p.trusted || p.rejected) continue;
      if (p.userId === d.ownerUid && p.deviceId === d.deviceId) continue;
      if (p.capsLevel < CAPS_LEVEL_V2) return false;
    }
    if (st.v2ReadySince === 0n) {
      st.v2ReadySince = now;
      this.storage.saveChatState(chatId, 'v2_ready_timer', encodeChatState(st));
    }
    if (now - st.v2ReadySince >= V2_UPGRADE_GRACE_SECONDS) {
      st.protocolVersion = 2;
      this.storage.saveChatState(chatId, 'v2_upgrade', encodeChatState(st));
      return true;
    }
    return false;
  }

  /** Erases legacy v1 keys for this chat ONLY when already on v2 AND local archive backfill is complete. */
  maybePruneLegacyV1Keys(chatId: bigint): boolean {
    const st = this.chat(chatId);
    if (st.protocolVersion < 2 || st.legacyV1Keys.size === 0) return false;
    if (!this.archive.isDialogBackfillComplete(chatId)) return false;
    for (const k of st.legacyV1Keys.values()) k.fill(0);
    st.legacyV1Keys.clear();
    this.storage.saveChatState(chatId, 'prune_v1_keys', encodeChatState(st));
    return true;
  }

  acceptV1Packet(chatId: bigint): boolean {
    return this.chat(chatId).protocolVersion < 2;
  }

  // ---- Control handlers -----------------------------------------------------------------------

  onAnnounceV2(chatId: bigint, wire: string, autoTrust: boolean): V2ControlResult {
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
    const existing = st.knownDevices.get(k);
    if (existing) {
      if (!bytesEqual(existing.ed25519Pub, ann.ed25519Pub)) {
        return { accepted: false, reason: 'ed25519_pin_mismatch', needRotation: false, preKeyExpired: false };
      }
      if (existing.rejected) {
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
      const upgraded = ann.preKeyId > existing.highestPreKeyId || ann.capsLevel > existing.capsLevel;
      existing.highestPreKeyId = Math.max(existing.highestPreKeyId, ann.preKeyId);
      existing.preKeyCreated = ann.preKeyCreated;
      existing.x25519Pub = ann.x25519Pub.slice();
      existing.mlkemPub = ann.mlkemPub.slice();
      existing.capsLevel = Math.max(existing.capsLevel, ann.capsLevel);
      const needsEpochFlag = (ann.flags & ANNOUNCE_FLAG_NEED_EPOCH) !== 0;
      const needRot = existing.trusted && (needsEpochFlag || !isInActiveEpoch(st, ann.userId, ann.deviceId));
      if (upgraded || needRot) {
        this.storage.saveChatState(chatId, 'announce_update', encodeChatState(st));
      }
      return { accepted: true, reason: 'updated', needRotation: needRot, preKeyExpired: false };
    }

    const fresh: V2PeerDevice = {
      userId: ann.userId,
      deviceId: ann.deviceId,
      ed25519Pub: ann.ed25519Pub.slice(),
      trusted: autoTrust && !st.confirmNewDevices,
      rejected: false,
      verified: false,
      capsLevel: ann.capsLevel,
      highestPreKeyId: ann.preKeyId,
      preKeyCreated: ann.preKeyCreated,
      x25519Pub: ann.x25519Pub.slice(),
      mlkemPub: ann.mlkemPub.slice(),
      firstSeenAt: now,
    };
    st.knownDevices.set(k, fresh);
    this.storage.saveChatState(chatId, 'announce_new', encodeChatState(st));
    return { accepted: true, reason: 'new_device', needRotation: fresh.trusted, preKeyExpired: false };
  }

  onVouchV2(chatId: bigint, wire: string, senderIsAdminOrSelf: boolean): V2ControlResult {
    this.ensureInitialized();
    const v = parseVouchV2(wire);
    if (!v || v.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_or_wrong_chat', needRotation: false, preKeyExpired: false };
    }
    const st = this.chat(chatId);
    if (!senderIsAdminOrSelf) {
      const sender = st.knownDevices.get(`${v.userId}:${v.deviceId}`);
      if (!sender || !sender.trusted || sender.rejected || !bytesEqual(sender.ed25519Pub, v.ed25519Pub)) {
        return { accepted: false, reason: 'untrusted_voucher', needRotation: false, preKeyExpired: false };
      }
    }
    const target = st.knownDevices.get(`${v.targetUserId}:${v.targetDeviceId}`);
    if (!target) {
      return { accepted: false, reason: 'unknown_target', needRotation: false, preKeyExpired: false };
    }
    const expectedHash = v2IdentityHash(target.userId, target.deviceId, target.ed25519Pub);
    if (!bytesEqual(expectedHash, v.targetIdentityHash)) {
      return { accepted: false, reason: 'target_hash_mismatch', needRotation: false, preKeyExpired: false };
    }
    if (v.verdict === VERDICT_APPROVE) {
      target.trusted = true;
      target.rejected = false;
      this.storage.saveChatState(chatId, 'vouch_approve', encodeChatState(st));
      return { accepted: true, reason: 'approved', needRotation: true, preKeyExpired: false };
    }
    target.trusted = false;
    target.rejected = true;
    this.storage.saveChatState(chatId, 'vouch_reject', encodeChatState(st));
    return { accepted: true, reason: 'rejected', needRotation: true, preKeyExpired: false };
  }

  approveDevice(chatId: bigint, userId: bigint, deviceId: bigint, expectedEd25519?: Uint8Array): boolean {
    const st = this.chat(chatId);
    const p = st.knownDevices.get(`${userId}:${deviceId}`);
    if (!p || (expectedEd25519 && !bytesEqual(p.ed25519Pub, expectedEd25519))) return false;
    p.trusted = true;
    p.rejected = false;
    this.storage.saveChatState(chatId, 'approve_local', encodeChatState(st));
    return true;
  }

  rejectDevice(chatId: bigint, userId: bigint, deviceId: bigint): boolean {
    const st = this.chat(chatId);
    const p = st.knownDevices.get(`${userId}:${deviceId}`);
    if (!p) return false;
    p.trusted = false;
    p.rejected = true;
    this.storage.saveChatState(chatId, 'reject_local', encodeChatState(st));
    return true;
  }

  onMembersV2(chatId: bigint, wire: string): V2ControlResult {
    const d = this.ensureInitialized();
    const pkt = parseMembersV2(wire);
    if (!pkt || pkt.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_members', needRotation: false, preKeyExpired: false };
    }
    const st = this.chat(chatId);
    if (!(pkt.senderUserId === d.ownerUid && pkt.senderDeviceId === d.deviceId)) {
      const sender = st.knownDevices.get(`${pkt.senderUserId}:${pkt.senderDeviceId}`);
      if (sender && !bytesEqual(sender.ed25519Pub, pkt.senderEd25519)) {
        return { accepted: false, reason: 'sender_pin_mismatch', needRotation: false, preKeyExpired: false };
      }
    }
    st.pendingMembers.set(toHex(pkt.membersHash), pkt.members);
    this.storage.saveChatState(chatId, 'members_buffer', encodeChatState(st));
    return { accepted: true, reason: 'buffered', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
  }

  // ---- Epoch rotation & reception -------------------------------------------------------------

  rotateEpoch(chatId: bigint, bypassRateLimit = false): V2RotateResult {
    const d = this.ensureInitialized();
    const st = this.chat(chatId);
    if (st.protocolVersion < 2) {
      return { ok: false, reason: 'not_on_v2', epochSeq: 0, packets: [] };
    }
    const now = this.clock();
    st.rotationTimestamps = st.rotationTimestamps.filter((ts) => now - ts <= 86400n);
    if (!bypassRateLimit && st.rotationTimestamps.length >= MAX_ROTATIONS_PER_DAY) {
      return { ok: false, reason: 'rate_limited', epochSeq: 0, packets: [] };
    }

    const membersList: V2Member[] = [this.selfMember()];
    const recipients: V2RecipientPreKey[] = [];
    for (const p of st.knownDevices.values()) {
      if (!p.trusted || p.rejected) continue;
      if (p.userId === d.ownerUid && p.deviceId === d.deviceId) continue;
      if (p.highestPreKeyId <= 0 || !p.x25519Pub || !p.mlkemPub) continue;
      membersList.push({ userId: p.userId, deviceId: p.deviceId, ed25519Pub: p.ed25519Pub });
      recipients.push({
        userId: p.userId,
        deviceId: p.deviceId,
        preKeyId: p.highestPreKeyId,
        x25519Pub: p.x25519Pub,
        mlkemPub: p.mlkemPub,
      });
    }
    const canonical = canonicalMembers(membersList);
    const newSeq = st.maxEpochSeq + 1;
    const epochSecret = randomBytes(KEY_BYTES);
    const myPk = d.preKeys.get(d.currentPreKeyId)!;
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
      chatId, epochId, newSeq, now, d.ownerUid, d.deviceId, membersHash, canonical, epochSecret, false,
    );
    epochSecret.fill(0);

    installEpochLocked(st, ep, now);
    st.rotationTimestamps.push(now);
    this.storage.saveChatState(chatId, 'epoch_rotate', encodeChatState(st));
    return { ok: true, reason: 'ok', epochId, epochSeq: newSeq, packets };
  }

  onKeysV2(chatId: bigint, wire: string, allowTofu: boolean): V2ControlResult {
    const d = this.ensureInitialized();
    const pkt = parseKeysV2(wire, d.ownerUid, d.deviceId, (id) => this.loadPreKeySecret(id));
    if (!pkt || pkt.chatId !== chatId) {
      return { accepted: false, reason: 'malformed_or_wrong_chat', needRotation: false, preKeyExpired: false };
    }
    const st = this.chat(chatId);
    const now = this.clock();
    const sk = `${pkt.senderUserId}:${pkt.senderDeviceId}`;

    if (!(pkt.senderUserId === d.ownerUid && pkt.senderDeviceId === d.deviceId)) {
      const sender = st.knownDevices.get(sk);
      if (sender) {
        if (!bytesEqual(sender.ed25519Pub, pkt.senderEd25519)) {
          return { accepted: false, reason: 'sender_pin_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
        if (sender.rejected) {
          return { accepted: false, reason: 'sender_rejected', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
        if (!sender.trusted && !allowTofu) {
          return { accepted: false, reason: 'sender_untrusted', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
        if (pkt.senderPreKeyId > sender.highestPreKeyId) {
          sender.highestPreKeyId = pkt.senderPreKeyId;
          sender.preKeyCreated = pkt.senderPreKeyCreated;
          sender.x25519Pub = pkt.senderX25519.slice();
          sender.mlkemPub = pkt.senderMlKem.slice();
        }
        sender.capsLevel = Math.max(sender.capsLevel, pkt.senderCapsLevel);
      } else {
        if (!allowTofu) {
          return { accepted: false, reason: 'unknown_sender', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
        st.knownDevices.set(sk, {
          userId: pkt.senderUserId,
          deviceId: pkt.senderDeviceId,
          ed25519Pub: pkt.senderEd25519.slice(),
          trusted: true,
          rejected: false,
          verified: false,
          capsLevel: pkt.senderCapsLevel,
          highestPreKeyId: pkt.senderPreKeyId,
          preKeyCreated: pkt.senderPreKeyCreated,
          x25519Pub: pkt.senderX25519.slice(),
          mlkemPub: pkt.senderMlKem.slice(),
          firstSeenAt: now,
        });
      }
    }

    const epHex = toHex(pkt.epochId);
    if (st.seenEpochIds.has(epHex)) {
      return { accepted: false, reason: 'epoch_replay', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (now - pkt.epochCreated > EPOCH_KEEP_SECONDS) {
      return { accepted: false, reason: 'epoch_expired', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (st.maxEpochSeq > 0 && pkt.epochSeq > st.maxEpochSeq + MAX_EPOCH_SEQ_JUMP) {
      return { accepted: false, reason: 'epoch_seq_jump', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (!pkt.myEntryFound) {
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

    const members = pkt.inlineMembers ?? st.pendingMembers.get(toHex(pkt.membersHash));
    if (!members) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'missing_members_list', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    if (!isCanonicalOrder(members) || !bytesEqual(computeMembersHash(members), pkt.membersHash)) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'members_hash_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }

    const myIdx = findMemberIndex(members, d.ownerUid, d.deviceId, d.ed25519Pub);
    if (myIdx < 0) {
      pkt.epochSecretForMe.fill(0);
      return { accepted: false, reason: 'self_not_in_D', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
    }
    let hasUnconfirmed = false;
    for (const m of members) {
      if (m.userId === d.ownerUid && m.deviceId === d.deviceId) continue;
      const known = st.knownDevices.get(`${m.userId}:${m.deviceId}`);
      if (known) {
        if (!bytesEqual(known.ed25519Pub, m.ed25519Pub)) {
          pkt.epochSecretForMe.fill(0);
          return { accepted: false, reason: 'member_pin_mismatch', needRotation: false, preKeyExpired: false, epochId: pkt.epochId };
        }
        if (known.rejected || (st.confirmNewDevices && !known.trusted)) hasUnconfirmed = true;
      } else if (st.confirmNewDevices) {
        hasUnconfirmed = true;
      }
    }

    const ep = this.buildEpochState(
      chatId, pkt.epochId, pkt.epochSeq, pkt.epochCreated,
      pkt.senderUserId, pkt.senderDeviceId, pkt.membersHash, members, pkt.epochSecretForMe, hasUnconfirmed,
    );
    pkt.epochSecretForMe.fill(0);

    st.protocolVersion = 2;
    installEpochLocked(st, ep, now);
    st.pendingMembers.delete(toHex(pkt.membersHash));
    this.storage.saveChatState(chatId, 'epoch_install', encodeChatState(st));
    return { accepted: true, reason: 'installed', needRotation: hasUnconfirmed, preKeyExpired: false, epochId: pkt.epochId };
  }

  // ---- Sending & receiving v2 messages --------------------------------------------------------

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
      return sendFail('chat_not_on_v2');
    }
    const now = this.clock();
    let ep = activeSendEpochOf(st, now);
    let rotPackets: string[] = [];
    if (!ep || ep.sendChain.nextIndex >= EPOCH_ROTATE_MESSAGES || now - ep.createdAt >= EPOCH_ROTATE_SECONDS) {
      if (autoRotate) {
        const rr = this.rotateEpoch(chatId, true);
        if (rr.ok) {
          rotPackets = rr.packets;
          ep = activeSendEpochOf(st, now);
        }
      }
    }
    if (!ep) return sendFail('no_sendable_epoch');
    if (ep.sendChain.nextIndex >= MAX_CHAIN_INDEX) return sendFail('chain_exhausted');

    const i = ep.sendChain.nextIndex;
    const oldCk = ep.sendChain.chainKey;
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

    // Step A (BEFORE network): advance sendChain, erase oldCk, park mk until archive confirms
    ep.sendChain.nextIndex = i + 1;
    ep.sendChain.chainKey = nextCk;
    oldCk.fill(0);
    const slotKey = `${ep.myIdx}:${i}`;
    putConsumedIndex(ep, slotKey, toHex(sealed.wireId));
    if (!viewOnce) {
      ep.pendingArchiveKeys.set(slotKey, {
        senderIdx: ep.myIdx,
        msgIndex: i,
        msgKey: mk.slice(),
        wireId: sealed.wireId.slice(),
        createdAt: now,
      });
    }
    this.storage.saveChatState(chatId, 'pre_send_advance', encodeChatState(st));

    // Step B: durable archive write
    const archived = viewOnce || this.archive.putDurable({
      wireId: sealed.wireId,
      chatId,
      senderUserId: d.ownerUid,
      senderDeviceId: d.deviceId,
      date: now,
      body,
      isMedia,
      v2Auth: sealed.v2Auth,
    });

    // Step C: erase mk ONLY after confirmed archive write (or viewOnce)
    if (archived) {
      const parked = ep.pendingArchiveKeys.get(slotKey);
      if (parked) {
        parked.msgKey.fill(0);
        ep.pendingArchiveKeys.delete(slotKey);
      }
      mk.fill(0);
      this.storage.saveChatState(chatId, 'post_send_erase_mk', encodeChatState(st));
    } else {
      mk.fill(0);
    }

    return {
      ok: true,
      wire: sealed.wire,
      wireId: sealed.wireId,
      epochId: ep.epochId.slice(),
      senderIdx: ep.myIdx,
      msgIndex: i,
      v2Auth: sealed.v2Auth,
      archiveSaved: archived,
      needRotation: ep.sendChain.nextIndex >= EPOCH_ROTATE_MESSAGES,
      rotationPackets: rotPackets,
    };
  }

  receiveMessage(
    chatId: bigint,
    expectedContext: number,
    wire: string,
    transportSenderUid: bigint,
    viewOnce: boolean,
  ): V2RecvResult {
    this.ensureInitialized();
    if (!wire) return recvOf('MALFORMED');
    const wireId = wireIdBytes(wire);

    // 1. Archive-first lookup
    const cached = this.archive.get(wireId);
    if (cached && cached.chatId === chatId) {
      this.cleanupArchivedPendingKey(chatId, wireId);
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
      };
    }

    const st = this.chat(chatId);
    const kind = envelopeKind(wire);
    if (kind === SPIDER_VERSION) {
      return st.protocolVersion >= 2 ? recvOf('DOWNGRADE_REJECTED') : recvOf('MALFORMED');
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

    const now = this.clock();
    const keySlot = `${parsed.senderIdx}:${parsed.msgIndex}`;
    const rollbackDetected = parsed.senderIdx === ep.myIdx && parsed.msgIndex >= ep.sendChain.nextIndex;

    const recvChain = ep.recvChains.get(parsed.senderIdx);
    if (!recvChain) return recvOf('MALFORMED');

    let candidateMk: Uint8Array;
    let fromPendingArchive = false;
    let fromSkipped = false;
    let nextCkCandidate: Uint8Array | undefined;
    let newSkipped: V2StoredMsgKey[] = [];
    let jump = 0;

    const pendingArc = ep.pendingArchiveKeys.get(keySlot);
    if (pendingArc) {
      candidateMk = pendingArc.msgKey.slice();
      fromPendingArchive = true;
    } else {
      const skipped = ep.skippedKeys.get(keySlot);
      if (skipped) {
        candidateMk = skipped.msgKey.slice();
        fromSkipped = true;
      } else if (parsed.msgIndex < recvChain.nextIndex) {
        const existingWireHex = ep.consumedIndices.get(keySlot);
        const dupAnomaly = existingWireHex !== undefined && existingWireHex !== toHex(wireId);
        return {
          status: 'KEY_ERASED',
          isMedia: false,
          senderUserId: sender.userId,
          senderDeviceId: sender.deviceId,
          epochId: parsed.epochId,
          msgIndex: parsed.msgIndex,
          archiveFailed: false,
          needRotation: dupAnomaly,
          snapshotRollbackDetected: rollbackDetected,
          duplicateIndexAnomaly: dupAnomaly,
        };
      } else {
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
          newSkipped.push({ senderIdx: parsed.senderIdx, msgIndex: idx, msgKey: skMk, createdAt: now });
        }
        candidateMk = deriveMsgKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, parsed.msgIndex);
        nextCkCandidate = deriveNextChainKey(tmpCk, chatId, ep.epochId, parsed.senderIdx, parsed.msgIndex);
        tmpCk.fill(0);
      }
    }

    // Verify BOTH AEAD and Ed25519 BEFORE mutating any chain or erasing any key!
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
      for (const sm of newSkipped) sm.msgKey.fill(0);
      if (opened.status === 'DECRYPT_FAILED' && jump > BAD_JUMP_THRESHOLD) {
        recvChain.badJumpCount++;
        recvChain.badJumpWindowAt = now;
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
      };
    }

    // Step D: Durable archive write FIRST (unless viewOnce)
    const archived = viewOnce || this.archive.putDurable({
      wireId,
      chatId,
      senderUserId: sender.userId,
      senderDeviceId: sender.deviceId,
      date: now,
      body: opened.body,
      isMedia: opened.isMedia,
      v2Auth: opened.v2Auth,
    });

    // Step E: Advance chain & erase mk ONLY after confirmed archive write
    if (fromPendingArchive) {
      if (archived) {
        const rem = ep.pendingArchiveKeys.get(keySlot);
        if (rem) {
          rem.msgKey.fill(0);
          ep.pendingArchiveKeys.delete(keySlot);
        }
      }
    } else if (fromSkipped) {
      const rem = ep.skippedKeys.get(keySlot);
      if (rem) {
        rem.msgKey.fill(0);
        ep.skippedKeys.delete(keySlot);
      }
      if (!archived) {
        ep.pendingArchiveKeys.set(keySlot, {
          senderIdx: parsed.senderIdx,
          msgIndex: parsed.msgIndex,
          msgKey: candidateMk.slice(),
          wireId: wireId.slice(),
          createdAt: now,
        });
      }
    } else {
      recvChain.chainKey.fill(0);
      recvChain.chainKey = nextCkCandidate!;
      recvChain.nextIndex = parsed.msgIndex + 1;
      recvChain.badJumpCount = 0;
      for (const sm of newSkipped) {
        ep.skippedKeys.set(`${sm.senderIdx}:${sm.msgIndex}`, sm);
      }
      enforceSkippedLimits(ep, parsed.senderIdx);
      if (!archived) {
        ep.pendingArchiveKeys.set(keySlot, {
          senderIdx: parsed.senderIdx,
          msgIndex: parsed.msgIndex,
          msgKey: candidateMk.slice(),
          wireId: wireId.slice(),
          createdAt: now,
        });
      }
    }

    if (rollbackDetected) {
      let tmpSend: Uint8Array = ep.sendChain.chainKey.slice();
      for (let sIdx = ep.sendChain.nextIndex; sIdx <= parsed.msgIndex; sIdx++) {
        const nextS = deriveNextChainKey(tmpSend, chatId, ep.epochId, ep.myIdx, sIdx);
        tmpSend.fill(0);
        tmpSend = nextS;
      }
      ep.sendChain.chainKey.fill(0);
      ep.sendChain.chainKey = tmpSend;
      ep.sendChain.nextIndex = parsed.msgIndex + 1;
    }

    putConsumedIndex(ep, keySlot, toHex(wireId));
    candidateMk.fill(0);
    this.storage.saveChatState(chatId, archived ? 'post_recv_erase_mk' : 'post_recv_archive_failed', encodeChatState(st));

    return {
      status: 'OK',
      body: opened.body,
      isMedia: opened.isMedia,
      senderUserId: sender.userId,
      senderDeviceId: sender.deviceId,
      epochId: parsed.epochId,
      msgIndex: parsed.msgIndex,
      v2Auth: opened.v2Auth,
      archiveFailed: !archived,
      needRotation: rollbackDetected,
      snapshotRollbackDetected: rollbackDetected,
      duplicateIndexAnomaly: false,
    };
  }

  // ---- Service messages (drafts & voice calls) ------------------------------------------------

  sealDraft(chatId: bigint, body: Uint8Array): string | undefined {
    const d = this.ensureInitialized();
    const ep = activeSendEpochOf(this.chat(chatId), this.clock());
    if (!ep) return undefined;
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
    const epId = peekServiceEpochId(wire);
    if (!epId) return undefined;
    const ep = this.chat(chatId).epochs.get(toHex(epId));
    if (!ep) return undefined;
    return openServiceV2({
      wire,
      svcKey: ep.draftKey,
      expectedSubtype: CONTEXT_DRAFT,
      expectedEpochId: ep.epochId,
      expectedScopeId: chatId,
      expectedSenderId: d.ownerUid,
    });
  }

  sealCallMessage(chatId: bigint, callScope: bigint, senderId: bigint, body: Uint8Array): string | undefined {
    this.ensureInitialized();
    const ep = activeSendEpochOf(this.chat(chatId), this.clock());
    if (!ep) return undefined;
    return sealServiceV2({
      svcKey: ep.callKey,
      subtype: CONTEXT_CALL,
      epochId: ep.epochId,
      scopeId: callScope,
      senderId,
      body,
      canPack: true,
    });
  }

  openCallMessage(chatId: bigint, callScope: bigint, senderId: bigint, wire: string): Uint8Array | undefined {
    this.ensureInitialized();
    const epId = peekServiceEpochId(wire);
    if (!epId) return undefined;
    const ep = this.chat(chatId).epochs.get(toHex(epId));
    if (!ep) return undefined;
    return openServiceV2({
      wire,
      svcKey: ep.callKey,
      expectedSubtype: CONTEXT_CALL,
      expectedEpochId: ep.epochId,
      expectedScopeId: callScope,
      expectedSenderId: senderId,
    });
  }

  // ---- Maintenance ----------------------------------------------------------------------------

  maintenance(chatId: bigint): boolean {
    this.ensureInitialized();
    const st = this.chat(chatId);
    const now = this.clock();
    let changed = false;

    for (const ep of st.epochs.values()) {
      for (const [k, sm] of Array.from(ep.pendingArchiveKeys.entries())) {
        const inArchive = Boolean(sm.wireId && this.archive.get(sm.wireId));
        const expired = now - sm.createdAt > EPOCH_KEEP_SECONDS;
        if (inArchive || expired) {
          sm.msgKey.fill(0);
          ep.pendingArchiveKeys.delete(k);
          changed = true;
        }
      }
      for (const [k, sm] of Array.from(ep.skippedKeys.entries())) {
        if (now - sm.createdAt > EPOCH_KEEP_SECONDS) {
          sm.msgKey.fill(0);
          ep.skippedKeys.delete(k);
          changed = true;
        }
      }
    }

    const active = activeSendEpochOf(st, now);
    const activeHex = active ? toHex(active.epochId) : undefined;
    for (const [hex, ep] of Array.from(st.epochs.entries())) {
      if (hex === activeHex) continue;
      const ref = ep.supersededAt > 0n ? ep.supersededAt : ep.createdAt;
      if (now - ref > EPOCH_KEEP_SECONDS) {
        wipeEpochMemory(ep);
        st.epochs.delete(hex);
        changed = true;
      }
    }

    if (st.seenEpochIds.size > MIN_SEEN_EPOCHS_KEPT) {
      const sorted = Array.from(st.seenEpochIds.entries()).sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
      let removable = st.seenEpochIds.size - MIN_SEEN_EPOCHS_KEPT;
      for (const [hex, ts] of sorted) {
        if (removable <= 0) break;
        if (now - ts > SEEN_EPOCHS_KEEP_SECONDS && !st.epochs.has(hex)) {
          st.seenEpochIds.delete(hex);
          removable--;
          changed = true;
        }
      }
    }

    if (changed) {
      this.storage.saveChatState(chatId, 'epoch_prune', encodeChatState(st));
    }
    if (this.maybePruneLegacyV1Keys(chatId)) {
      changed = true;
    }
    return changed;
  }

  activeSendEpoch(chatId: bigint): V2EpochState | undefined {
    return activeSendEpochOf(this.chat(chatId), this.clock());
  }

  // ---- Internals ------------------------------------------------------------------------------

  private cleanupArchivedPendingKey(chatId: bigint, wireId: Uint8Array): void {
    const st = this.chat(chatId);
    let changed = false;
    for (const ep of st.epochs.values()) {
      for (const [k, sm] of Array.from(ep.pendingArchiveKeys.entries())) {
        if (sm.wireId && bytesEqual(sm.wireId, wireId)) {
          sm.msgKey.fill(0);
          ep.pendingArchiveKeys.delete(k);
          changed = true;
        }
      }
    }
    if (changed) {
      this.storage.saveChatState(chatId, 'cleanup_archived_mk', encodeChatState(st));
    }
  }

  private buildEpochState(
    chatId: bigint,
    epochId: Uint8Array,
    epochSeq: number,
    createdAt: bigint,
    creatorUserId: bigint,
    creatorDeviceId: bigint,
    membersHash: Uint8Array,
    canonical: readonly V2Member[],
    epochSecret: Uint8Array,
    readOnly: boolean,
  ): V2EpochState {
    const d = this.device!;
    const myIdx = findMemberIndex(canonical, d.ownerUid, d.deviceId, d.ed25519Pub);
    if (myIdx < 0) throw new Error('self not present in D');
    const recvChains = new Map<number, V2ChainState>();
    let sendChain!: V2ChainState;
    for (let idx = 0; idx < canonical.length; idx++) {
      const ck0 = deriveChainKey0(epochSecret, chatId, epochId, epochSeq, membersHash, canonical[idx], idx);
      if (idx === myIdx) {
        sendChain = { nextIndex: 0, chainKey: ck0.slice(), badJumpCount: 0, badJumpWindowAt: 0n };
      }
      recvChains.set(idx, { nextIndex: 0, chainKey: ck0, badJumpCount: 0, badJumpWindowAt: 0n });
    }
    const svc = deriveServiceKeys(epochSecret, chatId, epochId);
    return {
      epochId: epochId.slice(),
      epochSeq,
      createdAt,
      supersededAt: 0n,
      creatorUserId,
      creatorDeviceId,
      membersHash: membersHash.slice(),
      members: canonical.map((m) => ({ userId: m.userId, deviceId: m.deviceId, ed25519Pub: m.ed25519Pub.slice() })),
      readOnly,
      myIdx,
      sendChain,
      recvChains,
      skippedKeys: new Map(),
      pendingArchiveKeys: new Map(),
      consumedIndices: new Map(),
      relayKey: svc.relayKey,
      relayItemKey: svc.relayItemKey,
      draftKey: svc.draftKey,
      callKey: svc.callKey,
    };
  }

  private loadPreKeySecret(preKeyId: number): V2PreKeySecret | undefined {
    const blob = this.storage.loadPreKey(preKeyId);
    return blob ? decodePreKeySecret(blob) : undefined;
  }
}

// ---- Helpers ----------------------------------------------------------------------------------

function emptyChatState(chatId: bigint): V2ChatState {
  return {
    chatId,
    protocolVersion: 1,
    v2ReadySince: 0n,
    maxEpochSeq: 0,
    confirmNewDevices: false,
    seenEpochIds: new Map(),
    knownDevices: new Map(),
    epochs: new Map(),
    rotationTimestamps: [],
    legacyV1Keys: new Map(),
    pendingMembers: new Map(),
  };
}

function sendFail(error: string): V2SendResult {
  return {
    ok: false,
    error,
    senderIdx: -1,
    msgIndex: -1,
    archiveSaved: false,
    needRotation: false,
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
  };
}

function installEpochLocked(st: V2ChatState, ep: V2EpochState, now: bigint): void {
  const epHex = toHex(ep.epochId);
  st.seenEpochIds.set(epHex, now);
  st.epochs.set(epHex, ep);
  if (ep.epochSeq > st.maxEpochSeq) {
    st.maxEpochSeq = ep.epochSeq;
  }
  const winner = activeSendEpochOf(st, now);
  const winnerHex = winner ? toHex(winner.epochId) : undefined;
  for (const [hex, other] of st.epochs.entries()) {
    if (hex === winnerHex) {
      other.supersededAt = 0n;
    } else if (other.supersededAt === 0n) {
      other.supersededAt = now;
    }
  }
}

function activeSendEpochOf(st: V2ChatState, now: bigint): V2EpochState | undefined {
  let best: V2EpochState | undefined;
  for (const ep of st.epochs.values()) {
    if (ep.readOnly || !ep.sendChain) continue;
    if (!best || compareEpochs(ep, best, now) > 0) best = ep;
  }
  return best;
}

export function compareEpochs(a: V2EpochState, b: V2EpochState, now: bigint): number {
  if (a.epochSeq !== b.epochSeq) return a.epochSeq < b.epochSeq ? -1 : 1;
  const cap = now + MAX_CLOCK_SKEW_SECONDS;
  const ca = a.createdAt < cap ? a.createdAt : cap;
  const cb = b.createdAt < cap ? b.createdAt : cap;
  if (ca !== cb) return ca < cb ? -1 : 1;
  return compareEpochIdUnsigned(a.epochId, b.epochId);
}

function isInActiveEpoch(st: V2ChatState, userId: bigint, deviceId: bigint): boolean {
  for (const ep of st.epochs.values()) {
    if (ep.supersededAt !== 0n) continue;
    for (const m of ep.members) {
      if (m.userId === userId && m.deviceId === deviceId) return true;
    }
  }
  return false;
}

function findMemberIndex(members: readonly V2Member[], uid: bigint, did: bigint, ed: Uint8Array): number {
  for (let i = 0; i < members.length; i++) {
    const m = members[i];
    if (m.userId === uid && m.deviceId === did && bytesEqual(m.ed25519Pub, ed)) return i;
  }
  return -1;
}

function putConsumedIndex(ep: V2EpochState, slotKey: string, wireHex: string): void {
  ep.consumedIndices.set(slotKey, wireHex);
  if (ep.consumedIndices.size > MAX_CONSUMED_PER_EPOCH) {
    for (const k of ep.consumedIndices.keys()) {
      ep.consumedIndices.delete(k);
      if (ep.consumedIndices.size <= MAX_CONSUMED_PER_EPOCH) break;
    }
  }
}

function enforceSkippedLimits(ep: V2EpochState, senderIdx: number): void {
  const chainEntries: V2StoredMsgKey[] = [];
  for (const sm of ep.skippedKeys.values()) {
    if (sm.senderIdx === senderIdx) chainEntries.push(sm);
  }
  if (chainEntries.length > MAX_STORED_SKIPPED_PER_CHAIN) {
    chainEntries.sort((a, b) => a.msgIndex - b.msgIndex);
    const toDrop = chainEntries.length - MAX_STORED_SKIPPED_PER_CHAIN;
    for (let i = 0; i < toDrop; i++) {
      chainEntries[i].msgKey.fill(0);
      ep.skippedKeys.delete(`${chainEntries[i].senderIdx}:${chainEntries[i].msgIndex}`);
    }
  }
  if (ep.skippedKeys.size > MAX_STORED_SKIPPED_PER_CHAT) {
    const all = Array.from(ep.skippedKeys.values()).sort((a, b) => {
      if (a.createdAt !== b.createdAt) return a.createdAt < b.createdAt ? -1 : 1;
      return a.msgIndex - b.msgIndex;
    });
    const toDrop = ep.skippedKeys.size - MAX_STORED_SKIPPED_PER_CHAT;
    for (let i = 0; i < toDrop; i++) {
      all[i].msgKey.fill(0);
      ep.skippedKeys.delete(`${all[i].senderIdx}:${all[i].msgIndex}`);
    }
  }
}

function wipeEpochMemory(ep: V2EpochState): void {
  ep.sendChain.chainKey.fill(0);
  for (const cs of ep.recvChains.values()) cs.chainKey.fill(0);
  for (const sm of ep.skippedKeys.values()) sm.msgKey.fill(0);
  for (const sm of ep.pendingArchiveKeys.values()) sm.msgKey.fill(0);
  ep.relayKey.fill(0);
  ep.relayItemKey.fill(0);
  ep.draftKey.fill(0);
  ep.callKey.fill(0);
}

// ---- Cross-platform binary state codecs (byte-identical to Java DataOutputStream format) ------

class DynWriter {
  private buf = new Uint8Array(256);
  private view = new DataView(this.buf.buffer);
  private pos = 0;

  private ensure(extra: number): void {
    if (this.pos + extra <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < this.pos + extra) next *= 2;
    const grown = new Uint8Array(next);
    grown.set(this.buf.subarray(0, this.pos));
    this.buf = grown;
    this.view = new DataView(this.buf.buffer);
  }

  putByte(v: number): void {
    this.ensure(1);
    this.buf[this.pos++] = v & 0xff;
  }

  putBool(v: boolean): void {
    this.putByte(v ? 1 : 0);
  }

  putInt32(v: number): void {
    this.ensure(4);
    this.view.setInt32(this.pos, v | 0, false);
    this.pos += 4;
  }

  putInt64(v: bigint): void {
    this.ensure(8);
    this.view.setBigInt64(this.pos, BigInt.asIntN(64, v), false);
    this.pos += 8;
  }

  putUtf(s: string): void {
    const b = utf8Encode(s);
    this.ensure(2 + b.length);
    this.buf[this.pos++] = (b.length >>> 8) & 0xff;
    this.buf[this.pos++] = b.length & 0xff;
    this.buf.set(b, this.pos);
    this.pos += b.length;
  }

  putLenBytes(b: Uint8Array | undefined): void {
    if (!b) {
      this.putInt32(-1);
      return;
    }
    this.putInt32(b.length);
    this.ensure(b.length);
    this.buf.set(b, this.pos);
    this.pos += b.length;
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }
}

function readUtf(r: BeReader): string {
  const len = (r.getByte() << 8) | r.getByte();
  return utf8Decode(r.take(len));
}

function readLenBytes(r: BeReader): Uint8Array | undefined {
  const len = r.getInt32();
  if (len < 0) return undefined;
  return r.take(len);
}

export function encodePreKeySecret(
  preKeyId: number,
  xPriv: Uint8Array,
  xPub: Uint8Array,
  kemPriv: Uint8Array,
  kemPub: Uint8Array,
): Uint8Array {
  const w = new DynWriter();
  w.putInt32(STATE_MAGIC);
  w.putByte(STATE_VERSION);
  w.putInt32(preKeyId);
  w.putLenBytes(xPriv);
  w.putLenBytes(xPub);
  w.putLenBytes(kemPriv);
  w.putLenBytes(kemPub);
  return w.finish();
}

export function decodePreKeySecret(blob: Uint8Array): V2PreKeySecret | undefined {
  try {
    const r = new BeReader(blob);
    if (r.getInt32() !== STATE_MAGIC || r.getByte() !== STATE_VERSION) return undefined;
    const preKeyId = r.getInt32();
    const x25519Priv = readLenBytes(r)!;
    const x25519Pub = readLenBytes(r)!;
    const mlkemPriv = readLenBytes(r)!;
    const mlkemPub = readLenBytes(r)!;
    return { preKeyId, x25519Priv, x25519Pub, mlkemPriv, mlkemPub };
  } catch {
    return undefined;
  }
}

export function encodeDeviceState(ds: V2DeviceState): Uint8Array {
  const w = new DynWriter();
  w.putInt32(STATE_MAGIC);
  w.putByte(STATE_VERSION);
  w.putInt64(ds.ownerUid);
  w.putInt64(ds.deviceId);
  w.putLenBytes(ds.ed25519Pub);
  w.putLenBytes(ds.ed25519Priv);
  w.putInt32(ds.currentPreKeyId);
  w.putInt64(ds.lastOnlineAt);
  w.putInt32(ds.preKeys.size);
  for (const pk of ds.preKeys.values()) {
    w.putInt32(pk.preKeyId);
    w.putInt64(pk.createdAt);
    w.putInt64(pk.replacedAt);
    w.putLenBytes(pk.x25519Pub);
    w.putLenBytes(pk.mlkemPub);
  }
  return w.finish();
}

export function decodeDeviceState(raw: Uint8Array): V2DeviceState | undefined {
  try {
    const r = new BeReader(raw);
    if (r.getInt32() !== STATE_MAGIC || r.getByte() !== STATE_VERSION) return undefined;
    const ownerUid = r.getInt64();
    const deviceId = r.getInt64();
    const ed25519Pub = readLenBytes(r)!;
    const ed25519Priv = readLenBytes(r)!;
    const currentPreKeyId = r.getInt32();
    const lastOnlineAt = r.getInt64();
    const n = r.getInt32();
    const preKeys = new Map<number, V2PreKeyMeta>();
    for (let i = 0; i < n; i++) {
      const preKeyId = r.getInt32();
      const createdAt = r.getInt64();
      const replacedAt = r.getInt64();
      const x25519Pub = readLenBytes(r)!;
      const mlkemPub = readLenBytes(r)!;
      preKeys.set(preKeyId, { preKeyId, createdAt, replacedAt, x25519Pub, mlkemPub });
    }
    return { ownerUid, deviceId, ed25519Pub, ed25519Priv, currentPreKeyId, lastOnlineAt, preKeys };
  } catch {
    return undefined;
  }
}

export function encodeChatState(st: V2ChatState): Uint8Array {
  const w = new DynWriter();
  w.putInt32(STATE_MAGIC);
  w.putByte(STATE_VERSION);
  w.putInt64(st.chatId);
  w.putInt32(st.protocolVersion);
  w.putInt64(st.v2ReadySince);
  w.putInt32(st.maxEpochSeq);
  w.putBool(st.confirmNewDevices);

  w.putInt32(st.seenEpochIds.size);
  for (const [hex, ts] of st.seenEpochIds.entries()) {
    w.putUtf(hex);
    w.putInt64(ts);
  }

  w.putInt32(st.knownDevices.size);
  for (const p of st.knownDevices.values()) {
    w.putInt64(p.userId);
    w.putInt64(p.deviceId);
    w.putLenBytes(p.ed25519Pub);
    w.putBool(p.trusted);
    w.putBool(p.rejected);
    w.putBool(p.verified);
    w.putInt32(p.capsLevel);
    w.putInt32(p.highestPreKeyId);
    w.putInt64(p.preKeyCreated);
    w.putLenBytes(p.x25519Pub);
    w.putLenBytes(p.mlkemPub);
    w.putInt64(p.firstSeenAt);
  }

  w.putInt32(st.epochs.size);
  for (const ep of st.epochs.values()) {
    w.putLenBytes(ep.epochId);
    w.putInt32(ep.epochSeq);
    w.putInt64(ep.createdAt);
    w.putInt64(ep.supersededAt);
    w.putInt64(ep.creatorUserId);
    w.putInt64(ep.creatorDeviceId);
    w.putLenBytes(ep.membersHash);
    w.putInt32(ep.members.length);
    for (const m of ep.members) {
      w.putInt64(m.userId);
      w.putInt64(m.deviceId);
      w.putLenBytes(m.ed25519Pub);
    }
    w.putBool(ep.readOnly);
    w.putInt32(ep.myIdx);
    w.putInt32(ep.sendChain.nextIndex);
    w.putLenBytes(ep.sendChain.chainKey);
    w.putInt32(ep.recvChains.size);
    for (const [idx, rc] of ep.recvChains.entries()) {
      w.putInt32(idx);
      w.putInt32(rc.nextIndex);
      w.putLenBytes(rc.chainKey);
    }
    writeStoredKeys(w, ep.skippedKeys);
    writeStoredKeys(w, ep.pendingArchiveKeys);
    w.putInt32(ep.consumedIndices.size);
    for (const [k, v] of ep.consumedIndices.entries()) {
      w.putUtf(k);
      w.putUtf(v);
    }
    w.putLenBytes(ep.relayKey);
    w.putLenBytes(ep.relayItemKey);
    w.putLenBytes(ep.draftKey);
    w.putLenBytes(ep.callKey);
  }

  w.putInt32(st.rotationTimestamps.length);
  for (const ts of st.rotationTimestamps) w.putInt64(ts);

  w.putInt32(st.legacyV1Keys.size);
  for (const [kid, sec] of st.legacyV1Keys.entries()) {
    w.putInt32(kid);
    w.putLenBytes(sec);
  }

  w.putInt32(st.pendingMembers.size);
  for (const [mh, list] of st.pendingMembers.entries()) {
    w.putUtf(mh);
    w.putInt32(list.length);
    for (const m of list) {
      w.putInt64(m.userId);
      w.putInt64(m.deviceId);
      w.putLenBytes(m.ed25519Pub);
    }
  }
  return w.finish();
}

export function decodeChatState(raw: Uint8Array): V2ChatState | undefined {
  try {
    const r = new BeReader(raw);
    if (r.getInt32() !== STATE_MAGIC || r.getByte() !== STATE_VERSION) return undefined;
    const st = emptyChatState(r.getInt64());
    st.protocolVersion = r.getInt32();
    st.v2ReadySince = r.getInt64();
    st.maxEpochSeq = r.getInt32();
    st.confirmNewDevices = r.getByte() !== 0;

    const seenN = r.getInt32();
    for (let i = 0; i < seenN; i++) st.seenEpochIds.set(readUtf(r), r.getInt64());

    const devN = r.getInt32();
    for (let i = 0; i < devN; i++) {
      const p: V2PeerDevice = {
        userId: r.getInt64(),
        deviceId: r.getInt64(),
        ed25519Pub: readLenBytes(r)!,
        trusted: r.getByte() !== 0,
        rejected: r.getByte() !== 0,
        verified: r.getByte() !== 0,
        capsLevel: r.getInt32(),
        highestPreKeyId: r.getInt32(),
        preKeyCreated: r.getInt64(),
        x25519Pub: readLenBytes(r),
        mlkemPub: readLenBytes(r),
        firstSeenAt: r.getInt64(),
      };
      st.knownDevices.set(`${p.userId}:${p.deviceId}`, p);
    }

    const epN = r.getInt32();
    for (let i = 0; i < epN; i++) {
      const epochId = readLenBytes(r)!;
      const epochSeq = r.getInt32();
      const createdAt = r.getInt64();
      const supersededAt = r.getInt64();
      const creatorUserId = r.getInt64();
      const creatorDeviceId = r.getInt64();
      const membersHash = readLenBytes(r)!;
      const mN = r.getInt32();
      const members: V2Member[] = [];
      for (let j = 0; j < mN; j++) {
        members.push({ userId: r.getInt64(), deviceId: r.getInt64(), ed25519Pub: readLenBytes(r)! });
      }
      const readOnly = r.getByte() !== 0;
      const myIdx = r.getInt32();
      const sendChain: V2ChainState = {
        nextIndex: r.getInt32(),
        chainKey: readLenBytes(r)!,
        badJumpCount: 0,
        badJumpWindowAt: 0n,
      };
      const rcN = r.getInt32();
      const recvChains = new Map<number, V2ChainState>();
      for (let j = 0; j < rcN; j++) {
        const idx = r.getInt32();
        recvChains.set(idx, { nextIndex: r.getInt32(), chainKey: readLenBytes(r)!, badJumpCount: 0, badJumpWindowAt: 0n });
      }
      const skippedKeys = readStoredKeys(r);
      const pendingArchiveKeys = readStoredKeys(r);
      const consN = r.getInt32();
      const consumedIndices = new Map<string, string>();
      for (let j = 0; j < consN; j++) consumedIndices.set(readUtf(r), readUtf(r));
      const relayKey = readLenBytes(r)!;
      const relayItemKey = readLenBytes(r)!;
      const draftKey = readLenBytes(r)!;
      const callKey = readLenBytes(r)!;
      st.epochs.set(toHex(epochId), {
        epochId,
        epochSeq,
        createdAt,
        supersededAt,
        creatorUserId,
        creatorDeviceId,
        membersHash,
        members,
        readOnly,
        myIdx,
        sendChain,
        recvChains,
        skippedKeys,
        pendingArchiveKeys,
        consumedIndices,
        relayKey,
        relayItemKey,
        draftKey,
        callKey,
      });
    }

    const rotN = r.getInt32();
    for (let i = 0; i < rotN; i++) st.rotationTimestamps.push(r.getInt64());

    const legN = r.getInt32();
    for (let i = 0; i < legN; i++) st.legacyV1Keys.set(r.getInt32(), readLenBytes(r)!);

    const pmN = r.getInt32();
    for (let i = 0; i < pmN; i++) {
      const mh = readUtf(r);
      const mN = r.getInt32();
      const list: V2Member[] = [];
      for (let j = 0; j < mN; j++) {
        list.push({ userId: r.getInt64(), deviceId: r.getInt64(), ed25519Pub: readLenBytes(r)! });
      }
      st.pendingMembers.set(mh, list);
    }
    return st;
  } catch {
    return undefined;
  }
}

function writeStoredKeys(w: DynWriter, map: Map<string, V2StoredMsgKey>): void {
  w.putInt32(map.size);
  for (const sm of map.values()) {
    w.putInt32(sm.senderIdx);
    w.putInt32(sm.msgIndex);
    w.putLenBytes(sm.msgKey);
    w.putLenBytes(sm.wireId);
    w.putInt64(sm.createdAt);
  }
}

function readStoredKeys(r: BeReader): Map<string, V2StoredMsgKey> {
  const n = r.getInt32();
  const map = new Map<string, V2StoredMsgKey>();
  for (let i = 0; i < n; i++) {
    const senderIdx = r.getInt32();
    const msgIndex = r.getInt32();
    const msgKey = readLenBytes(r)!;
    const wireId = readLenBytes(r);
    const createdAt = r.getInt64();
    map.set(`${senderIdx}:${msgIndex}`, { senderIdx, msgIndex, msgKey, wireId, createdAt });
  }
  return map;
}
