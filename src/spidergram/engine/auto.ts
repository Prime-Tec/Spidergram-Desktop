/**
 * SpiderAuto engine: per-account device identity, automatic post-quantum key exchange
 * (ANNOUNCE / VOUCH / KEYS), DM TOFU, Group admin TOFU + VOUCH approvals, held keys,
 * weekly & leave-triggered rotation, persisted encrypted via Windows DPAPI (SecureStoreBackend).
 * Matches Android SpiderAuto.java (commit 808ec7f3).
 */
import type { V2PeerDevice, V2Presence, V2PresenceTodo, V2ServerAnswer } from '../v2/engine';
import type { SpiderSecurityPrefsStore } from './securityPrefs';

import {
  type AccountLoadOptions, AccountSlotStore, deletePrefixedKeys, omitAccountEntries, parseUid, pickAccountEntries,
} from '../core/accountSlots';
import { type SpiderArchiveRecord } from '../core/archiveCodec';
import { BeReader, fromBase64, toBase64 } from '../core/bytes';
import {
  CAPS_NO_COPY, CAPS_PACK, CAPS_PARTS, DESKTOP_CAPS_LEVEL, type SpiderCapsStore,
} from '../core/caps';
import { unwrapBytes, wireChatId } from '../core/codec';
import { bundleHash, bundleKey, createAnnounce, createKeysMessages, createVouch,
  type DeviceBundle, type DeviceIdentity, deviceKey, generateIdentity, parseAnnounce, parseKeys,
  parseVouch, TYPE_ANNOUNCE, TYPE_KEYS, TYPE_VOUCH, VERDICT_APPROVE, VERDICT_REJECT, vouchId,
  vouchKey, type VouchPacket,
} from '../core/control';
import { constantTimeEquals } from '../core/crypto';
import {
  HISTORY_KIND_ADMIN_GROUP,
  HISTORY_KIND_OWN_DEVICE,
  type OpenedHistoryTransfer,
  openHistoryTransfer,
  sealHistoryForAdminGroup,
  sealHistoryForOwnDevice,
} from '../core/historyTransfer';
import {
  makeSpiderChatKey, type SecureStoreBackend, type SpiderChatKey, type SpiderKeyStore,
} from '../core/keys';
import { computeTrust, ownerHasOtherTrusted, type TrustResult, userOfDeviceKey } from '../core/trust';
import { v2FullSafetyCode24, v2SafetyCode16 } from '../v2/codec';

export const ROTATE_AFTER_SECONDS = 7n * 24n * 3600n;
const ANSWER_WINDOW_SECONDS = 3n * 24n * 3600n;
const SERVE_HISTORY_SECONDS = 30n * 24n * 3600n;
const SERVE_MAX_EPOCHS = 3;
const REANNOUNCE_GAP_SECONDS = 6n * 3600n;
const CLOCK_SKEW_SECONDS = 300n;
const KEYLESS_PAIR_WINDOW_SECONDS = 600n;
const KEYLESS_PAIR_WAIT_MS = 8000;
const MAX_HELD_KEYS = 8;
const MAX_VOUCHES = 512;
export const MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY = 8;
const ONE_DAY_SECONDS = 86_400n;

export const DEVICE_STATE_TRUSTED = 0;
export const DEVICE_STATE_PENDING = 1;
export const DEVICE_STATE_REJECTED = 2;

const AUTO_SLOT = 'spider_auto_v1';

export interface AutoIdentitySeed {
  deviceId: bigint;
  ed25519Public: Uint8Array;
  ed25519Private: Uint8Array;
}

export interface HeldKey {
  senderKey: string;
  senderUid: bigint;
  epochCreated: bigint;
  epochKeyId: number;
  secret: Uint8Array;
  receivedAt: bigint;
}

interface ChatAutoState {
  enabled: boolean;
  enabledAt: bigint;
  announcedAt: bigint;
  members: Set<string>;
  firstSeen: Map<string, bigint>;
  lastAnnounce: Map<string, bigint>;
  served: Map<string, bigint>;
  vouches: Map<string, VouchPacket>; // by vouchId
  localTrust: Set<string>;
  localRejected: Set<string>;
  heldKeys: HeldKey[];
  verified: Set<string>;
  /** Restored/saved verified Ed25519 public keys keyed by "userId:deviceId" (A22 / B19). */
  verifiedKeys: Map<string, Uint8Array>;
  rotatedForDevice: Set<string>;
  dmNewDeviceRotations: bigint[];
  rotatedForUnconfirmed: Set<string>;
  peerOutdatedConfirmWarning: boolean;
  /** True when a legacy v1 peer spoke in a chat after our static v1 KEM pair was erased. */
  peerLegacyV1Incompatible: boolean;
  historyOffers: Set<string>;
  /** Temporary plaintext consent while waiting for first key (cleared permanently once v2 epoch arrives). */
  plainOk: boolean;
  /** v2 epochSeq observed when plainOk was recorded (-1 = legacy state saved before Release B). */
  plainOkV2Seq: number;
  /** What Telegram said about people of the group, by the same rules as in `SpiderV2Engine`. */
  presence: Map<bigint, V2Presence>;
  /** Vouch id -> when it was sent, for those whose own clock says something else. */
  vouchSentAt: Map<string, bigint>;
  /** A new key is due as soon as the server has said who is in the group. */
  rotationDue: boolean;
}

export interface DeviceInfoView {
  deviceKey: string;
  userId: bigint;
  deviceId: bigint;
  code: string;
  fullCode: string;
  isSelf: boolean;
  state: number; // DEVICE_STATE_*
  approvedBy?: string;
  verified: boolean;
  firstSeen: bigint;
  /** Telegram does not say whether its owner is in the group. */
  unsaid?: boolean;
}

export interface AutoTransport {
  /** False if Telegram has not taken it. */
  sendControlMessage(ownerUid: bigint, dialogId: bigint, wire: string): Promise<boolean | void>;
  getGroupAdmins?(ownerUid: bigint, dialogId: bigint): Promise<Set<bigint> | undefined>;
  onStateChanged?(ownerUid: bigint, dialogId: bigint): void;
  onNewKeyReceived?(ownerUid: bigint, dialogId: bigint, key: SpiderChatKey): void;
  /** Writes down a packet that has to wait. False if it could not be. */
  holdControl?(ownerUid: bigint, dialogId: bigint, held: HeldControl): Promise<boolean>;
  /** Something has changed: what waits is looked at again. */
  lookAgain?(ownerUid: bigint, dialogId: bigint): void;
}

export interface HeldControl {
  readonly senderId: bigint;
  readonly wire: string;
  readonly messageDate: number;
  readonly fromRelay: boolean;
  readonly sourceRelayKey?: Uint8Array;
}

/** `wait`: on disk, for the word of the server or for the trust of its author. `shut`: nothing is to be done because of it. */
type ControlGate = 'open' | 'wait' | 'shut';

interface SerializedBundle {
  u: string;
  d: string;
  ed: string;
  x: string;
  kem: string;
}

interface SerializedIdentity {
  b: SerializedBundle;
  edP: string;
  xP: string;
  kemP: string;
}

interface SerializedChatAuto {
  en: boolean;
  enAt: string;
  annAt: string;
  mem: string[];
  fs: Record<string, string>;
  la: Record<string, string>;
  srv: Record<string, string>;
  v: string[]; // base64 raw vouch bytes
  lt: string[];
  lr: string[];
  ver: string[];
  vk?: Record<string, string>;
  hk: Array<{ sk: string; su: string; ec: string; kid: number; s: string; ra: string }>;
  rotDev?: string[];
  dmRots?: string[];
  rotUnc?: string[];
  peerOldConf?: boolean;
  pnu?: boolean;
  histOff?: string[];
  pOk?: boolean;
  pOkSeq?: number;
  ex?: Record<string, string>;
  /** userId -> [removedAt, joinedAt, doubtAt] */
  pr?: Record<string, [string, string, string]>;
  vs?: Record<string, string>;
  rd?: boolean;
}

interface SerializedAutoStore {
  ids: Record<string, SerializedIdentity>;
  devs: Record<string, SerializedBundle>;
  chats: Record<string, SerializedChatAuto>;
  optOut: string[];
}

function serializeBundle(b: DeviceBundle): SerializedBundle {
  return {
    u: b.userId.toString(),
    d: b.deviceId.toString(),
    ed: toBase64(b.ed25519),
    x: toBase64(b.x25519),
    kem: toBase64(b.mlkem),
  };
}

function deserializeBundle(s: SerializedBundle): DeviceBundle {
  return {
    userId: BigInt(s.u),
    deviceId: BigInt(s.d),
    ed25519: fromBase64(s.ed),
    x25519: fromBase64(s.x),
    mlkem: fromBase64(s.kem),
  };
}

function chatMapKey(ownerUid: bigint, dialogId: bigint): string {
  return `${ownerUid}:${dialogId}`;
}

function deserializeChatAuto(c: SerializedChatAuto): ChatAutoState {
  const vouches = new Map<string, VouchPacket>();
  for (const b64 of c.v || []) {
    const parsed = parseVouch(fromBase64(b64));
    if (parsed) vouches.set(vouchId(parsed), parsed);
  }
  return {
    enabled: Boolean(c.en),
    enabledAt: BigInt(c.enAt || '0'),
    announcedAt: BigInt(c.annAt || '0'),
    members: new Set(c.mem || []),
    firstSeen: new Map(Object.entries(c.fs || {}).map(([k, v]) => [k, BigInt(v)])),
    lastAnnounce: new Map(Object.entries(c.la || {}).map(([k, v]) => [k, BigInt(v)])),
    served: new Map(Object.entries(c.srv || {}).map(([k, v]) => [k, BigInt(v)])),
    vouches,
    localTrust: new Set(c.lt || []),
    localRejected: new Set(c.lr || []),
    verified: new Set(c.ver || []),
    verifiedKeys: new Map(
      Object.entries(c.vk || {})
        .filter(([, v]) => typeof v === 'string' && v.length > 0)
        .map(([k, v]) => [k, fromBase64(v)]),
    ),
    rotatedForDevice: new Set(c.rotDev || []),
    dmNewDeviceRotations: (c.dmRots || []).map((t) => BigInt(t)),
    rotatedForUnconfirmed: new Set(c.rotUnc || []),
    peerOutdatedConfirmWarning: Boolean(c.peerOldConf),
    peerLegacyV1Incompatible: Boolean(c.pnu),
    historyOffers: new Set(c.histOff || []),
    plainOk: Boolean(c.pOk),
    plainOkV2Seq: typeof c.pOkSeq === 'number' ? c.pOkSeq : (c.pOk ? -1 : 0),
    presence: new Map([
      ...Object.entries(c.ex || {}).map(([k, v]): [bigint, V2Presence] => (
        [BigInt(k), { removedAt: BigInt(v), joinedAt: 0n, doubtAt: 0n }]
      )),
      ...Object.entries(c.pr || {}).map(([k, [r, j, q]]): [bigint, V2Presence] => (
        [BigInt(k), { removedAt: BigInt(r), joinedAt: BigInt(j), doubtAt: BigInt(q) }]
      )),
    ]),
    vouchSentAt: new Map(Object.entries(c.vs || {}).map(([k, v]) => [k, BigInt(v)])),
    rotationDue: Boolean(c.rd),
    heldKeys: (c.hk || []).map((h) => ({
      senderKey: h.sk,
      senderUid: BigInt(h.su),
      epochCreated: BigInt(h.ec),
      epochKeyId: h.kid,
      secret: fromBase64(h.s),
      receivedAt: BigInt(h.ra),
    })),
  };
}

function serializeChatAuto(c: ChatAutoState): SerializedChatAuto {
  return {
    en: c.enabled,
    enAt: c.enabledAt.toString(),
    annAt: c.announcedAt.toString(),
    mem: Array.from(c.members),
    fs: Object.fromEntries(Array.from(c.firstSeen.entries(), ([k, v]) => [k, v.toString()])),
    la: Object.fromEntries(Array.from(c.lastAnnounce.entries(), ([k, v]) => [k, v.toString()])),
    srv: Object.fromEntries(Array.from(c.served.entries(), ([k, v]) => [k, v.toString()])),
    v: Array.from(c.vouches.values(), (v) => toBase64(v.raw)),
    lt: Array.from(c.localTrust),
    lr: Array.from(c.localRejected),
    ver: Array.from(c.verified),
    vk: c.verifiedKeys.size > 0
      ? Object.fromEntries(Array.from(c.verifiedKeys.entries(), ([k, v]) => [k, toBase64(v)]))
      : undefined,
    rotDev: c.rotatedForDevice.size > 0 ? Array.from(c.rotatedForDevice) : undefined,
    dmRots: c.dmNewDeviceRotations.length > 0 ? c.dmNewDeviceRotations.map((t) => t.toString()) : undefined,
    rotUnc: c.rotatedForUnconfirmed.size > 0 ? Array.from(c.rotatedForUnconfirmed) : undefined,
    peerOldConf: c.peerOutdatedConfirmWarning || undefined,
    pnu: c.peerLegacyV1Incompatible || undefined,
    histOff: c.historyOffers.size > 0 ? Array.from(c.historyOffers) : undefined,
    pOk: c.plainOk || undefined,
    pOkSeq: c.plainOk ? c.plainOkV2Seq : undefined,
    pr: c.presence.size > 0
      ? Object.fromEntries(Array.from(c.presence.entries(), ([k, p]) => (
        [k.toString(), [p.removedAt.toString(), p.joinedAt.toString(), p.doubtAt.toString()]]
      )))
      : undefined,
    vs: c.vouchSentAt.size > 0
      ? Object.fromEntries(Array.from(c.vouchSentAt.entries(), ([k, v]) => [k, v.toString()]))
      : undefined,
    rd: c.rotationDue || undefined,
    hk: c.heldKeys.map((h) => ({
      sk: h.senderKey,
      su: h.senderUid.toString(),
      ec: h.epochCreated.toString(),
      kid: h.epochKeyId,
      s: toBase64(h.secret),
      ra: h.receivedAt.toString(),
    })),
  };
}

interface AutoAccount {
  identity?: DeviceIdentity;
  devices: Map<string, DeviceBundle>;
  chats: Map<string, ChatAutoState>;
  optedOut: string[];
}

function isLegacyKemErased(id: DeviceIdentity | undefined): boolean {
  if (!id) return false;
  return !id.x25519Private.some((b) => b !== 0) || !id.mlkemPrivate.some((b) => b !== 0);
}

const NOTHING_TO_DO: V2PresenceTodo = { ask: false, newKey: false, cleared: false };

function presenceOf(state: ChatAutoState, userId: bigint): V2Presence {
  let p = state.presence.get(userId);
  if (!p) {
    p = { removedAt: 0n, joinedAt: 0n, doubtAt: 0n };
    state.presence.set(userId, p);
  }
  return p;
}

function isOut(state: ChatAutoState, userId: bigint): boolean {
  const p = state.presence.get(userId);
  return p !== undefined && p.removedAt > 0n && p.removedAt >= p.joinedAt;
}

function isInDoubt(state: ChatAutoState, userId: bigint): boolean {
  const p = state.presence.get(userId);
  return p !== undefined && p.doubtAt > p.removedAt && p.doubtAt > p.joinedAt;
}

function anyInDoubt(state: ChatAutoState): boolean {
  return Array.from(state.presence.keys()).some((uid) => isInDoubt(state, uid));
}

export class SpiderAutoEngine extends AccountSlotStore<AutoAccount> {
  private readonly keyStore: SpiderKeyStore;
  private readonly capsStore: SpiderCapsStore;
  private readonly transport: AutoTransport;
  private readonly nowFn: () => bigint;
  private securityPrefs?: SpiderSecurityPrefsStore;

  private readonly identities = new Map<bigint, DeviceIdentity>();
  private readonly devices = new Map<string, DeviceBundle>();
  private readonly chats = new Map<string, ChatAutoState>();
  private readonly optedOut = new Set<string>();
  private readonly cachedAdmins = new Map<string, Set<bigint>>();
  private readonly announcing = new Map<string, Promise<void>>();
  /** Private chats where somebody has asked for a key while this device had none -> when that was. */
  private readonly keylessPairs = new Map<string, bigint>();
  private readonly keylessPairChecks = new Set<string>();
  private v2ChatGuard?: (ownerUid: bigint, dialogId: bigint) => boolean;
  private v2HasSomethingOf?: (ownerUid: bigint, dialogId: bigint, userId: bigint) => boolean;
  private v2LegacyPeerWarnCheck?: (ownerUid: bigint, dialogId: bigint, senderUid: bigint, msgDateSec: number) => boolean;

  constructor(
    backend: SecureStoreBackend,
    keyStore: SpiderKeyStore,
    capsStore: SpiderCapsStore,
    transport: AutoTransport,
    nowFn: () => bigint = () => BigInt(Math.floor(Date.now() / 1000)),
    securityPrefs?: SpiderSecurityPrefsStore,
  ) {
    super(backend, AUTO_SLOT);
    this.keyStore = keyStore;
    this.capsStore = capsStore;
    this.transport = transport;
    this.nowFn = nowFn;
    this.securityPrefs = securityPrefs;
  }

  setV2ChatGuard(guard?: (ownerUid: bigint, dialogId: bigint) => boolean): void {
    this.v2ChatGuard = guard;
  }

  setV2HasSomethingOf(checker?: (ownerUid: bigint, dialogId: bigint, userId: bigint) => boolean): void {
    this.v2HasSomethingOf = checker;
  }

  setV2LegacyPeerWarnCheck(
    checker?: (ownerUid: bigint, dialogId: bigint, senderUid: bigint, msgDateSec: number) => boolean,
  ): void {
    this.v2LegacyPeerWarnCheck = checker;
  }

  isLegacyV1StaticKemErased(ownerUid: bigint): boolean {
    if (ownerUid === 0n) return false;
    return isLegacyKemErased(this.identities.get(ownerUid));
  }

  hasPeerLegacyV1Incompatible(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.chats.get(chatMapKey(ownerUid, dialogId))?.peerLegacyV1Incompatible);
  }

  async clearPeerLegacyV1Incompatible(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || !this.canWrite(ownerUid)) return;
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state?.peerLegacyV1Incompatible) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const cur = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (!cur || !cur.peerLegacyV1Incompatible) return;
      cur.peerLegacyV1Incompatible = false;
      await this.persistAccountLocked(ownerUid);
    });
  }

  private isV2Chat(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.v2ChatGuard?.(ownerUid, dialogId));
  }

  async load(opts?: AccountLoadOptions): Promise<void> {
    await this.keyStore.load(opts);
    await this.capsStore.load(opts);
    await super.load(opts);
  }

  /** Rereads chat keys, device levels, auto-encryption state, plain consent and device bundles. */
  async reload(opts?: AccountLoadOptions): Promise<void> {
    await this.keyStore.reload(opts);
    await this.capsStore.reload(opts);
    await super.reload(opts);
  }

  async migrateAccount(ownerUid: bigint): Promise<void> {
    await this.keyStore.migrateAccount(ownerUid);
    await this.capsStore.migrateAccount(ownerUid);
    await super.migrateAccount(ownerUid);
  }

  setForgetDrainTimeoutForTest(ms: number): void {
    this.keyStore.setForgetDrainTimeoutForTest(ms);
    this.capsStore.setForgetDrainTimeoutForTest(ms);
    super.setForgetDrainTimeoutForTest(ms);
  }

  allowAccount(ownerUid: bigint): void {
    this.keyStore.allowAccount(ownerUid);
    this.capsStore.allowAccount(ownerUid);
    super.allowAccount(ownerUid);
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    const results = await Promise.allSettled([
      this.keyStore.forgetAccount(ownerUid),
      this.capsStore.forgetAccount(ownerUid),
      super.forgetAccount(ownerUid),
    ]);
    const failed = results.find((r) => r.status === 'rejected');
    if (failed) throw failed.reason;
  }

  protected parseAccount(ownerUid: bigint, data: Partial<SerializedAutoStore>): AutoAccount {
    const stored = data.ids?.[ownerUid.toString()];
    return {
      identity: stored && {
        bundle: deserializeBundle(stored.b),
        ed25519Private: fromBase64(stored.edP),
        x25519Private: fromBase64(stored.xP),
        mlkemPrivate: fromBase64(stored.kemP),
      },
      devices: new Map(Object.entries(data.devs ?? {}).map(([k, b]) => [k, deserializeBundle(b)])),
      chats: new Map(Object.entries(data.chats ?? {}).map(([k, c]) => [k, deserializeChatAuto(c)])),
      optedOut: data.optOut ?? [],
    };
  }

  protected applyAccount(ownerUid: bigint, account: AutoAccount | undefined): void {
    this.identities.delete(ownerUid);
    deletePrefixedKeys(this.chats, `${ownerUid}:`);
    deletePrefixedKeys(this.optedOut, `${ownerUid}:`);
    if (!account) return;
    for (const [k, bundle] of account.devices) this.devices.set(k, bundle);
    for (const [k, chat] of account.chats) this.chats.set(k, chat);
    for (const k of account.optedOut) this.optedOut.add(k);
    if (account.identity) {
      this.identities.set(ownerUid, account.identity);
      this.devices.set(bundleKey(account.identity.bundle), account.identity.bundle);
    }
  }

  protected sharedAccountUids(shared: Partial<SerializedAutoStore>): bigint[] {
    const chatKeys = [...Object.keys(shared.chats ?? {}), ...shared.optOut ?? []];
    return [...Object.keys(shared.ids ?? {}), ...chatKeys.map((k) => k.split(':')[0])]
      .map(parseUid)
      .filter((uid) => uid !== undefined);
  }

  protected pickShared(shared: Partial<SerializedAutoStore>, ownerUid: bigint) {
    const id = shared.ids?.[ownerUid.toString()];
    const chats = pickAccountEntries(shared.chats, `${ownerUid}:`);
    const optOut = (shared.optOut ?? []).filter((k) => k.startsWith(`${ownerUid}:`));
    if (!id && Object.keys(chats).length === 0 && optOut.length === 0) return undefined;
    return { ids: id ? { [ownerUid.toString()]: id } : {}, devs: shared.devs, chats, optOut };
  }

  protected omitShared(shared: Partial<SerializedAutoStore>, ownerUid: bigint) {
    const { [ownerUid.toString()]: _, ...ids } = shared.ids ?? {};
    const chats = omitAccountEntries(shared.chats, `${ownerUid}:`);
    const optOut = (shared.optOut ?? []).filter((k) => !k.startsWith(`${ownerUid}:`));
    if (Object.keys(ids).length === 0 && Object.keys(chats).length === 0 && optOut.length === 0) return undefined;
    return { ids, devs: shared.devs, chats, optOut };
  }

  protected serializeAccount(ownerUid: bigint): SerializedAutoStore {
    const uidStr = ownerUid.toString();
    const prefix = `${uidStr}:`;
    const referencedDevices = new Set<string>();

    const out: SerializedAutoStore = {
      ids: {},
      devs: {},
      chats: {},
      optOut: [],
    };
    const id = this.identities.get(ownerUid);
    if (id) {
      out.ids[uidStr] = {
        b: serializeBundle(id.bundle),
        edP: toBase64(id.ed25519Private),
        xP: toBase64(id.x25519Private),
        kemP: toBase64(id.mlkemPrivate),
      };
      referencedDevices.add(bundleKey(id.bundle));
    }
    for (const ck of this.optedOut) {
      if (ck.startsWith(prefix)) out.optOut.push(ck);
    }
    for (const [ck, c] of this.chats.entries()) {
      if (!ck.startsWith(prefix)) continue;
      out.chats[ck] = serializeChatAuto(c);
      for (const dk of c.members) referencedDevices.add(dk);
      for (const dk of c.firstSeen.keys()) referencedDevices.add(dk);
      for (const dk of c.lastAnnounce.keys()) referencedDevices.add(dk);
      for (const dk of c.served.keys()) referencedDevices.add(dk);
      for (const dk of c.localTrust) referencedDevices.add(dk);
      for (const dk of c.localRejected) referencedDevices.add(dk);
      for (const dk of c.verified) referencedDevices.add(dk);
      for (const dk of c.historyOffers) referencedDevices.add(dk);
      for (const hk of c.heldKeys) referencedDevices.add(hk.senderKey);
      for (const v of c.vouches.values()) {
        referencedDevices.add(vouchKey(v));
        referencedDevices.add(deviceKey(v.targetUserId, v.targetDeviceId));
      }
    }
    for (const dk of referencedDevices) {
      const b = this.devices.get(dk);
      if (b) out.devs[dk] = serializeBundle(b);
    }
    return out;
  }

  private async ensureIdentityLocked(ownerUid: bigint, seed?: AutoIdentitySeed): Promise<DeviceIdentity> {
    await this.loadAccountLocked(ownerUid);
    let id = this.identities.get(ownerUid);
    if (!id) {
      // An identity that is not saved must never reach other devices
      if (!this.canWrite(ownerUid)) throw new Error('standby');
      const generated = generateIdentity(ownerUid);
      if (seed) {
        id = {
          bundle: {
            ...generated.bundle,
            deviceId: seed.deviceId,
            ed25519: seed.ed25519Public.slice(),
          },
          ed25519Private: seed.ed25519Private.slice(),
          x25519Private: generated.x25519Private,
          mlkemPrivate: generated.mlkemPrivate,
        };
      } else {
        id = generated;
      }
      this.identities.set(ownerUid, id);
      this.devices.set(bundleKey(id.bundle), id.bundle);
      await this.persistAccountLocked(ownerUid);
    }
    return id;
  }

  async ensureIdentity(ownerUid: bigint, seed?: AutoIdentitySeed): Promise<DeviceIdentity> {
    return this.enqueueIdentityOp(ownerUid, () => this.ensureIdentityLocked(ownerUid, seed));
  }

  /** Unlike a write, it also runs in a window that does not own the account. */
  private enqueueIdentityOp<R>(ownerUid: bigint, task: () => Promise<R>): Promise<R> {
    return this.enqueueOp(async () => {
      await this.loadAccountLocked(ownerUid);
      return this.runChangeLocked(ownerUid, task);
    });
  }

  getIdentity(ownerUid: bigint): DeviceIdentity | undefined {
    return this.isSaved(ownerUid) ? this.identities.get(ownerUid) : undefined;
  }

  getPinnedDevice(dk: string): DeviceBundle | undefined {
    return this.devices.get(dk);
  }

  private getOrCreateChat(ownerUid: bigint, dialogId: bigint): ChatAutoState {
    const ck = chatMapKey(ownerUid, dialogId);
    let state = this.chats.get(ck);
    if (!state) {
      state = {
        enabled: false,
        enabledAt: 0n,
        announcedAt: 0n,
        members: new Set(),
        firstSeen: new Map(),
        lastAnnounce: new Map(),
        served: new Map(),
        vouches: new Map(),
        localTrust: new Set(),
        localRejected: new Set(),
        heldKeys: [],
        verified: new Set(),
        verifiedKeys: new Map(),
        rotatedForDevice: new Set(),
        dmNewDeviceRotations: [],
        rotatedForUnconfirmed: new Set(),
        peerOutdatedConfirmWarning: false,
        peerLegacyV1Incompatible: false,
        historyOffers: new Set(),
        plainOk: false,
        plainOkV2Seq: 0,
        presence: new Map(),
        vouchSentAt: new Map(),
        rotationDue: false,
      };
      this.chats.set(ck, state);
    }
    return state;
  }

  isAutoEnabled(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.chats.get(chatMapKey(ownerUid, dialogId))?.enabled);
  }

  isOptedOut(ownerUid: bigint, dialogId: bigint): boolean {
    return this.optedOut.has(chatMapKey(ownerUid, dialogId));
  }

  setCachedGroupAdmins(ownerUid: bigint, dialogId: bigint, admins: Set<bigint>): void {
    this.cachedAdmins.set(chatMapKey(ownerUid, dialogId), admins);
  }

  computeChatTrust(ownerUid: bigint, dialogId: bigint): TrustResult | undefined {
    const id = this.identities.get(ownerUid);
    if (!id) return undefined;
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state) return undefined;
    const isDm = dialogId > 0n;
    const dmConfirmOn = isDm && Boolean(this.securityPrefs?.effectiveConfirmNewDevices(ownerUid, dialogId));
    const admins = isDm ? undefined : this.cachedAdmins.get(chatMapKey(ownerUid, dialogId));
    const res = computeTrust({
      self: bundleKey(id.bundle),
      pinned: this.devices,
      vouches: state.vouches.values(),
      autoTrust: isDm && !dmConfirmOn,
      chatMembers: state.members,
      firstSeen: state.firstSeen,
      localTrust: state.localTrust,
      localRejected: state.localRejected,
      groupAdmins: admins,
    });
    if (state.presence.size > 0) {
      const filteredTrusted = new Set<string>();
      for (const dk of res.trusted) {
        const uid = userOfDeviceKey(dk);
        if (uid === undefined || !isOut(state, uid)) {
          filteredTrusted.add(dk);
        }
      }
      return {
        ...res,
        trusted: filteredTrusted,
      };
    }
    return res;
  }

  // ---- Who is in the group: the same rules as in SpiderV2Engine -------------------------------------------

  /** Telegram says this person left the group or was taken out at that time; see `SpiderV2Engine.noteLeft`. */
  noteLeft(ownerUid: bigint, dialogId: bigint, userId: bigint, at: bigint): Promise<V2PresenceTodo> {
    return this.changePresence(ownerUid, dialogId, userId, at, (state) => {
      const cur = state.presence.get(userId);
      if (cur && (at < cur.joinedAt || at <= cur.removedAt || at <= cur.doubtAt)) {
        return { ...NOTHING_TO_DO, ask: isInDoubt(state, userId) };
      }
      const p = presenceOf(state, userId);
      if (at === p.joinedAt) { // which was first cannot be told
        p.doubtAt = 0n;
        return { ask: true, newKey: this.takeOut(ownerUid, dialogId, state, userId, at), cleared: false };
      }
      const prefix = `${userId}:`;
      if (Array.from(state.members).some((dk) => dk.startsWith(prefix))
        || Array.from(state.vouches.values()).some((v) => v.targetUserId === userId && v.verdict === VERDICT_APPROVE)
        || this.v2HasSomethingOf?.(ownerUid, dialogId, userId)) {
        p.doubtAt = at;
        return { ...NOTHING_TO_DO, ask: true };
      }
      this.takeOut(ownerUid, dialogId, state, userId, at); // there is nothing to lose
      return NOTHING_TO_DO;
    });
  }

  /** Telegram says this person joined at that time. */
  noteJoined(ownerUid: bigint, dialogId: bigint, userId: bigint, at: bigint): Promise<V2PresenceTodo> {
    return this.changePresence(ownerUid, dialogId, userId, at, (state) => {
      const p = presenceOf(state, userId);
      if (at <= p.joinedAt) return NOTHING_TO_DO;
      const stood = isOut(state, userId) || isInDoubt(state, userId);
      p.joinedAt = at;
      if (p.doubtAt === at) { // which was first cannot be told
        p.doubtAt = 0n;
        return { ask: true, newKey: this.takeOut(ownerUid, dialogId, state, userId, at), cleared: false };
      }
      if (p.doubtAt < at) p.doubtAt = 0n;
      return { ...NOTHING_TO_DO, cleared: stood && !isOut(state, userId) && !isInDoubt(state, userId) };
    });
  }

  /** What the server says about a person, asked at that time; see `SpiderV2Engine.onServerSays`. */
  onServerSays(
    ownerUid: bigint, dialogId: bigint, userId: bigint, answer: V2ServerAnswer, askedAt: bigint,
  ): Promise<V2PresenceTodo> {
    return this.changePresence(ownerUid, dialogId, userId, askedAt, (state) => {
      const p = state.presence.get(userId);
      const doubt = isInDoubt(state, userId);
      if (!p || (!doubt && !isOut(state, userId))) return NOTHING_TO_DO;
      const out = p.doubtAt > p.removedAt ? p.doubtAt : p.removedAt;
      if (askedAt <= out) return { ...NOTHING_TO_DO, ask: true };
      let newKey = false;
      if (answer === 'present') {
        if (askedAt > p.joinedAt) p.joinedAt = askedAt;
        p.doubtAt = 0n;
      } else if (answer === 'nothing_but_wrote' || (answer === 'nothing' && doubt)) {
        p.doubtAt = 0n;
        p.removedAt = out;
        p.joinedAt = out + 1n;
        newKey = this.burnTrust(ownerUid, dialogId, state, userId, out);
      } else if (doubt) {
        p.doubtAt = 0n;
        newKey = this.takeOut(ownerUid, dialogId, state, userId, out);
      } else {
        return NOTHING_TO_DO;
      }
      return { ask: false, newKey, cleared: true };
    });
  }

  private async changePresence(
    ownerUid: bigint, dialogId: bigint, userId: bigint, at: bigint, change: (state: ChatAutoState) => V2PresenceTodo,
  ): Promise<V2PresenceTodo> {
    if (ownerUid === 0n || dialogId >= 0n || userId <= 0n || userId === ownerUid || at <= 0n || !this.canWrite(ownerUid)) {
      return NOTHING_TO_DO;
    }
    return this.enqueueWrite(ownerUid, NOTHING_TO_DO, async () => {
      const state = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (!state) return NOTHING_TO_DO;
      const todo = change(state);
      await this.persistAccountLocked(ownerUid);
      return todo;
    });
  }

  private takeOut(ownerUid: bigint, dialogId: bigint, state: ChatAutoState, userId: bigint, at: bigint): boolean {
    const p = presenceOf(state, userId);
    const newKey = this.burnTrust(ownerUid, dialogId, state, userId, at);
    if (at > p.removedAt) p.removedAt = at;
    const prefix = `${userId}:`;
    for (const dk of Array.from(state.members)) {
      if (dk.startsWith(prefix)) state.members.delete(dk);
    }
    state.heldKeys = state.heldKeys.filter((h) => h.senderUid !== userId);
    return newKey;
  }

  /** Whatever made this person trusted until then does not hold any more, and the key they have goes. */
  private burnTrust(ownerUid: bigint, dialogId: bigint, state: ChatAutoState, userId: bigint, until: bigint): boolean {
    const prefix = `${userId}:`;
    const hadTrust = Array.from(this.computeChatTrust(ownerUid, dialogId)?.trusted ?? []).some((dk) => dk.startsWith(prefix));
    for (const set of [state.localTrust, state.verified, state.historyOffers]) {
      for (const dk of Array.from(set)) if (dk.startsWith(prefix)) set.delete(dk);
    }
    for (const map of [state.verifiedKeys, state.served]) {
      for (const dk of Array.from(map.keys())) if (dk.startsWith(prefix)) map.delete(dk);
    }
    for (const [vid, v] of Array.from(state.vouches.entries())) {
      if (v.targetUserId === userId && v.verdict !== VERDICT_REJECT && (state.vouchSentAt.get(vid) ?? v.created) <= until) {
        state.vouches.delete(vid);
        state.vouchSentAt.delete(vid);
      }
    }
    if (!hadTrust || this.isV2Chat(ownerUid, dialogId) || this.keyStore.keysForChat(ownerUid, dialogId).length === 0) {
      return false;
    }
    state.rotationDue = true;
    return true;
  }

  /** Makes the new key that had to wait until the server said who is in the group. */
  async rotateIfWaiting(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state?.rotationDue || anyInDoubt(state) || this.isV2Chat(ownerUid, dialogId)) return;
    await this.rotateKey(ownerUid, dialogId);
  }

  isUserExcluded(ownerUid: bigint, dialogId: bigint, userId: bigint): bigint | undefined {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    return state && isOut(state, userId) ? state.presence.get(userId)!.removedAt : undefined;
  }

  /** Clears a stale exclusion in legacy presence when v2 confirms the member is not excluded (e.g. on manual v2 approval). */
  async clearStaleExclusionForV2(ownerUid: bigint, dialogId: bigint, userId: bigint): Promise<void> {
    if (dialogId >= 0n) return;
    const removedAt = this.isUserExcluded(ownerUid, dialogId, userId);
    if (removedAt === undefined) return;
    await this.changePresence(ownerUid, dialogId, userId, removedAt + 1n, (state) => {
      const p = state.presence.get(userId);
      if (!p || !isOut(state, userId) || p.removedAt > removedAt) return NOTHING_TO_DO;
      const at = removedAt + 1n;
      if (at > p.joinedAt) p.joinedAt = at;
      if (p.doubtAt > 0n && p.doubtAt <= p.joinedAt) p.doubtAt = 0n;
      return { ...NOTHING_TO_DO, cleared: !isOut(state, userId) };
    });
  }

  /** When they were last said to have left, 0 if never. */
  leftAt(ownerUid: bigint, dialogId: bigint, userId: bigint): bigint {
    const p = this.chats.get(chatMapKey(ownerUid, dialogId))?.presence.get(userId);
    if (!p) return 0n;
    return p.doubtAt > p.removedAt ? p.doubtAt : p.removedAt;
  }

  /** People the server has to be asked about. While there are any, nothing is sent and no key is made. */
  usersInDoubt(ownerUid: bigint, dialogId: bigint): bigint[] {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    return state ? Array.from(state.presence.keys()).filter((uid) => isInDoubt(state, uid)) : [];
  }

  dialogsInDoubt(ownerUid: bigint): bigint[] {
    const prefix = `${ownerUid}:`;
    return Array.from(this.chats.entries())
      .filter(([k, state]) => k.startsWith(prefix) && anyInDoubt(state))
      .map(([k]) => BigInt(k.slice(prefix.length)));
  }

  /** Who may say something in this group now, and by which way; the same rules as in SpiderV2Engine. */
  private gateFor(
    ownerUid: bigint, dialogId: bigint, state: ChatAutoState, raw: Uint8Array, senderUid: bigint, fromRelay: boolean, date: bigint,
  ): ControlGate {
    const type = raw[1];
    let dk: string;
    let user: bigint;
    let ed25519: Uint8Array;
    let created = 0n;
    let vouch: VouchPacket | undefined;
    if (type === TYPE_ANNOUNCE) {
      const ann = parseAnnounce(raw);
      if (!ann) return 'open'; // whoever reads it says what is wrong
      ({ userId: user, ed25519 } = ann.bundle);
      dk = bundleKey(ann.bundle);
      created = ann.created;
    } else if (type === TYPE_KEYS) {
      const keys = parseKeys(raw, this.identities.get(ownerUid));
      if (!keys) return 'open';
      ({ userId: user, ed25519 } = keys.sender);
      dk = bundleKey(keys.sender);
    } else if (type === TYPE_VOUCH) {
      vouch = parseVouch(raw);
      if (!vouch) return 'open';
      ({ userId: user, ed25519, created } = vouch);
      dk = vouchKey(vouch);
    } else {
      return 'open';
    }
    const id = this.identities.get(ownerUid);
    const known = this.devices.get(dk);
    if (user !== senderUid || (id && dk === bundleKey(id.bundle)) || (known && !constantTimeEquals(known.ed25519, ed25519))) {
      return 'open';
    }
    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (trust?.rejected.has(dk)) return 'open';
    const sentAt = this.sentAt(fromRelay, date, created);
    if (isOut(state, user)) {
      return type === TYPE_ANNOUNCE && sentAt > state.presence.get(user)!.removedAt ? 'wait' : 'shut';
    }
    if (isInDoubt(state, user)) return 'wait';
    if (fromRelay && !trust?.trusted.has(dk)) {
      // The mailbox does not say who it is from: a device becomes known and trusted only through Telegram
      return type === TYPE_ANNOUNCE ? 'shut' : 'wait';
    }
    if (vouch?.verdict === VERDICT_APPROVE) {
      if (sentAt <= (state.presence.get(vouch.targetUserId)?.removedAt ?? 0n)) return 'shut';
      if (isOut(state, vouch.targetUserId) || isInDoubt(state, vouch.targetUserId)) return 'wait';
    }
    return 'open';
  }

  private sentAt(fromRelay: boolean, date: bigint, created: bigint): bigint {
    const now = this.nowFn();
    if (!fromRelay && date > 0n) return date;
    return created > 0n && created < now ? created : now;
  }

  /**
   * Called when "Confirm new devices" (or Max Protection, or peer's TAG_CONFIRM_DEVICES) changes.
   * Snapshots already-trusted DM devices into localTrust so existing active devices stay connected
   * while any newly announced device afterwards stays PENDING until confirmed.
   */
  async onConfirmDevicesSettingChanged(ownerUid: bigint, dialogId = 0n): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const id = this.identities.get(ownerUid);
      if (!id) return;
      const selfKey = bundleKey(id.bundle);
      let changed = false;
      for (const [ck, state] of this.chats.entries()) {
        const sep = ck.indexOf(':');
        if (sep <= 0) continue;
        const uid = BigInt(ck.slice(0, sep));
        const did = BigInt(ck.slice(sep + 1));
        if (uid !== ownerUid || did <= 0n) continue;
        if (dialogId > 0n && did !== dialogId) continue;
        if (this.securityPrefs?.effectiveConfirmNewDevices(ownerUid, did)) {
          const prev = computeTrust({
            self: selfKey,
            pinned: this.devices,
            vouches: state.vouches.values(),
            autoTrust: true,
            chatMembers: state.members,
            firstSeen: state.firstSeen,
            localTrust: state.localTrust,
            localRejected: state.localRejected,
          });
          for (const k of prev.trusted) {
            if (k === selfKey || prev.rejected.has(k)) continue;
            if (state.served.has(k) || state.verified.has(k) || state.members.has(k)) {
              if (!state.localTrust.has(k)) {
                state.localTrust.add(k);
                changed = true;
              }
            }
          }
        }
      }
      if (changed) {
        await this.persistAccountLocked(ownerUid);
      }
    });
    if (dialogId > 0n) {
      this.transport.onStateChanged?.(ownerUid, dialogId);
    }
  }

  trustedOthers(ownerUid: bigint, dialogId: bigint): string[] | undefined {
    const id = this.identities.get(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!id || !state || !state.enabled) return undefined;
    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (!trust) return undefined;
    const self = bundleKey(id.bundle);
    const out: string[] = [];
    for (const k of trust.trusted) {
      if (k !== self) out.push(k);
    }
    return out;
  }

  canPackChat(ownerUid: bigint, dialogId: bigint): boolean {
    return this.capsStore.canPack(ownerUid, dialogId, this.trustedOthers(ownerUid, dialogId));
  }

  everybodyHasCap(ownerUid: bigint, dialogId: bigint, level: number): boolean {
    return this.capsStore.everybodyHas(this.trustedOthers(ownerUid, dialogId), level);
  }

  desktopCapsLevel(): number {
    return DESKTOP_CAPS_LEVEL;
  }

  /** Enables E2E encryption on a chat, generating a key if none exists or announcing to join. */
  async enableChat(
    ownerUid: bigint, dialogId: bigint, createNewKey: boolean, beforeAnnouncing?: () => Promise<void>,
  ): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return;
    let legacyErased = false;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const id = await this.ensureIdentityLocked(ownerUid);
      legacyErased = isLegacyKemErased(id);
      const ck = chatMapKey(ownerUid, dialogId);
      this.optedOut.delete(ck);
      const state = this.getOrCreateChat(ownerUid, dialogId);
      const now = this.nowFn();
      state.enabled = true;
      if (state.enabledAt === 0n) state.enabledAt = now;
      state.members.add(bundleKey(id.bundle));

      if (
        createNewKey && !legacyErased && !this.isV2Chat(ownerUid, dialogId)
        && this.keyStore.keysForChat(ownerUid, dialogId).length === 0
      ) {
        await this.keyStore.generate(ownerUid, dialogId, now);
      }
      await this.persistAccountLocked(ownerUid);
    });
    await beforeAnnouncing?.();
    if (!legacyErased) {
      await this.announceIfNeeded(ownerUid, dialogId, true);
    }
    this.transport.onStateChanged?.(ownerUid, dialogId);
  }

  async disableChat(ownerUid: bigint, dialogId: bigint, forgetKeys = false): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const ck = chatMapKey(ownerUid, dialogId);
      this.optedOut.add(ck);
      const state = this.chats.get(ck);
      if (state) state.enabled = false;
      if (forgetKeys) {
        await this.keyStore.removeChat(ownerUid, dialogId);
        this.chats.delete(ck);
      } else {
        await this.keyStore.setSendEnabled(ownerUid, dialogId, false);
      }
      await this.persistAccountLocked(ownerUid);
    });
    this.transport.onStateChanged?.(ownerUid, dialogId);
  }

  /**
   * Whether an unreadable message of this date is a reason to introduce this device again: only one that came after
   * its last announcement, because the others do not give out old keys.
   */
  missesKeyOf(ownerUid: bigint, dialogId: bigint, messageDate: bigint): boolean {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    return Boolean(state?.enabled) && messageDate > state!.announcedAt
      && messageDate > this.nowFn() - ANSWER_WINDOW_SECONDS && !this.isV2Chat(ownerUid, dialogId);
  }

  /** For the others this device went with its owner: after a return it introduces itself again. */
  async announceAfterReturn(ownerUid: bigint, dialogId: bigint, joinedAt: bigint): Promise<void> {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state?.enabled || state.announcedAt === 0n || joinedAt <= state.announcedAt
      || this.isV2Chat(ownerUid, dialogId) || this.isLegacyV1StaticKemErased(ownerUid)) return;
    await this.announceIfNeeded(ownerUid, dialogId, true);
  }

  announceIfNeeded(ownerUid: bigint, dialogId: bigint, force = false): Promise<void> {
    const id = `${chatMapKey(ownerUid, dialogId)}:${force}`;
    let announcement = this.announcing.get(id);
    if (!announcement) {
      announcement = this.announce(ownerUid, dialogId, force).finally(() => this.announcing.delete(id));
      this.announcing.set(id, announcement);
    }
    return announcement;
  }

  private async announce(ownerUid: bigint, dialogId: bigint, force: boolean): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid) || this.isLegacyV1StaticKemErased(ownerUid)) return;
    const prepared = await this.enqueueWrite(ownerUid, undefined, async () => {
      const id = await this.ensureIdentityLocked(ownerUid);
      if (isLegacyKemErased(id)) return undefined;
      const state = this.getOrCreateChat(ownerUid, dialogId);
      const now = this.nowFn();
      if (!force && now - state.announcedAt < REANNOUNCE_GAP_SECONDS) {
        return undefined;
      }
      const wire = createAnnounce(id, wireChatId(ownerUid, dialogId), now);
      return { wire, now };
    });
    if (!prepared) return;
    // The network is awaited outside the queue, so that rereads of the disk never wait for it
    if (await this.transport.sendControlMessage(ownerUid, dialogId, prepared.wire) === false) return;
    // A reread during the network call may have replaced the chat state
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const freshState = this.getOrCreateChat(ownerUid, dialogId);
      if (prepared.now > freshState.announcedAt) {
        freshState.announcedAt = prepared.now;
      }
      await this.persistAccountLocked(ownerUid);
    });
    this.scheduleKeylessPairCheck(ownerUid, dialogId);
  }

  /** Both people of a private chat may be waiting for a key of the other: then one of them makes it. */
  private scheduleKeylessPairCheck(ownerUid: bigint, dialogId: bigint): void {
    const ck = chatMapKey(ownerUid, dialogId);
    if (!this.isKeylessPair(ownerUid, dialogId) || this.keylessPairChecks.has(ck)) return;
    this.keylessPairChecks.add(ck);
    setTimeout(() => {
      this.keylessPairChecks.delete(ck);
      if (!this.isKeylessPair(ownerUid, dialogId)) return;
      const isAskedLater = this.keylessPairs.get(ck)! > this.chats.get(ck)!.announcedAt + 2n;
      if (ownerUid > dialogId || isAskedLater) void this.rotateKey(ownerUid, dialogId).catch(() => undefined);
    }, KEYLESS_PAIR_WAIT_MS);
  }

  private isKeylessPair(ownerUid: bigint, dialogId: bigint): boolean {
    const ck = chatMapKey(ownerUid, dialogId);
    const state = this.chats.get(ck);
    const askedAt = this.keylessPairs.get(ck);
    return Boolean(state?.enabled && state.announcedAt > 0n && askedAt !== undefined)
      && askedAt! >= state!.announcedAt - KEYLESS_PAIR_WINDOW_SECONDS
      && this.keyStore.keysForChat(ownerUid, dialogId).length === 0
      && !this.isV2Chat(ownerUid, dialogId) && !this.isLegacyV1StaticKemErased(ownerUid);
  }

  /**
   * Processes an incoming SpiderControl message (ANNOUNCE / KEYS / VOUCH) from Telegram or relay.
   * Uses max(msgDate, editDate) to prevent firstSeen backdating via edits (spider.32 security fix).
   */
  async onControlMessage(
    ownerUid: bigint,
    dialogId: bigint,
    senderUid: bigint,
    wire: string,
    msgDate: bigint,
    editDate = 0n,
    fromRelay = false,
    sourceRelayKey?: Uint8Array,
  ): Promise<boolean> {
    return (await this.onControlMessageDetailed(
      ownerUid, dialogId, senderUid, wire, msgDate, editDate, fromRelay, sourceRelayKey,
    )).accepted;
  }

  async onControlMessageDetailed(
    ownerUid: bigint,
    dialogId: bigint,
    senderUid: bigint,
    wire: string,
    msgDate: bigint,
    editDate = 0n,
    fromRelay = false,
    sourceRelayKey?: Uint8Array,
  ): Promise<{ accepted: boolean; legacyV1NeedsUpdate: boolean; initFreshV2AfterLegacyAnnounce: boolean }> {
    if (!this.canWrite(ownerUid) && fromRelay) throw new Error('this window cannot save key packets');
    const res = await this.handleControl(ownerUid, dialogId, {
      senderId: senderUid,
      wire,
      messageDate: Number(editDate > msgDate ? editDate : msgDate),
      fromRelay,
      sourceRelayKey,
    }, false);
    return {
      accepted: !res.refused,
      legacyV1NeedsUpdate: res.legacyV1NeedsUpdate,
      initFreshV2AfterLegacyAnnounce: res.initFreshV2AfterLegacyAnnounce,
    };
  }

  /** A packet that was held is looked at again. True if it does not wait any more. */
  async onHeldControl(ownerUid: bigint, dialogId: bigint, held: HeldControl): Promise<boolean> {
    return !(await this.handleControl(ownerUid, dialogId, held, true)).waits;
  }

  private async handleControl(
    ownerUid: bigint,
    dialogId: bigint,
    packet: HeldControl,
    isHeld: boolean,
  ): Promise<{ refused: boolean; waits: boolean; legacyV1NeedsUpdate: boolean; initFreshV2AfterLegacyAnnounce: boolean }> {
    const { senderId: senderUid, wire, fromRelay } = packet;
    if (ownerUid === 0n || !this.canWrite(ownerUid)) {
      return { refused: true, waits: true, legacyV1NeedsUpdate: false, initFreshV2AfterLegacyAnnounce: false };
    }
    const raw = unwrapBytes(wire);
    if (!raw || raw.length < 2) {
      return { refused: true, waits: false, legacyV1NeedsUpdate: false, initFreshV2AfterLegacyAnnounce: false };
    }
    const type = raw[1];
    if (
      (type === TYPE_KEYS || type === TYPE_ANNOUNCE) && dialogId < 0n
      && !this.cachedAdmins.has(chatMapKey(ownerUid, dialogId)) && this.transport.getGroupAdmins
    ) {
      const fetched = await this.transport.getGroupAdmins(ownerUid, dialogId);
      if (fetched) this.cachedAdmins.set(chatMapKey(ownerUid, dialogId), fetched);
    }

    const outboundWires: string[] = [];
    const newKeysToNotify: SpiderChatKey[] = [];
    let stateChanged = false;
    let gate: ControlGate = 'open';
    let trustGrew = false;
    let legacyV1NeedsUpdate = false;
    let initFreshV2AfterLegacyAnnounce = false;

    const handled = await this.enqueueWrite(ownerUid, false, async () => {
      const expectedWireChat = wireChatId(ownerUid, dialogId);
      const effectiveDate = BigInt(packet.messageDate);
      const ck = chatMapKey(ownerUid, dialogId);
      const existedBefore = this.chats.has(ck);
      const state = this.getOrCreateChat(ownerUid, dialogId);
      const rejectAndCleanup = (): boolean => {
        if (!existedBefore && !state.enabled) {
          this.chats.delete(ck);
        }
        return false;
      };
      gate = this.gateFor(ownerUid, dialogId, state, raw, senderUid, fromRelay, effectiveDate);
      if (gate !== 'open') {
        const old = gate === 'shut' && !fromRelay && type === TYPE_VOUCH ? parseVouch(raw) : undefined;
        if (old?.verdict === VERDICT_APPROVE && state.vouches.delete(vouchId(old))) {
          // The mailbox had brought the same and could not tell how old it is
          state.vouchSentAt.delete(vouchId(old));
          if (!this.isV2Chat(ownerUid, dialogId) && this.keyStore.keysForChat(ownerUid, dialogId).length > 0) {
            await this.rotateKeyLocked(ownerUid, dialogId, outboundWires);
          }
          await this.persistAccountLocked(ownerUid);
          stateChanged = true;
        }
        return true;
      }
      const trustedBefore = this.computeChatTrust(ownerUid, dialogId)?.trusted;

      if (type === TYPE_ANNOUNCE) {
        const ann = parseAnnounce(raw);
        if (!ann || ann.chatId !== expectedWireChat || ann.bundle.userId !== senderUid) {
          return rejectAndCleanup();
        }
        const dk = bundleKey(ann.bundle);
        if (!this.pinBundle(ann.bundle)) {
          return rejectAndCleanup(); // key substitution attempt!
        }

        const existingId = this.identities.get(ownerUid);
        const legacyErasedNow = isLegacyKemErased(existingId);
        const isOptedOut = this.optedOut.has(ck);
        const isGroup = dialogId < 0n;
        const senderIsAdmin = !isGroup || Boolean(this.cachedAdmins.get(ck)?.has(senderUid));

        if (!state.enabled && legacyErasedNow) {
          // After static v1 KEM pruning, never auto-enable opted-out chats or non-admin group announces
          if (isOptedOut || (isGroup && !senderIsAdmin)) {
            return rejectAndCleanup();
          }
        }

        state.members.add(dk);
        this.recordFirstSeen(state, dk, effectiveDate);
        const prevAnn = state.lastAnnounce.get(dk) ?? 0n;
        if (ann.created > prevAnn) {
          state.lastAnnounce.set(dk, ann.created);
        }

        const id = this.identities.get(ownerUid);
        if (id && dk !== bundleKey(id.bundle)) {
          if (isLegacyKemErased(id)) {
            if (state.enabled && !isOptedOut && ann.bundle.userId !== ownerUid
              && this.v2LegacyPeerWarnCheck?.(ownerUid, dialogId, ann.bundle.userId, Number(effectiveDate))) {
              state.peerLegacyV1Incompatible = true;
              legacyV1NeedsUpdate = true;
              if (!this.isV2Chat(ownerUid, dialogId)) {
                initFreshV2AfterLegacyAnnounce = true;
              }
            }
          } else {
            const now = this.nowFn();
            if (dialogId > 0n && ann.bundle.userId === ownerUid && now - ann.created <= ANSWER_WINDOW_SECONDS) {
              const trustNow = this.computeChatTrust(ownerUid, dialogId);
              if (!trustNow?.rejected.has(dk)) {
                state.historyOffers.add(dk);
              }
            }
            if (dialogId > 0n && !this.securityPrefs?.effectiveConfirmNewDevices(ownerUid, dialogId)) {
              const askedAt = effectiveDate > 0n && effectiveDate < ann.created ? effectiveDate : ann.created;
              if (askedAt > now - KEYLESS_PAIR_WINDOW_SECONDS && askedAt > (this.keylessPairs.get(ck) ?? 0n)) {
                this.keylessPairs.set(ck, askedAt);
              }
            }
            await this.maybeServeKeysLocked(ownerUid, dialogId, ann.bundle, ann.created, outboundWires);
          }
        }
        await this.persistAccountLocked(ownerUid);
        stateChanged = true;
        return true;
      }

      if (type === TYPE_VOUCH) {
        const vouch = parseVouch(raw);
        if (!vouch || vouch.chatId !== expectedWireChat || vouch.userId !== senderUid) {
          return rejectAndCleanup();
        }
        const authorKey = vouchKey(vouch);
        const pinnedAuthor = this.devices.get(authorKey);
        if (pinnedAuthor && !constantTimeEquals(pinnedAuthor.ed25519, vouch.ed25519)) {
          return rejectAndCleanup();
        }
        const vid = vouchId(vouch);
        const sentAt = this.sentAt(fromRelay, effectiveDate, vouch.created);
        const isNew = !state.vouches.has(vid);
        if (isNew || (!fromRelay && (state.vouchSentAt.get(vid) ?? vouch.created) !== sentAt)) {
          if (sentAt === vouch.created) state.vouchSentAt.delete(vid);
          else state.vouchSentAt.set(vid, sentAt);
          if (!isNew) await this.persistAccountLocked(ownerUid);
        }
        if (isNew) {
          if (state.vouches.size >= MAX_VOUCHES) {
            const oldest = state.vouches.keys().next().value;
            if (oldest) {
              state.vouches.delete(oldest);
              state.vouchSentAt.delete(oldest);
            }
          }
          state.vouches.set(vid, vouch);
          await this.drainHeldKeysLocked(ownerUid, dialogId, outboundWires, newKeysToNotify);
          await this.persistAccountLocked(ownerUid);
          stateChanged = true;
          trustGrew = Array.from(this.computeChatTrust(ownerUid, dialogId)?.trusted ?? []).some((dk) => !trustedBefore?.has(dk));
        }
        return true;
      }

      if (type === TYPE_KEYS) {
        const id = this.identities.get(ownerUid);
        const keys = parseKeys(raw, id);
        if (!keys || keys.chatId !== expectedWireChat || keys.sender.userId !== senderUid) {
          return rejectAndCleanup();
        }
        const senderKey = bundleKey(keys.sender);
        if (!this.pinBundle(keys.sender)) {
          return rejectAndCleanup();
        }
        if (id && isLegacyKemErased(id)) {
          if (!state.enabled || this.optedOut.has(ck)) {
            return rejectAndCleanup();
          }
          if (senderKey !== bundleKey(id.bundle) && keys.sender.userId !== ownerUid
            && this.v2LegacyPeerWarnCheck?.(ownerUid, dialogId, keys.sender.userId, Number(effectiveDate))) {
            state.peerLegacyV1Incompatible = true;
            legacyV1NeedsUpdate = true;
            await this.persistAccountLocked(ownerUid);
            stateChanged = true;
          }
          return true;
        }
        state.members.add(senderKey);
        this.recordFirstSeen(state, senderKey, effectiveDate);

        if (id && keys.secretForMe) {
          const now = this.nowFn();
          const safeCreated = keys.epochCreated > now + CLOCK_SKEW_SECONDS ? now : keys.epochCreated;
          const accepted = await this.tryAcceptKeyLocked(
            ownerUid, dialogId, senderKey, keys.sender.userId, safeCreated, keys.epochKeyId, keys.secretForMe,
            keys.recipients, outboundWires, newKeysToNotify,
          );
          if (!accepted) {
            this.holdKey(state, {
              senderKey,
              senderUid: keys.sender.userId,
              epochCreated: safeCreated,
              epochKeyId: keys.epochKeyId,
              secret: keys.secretForMe,
              receivedAt: now,
            });
          }
        }
        const trustedNow = this.computeChatTrust(ownerUid, dialogId)?.trusted;
        if (trustedNow?.has(senderKey) && effectiveDate > 0n) {
          // Who has got a key from another device is not served once more when its old request is read
          const servedAt = effectiveDate < this.nowFn() ? effectiveDate : this.nowFn();
          for (const [uid, deviceId] of keys.recipients) {
            const rk = deviceKey(uid, deviceId);
            if (servedAt > (state.served.get(rk) ?? 0n)) state.served.set(rk, servedAt);
          }
        }
        await this.persistAccountLocked(ownerUid);
        stateChanged = true;
        trustGrew = Array.from(trustedNow ?? []).some((dk) => !trustedBefore?.has(dk));
        return true;
      }

      return rejectAndCleanup();
    });

    if (gate as ControlGate === 'wait' && !isHeld) {
      const saved = await this.transport.holdControl?.(ownerUid, dialogId, packet);
      if (!saved && fromRelay) throw new Error('a key packet could not be written down');
    }

    for (const w of outboundWires) {
      await this.transport.sendControlMessage(ownerUid, dialogId, w);
    }
    for (const k of newKeysToNotify) {
      this.transport.onNewKeyReceived?.(ownerUid, dialogId, k);
    }
    if (stateChanged) {
      this.transport.onStateChanged?.(ownerUid, dialogId);
    }
    if (type === TYPE_ANNOUNCE) this.scheduleKeylessPairCheck(ownerUid, dialogId);
    if (trustGrew || (gate as ControlGate === 'wait' && !isHeld)) {
      this.transport.lookAgain?.(ownerUid, dialogId); // what these devices sent waits for that; the server is asked there too
    }
    return {
      refused: !handled,
      waits: gate as ControlGate === 'wait',
      legacyV1NeedsUpdate,
      initFreshV2AfterLegacyAnnounce,
    };
  }

  private pinBundle(bundle: DeviceBundle): boolean {
    const dk = bundleKey(bundle);
    const existing = this.devices.get(dk);
    if (!existing) {
      this.devices.set(dk, bundle);
      return true;
    }
    if (!constantTimeEquals(existing.ed25519, bundle.ed25519)) {
      return false;
    }
    // Pin v1 by Ed25519; accept and persist updated static X25519/ML-KEM (heals overwritten bundles)
    if (!constantTimeEquals(bundleHash(existing), bundleHash(bundle))) {
      this.devices.set(dk, bundle);
    }
    return true;
  }

  private recordFirstSeen(state: ChatAutoState, dk: string, date: bigint): void {
    if (date <= 0n) return;
    const prev = state.firstSeen.get(dk);
    if (prev === undefined || date < prev) {
      state.firstSeen.set(dk, date);
    }
  }

  private async tryAcceptKeyLocked(
    ownerUid: bigint,
    dialogId: bigint,
    senderKey: string,
    senderUid: bigint,
    epochCreated: bigint,
    _epochKeyId: number,
    secret: Uint8Array,
    recipients?: ReadonlyArray<[bigint, bigint]>,
    outboundWires?: string[],
    newKeysOut?: SpiderChatKey[],
  ): Promise<boolean> {
    const state = this.getOrCreateChat(ownerUid, dialogId);
    if (isOut(state, senderUid) || isInDoubt(state, senderUid)) return false;
    const isDm = dialogId > 0n;
    const hasExistingKeys = this.keyStore.keysForChat(ownerUid, dialogId).length > 0;

    let trust = this.computeChatTrust(ownerUid, dialogId);
    let trusted = Boolean(trust?.trusted.has(senderKey));

    // A5 DM deadlock recovery (all old own devices lost while confirmNewDevices is active):
    // when this fresh device has no chat keys yet and announced in this DM, accept KEYS from the peer.
    if (!trusted && isDm && !hasExistingKeys && state.announcedAt > 0n
      && senderUid === dialogId && !state.localRejected.has(senderKey)) {
      state.localTrust.add(senderKey);
      trust = this.computeChatTrust(ownerUid, dialogId);
      trusted = Boolean(trust?.trusted.has(senderKey));
    }

    // Group Admin TOFU (Вариант Б, 2026-12-08 + spider.32 historical-only rule):
    // When joining a group with no keys yet, accept immediately if sender is a group admin.
    if (!trusted && !isDm && !hasExistingKeys && !state.localRejected.has(senderKey)) {
      const admins = this.cachedAdmins.get(chatMapKey(ownerUid, dialogId));
      if (admins?.has(senderUid)) {
        state.localTrust.add(senderKey);
        trust = this.computeChatTrust(ownerUid, dialogId);
        trusted = Boolean(trust?.trusted.has(senderKey));
      }
    }

    if (!trusted) {
      return false;
    }

    // A5: if we require device confirmation in this DM and peer (e.g. older build) shared this epoch
    // with an unconfirmed recipient, accept for reading only and rotate ONCE cleanly for confirmed devices.
    let markReadOnly = false;
    let needCleanRotate = false;
    const id = this.identities.get(ownerUid);
    const selfKey = id ? bundleKey(id.bundle) : '';
    if (isDm && senderKey !== selfKey && recipients && this.securityPrefs?.myConfirmNewDevices(ownerUid, dialogId)) {
      for (const [ru, rd] of recipients) {
        const rk = deviceKey(ru, rd);
        if (rk !== selfKey && rk !== senderKey && !trust?.trusted.has(rk)) {
          markReadOnly = true;
          state.peerOutdatedConfirmWarning = true;
          if (!state.rotatedForUnconfirmed.has(rk)) {
            state.rotatedForUnconfirmed.add(rk);
            needCleanRotate = true;
          }
        }
      }
    }

    const key = makeSpiderChatKey(ownerUid, dialogId, secret, epochCreated);
    const added = await this.keyStore.addKey(key, true);
    if (markReadOnly) {
      await this.keyStore.markReadOnlyForSending(ownerUid, key.keyId);
    }
    if (state.plainOk) {
      state.plainOk = false;
      state.plainOkV2Seq = 0;
    }
    if (added && newKeysOut) {
      newKeysOut.push(key);
    }
    if (needCleanRotate && !this.isV2Chat(ownerUid, dialogId)) {
      await this.rotateKeyLocked(ownerUid, dialogId, outboundWires);
    }
    return true;
  }

  private holdKey(state: ChatAutoState, entry: HeldKey): void {
    if (state.heldKeys.some((h) => h.senderKey === entry.senderKey && h.epochKeyId === entry.epochKeyId)) {
      return;
    }
    state.heldKeys.push(entry);
    if (state.heldKeys.length > MAX_HELD_KEYS) {
      state.heldKeys.shift();
    }
  }

  private async drainHeldKeysLocked(
    ownerUid: bigint,
    dialogId: bigint,
    outboundWires?: string[],
    newKeysOut?: SpiderChatKey[],
  ): Promise<void> {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state || state.heldKeys.length === 0) return;
    const remaining: HeldKey[] = [];
    for (const h of state.heldKeys) {
      const ok = await this.tryAcceptKeyLocked(
        ownerUid, dialogId, h.senderKey, h.senderUid, h.epochCreated, h.epochKeyId, h.secret,
        undefined, outboundWires, newKeysOut,
      );
      if (!ok) remaining.push(h);
    }
    state.heldKeys = remaining;
  }

  private async maybeServeKeysLocked(
    ownerUid: bigint,
    dialogId: bigint,
    recipient: DeviceBundle,
    announceCreated: bigint,
    outboundWires: string[],
  ): Promise<void> {
    const id = this.identities.get(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!id || !state || !state.enabled) return;
    if (this.isV2Chat(ownerUid, dialogId) || isLegacyKemErased(id)) return;

    const now = this.nowFn();
    if (now - announceCreated > ANSWER_WINDOW_SECONDS) {
      return; // Stale historical ANNOUNCE
    }
    const rk = bundleKey(recipient);
    const alreadyServed = state.served.get(rk) ?? 0n;
    if (alreadyServed >= announceCreated) {
      return;
    }

    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (!trust || !trust.trusted.has(rk) || isInDoubt(state, recipient.userId)) {
      return; // Never hand out keys to untrusted devices
    }

    const isDm = dialogId > 0n;
    const keys = this.keyStore.keysForChat(ownerUid, dialogId);
    if (keys.length === 0) return;

    if (isDm) {
      // A2: new DM device immediately triggers key rotation (never receives old chat keys).
      if (!state.rotatedForDevice.has(rk)) {
        const cutoff = now - ONE_DAY_SECONDS;
        state.dmNewDeviceRotations = state.dmNewDeviceRotations.filter((ts) => ts >= cutoff);
        if (state.dmNewDeviceRotations.length < MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY) {
          state.rotatedForDevice.add(rk);
          state.dmNewDeviceRotations.push(now);
          await this.rotateKeyLocked(ownerUid, dialogId, outboundWires);
          state.served.set(rk, announceCreated);
        }
        // If daily cap (>= 8/day) reached, stop auto-rotating and do not serve old keys.
        return;
      }
      // Repeated ANNOUNCE from an already-rotated DM device: serve ONLY the newest sendable epoch.
      const sendable = keys.find((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId));
      if (sendable) {
        this.queueKeysForRecipients(id, dialogId, sendable, [recipient], outboundWires);
        state.served.set(rk, announceCreated);
      }
      return;
    }

    // Group chats (Release A): keep serving up to 3 recent epochs (Release B changes group history).
    const epochsToSend = keys
      .filter((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId))
      .filter((k, i) => i === 0 || (i < SERVE_MAX_EPOCHS && now - k.created <= SERVE_HISTORY_SECONDS));

    for (const epoch of epochsToSend) {
      this.queueKeysForRecipients(id, dialogId, epoch, [recipient], outboundWires);
    }
    state.served.set(rk, announceCreated);
  }

  private queueKeysForRecipients(
    id: DeviceIdentity,
    dialogId: bigint,
    epoch: SpiderChatKey,
    recipients: readonly DeviceBundle[],
    outboundWires?: string[],
  ): void {
    if (recipients.length === 0 || !outboundWires) return;
    const wires = createKeysMessages(id, wireChatId(id.bundle.userId, dialogId), epoch.created, epoch.secret, epoch.keyId, recipients);
    for (const wire of wires) {
      outboundWires.push(wire);
    }
  }

  /** Approves a pending device (or marks a DM device's safety code verified) and sends KEYS (or delegates v2 to SpiderV2Manager). */
  async approveDevice(ownerUid: bigint, dialogId: bigint, targetKey: string, opts?: { isV2Chat?: boolean }): Promise<boolean> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return false;
    const outboundWires: string[] = [];
    const newKeysToNotify: SpiderChatKey[] = [];
    const ok = await this.enqueueWrite(ownerUid, false, async () => {
      const id = await this.ensureIdentityLocked(ownerUid);
      const target = this.devices.get(targetKey);
      const state = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (!target || !state) return false;

      const onV2 = Boolean(opts?.isV2Chat || this.isV2Chat(ownerUid, dialogId));
      const now = this.nowFn();
      const vouchWire = createVouch(id, wireChatId(ownerUid, dialogId), target, VERDICT_APPROVE, now);
      const parsed = parseVouch(unwrapBytes(vouchWire));
      if (parsed) state.vouches.set(vouchId(parsed), parsed);
      state.verified.add(targetKey);
      state.localTrust.add(targetKey);
      state.localRejected.delete(targetKey);

      if (!onV2) {
        outboundWires.push(vouchWire);
        await this.drainHeldKeysLocked(ownerUid, dialogId, outboundWires, newKeysToNotify);

        const keys = this.keyStore.keysForChat(ownerUid, dialogId);
        if (keys.length > 0) {
          if (dialogId > 0n) {
            // A2: confirmed new DM device receives a freshly rotated key, never past epochs.
            if (target.userId === ownerUid) {
              state.historyOffers.add(targetKey);
            }
            if (!state.rotatedForDevice.has(targetKey)) {
              state.rotatedForDevice.add(targetKey);
              await this.rotateKeyLocked(ownerUid, dialogId, outboundWires);
            } else {
              const sendable = keys.find((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId));
              if (sendable) {
                this.queueKeysForRecipients(id, dialogId, sendable, [target], outboundWires);
              }
            }
            state.served.set(targetKey, now);
          } else {
            const epochs = keys
              .filter((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId))
              .filter((k, i) => i === 0 || (i < SERVE_MAX_EPOCHS && now - k.created <= SERVE_HISTORY_SECONDS));
            for (const epoch of epochs) {
              this.queueKeysForRecipients(id, dialogId, epoch, [target], outboundWires);
            }
            state.served.set(targetKey, now);
          }
        }
      } else if (dialogId > 0n && target.userId === ownerUid) {
        state.historyOffers.add(targetKey);
      }
      await this.persistAccountLocked(ownerUid);
      return true;
    });
    if (!ok) return false;
    for (const w of outboundWires) {
      await this.transport.sendControlMessage(ownerUid, dialogId, w);
    }
    for (const k of newKeysToNotify) {
      this.transport.onNewKeyReceived?.(ownerUid, dialogId, k);
    }
    this.transport.onStateChanged?.(ownerUid, dialogId);
    return true;
  }

  /** Rejects a device (broadcasts VOUCH REJECT) and immediately rotates the chat key for remaining trusted devices. */
  async rejectDevice(ownerUid: bigint, dialogId: bigint, targetKey: string, opts?: { isV2Chat?: boolean }): Promise<boolean> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return false;
    const outboundWires: string[] = [];
    const ok = await this.enqueueWrite(ownerUid, false, async () => {
      const id = await this.ensureIdentityLocked(ownerUid);
      const target = this.devices.get(targetKey);
      const state = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (!target || !state || targetKey === bundleKey(id.bundle)) return false;

      const onV2 = Boolean(opts?.isV2Chat || this.isV2Chat(ownerUid, dialogId));
      const beforeTrust = this.computeChatTrust(ownerUid, dialogId);
      const wasTrusted = Boolean(beforeTrust?.trusted.has(targetKey));

      const now = this.nowFn();
      const vouchWire = createVouch(id, wireChatId(ownerUid, dialogId), target, VERDICT_REJECT, now);
      const parsed = parseVouch(unwrapBytes(vouchWire));
      if (parsed) state.vouches.set(vouchId(parsed), parsed);
      state.localTrust.delete(targetKey);
      state.localRejected.add(targetKey);
      state.verified.delete(targetKey);

      if (!onV2) {
        outboundWires.push(vouchWire);
        if (wasTrusted) {
          await this.rotateKeyLocked(ownerUid, dialogId, outboundWires);
        }
      }
      await this.persistAccountLocked(ownerUid);
      return true;
    });
    if (!ok) return false;
    for (const w of outboundWires) {
      await this.transport.sendControlMessage(ownerUid, dialogId, w);
    }
    this.transport.onStateChanged?.(ownerUid, dialogId);
    return true;
  }

  /** B5: Disables a silent (>10d) device holding back v1 -> v2 upgrade locally without breaking v1 keys. */
  async disableSilentDevice(ownerUid: bigint, dialogId: bigint, targetKey: string): Promise<boolean> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return false;
    const ok = await this.enqueueWrite(ownerUid, false, async () => {
      const state = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (!state) return false;
      state.localTrust.delete(targetKey);
      state.localRejected.add(targetKey);
      state.verified.delete(targetKey);
      await this.persistAccountLocked(ownerUid);
      return true;
    });
    if (ok) this.transport.onStateChanged?.(ownerUid, dialogId);
    return ok;
  }

  private async rotateKeyLocked(
    ownerUid: bigint,
    dialogId: bigint,
    outboundWires?: string[],
  ): Promise<SpiderChatKey | undefined> {
    const id = await this.ensureIdentityLocked(ownerUid);
    if (isLegacyKemErased(id)) return undefined;
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state || !state.enabled) return undefined;
    if (anyInDoubt(state)) {
      state.rotationDue = true;
      return undefined;
    }

    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (!trust) return undefined;

    state.rotationDue = false;
    const now = this.nowFn();
    const newKey = await this.keyStore.generate(ownerUid, dialogId, now);
    const self = bundleKey(id.bundle);
    const recipients: DeviceBundle[] = [];
    for (const dk of trust.trusted) {
      if (dk === self) continue;
      const bundle = this.devices.get(dk);
      if (bundle) recipients.push(bundle);
    }
    this.queueKeysForRecipients(id, dialogId, newKey, recipients, outboundWires);
    return newKey;
  }

  /** Rotates the chat group key and distributes the new epoch to all currently trusted devices. */
  async rotateKey(ownerUid: bigint, dialogId: bigint): Promise<SpiderChatKey | undefined> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return undefined;
    const outboundWires: string[] = [];
    const newKey = await this.enqueueWrite(ownerUid, undefined, async () => {
      const generated = await this.rotateKeyLocked(ownerUid, dialogId, outboundWires);
      await this.persistAccountLocked(ownerUid);
      return generated;
    });
    if (!newKey) return undefined;
    for (const w of outboundWires) {
      await this.transport.sendControlMessage(ownerUid, dialogId, w);
    }
    this.transport.onStateChanged?.(ownerUid, dialogId);
    return newKey;
  }

  /** Checks if weekly rotation is due for a chat. */
  async rotateIfDue(ownerUid: bigint, dialogId: bigint): Promise<boolean> {
    const keys = this.keyStore.keysForChat(ownerUid, dialogId);
    if (keys.length === 0) return false;
    if (this.nowFn() - keys[0].created >= ROTATE_AFTER_SECONDS) {
      await this.rotateKey(ownerUid, dialogId);
      return true;
    }
    return false;
  }

  /** Returns device list for the «Устройства и коды» UI screen. */
  listDevices(ownerUid: bigint, dialogId: bigint): DeviceInfoView[] {
    const id = this.identities.get(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!id || !state) return [];
    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (!trust) return [];
    const selfKey = bundleKey(id.bundle);

    const out: DeviceInfoView[] = [];
    const seen = new Set<string>();
    const addDevice = (dk: string) => {
      if (seen.has(dk)) return;
      const b = this.devices.get(dk);
      if (!b) return;
      seen.add(dk);
      const isSelf = dk === selfKey;
      const st = trust.rejected.has(dk)
        ? DEVICE_STATE_REJECTED
        : trust.trusted.has(dk)
          ? DEVICE_STATE_TRUSTED
          : DEVICE_STATE_PENDING;
      const savedVerKey = state.verifiedKeys.get(dk);
      const matchesSavedKey = savedVerKey !== undefined
        ? (savedVerKey.length === b.ed25519.length && savedVerKey.every((v, i) => v === b.ed25519[i]))
        : state.verified.has(dk);
      out.push({
        deviceKey: dk,
        userId: b.userId,
        deviceId: b.deviceId,
        code: v2SafetyCode16(b.ed25519),
        fullCode: v2FullSafetyCode24(b.ed25519),
        isSelf,
        state: st,
        approvedBy: trust.approvedBy.get(dk),
        verified: isSelf || matchesSavedKey || trust.approvedBy.has(dk),
        firstSeen: state.firstSeen.get(dk) ?? 0n,
      });
    };

    addDevice(selfKey);
    for (const dk of state.members) addDevice(dk);
    return out;
  }

  pendingDevices(ownerUid: bigint, dialogId: bigint): DeviceInfoView[] {
    return this.listDevices(ownerUid, dialogId).filter((d) => d.state === DEVICE_STATE_PENDING);
  }

  hasPeerOutdatedConfirmWarning(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.chats.get(chatMapKey(ownerUid, dialogId))?.peerOutdatedConfirmWarning);
  }

  /** Own new devices (same account) eligible for optional 1-tap encrypted archive transfer (A2). */
  pendingHistoryOffers(ownerUid: bigint, dialogId: bigint): DeviceInfoView[] {
    if (ownerUid === 0n || dialogId <= 0n) return [];
    const id = this.identities.get(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!id || !state || state.historyOffers.size === 0) return [];
    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (!trust) return [];
    const selfKey = bundleKey(id.bundle);
    const out: DeviceInfoView[] = [];
    for (const dk of state.historyOffers) {
      if (dk === selfKey || trust.rejected.has(dk) || !trust.trusted.has(dk)) continue;
      const b = this.devices.get(dk);
      if (!b || b.userId !== ownerUid) continue;
      out.push({
        deviceKey: dk,
        userId: b.userId,
        deviceId: b.deviceId,
        code: v2SafetyCode16(b.ed25519),
        fullCode: v2FullSafetyCode24(b.ed25519),
        isSelf: false,
        state: DEVICE_STATE_TRUSTED,
        approvedBy: trust.approvedBy.get(dk),
        verified: state.verified.has(dk) || trust.approvedBy.has(dk),
        firstSeen: state.firstSeen.get(dk) ?? 0n,
      });
    }
    return out;
  }

  async dismissHistoryOffer(ownerUid: bigint, dialogId: bigint, targetKey: string): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return;
    const changed = await this.enqueueWrite(ownerUid, false, async () => {
      const state = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (state && state.historyOffers.delete(targetKey)) {
        await this.persistAccountLocked(ownerUid);
        return true;
      }
      return false;
    });
    if (changed) this.transport.onStateChanged?.(ownerUid, dialogId);
  }

  /**
   * Seals A3 archive records strictly for another trusted device of the SAME account (A2).
   * Throws if target belongs to a peer (different userId) or is rejected.
   */
  async sealOwnHistoryTransfer(
    ownerUid: bigint,
    dialogId: bigint,
    targetKey: string,
    records: readonly SpiderArchiveRecord[],
    targetBundleOverride?: DeviceBundle,
  ): Promise<Uint8Array> {
    return this.enqueueIdentityOp(ownerUid, async () => {
      const id = await this.ensureIdentityLocked(ownerUid);
      const target = targetBundleOverride ?? this.devices.get(targetKey);
      if (!target || target.userId !== ownerUid || target.deviceId === id.bundle.deviceId) {
        throw new Error('own-device history transfer only allowed for another device of the same account');
      }
      const state = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (state) {
        const trust = this.computeChatTrust(ownerUid, dialogId);
        if (trust?.rejected.has(targetKey)) {
          throw new Error('target device is rejected');
        }
        if (this.canWrite(ownerUid) && state.historyOffers.delete(targetKey)) {
          await this.persistAccountLocked(ownerUid);
        }
      }
      return sealHistoryForOwnDevice(id, target, dialogId, records, this.nowFn());
    });
  }

  /**
   * Release B: Seals up to 30 days of group archive records by an admin for a newly approved
   * participant device (explicit click only, never view-once).
   */
  async sealAdminGroupHistory30d(
    ownerUid: bigint,
    dialogId: bigint,
    targetKey: string,
    records: readonly SpiderArchiveRecord[],
    targetBundleOverride?: DeviceBundle,
  ): Promise<Uint8Array> {
    const id = await this.ensureIdentity(ownerUid);
    const target = targetBundleOverride ?? this.devices.get(targetKey);
    if (!target || dialogId >= 0n) {
      throw new Error('admin group history transfer requires a valid group target device');
    }
    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (trust?.rejected.has(targetKey)) {
      throw new Error('target device is rejected');
    }
    return sealHistoryForAdminGroup(id, target, dialogId, records, this.nowFn());
  }

  /**
   * Opens either an own-device (A2) or admin-group (Release B 30-day) SPHT packet, trying v2
   * pre-keys via optional `v2OpenFn` first and falling back to legacy static v1 identity.
   */
  openAnyHistoryTransfer(
    ownerUid: bigint,
    packet: Uint8Array,
    v2OpenFn?: (senderBundle: DeviceBundle, legacyIdentity: DeviceIdentity) => OpenedHistoryTransfer | undefined,
    senderBundleResolver?: (dialogId: bigint, senderUid: bigint, senderDeviceId: bigint) => DeviceBundle | undefined,
  ): OpenedHistoryTransfer | undefined {
    if (ownerUid === 0n || packet.length < 66) return undefined;
    const id = this.identities.get(ownerUid);
    if (!id) return undefined;
    const rd = new BeReader(packet);
    const m0 = rd.getByte();
    const m1 = rd.getByte();
    const m2 = rd.getByte();
    const m3 = rd.getByte();
    if (m0 !== 0x53 || m1 !== 0x50 || m2 !== 0x48 || m3 !== 0x54) return undefined;
    rd.getByte(); // version
    const kind = rd.getByte();
    const dialogId = rd.getInt64();
    const senderUid = rd.getInt64();
    const senderDeviceId = rd.getInt64();
    if (kind === HISTORY_KIND_OWN_DEVICE && senderUid !== ownerUid) return undefined;
    if (kind !== HISTORY_KIND_OWN_DEVICE && kind !== HISTORY_KIND_ADMIN_GROUP) return undefined;
    const senderKey = deviceKey(senderUid, senderDeviceId);
    const senderBundle = senderBundleResolver?.(dialogId, senderUid, senderDeviceId) ?? this.devices.get(senderKey);
    if (!senderBundle) return undefined;
    if (dialogId !== 0n && !this.isV2Chat(ownerUid, dialogId)) {
      const trust = this.computeChatTrust(ownerUid, dialogId);
      if (trust?.rejected.has(senderKey)) return undefined;
    }
    const opened = v2OpenFn
      ? v2OpenFn(senderBundle, id)
      : openHistoryTransfer(packet, id, senderBundle);
    if (!opened) return undefined;
    if (opened.kind === HISTORY_KIND_OWN_DEVICE && opened.senderUid !== ownerUid) return undefined;
    return opened;
  }

  /** Step 0 fix #2: Temporary plaintext consent while waiting for a key. */
  async agreePlain(ownerUid: bigint, dialogId: bigint, v2EpochSeq = 0): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || !this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const st = this.getOrCreateChat(ownerUid, dialogId);
      st.plainOk = true;
      st.plainOkV2Seq = v2EpochSeq;
      await this.persistAccountLocked(ownerUid);
    });
  }

  /** Step 0 fix #2: Permanently clears temporary plaintext consent once a v2/v1 sendable key arrives. */
  async clearPlainOk(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || !this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const st = this.chats.get(chatMapKey(ownerUid, dialogId));
      if (!st || (!st.plainOk && st.plainOkV2Seq === 0)) return;
      st.plainOk = false;
      st.plainOkV2Seq = 0;
      await this.persistAccountLocked(ownerUid);
    });
  }

  /**
   * Pure read-only check whether temporary plaintext consent is usable right now.
   * Never mutates persisted consent or writes disk; only the leader clears consent via clearPlainOk().
   */
  hasAgreedPlain(
    ownerUid: bigint,
    dialogId: bigint,
    isInvalidatedByV2?: (plainOkV2Seq: number) => boolean,
  ): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const st = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!st || !st.plainOk) return false;
    if (isInvalidatedByV2 && isInvalidatedByV2(st.plainOkV2Seq)) {
      return false;
    }
    return true;
  }

  /** Exports known v1 peers for seamless one-time migration into SpiderV2Engine. */
  exportV1PeersForMigration(ownerUid: bigint, dialogId: bigint): V2PeerDevice[] {
    const id = this.identities.get(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!id || !state) return [];
    const trust = this.computeChatTrust(ownerUid, dialogId);
    const selfKey = bundleKey(id.bundle);
    const out: V2PeerDevice[] = [];
    for (const dk of state.members) {
      if (dk === selfKey) continue;
      const b = this.devices.get(dk);
      if (!b) continue;
      const trusted = Boolean(trust?.trusted.has(dk));
      const rejected = Boolean(trust?.rejected.has(dk));
      const caps = this.capsStore.levelOf(b.userId, b.deviceId);
      out.push({
        userId: b.userId,
        deviceId: b.deviceId,
        ed25519Pub: b.ed25519.slice(),
        trusted,
        rejected,
        rejectedAt: rejected ? this.nowFn() : 0n,
        verified: state.verified.has(dk) || Boolean(trust?.approvedBy.has(dk)),
        capsLevel: caps,
        highestPreKeyId: 0,
        preKeyCreated: 0n,
        ackedMyPreKeyId: 0,
        firstSeenAt: state.firstSeen.get(dk) ?? this.nowFn(),
      });
    }
    return out;
  }

  /** Records capability level and auto-enable for a v2 peer WITHOUT modifying permanent v1 device bundles. */
  async noteV2PeerDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Pub: Uint8Array,
    _x25519Pub: Uint8Array,
    _mlkemPub: Uint8Array,
    capsLevel: number,
  ): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const dk = deviceKey(userId, deviceId);
      const existing = this.devices.get(dk);
      if (existing && !constantTimeEquals(existing.ed25519, ed25519Pub)) {
        return; // Ed25519 pin mismatch!
      }
      // Never write rotating v2 X25519/ML-KEM into permanent v1 devices map
      const st = this.getOrCreateChat(ownerUid, dialogId);
      if (isOut(st, userId)) return;
      if (existing) {
        st.members.add(dk);
        this.recordFirstSeen(st, dk, this.nowFn());
      }
      if (!st.enabled && !this.optedOut.has(chatMapKey(ownerUid, dialogId))) {
        st.enabled = true;
        if (st.enabledAt === 0n) st.enabledAt = this.nowFn();
      }
      await this.capsStore.note(userId, deviceId, capsLevel, ownerUid);
      await this.persistAccountLocked(ownerUid);
    });
  }

  /** Erases static legacy v1 X25519/ML-KEM private keys after all chats upgraded to v2 + 14d grace (keeps Ed25519!). */
  async eraseLegacyV1StaticKemPair(
    ownerUid: bigint,
    expectedUpgradedWireChats?: ReadonlySet<bigint>,
  ): Promise<void> {
    if (ownerUid === 0n || !this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const id = this.identities.get(ownerUid);
      if (!id) return;
      if (expectedUpgradedWireChats) {
        const prefix = `${ownerUid}:`;
        for (const [ck, st] of this.chats.entries()) {
          if (!st.enabled || !ck.startsWith(prefix)) continue;
          const dialogId = BigInt(ck.slice(prefix.length));
          if (!expectedUpgradedWireChats.has(wireChatId(ownerUid, dialogId))) {
            return; // An enabled legacy v1 chat still exists
          }
        }
      }
      let changed = false;
      if (id.x25519Private.some((b) => b !== 0)) {
        id.x25519Private.fill(0);
        changed = true;
      }
      if (id.mlkemPrivate.some((b) => b !== 0)) {
        id.mlkemPrivate.fill(0);
        changed = true;
      }
      if (changed) {
        await this.persistAccountLocked(ownerUid);
      }
    });
  }

  /**
   * Verifies and opens an incoming SPHT own-device history transfer packet.
   * Enforces senderUid === ownerUid and Ed25519 signature by a known non-rejected own device.
   */
  openOwnHistoryTransfer(ownerUid: bigint, packet: Uint8Array): OpenedHistoryTransfer | undefined {
    if (ownerUid === 0n || packet.length < 66) return undefined;
    const id = this.identities.get(ownerUid);
    if (!id) return undefined;
    const rd = new BeReader(packet);
    const m0 = rd.getByte();
    const m1 = rd.getByte();
    const m2 = rd.getByte();
    const m3 = rd.getByte();
    if (m0 !== 0x53 || m1 !== 0x50 || m2 !== 0x48 || m3 !== 0x54) return undefined; // "SPHT"
    rd.getByte(); // version
    rd.getByte(); // kind
    const dialogId = rd.getInt64();
    const senderUid = rd.getInt64();
    const senderDeviceId = rd.getInt64();
    if (senderUid !== ownerUid) return undefined;
    const senderKey = deviceKey(senderUid, senderDeviceId);
    const senderBundle = this.devices.get(senderKey);
    if (!senderBundle) return undefined;
    if (dialogId !== 0n) {
      const trust = this.computeChatTrust(ownerUid, dialogId);
      if (trust?.rejected.has(senderKey)) return undefined;
    }
    const opened = openHistoryTransfer(packet, id, senderBundle);
    if (!opened || opened.senderUid !== ownerUid) return undefined;
    return opened;
  }

  listEnabledDialogs(ownerUid: bigint): bigint[] {
    const out: bigint[] = [];
    const prefix = `${ownerUid}:`;
    for (const [ck, st] of this.chats.entries()) {
      if (st.enabled && ck.startsWith(prefix)) {
        out.push(BigInt(ck.slice(prefix.length)));
      }
    }
    return out;
  }

  /** True if encryption is enabled/announced in this chat, not opted out, and no sendable key is present yet. */
  waitsForKey(
    ownerUid: bigint,
    dialogId: bigint,
    hasSendableKeyOverride?: boolean,
    isPlainInvalidatedByV2?: (plainOkV2Seq: number) => boolean,
  ): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const k = chatMapKey(ownerUid, dialogId);
    if (this.optedOut.has(k)) return false;
    const hasKey = hasSendableKeyOverride !== undefined
      ? hasSendableKeyOverride
      : this.keyStore.keysForChat(ownerUid, dialogId).length > 0;
    if (hasKey) return false;
    if (this.hasAgreedPlain(ownerUid, dialogId, isPlainInvalidatedByV2)) return false;
    const st = this.chats.get(k);
    if (!st) return false;
    return st.enabled || st.announcedAt > 0n || st.heldKeys.length > 0 || st.members.size > 0;
  }

  /** Public Ed25519 key of a known device (for A4 backup; never returns private keys). */
  getDeviceEd25519Public(deviceKey: string): Uint8Array | undefined {
    const b = this.devices.get(deviceKey);
    return b ? b.ed25519.slice() : undefined;
  }

  /** Restores a locally verified device mark bound strictly to its Ed25519 public key (B19 / A22). */
  async restoreVerifiedDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Public: Uint8Array,
  ): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || userId === 0n || deviceId === 0n || ed25519Public.length === 0) return;
    if (!this.canWrite(ownerUid)) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const dk = `${userId}:${deviceId}`;
      const existing = this.devices.get(dk);
      if (existing && (existing.ed25519.length !== ed25519Public.length
        || existing.ed25519.some((v, i) => v !== ed25519Public[i]))) {
        return; // Public key mismatch: never mark a different device verified
      }
      const st = this.getOrCreateChat(ownerUid, dialogId);
      st.verifiedKeys.set(dk, ed25519Public.slice());
      if (existing) {
        st.verified.add(dk);
      } else {
        // Keep key pinned in verifiedKeys until the real device key matches it
        st.verified.delete(dk);
      }
      await this.persistAccountLocked(ownerUid);
    });
  }

  /** Helper exposing ownerHasOtherTrusted for UI warnings. */
  hasOwnerOtherTrusted(ownerUid: bigint, dialogId: bigint, dk: string): boolean {
    const trust = this.computeChatTrust(ownerUid, dialogId);
    return trust ? ownerHasOtherTrusted(trust, dk) : false;
  }
}

export { CAPS_NO_COPY, CAPS_PACK, CAPS_PARTS, deviceKey, userOfDeviceKey };
