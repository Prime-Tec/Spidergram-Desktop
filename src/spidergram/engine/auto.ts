/**
 * SpiderAuto engine: per-account device identity, automatic post-quantum key exchange
 * (ANNOUNCE / VOUCH / KEYS), DM TOFU, Group admin TOFU + VOUCH approvals, held keys,
 * weekly & leave-triggered rotation, persisted encrypted via Windows DPAPI (SecureStoreBackend).
 * Matches Android SpiderAuto.java (commit 808ec7f3).
 */
import { fromBase64, toBase64 } from '../core/bytes';
import {
  CAPS_NO_COPY, CAPS_PACK, CAPS_PARTS, DESKTOP_CAPS_LEVEL, type SpiderCapsStore,
} from '../core/caps';
import { wireChatId } from '../core/codec';
import {
  bundleCode, bundleFullCode, bundleHash, bundleKey, createAnnounce, createKeysMessages, createVouch,
  type DeviceBundle, type DeviceIdentity, deviceKey, generateIdentity, parseAnnounce, parseKeys,
  parseVouch, TYPE_ANNOUNCE, TYPE_KEYS, TYPE_VOUCH, VERDICT_APPROVE, VERDICT_REJECT, vouchId,
  vouchKey, type VouchPacket,
} from '../core/control';
import { constantTimeEquals } from '../core/crypto';
import {
  makeSpiderChatKey, type SecureStoreBackend, type SpiderChatKey, type SpiderKeyStore,
} from '../core/keys';
import { computeTrust, ownerHasOtherTrusted, type TrustResult, userOfDeviceKey } from '../core/trust';
import { unwrapBytes } from '../core/codec';
import { type SpiderArchiveRecord } from '../core/archiveCodec';
import {
  HISTORY_KIND_ADMIN_GROUP,
  HISTORY_KIND_OWN_DEVICE,
  type OpenedHistoryTransfer,
  openHistoryTransfer,
  sealHistoryForAdminGroup,
  sealHistoryForOwnDevice,
} from '../core/historyTransfer';
import { BeReader } from '../core/bytes';
import { v2FullSafetyCode24, v2SafetyCode16 } from '../v2/codec';
import type { V2PeerDevice } from '../v2/engine';
import type { SpiderSecurityPrefsStore } from './securityPrefs';

export const ROTATE_AFTER_SECONDS = 7n * 24n * 3600n;
const ANSWER_WINDOW_SECONDS = 3n * 24n * 3600n;
const SERVE_HISTORY_SECONDS = 30n * 24n * 3600n;
const SERVE_MAX_EPOCHS = 3;
const REANNOUNCE_GAP_SECONDS = 6n * 3600n;
const CLOCK_SKEW_SECONDS = 300n;
const MAX_HELD_KEYS = 8;
const MAX_VOUCHES = 512;
export const MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY = 8;
const ONE_DAY_SECONDS = 86_400n;

export const DEVICE_STATE_TRUSTED = 0;
export const DEVICE_STATE_PENDING = 1;
export const DEVICE_STATE_REJECTED = 2;

const AUTO_SLOT = 'spider_auto_v1';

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
  rotatedForDevice: Set<string>;
  dmNewDeviceRotations: bigint[];
  rotatedForUnconfirmed: Set<string>;
  peerOutdatedConfirmWarning: boolean;
  historyOffers: Set<string>;
  /** Temporary plaintext consent while waiting for first key (cleared permanently once v2 epoch arrives). */
  plainOk: boolean;
  /** v2 epochSeq observed when plainOk was recorded (-1 = legacy state saved before Release B). */
  plainOkV2Seq: number;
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
}

export interface AutoTransport {
  sendControlMessage(ownerUid: bigint, dialogId: bigint, wire: string): Promise<void>;
  getGroupAdmins?(ownerUid: bigint, dialogId: bigint): Promise<Set<bigint> | undefined>;
  onStateChanged?(ownerUid: bigint, dialogId: bigint): void;
  onNewKeyReceived?(ownerUid: bigint, dialogId: bigint, key: SpiderChatKey): void;
}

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
  hk: Array<{ sk: string; su: string; ec: string; kid: number; s: string; ra: string }>;
  rotDev?: string[];
  dmRots?: string[];
  rotUnc?: string[];
  peerOldConf?: boolean;
  histOff?: string[];
  pOk?: boolean;
  pOkSeq?: number;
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

export class SpiderAutoEngine {
  private readonly backend: SecureStoreBackend;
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
  private v2ChatGuard?: (ownerUid: bigint, dialogId: bigint) => boolean;
  private onMutated?: () => void;
  private loaded = false;

  constructor(
    backend: SecureStoreBackend,
    keyStore: SpiderKeyStore,
    capsStore: SpiderCapsStore,
    transport: AutoTransport,
    nowFn: () => bigint = () => BigInt(Math.floor(Date.now() / 1000)),
    securityPrefs?: SpiderSecurityPrefsStore,
  ) {
    this.backend = backend;
    this.keyStore = keyStore;
    this.capsStore = capsStore;
    this.transport = transport;
    this.nowFn = nowFn;
    this.securityPrefs = securityPrefs;
  }

  setV2ChatGuard(guard?: (ownerUid: bigint, dialogId: bigint) => boolean): void {
    this.v2ChatGuard = guard;
  }

  setOnMutated(cb?: () => void): void {
    this.onMutated = cb;
  }

  private isV2Chat(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.v2ChatGuard?.(ownerUid, dialogId));
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    await this.keyStore.load();
    await this.capsStore.load();
    const raw = await this.backend.load(AUTO_SLOT);
    if (raw) {
      try {
        const data = JSON.parse(raw) as SerializedAutoStore;
        if (data.ids) {
          for (const [uid, s] of Object.entries(data.ids)) {
            const b = deserializeBundle(s.b);
            const id: DeviceIdentity = {
              bundle: b,
              ed25519Private: fromBase64(s.edP),
              x25519Private: fromBase64(s.xP),
              mlkemPrivate: fromBase64(s.kemP),
            };
            this.identities.set(BigInt(uid), id);
            this.devices.set(bundleKey(b), b);
          }
        }
        if (data.devs) {
          for (const [k, b] of Object.entries(data.devs)) {
            this.devices.set(k, deserializeBundle(b));
          }
        }
        if (data.optOut) {
          for (const k of data.optOut) this.optedOut.add(k);
        }
        if (data.chats) {
          for (const [ck, c] of Object.entries(data.chats)) {
            const vouches = new Map<string, VouchPacket>();
            for (const b64 of c.v || []) {
              const parsed = parseVouch(fromBase64(b64));
              if (parsed) vouches.set(vouchId(parsed), parsed);
            }
            const state: ChatAutoState = {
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
              rotatedForDevice: new Set(c.rotDev || []),
              dmNewDeviceRotations: (c.dmRots || []).map((t) => BigInt(t)),
              rotatedForUnconfirmed: new Set(c.rotUnc || []),
              peerOutdatedConfirmWarning: Boolean(c.peerOldConf),
              historyOffers: new Set(c.histOff || []),
              plainOk: Boolean(c.pOk),
              plainOkV2Seq: typeof c.pOkSeq === 'number' ? c.pOkSeq : (c.pOk ? -1 : 0),
              heldKeys: (c.hk || []).map((h) => ({
                senderKey: h.sk,
                senderUid: BigInt(h.su),
                epochCreated: BigInt(h.ec),
                epochKeyId: h.kid,
                secret: fromBase64(h.s),
                receivedAt: BigInt(h.ra),
              })),
            };
            this.chats.set(ck, state);
          }
        }
      } catch {
        // Corrupted auto state ignored cleanly
      }
    }
    this.loaded = true;
  }

  /** Reloads auto-encryption state, plain consent, and device bundles from SecureStoreBackend. */
  async reload(): Promise<void> {
    this.identities.clear();
    this.devices.clear();
    this.chats.clear();
    this.optedOut.clear();
    this.loaded = false;
    await this.keyStore.reload();
    await this.capsStore.reload();
    await this.load();
  }

  private async persist(): Promise<void> {
    const out: SerializedAutoStore = {
      ids: {},
      devs: {},
      chats: {},
      optOut: Array.from(this.optedOut),
    };
    for (const [uid, id] of this.identities.entries()) {
      out.ids[uid.toString()] = {
        b: serializeBundle(id.bundle),
        edP: toBase64(id.ed25519Private),
        xP: toBase64(id.x25519Private),
        kemP: toBase64(id.mlkemPrivate),
      };
    }
    for (const [k, b] of this.devices.entries()) {
      out.devs[k] = serializeBundle(b);
    }
    for (const [ck, c] of this.chats.entries()) {
      out.chats[ck] = {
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
        rotDev: c.rotatedForDevice.size > 0 ? Array.from(c.rotatedForDevice) : undefined,
        dmRots: c.dmNewDeviceRotations.length > 0 ? c.dmNewDeviceRotations.map((t) => t.toString()) : undefined,
        rotUnc: c.rotatedForUnconfirmed.size > 0 ? Array.from(c.rotatedForUnconfirmed) : undefined,
        peerOldConf: c.peerOutdatedConfirmWarning || undefined,
        histOff: c.historyOffers.size > 0 ? Array.from(c.historyOffers) : undefined,
        pOk: c.plainOk || undefined,
        pOkSeq: c.plainOk ? c.plainOkV2Seq : undefined,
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
    await this.backend.save(AUTO_SLOT, JSON.stringify(out));
    this.onMutated?.();
  }

  async ensureIdentity(ownerUid: bigint): Promise<DeviceIdentity> {
    await this.load();
    let id = this.identities.get(ownerUid);
    if (!id) {
      id = generateIdentity(ownerUid);
      this.identities.set(ownerUid, id);
      this.devices.set(bundleKey(id.bundle), id.bundle);
      await this.persist();
    }
    return id;
  }

  getIdentity(ownerUid: bigint): DeviceIdentity | undefined {
    return this.identities.get(ownerUid);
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
        rotatedForDevice: new Set(),
        dmNewDeviceRotations: [],
        rotatedForUnconfirmed: new Set(),
        peerOutdatedConfirmWarning: false,
        historyOffers: new Set(),
        plainOk: false,
        plainOkV2Seq: 0,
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
    return computeTrust({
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
  }

  /**
   * Called when "Confirm new devices" (or Max Protection, or peer's TAG_CONFIRM_DEVICES) changes.
   * Snapshots already-trusted DM devices into localTrust so existing active devices stay connected
   * while any newly announced device afterwards stays PENDING until confirmed.
   */
  async onConfirmDevicesSettingChanged(ownerUid: bigint, dialogId = 0n): Promise<void> {
    if (ownerUid === 0n) return;
    await this.load();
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
      await this.persist();
    }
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
  async enableChat(ownerUid: bigint, dialogId: bigint, createNewKey: boolean): Promise<void> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
    const ck = chatMapKey(ownerUid, dialogId);
    this.optedOut.delete(ck);
    const state = this.getOrCreateChat(ownerUid, dialogId);
    const now = this.nowFn();
    state.enabled = true;
    if (state.enabledAt === 0n) state.enabledAt = now;
    state.members.add(bundleKey(id.bundle));

    if (createNewKey && !this.isV2Chat(ownerUid, dialogId) && this.keyStore.keysForChat(ownerUid, dialogId).length === 0) {
      await this.keyStore.generate(ownerUid, dialogId, now);
    }
    await this.announceIfNeeded(ownerUid, dialogId, true);
    await this.persist();
    this.transport.onStateChanged?.(ownerUid, dialogId);
  }

  async disableChat(ownerUid: bigint, dialogId: bigint, forgetKeys = false): Promise<void> {
    await this.load();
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
    await this.persist();
    this.transport.onStateChanged?.(ownerUid, dialogId);
  }

  async announceIfNeeded(ownerUid: bigint, dialogId: bigint, force = false): Promise<void> {
    const id = await this.ensureIdentity(ownerUid);
    const state = this.getOrCreateChat(ownerUid, dialogId);
    const now = this.nowFn();
    if (!force && now - state.announcedAt < REANNOUNCE_GAP_SECONDS) {
      return;
    }
    state.announcedAt = now;
    const wire = createAnnounce(id, wireChatId(ownerUid, dialogId), now);
    await this.transport.sendControlMessage(ownerUid, dialogId, wire);
    await this.persist();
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
  ): Promise<boolean> {
    await this.load();
    const raw = unwrapBytes(wire);
    if (!raw || raw.length < 2) return false;
    const expectedWireChat = wireChatId(ownerUid, dialogId);
    const effectiveDate = editDate > msgDate ? editDate : msgDate;
    const state = this.getOrCreateChat(ownerUid, dialogId);
    const type = raw[1];

    if (type === TYPE_ANNOUNCE) {
      const ann = parseAnnounce(raw);
      if (!ann || ann.chatId !== expectedWireChat || ann.bundle.userId !== senderUid) {
        return false;
      }
      const dk = bundleKey(ann.bundle);
      if (!this.pinBundle(ann.bundle)) {
        return false; // key substitution attempt!
      }
      state.members.add(dk);
      this.recordFirstSeen(state, dk, effectiveDate);
      const prevAnn = state.lastAnnounce.get(dk) ?? 0n;
      if (ann.created > prevAnn) {
        state.lastAnnounce.set(dk, ann.created);
      }

      // Auto-join if another device in this chat speaks Spidergram and we haven't opted out
      if (!state.enabled && !this.optedOut.has(chatMapKey(ownerUid, dialogId))) {
        await this.enableChat(ownerUid, dialogId, false);
      }

      const id = this.identities.get(ownerUid);
      if (id && dk !== bundleKey(id.bundle)) {
        const now = this.nowFn();
        if (dialogId > 0n && ann.bundle.userId === ownerUid && now - ann.created <= ANSWER_WINDOW_SECONDS) {
          const trustNow = this.computeChatTrust(ownerUid, dialogId);
          if (!trustNow?.rejected.has(dk)) {
            state.historyOffers.add(dk);
          }
        }
        await this.maybeServeKeys(ownerUid, dialogId, ann.bundle, ann.created);
      }
      await this.persist();
      this.transport.onStateChanged?.(ownerUid, dialogId);
      return true;
    }

    if (type === TYPE_VOUCH) {
      const vouch = parseVouch(raw);
      if (!vouch || vouch.chatId !== expectedWireChat || vouch.userId !== senderUid) {
        return false;
      }
      const authorKey = vouchKey(vouch);
      const pinnedAuthor = this.devices.get(authorKey);
      if (pinnedAuthor && !constantTimeEquals(pinnedAuthor.ed25519, vouch.ed25519)) {
        return false;
      }
      const vid = vouchId(vouch);
      if (!state.vouches.has(vid)) {
        if (state.vouches.size >= MAX_VOUCHES) {
          const oldest = state.vouches.keys().next().value;
          if (oldest) state.vouches.delete(oldest);
        }
        state.vouches.set(vid, vouch);
        await this.drainHeldKeys(ownerUid, dialogId);
        await this.persist();
        this.transport.onStateChanged?.(ownerUid, dialogId);
      }
      return true;
    }

    if (type === TYPE_KEYS) {
      const id = this.identities.get(ownerUid);
      const keys = parseKeys(raw, id);
      if (!keys || keys.chatId !== expectedWireChat || keys.sender.userId !== senderUid) {
        return false;
      }
      const senderKey = bundleKey(keys.sender);
      if (!this.pinBundle(keys.sender)) {
        return false;
      }
      state.members.add(senderKey);
      this.recordFirstSeen(state, senderKey, effectiveDate);

      if (id && keys.secretForMe) {
        const now = this.nowFn();
        const safeCreated = keys.epochCreated > now + CLOCK_SKEW_SECONDS ? now : keys.epochCreated;
        const accepted = await this.tryAcceptKey(
          ownerUid, dialogId, senderKey, keys.sender.userId, safeCreated, keys.epochKeyId, keys.secretForMe, keys.recipients,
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
      await this.persist();
      this.transport.onStateChanged?.(ownerUid, dialogId);
      return true;
    }

    return false;
  }

  private pinBundle(bundle: DeviceBundle): boolean {
    const dk = bundleKey(bundle);
    const existing = this.devices.get(dk);
    if (!existing) {
      this.devices.set(dk, bundle);
      return true;
    }
    return constantTimeEquals(bundleHash(existing), bundleHash(bundle));
  }

  private recordFirstSeen(state: ChatAutoState, dk: string, date: bigint): void {
    if (date <= 0n) return;
    const prev = state.firstSeen.get(dk);
    if (prev === undefined || date < prev) {
      state.firstSeen.set(dk, date);
    }
  }

  private async tryAcceptKey(
    ownerUid: bigint,
    dialogId: bigint,
    senderKey: string,
    senderUid: bigint,
    epochCreated: bigint,
    _epochKeyId: number,
    secret: Uint8Array,
    recipients?: ReadonlyArray<[bigint, bigint]>,
  ): Promise<boolean> {
    const state = this.getOrCreateChat(ownerUid, dialogId);
    const isDm = dialogId > 0n;
    const hasExistingKeys = this.keyStore.keysForChat(ownerUid, dialogId).length > 0;

    if (!isDm && !this.cachedAdmins.has(chatMapKey(ownerUid, dialogId)) && this.transport.getGroupAdmins) {
      const fetched = await this.transport.getGroupAdmins(ownerUid, dialogId);
      if (fetched) this.cachedAdmins.set(chatMapKey(ownerUid, dialogId), fetched);
    }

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
    if (added) {
      this.transport.onNewKeyReceived?.(ownerUid, dialogId, key);
    }
    if (needCleanRotate && !this.isV2Chat(ownerUid, dialogId)) {
      await this.rotateKey(ownerUid, dialogId);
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

  private async drainHeldKeys(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state || state.heldKeys.length === 0) return;
    const remaining: HeldKey[] = [];
    for (const h of state.heldKeys) {
      const ok = await this.tryAcceptKey(ownerUid, dialogId, h.senderKey, h.senderUid, h.epochCreated, h.epochKeyId, h.secret);
      if (!ok) remaining.push(h);
    }
    state.heldKeys = remaining;
  }

  private async maybeServeKeys(
    ownerUid: bigint,
    dialogId: bigint,
    recipient: DeviceBundle,
    announceCreated: bigint,
  ): Promise<void> {
    const id = this.identities.get(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!id || !state || !state.enabled) return;
    if (this.isV2Chat(ownerUid, dialogId)) return;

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
    if (!trust || !trust.trusted.has(rk)) {
      return; // Never hand out keys to untrusted devices
    }

    const isDm = dialogId > 0n;
    const keys = this.keyStore.keysForChat(ownerUid, dialogId);
    if (keys.length === 0) {
      // DM deadlock breaker: if both announced in a DM and nobody has a key yet, lower userId creates it
      if (isDm && ownerUid < dialogId) {
        const created = await this.keyStore.generate(ownerUid, dialogId, now);
        await this.sendKeyToRecipients(id, dialogId, created, [recipient]);
        state.served.set(rk, announceCreated);
      }
      return;
    }

    if (isDm) {
      // A2: new DM device immediately triggers key rotation (never receives old chat keys).
      if (!state.rotatedForDevice.has(rk)) {
        const cutoff = now - ONE_DAY_SECONDS;
        state.dmNewDeviceRotations = state.dmNewDeviceRotations.filter((ts) => ts >= cutoff);
        if (state.dmNewDeviceRotations.length < MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY) {
          state.rotatedForDevice.add(rk);
          state.dmNewDeviceRotations.push(now);
          await this.rotateKey(ownerUid, dialogId);
          state.served.set(rk, announceCreated);
        }
        // If daily cap (>= 8/day) reached, stop auto-rotating and do not serve old keys.
        return;
      }
      // Repeated ANNOUNCE from an already-rotated DM device: serve ONLY the newest sendable epoch.
      const sendable = keys.find((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId));
      if (sendable) {
        await this.sendKeyToRecipients(id, dialogId, sendable, [recipient]);
        state.served.set(rk, announceCreated);
      }
      return;
    }

    // Group chats (Release A): keep serving up to 3 recent epochs (Release B changes group history).
    const epochsToSend = keys
      .filter((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId))
      .filter((k, i) => i === 0 || (i < SERVE_MAX_EPOCHS && now - k.created <= SERVE_HISTORY_SECONDS));

    for (const epoch of epochsToSend) {
      await this.sendKeyToRecipients(id, dialogId, epoch, [recipient]);
    }
    state.served.set(rk, announceCreated);
  }

  private async sendKeyToRecipients(
    id: DeviceIdentity,
    dialogId: bigint,
    epoch: SpiderChatKey,
    recipients: readonly DeviceBundle[],
  ): Promise<void> {
    if (recipients.length === 0) return;
    const wires = createKeysMessages(id, wireChatId(id.bundle.userId, dialogId), epoch.created, epoch.secret, epoch.keyId, recipients);
    for (const wire of wires) {
      await this.transport.sendControlMessage(id.bundle.userId, dialogId, wire);
    }
  }

  /** Approves a pending device (or marks a DM device's safety code verified) and sends KEYS (or delegates v2 to SpiderV2Manager). */
  async approveDevice(ownerUid: bigint, dialogId: bigint, targetKey: string, opts?: { isV2Chat?: boolean }): Promise<boolean> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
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
      await this.transport.sendControlMessage(ownerUid, dialogId, vouchWire);
      await this.drainHeldKeys(ownerUid, dialogId);

      const keys = this.keyStore.keysForChat(ownerUid, dialogId);
      if (keys.length > 0) {
        if (dialogId > 0n) {
          // A2: confirmed new DM device receives a freshly rotated key, never past epochs.
          if (target.userId === ownerUid) {
            state.historyOffers.add(targetKey);
          }
          if (!state.rotatedForDevice.has(targetKey)) {
            state.rotatedForDevice.add(targetKey);
            await this.rotateKey(ownerUid, dialogId);
          } else {
            const sendable = keys.find((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId));
            if (sendable) {
              await this.sendKeyToRecipients(id, dialogId, sendable, [target]);
            }
          }
          state.served.set(targetKey, now);
        } else {
          const epochs = keys
            .filter((k) => !this.keyStore.isReadOnlyForSending(ownerUid, k.keyId))
            .filter((k, i) => i === 0 || (i < SERVE_MAX_EPOCHS && now - k.created <= SERVE_HISTORY_SECONDS));
          for (const epoch of epochs) {
            await this.sendKeyToRecipients(id, dialogId, epoch, [target]);
          }
          state.served.set(targetKey, now);
        }
      }
    } else if (dialogId > 0n && target.userId === ownerUid) {
      state.historyOffers.add(targetKey);
    }
    await this.persist();
    this.transport.onStateChanged?.(ownerUid, dialogId);
    return true;
  }

  /** Rejects a device (broadcasts VOUCH REJECT) and immediately rotates the chat key for remaining trusted devices. */
  async rejectDevice(ownerUid: bigint, dialogId: bigint, targetKey: string, opts?: { isV2Chat?: boolean }): Promise<boolean> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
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
      await this.transport.sendControlMessage(ownerUid, dialogId, vouchWire);
      if (wasTrusted) {
        await this.rotateKey(ownerUid, dialogId);
      } else {
        await this.persist();
        this.transport.onStateChanged?.(ownerUid, dialogId);
      }
    } else {
      await this.persist();
      this.transport.onStateChanged?.(ownerUid, dialogId);
    }
    return true;
  }

  /** B5: Disables a silent (>10d) device holding back v1 -> v2 upgrade locally without breaking v1 keys. */
  async disableSilentDevice(ownerUid: bigint, dialogId: bigint, targetKey: string): Promise<boolean> {
    await this.load();
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state) return false;
    state.localTrust.delete(targetKey);
    state.localRejected.add(targetKey);
    state.verified.delete(targetKey);
    await this.persist();
    this.transport.onStateChanged?.(ownerUid, dialogId);
    return true;
  }

  /** Rotates the chat group key and distributes the new epoch to all currently trusted devices. */
  async rotateKey(ownerUid: bigint, dialogId: bigint): Promise<SpiderChatKey | undefined> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!state || !state.enabled) return undefined;

    const trust = this.computeChatTrust(ownerUid, dialogId);
    if (!trust) return undefined;

    const now = this.nowFn();
    const newKey = await this.keyStore.generate(ownerUid, dialogId, now);
    const self = bundleKey(id.bundle);
    const recipients: DeviceBundle[] = [];
    for (const dk of trust.trusted) {
      if (dk === self) continue;
      const bundle = this.devices.get(dk);
      if (bundle) recipients.push(bundle);
    }
    await this.sendKeyToRecipients(id, dialogId, newKey, recipients);
    await this.persist();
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
      out.push({
        deviceKey: dk,
        userId: b.userId,
        deviceId: b.deviceId,
        code: v2SafetyCode16(b.ed25519),
        fullCode: v2FullSafetyCode24(b.ed25519),
        isSelf,
        state: st,
        approvedBy: trust.approvedBy.get(dk),
        verified: isSelf || state.verified.has(dk) || trust.approvedBy.has(dk),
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
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (state && state.historyOffers.delete(targetKey)) {
      await this.persist();
      this.transport.onStateChanged?.(ownerUid, dialogId);
    }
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
  ): Promise<Uint8Array> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
    const target = this.devices.get(targetKey);
    if (!target || target.userId !== ownerUid || target.deviceId === id.bundle.deviceId) {
      throw new Error('own-device history transfer only allowed for another device of the same account');
    }
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (state) {
      const trust = this.computeChatTrust(ownerUid, dialogId);
      if (trust?.rejected.has(targetKey)) {
        throw new Error('target device is rejected');
      }
      state.historyOffers.delete(targetKey);
      await this.persist();
    }
    return sealHistoryForOwnDevice(id, target, dialogId, records, this.nowFn());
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
    await this.load();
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
  ): OpenedHistoryTransfer | undefined {
    if (ownerUid === 0n || packet.length < 66) return undefined;
    const id = this.identities.get(ownerUid);
    if (!id) return undefined;
    const rd = new BeReader(packet);
    const m0 = rd.getByte(); const m1 = rd.getByte(); const m2 = rd.getByte(); const m3 = rd.getByte();
    if (m0 !== 0x53 || m1 !== 0x50 || m2 !== 0x48 || m3 !== 0x54) return undefined;
    rd.getByte(); // version
    const kind = rd.getByte();
    const dialogId = rd.getInt64();
    const senderUid = rd.getInt64();
    const senderDeviceId = rd.getInt64();
    if (kind === HISTORY_KIND_OWN_DEVICE && senderUid !== ownerUid) return undefined;
    if (kind !== HISTORY_KIND_OWN_DEVICE && kind !== HISTORY_KIND_ADMIN_GROUP) return undefined;
    const senderKey = deviceKey(senderUid, senderDeviceId);
    const senderBundle = this.devices.get(senderKey);
    if (!senderBundle) return undefined;
    if (dialogId !== 0n) {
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
    if (ownerUid === 0n || dialogId === 0n) return;
    await this.load();
    const st = this.getOrCreateChat(ownerUid, dialogId);
    st.plainOk = true;
    st.plainOkV2Seq = v2EpochSeq;
    await this.persist();
  }

  /** Step 0 fix #2: Permanently clears temporary plaintext consent once a v2/v1 sendable key arrives. */
  async clearPlainOk(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    const st = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!st || (!st.plainOk && st.plainOkV2Seq === 0)) return;
    st.plainOk = false;
    st.plainOkV2Seq = 0;
    await this.persist();
  }

  /** Step 0 fix #2: Checks whether temporary plaintext consent is still valid (never valid once v2 epoch existed). */
  hasAgreedPlain(
    ownerUid: bigint,
    dialogId: bigint,
    isInvalidatedByV2?: (plainOkV2Seq: number) => boolean,
  ): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const st = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!st || !st.plainOk) return false;
    if (isInvalidatedByV2 && isInvalidatedByV2(st.plainOkV2Seq)) {
      st.plainOk = false;
      st.plainOkV2Seq = 0;
      void this.persist();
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

  /** Records a v2 peer device discovered via ANNOUNCE_V2 so UI device lists and history transfer know about it. */
  async noteV2PeerDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Pub: Uint8Array,
    x25519Pub: Uint8Array,
    mlkemPub: Uint8Array,
    capsLevel: number,
  ): Promise<void> {
    await this.load();
    const bundle: DeviceBundle = {
      userId,
      deviceId,
      ed25519: ed25519Pub.slice(),
      x25519: x25519Pub.slice(),
      mlkem: mlkemPub.slice(),
    };
    const dk = bundleKey(bundle);
    const existing = this.devices.get(dk);
    if (existing && !constantTimeEquals(existing.ed25519, ed25519Pub)) {
      return; // Ed25519 pin mismatch!
    }
    this.devices.set(dk, bundle);
    const st = this.getOrCreateChat(ownerUid, dialogId);
    st.members.add(dk);
    this.recordFirstSeen(st, dk, this.nowFn());
    if (!st.enabled && !this.optedOut.has(chatMapKey(ownerUid, dialogId))) {
      st.enabled = true;
      if (st.enabledAt === 0n) st.enabledAt = this.nowFn();
    }
    await this.capsStore.note(userId, deviceId, capsLevel);
    await this.persist();
  }

  /** Erases static legacy v1 X25519/ML-KEM private keys after all chats upgraded to v2 + 14d grace (keeps Ed25519!). */
  async eraseLegacyV1StaticKemPair(ownerUid: bigint): Promise<void> {
    const id = this.identities.get(ownerUid);
    if (!id) return;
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
      await this.persist();
    }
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
    const m0 = rd.getByte(); const m1 = rd.getByte(); const m2 = rd.getByte(); const m3 = rd.getByte();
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

  /** Restores a locally verified device mark (public key only) from an authenticated backup. */
  async restoreVerifiedDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Public: Uint8Array,
  ): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || userId === 0n || deviceId === 0n || ed25519Public.length === 0) return;
    await this.load();
    const dk = `${userId}:${deviceId}`;
    const existing = this.devices.get(dk);
    if (existing && (existing.ed25519.length !== ed25519Public.length
      || existing.ed25519.some((v, i) => v !== ed25519Public[i]))) {
      return; // Public key mismatch: never mark a different device verified
    }
    const st = this.getOrCreateChat(ownerUid, dialogId);
    st.verified.add(dk);
    await this.persist();
  }

  /** Helper exposing ownerHasOtherTrusted for UI warnings. */
  hasOwnerOtherTrusted(ownerUid: bigint, dialogId: bigint, dk: string): boolean {
    const trust = this.computeChatTrust(ownerUid, dialogId);
    return trust ? ownerHasOtherTrusted(trust, dk) : false;
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    await this.load();
    this.identities.delete(ownerUid);
    const prefix = `${ownerUid}:`;
    for (const k of Array.from(this.chats.keys())) {
      if (k.startsWith(prefix)) this.chats.delete(k);
    }
    for (const k of Array.from(this.optedOut)) {
      if (k.startsWith(prefix)) this.optedOut.delete(k);
    }
    await this.capsStore.forgetAccount(ownerUid);
    await this.keyStore.forgetAccount(ownerUid);
    await this.persist();
  }
}

export { CAPS_NO_COPY, CAPS_PACK, CAPS_PARTS, deviceKey, userOfDeviceKey };
