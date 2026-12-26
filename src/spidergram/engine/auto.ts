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

export const ROTATE_AFTER_SECONDS = 7n * 24n * 3600n;
const ANSWER_WINDOW_SECONDS = 3n * 24n * 3600n;
const SERVE_HISTORY_SECONDS = 30n * 24n * 3600n;
const SERVE_MAX_EPOCHS = 3;
const REANNOUNCE_GAP_SECONDS = 6n * 3600n;
const CLOCK_SKEW_SECONDS = 300n;
const MAX_HELD_KEYS = 8;
const MAX_VOUCHES = 512;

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

  private readonly identities = new Map<bigint, DeviceIdentity>();
  private readonly devices = new Map<string, DeviceBundle>();
  private readonly chats = new Map<string, ChatAutoState>();
  private readonly optedOut = new Set<string>();
  private readonly cachedAdmins = new Map<string, Set<bigint>>();
  private loaded = false;

  constructor(
    backend: SecureStoreBackend,
    keyStore: SpiderKeyStore,
    capsStore: SpiderCapsStore,
    transport: AutoTransport,
    nowFn: () => bigint = () => BigInt(Math.floor(Date.now() / 1000)),
  ) {
    this.backend = backend;
    this.keyStore = keyStore;
    this.capsStore = capsStore;
    this.transport = transport;
    this.nowFn = nowFn;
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
    const admins = isDm ? undefined : this.cachedAdmins.get(chatMapKey(ownerUid, dialogId));
    return computeTrust({
      self: bundleKey(id.bundle),
      pinned: this.devices,
      vouches: state.vouches.values(),
      autoTrust: isDm,
      chatMembers: state.members,
      firstSeen: state.firstSeen,
      localTrust: state.localTrust,
      localRejected: state.localRejected,
      groupAdmins: admins,
    });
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

    if (createNewKey && this.keyStore.keysForChat(ownerUid, dialogId).length === 0) {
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
        const accepted = await this.tryAcceptKey(ownerUid, dialogId, senderKey, keys.sender.userId, safeCreated, keys.epochKeyId, keys.secretForMe);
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
    const key = makeSpiderChatKey(ownerUid, dialogId, secret, epochCreated);
    const added = await this.keyStore.addKey(key, true);
    if (added) {
      this.transport.onNewKeyReceived?.(ownerUid, dialogId, key);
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

    const keys = this.keyStore.keysForChat(ownerUid, dialogId);
    if (keys.length === 0) {
      // DM deadlock breaker: if both announced in a DM and nobody has a key yet, lower userId creates it
      if (dialogId > 0n && ownerUid < dialogId) {
        const created = await this.keyStore.generate(ownerUid, dialogId, now);
        await this.sendKeyToRecipients(id, dialogId, created, [recipient]);
        state.served.set(rk, announceCreated);
      }
      return;
    }

    // DM unverified new device gets only the current key, not 30-day history
    const isDm = dialogId > 0n;
    const isExplicitlyVerified = state.verified.has(rk) || Boolean(trust.approvedBy.has(rk));
    const epochsToSend = isDm && !isExplicitlyVerified
      ? [keys[0]]
      : keys.filter((k, i) => i === 0 || (i < SERVE_MAX_EPOCHS && now - k.created <= SERVE_HISTORY_SECONDS));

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

  /** Approves a pending device (or marks a DM device's safety code verified) and sends KEYS. */
  async approveDevice(ownerUid: bigint, dialogId: bigint, targetKey: string): Promise<boolean> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
    const target = this.devices.get(targetKey);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!target || !state) return false;

    const now = this.nowFn();
    const vouchWire = createVouch(id, wireChatId(ownerUid, dialogId), target, VERDICT_APPROVE, now);
    const parsed = parseVouch(unwrapBytes(vouchWire));
    if (parsed) state.vouches.set(vouchId(parsed), parsed);
    state.verified.add(targetKey);
    state.localRejected.delete(targetKey);

    await this.transport.sendControlMessage(ownerUid, dialogId, vouchWire);
    await this.drainHeldKeys(ownerUid, dialogId);

    const keys = this.keyStore.keysForChat(ownerUid, dialogId);
    if (keys.length > 0) {
      const epochs = keys.filter((k, i) => i === 0 || (i < SERVE_MAX_EPOCHS && now - k.created <= SERVE_HISTORY_SECONDS));
      for (const epoch of epochs) {
        await this.sendKeyToRecipients(id, dialogId, epoch, [target]);
      }
      state.served.set(targetKey, now);
    }
    await this.persist();
    this.transport.onStateChanged?.(ownerUid, dialogId);
    return true;
  }

  /** Rejects a device (broadcasts VOUCH REJECT) and immediately rotates the chat key for remaining trusted devices. */
  async rejectDevice(ownerUid: bigint, dialogId: bigint, targetKey: string): Promise<boolean> {
    await this.load();
    const id = await this.ensureIdentity(ownerUid);
    const target = this.devices.get(targetKey);
    const state = this.chats.get(chatMapKey(ownerUid, dialogId));
    if (!target || !state || targetKey === bundleKey(id.bundle)) return false;

    const beforeTrust = this.computeChatTrust(ownerUid, dialogId);
    const wasTrusted = Boolean(beforeTrust?.trusted.has(targetKey));

    const now = this.nowFn();
    const vouchWire = createVouch(id, wireChatId(ownerUid, dialogId), target, VERDICT_REJECT, now);
    const parsed = parseVouch(unwrapBytes(vouchWire));
    if (parsed) state.vouches.set(vouchId(parsed), parsed);
    state.localTrust.delete(targetKey);
    state.localRejected.add(targetKey);
    state.verified.delete(targetKey);

    await this.transport.sendControlMessage(ownerUid, dialogId, vouchWire);

    if (wasTrusted) {
      await this.rotateKey(ownerUid, dialogId);
    } else {
      await this.persist();
      this.transport.onStateChanged?.(ownerUid, dialogId);
    }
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
        code: bundleCode(b),
        fullCode: bundleFullCode(b),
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

  /** True if encryption is enabled/announced in this chat, not opted out, and no key is stored yet. */
  waitsForKey(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const k = chatMapKey(ownerUid, dialogId);
    if (this.optedOut.has(k)) return false;
    if (this.keyStore.keysForChat(ownerUid, dialogId).length > 0) return false;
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
