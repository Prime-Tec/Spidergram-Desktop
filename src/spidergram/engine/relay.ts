/**
 * SpiderRelay engine: Yandex Cloud backup channel ("запасной канал") for encrypted chats
 * when Telegram is unreachable (or as a mirror so peers without VPN receive messages).
 *
 * Strictly honors Android SpiderRelay.java (808ec7f3) polling intervals — NEVER polls more
 * frequently than Android to stay within the Yandex Cloud YDB free tier.
 */
import type { SecureStoreBackend, SpiderChatKey, SpiderKeyStore } from '../core/keys';
import type { V2RelayBox } from '../v2/manager';
import type { SpiderAutoEngine } from './auto';

import { parseUid, quarantineCorruptSlot } from '../core/accountSlots';
import { fromBase64, toBase64, toHex } from '../core/bytes';
import { DESKTOP_CAPS_LEVEL, type SpiderCapsStore } from '../core/caps';
import { SPIDER_CONTROL, unwrapBytes, wrapBytes } from '../core/codec';
import { TYPE_ANNOUNCE } from '../core/control';
import { randomBytes, sha256 } from '../core/crypto';
import {
  deriveRelayDeviceName, hideRelayItem, isHiddenRelayItem, LIVE_NO_TELEGRAM, LIVE_QUIET,
  OBJECT_ID_BYTES, openRelayLive, packRelayReactions, parseRelayItem, RELAY_FLAG_CONTENT,
  RELAY_FLAG_RELAY_ONLY, RELAY_TYPE_BOARD, RELAY_TYPE_CONTROL, RELAY_TYPE_DELETE, RELAY_TYPE_EDIT,
  RELAY_TYPE_HELLO, RELAY_TYPE_MESSAGE, RELAY_TYPE_REACTION, RELAY_TYPE_READ, type RelayItem,
  type RelayLive, type RelayReaction, sealRelayItem, sealRelayLive, unhideRelayItem,
  unpackRelayReactions, verifyRelayItem, wireIdHex,
} from '../core/relayCodec';
import { relayHttpGetBytes, relayHttpPost, relayHttpPutBytes } from '../desktop/bridge';
import {
  ANNOUNCE_FLAG_NEED_EPOCH,
  parseAnnounceV2,
  TYPE_ANNOUNCE_V2,
  TYPE_KEYS_V2,
  TYPE_MEMBERS_V2,
  TYPE_VOUCH_V2,
} from '../v2/codec';

export const SPIDER_RELAY_URL = 'https://functions.yandexcloud.net/d4e91natrhc78fg4tu0p';

// Polling intervals strictly >= Android SpiderRelay.java (808ec7f3)
export const RELAY_DOWN_FAST_MS = 3_000;
export const RELAY_DOWN_STEADY_MS = 5_000;
export const RELAY_DOWN_SLOW_MS = 8_000;
export const RELAY_UP_FAST_MS = 4_000;
export const RELAY_UP_SLOW_MS = 12_000;
export const RELAY_SWEEP_DOWN_MS = 25_000;
export const RELAY_SWEEP_UP_MS = 60_000;
export const RELAY_BACKGROUND_SWEEP_MS = 90_000;
export const RELAY_MIN_GAP_MS = 1_500;
export const RELAY_RETRY_MS = 10_000;
export const RELAY_ACTIVE_SECONDS = 120;
export const RELAY_STEADY_SECONDS = 600;
export const RELAY_OLD_BOX_EVERY = 5;
export const RELAY_MAX_BOXES = 24;
export const RELAY_KEYS_PER_CHAT = 2;
export const RELAY_CHUNK_MAX = 2 * 1024 * 1024;
export const RELAY_MAX_FAILURES = 3;
export const RELAY_REQUEST_TIMEOUT_MS = 20_000;

const RELAY_STATE_SLOT = 'spider_relay_v1';
const RELAY_V2_OUTBOX_SLOT = 'spider_relay_v2_outbox_v1';
const RELAY_HELD_SLOT = 'spider_relay_held_v1';

/** Unified mailbox target (either a v2 live epoch relay box or a legacy v1 SpiderChatKey). */
export interface RelayBoxTarget {
  readonly ownerUid: bigint;
  readonly dialogId: bigint;
  readonly boxHex: string;
  readonly relayKey: Uint8Array;
  readonly itemKey: Uint8Array;
  readonly isV2: boolean;
  readonly epochHex?: string;
  readonly legacyKey?: SpiderChatKey;
}

export type RelayDeviceTrustState = 'self' | 'trusted' | 'pending' | 'rejected' | 'excluded' | 'unknown';

export interface V2RelayBridge {
  listV2Dialogs(ownerUid: bigint): bigint[];
  relayBoxesForDialog(ownerUid: bigint, dialogId: bigint): V2RelayBox[];
  activeSendRelayBox(ownerUid: bigint, dialogId: bigint): V2RelayBox | undefined;
  getPinnedEd25519(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): Uint8Array | undefined;
  isV2Chat?(ownerUid: bigint, dialogId: bigint): boolean;
  getDeviceTrustState?(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): RelayDeviceTrustState;
  getOwnIdentityForRelay(ownerUid: bigint): { userId: bigint; deviceId: bigint; ed25519Priv: Uint8Array } | undefined;
  onControlV2(
    ownerUid: bigint,
    dialogId: bigint,
    senderId: bigint,
    wire: string,
    date: number,
    sourceRelayKey: Uint8Array,
  ): Promise<void>;
  onServerTime(serverSec: number): void;
  onPollFinished(ownerUid: bigint, cleanComplete: boolean): Promise<void>;
  onPeerCaps?(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint, capsLevel: number): void;
  onV2ControlDelivered?(ownerUid: bigint, dialogId: bigint, wire: string): Promise<void> | void;
}

interface StoredV2ControlOutboxItem {
  id: string;
  ownerUid: string;
  dialogId: string;
  relayKeyB64: string;
  itemKeyB64: string;
  wire: string;
  createdAt: number;
}

export interface RelayDeliveredMessage {
  ownerUid: bigint;
  dialogId: bigint;
  key?: SpiderChatKey;
  boxTarget: RelayBoxTarget;
  localId: number; // Negative id (< 0) for relay-only messages
  wire: string;
  wireId: string;
  item: RelayItem;
  relayOnly: boolean;
}

export interface RelayDeliveredLive {
  ownerUid: bigint;
  dialogId: bigint;
  ageSeconds: number;
  live: RelayLive;
}

export type RelayItemFate = 'wait' | undefined;

export interface RelayCallbacks {
  onRelayMessage?(msg: RelayDeliveredMessage): void | Promise<void>;
  /** 'wait': the message it is about is not here yet. */
  onRelayEdit?(
    ownerUid: bigint, dialogId: bigint, replyWireHex: string, newWire: string, item: RelayItem,
  ): RelayItemFate | Promise<RelayItemFate>;
  /** `isContent`: Telegram could not be asked to delete them, so its copies are hidden here. */
  onRelayDelete?(ownerUid: bigint, dialogId: bigint, wireIds: string[], senderUid: bigint, isContent: boolean): void | Promise<void>;
  onRelayRead?(ownerUid: bigint, dialogId: bigint, wireIds: string[], readerUid: bigint, contentRead: boolean): void | Promise<void>;
  onRelayReaction?(
    ownerUid: bigint, dialogId: bigint, replyWireHex: string, senderUid: bigint, reactions: RelayReaction[],
  ): RelayItemFate | Promise<RelayItemFate>;
  onRelayBoard?(ownerUid: bigint, dialogId: bigint, senderUid: bigint, date: number, envelope: Uint8Array): void | Promise<void>;
  onRelayLive?(live: RelayDeliveredLive): void;
  onStatusChanged?(status: RelayStatus): void;
}

export interface RelayStatus {
  reachable: boolean;
  failures: number;
  lastAnswerUnix: number;
  lastError?: string;
}

interface StoredRelayState {
  cursors: Record<string, number>;
  helloSent: string[];
  announceSent?: string[];
  nextLocalId: number;
  wireToLocal: Record<string, number>;
}

export interface RelayHttpClient {
  post(url: string, bodyJson: string): Promise<{ status: number; body: string; dateUnix?: number }>;
  putBytes(url: string, data: Uint8Array): Promise<number>;
  getBytes(url: string): Promise<Uint8Array>;
}

const DEFAULT_HTTP_CLIENT: RelayHttpClient = {
  post: relayHttpPost,
  putBytes: relayHttpPutBytes,
  getBytes: relayHttpGetBytes,
};

const MAX_HELD_ITEMS_PER_CHAT = 64;
const HELD_ITEM_TTL_MS = 24 * 3600_000;

interface StoredHeldItem {
  d: string;
  h: string;
  b: string;
  s: number;
  r: string;
  u: string;
  v: string;
  w?: string;
  t: number;
}

/** What waits for a decision about its sender or for the message it is about. */
interface HeldRelayItem {
  readonly hKey: string;
  readonly boxHex: string;
  readonly seq: number;
  readonly raw: Uint8Array;
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly waitsFor?: string;
  readonly heldAtMs: number;
}

export class SpiderRelayEngine {
  private readonly backend: SecureStoreBackend;
  private readonly keyStore: SpiderKeyStore;
  private readonly autoEngine: SpiderAutoEngine;
  private readonly capsStore: SpiderCapsStore;
  private readonly callbacks: RelayCallbacks;
  private readonly http: RelayHttpClient;
  private readonly url: string;

  private readonly cursors = new Map<string, number>();
  private readonly helloSent = new Set<string>();
  private readonly wireToLocal = new Map<string, number>();
  private readonly handled = new Set<string>();
  private readonly inFlight = new Set<string>();
  private readonly heldItemsByChat = new Map<string, HeldRelayItem[]>();
  private readonly announceSent = new Set<string>();
  private readonly inFlightControls = new Set<string>();
  private readonly forgottenAccounts = new Set<bigint>();
  private readonly accountGen = new Map<bigint, number>();
  private v2ControlOutbox: StoredV2ControlOutboxItem[] = [];
  private v2OutboxFlushPromise?: Promise<void>;
  private v2OutboxFlushRerun = false;
  private v2Bridge?: V2RelayBridge;
  private writeGuard?: (ownerUid: bigint) => boolean;
  private nextLocalId = -1;

  private loaded = false;
  private running = false;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private pollInFlight = false;
  private pollCount = 0;
  private lastPollMs = 0;
  private lastSweepMs = 0;
  private lastActivitySec = 0;
  private failures = 0;
  private lastAnswerUnix = 0;
  private lastError: string | undefined;

  private activeOwnerUid = 0n;
  private activeDialogId = 0n;
  private telegramConnected = true;
  private windowFocused = true;
  private sweepNow = true;
  private wakePending = false;
  private requestTimeoutMs = RELAY_REQUEST_TIMEOUT_MS;

  constructor(
    backend: SecureStoreBackend,
    keyStore: SpiderKeyStore,
    autoEngine: SpiderAutoEngine,
    capsStore: SpiderCapsStore,
    callbacks: RelayCallbacks = {},
    http: RelayHttpClient = DEFAULT_HTTP_CLIENT,
    url = SPIDER_RELAY_URL,
  ) {
    this.backend = backend;
    this.keyStore = keyStore;
    this.autoEngine = autoEngine;
    this.capsStore = capsStore;
    this.callbacks = callbacks;
    this.http = http;
    this.url = url;
  }

  setV2Bridge(bridge?: V2RelayBridge): void {
    this.v2Bridge = bridge;
  }

  setWriteGuard(guard?: (ownerUid: bigint) => boolean): void {
    this.writeGuard = guard;
  }

  setRequestTimeoutForTest(ms: number): void {
    this.requestTimeoutMs = Math.max(10, ms);
  }

  private postWithTimeout(bodyJson: string): Promise<{ status: number; body: string; dateUnix?: number }> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeoutP = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('relay request timeout')), this.requestTimeoutMs);
    });
    return Promise.race([this.http.post(this.url, bodyJson), timeoutP]).finally(() => {
      if (timer !== undefined) clearTimeout(timer);
    });
  }

  private genOf(ownerUid: bigint): number {
    return this.accountGen.get(ownerUid) ?? 0;
  }

  private isAccountActive(ownerUid: bigint, expectedGen?: number): boolean {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid)) return false;
    if (expectedGen !== undefined && this.genOf(ownerUid) !== expectedGen) return false;
    return !this.writeGuard || this.writeGuard(ownerUid);
  }

  private canPollAccount(ownerUid: bigint): boolean {
    return this.isAccountActive(ownerUid);
  }

  allowAccount(ownerUid: bigint): void {
    if (ownerUid === 0n) return;
    this.forgottenAccounts.delete(ownerUid);
    this.accountGen.set(ownerUid, this.genOf(ownerUid) + 1);
  }

  private stateSlot(ownerUid: bigint): string {
    return `${RELAY_STATE_SLOT}_${ownerUid}`;
  }

  private outboxSlot(ownerUid: bigint): string {
    return `${RELAY_V2_OUTBOX_SLOT}_${ownerUid}`;
  }

  private heldSlot(ownerUid: bigint): string {
    return `${RELAY_HELD_SLOT}_${ownerUid}`;
  }

  hasPendingV2ControlForTest(ownerUid: bigint, wire: string): boolean {
    const uidStr = ownerUid.toString();
    return this.v2ControlOutbox.some((i) => i.ownerUid === uidStr && i.wire === wire);
  }

  /** Strips all in-memory and persisted relay state for one logged-out account without waiting on HTTP. */
  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    this.forgottenAccounts.add(ownerUid);
    this.accountGen.set(ownerUid, this.genOf(ownerUid) + 1);
    if (this.activeOwnerUid === ownerUid) {
      this.stop();
      this.activeOwnerUid = 0n;
      this.activeDialogId = 0n;
    }

    const uidPrefix = `${ownerUid}:`;
    const annA = `a:${ownerUid}:`;
    const annW = `w:${ownerUid}:`;
    const stripMaps = () => {
      for (const k of Array.from(this.cursors.keys())) if (k.startsWith(uidPrefix)) this.cursors.delete(k);
      for (const k of Array.from(this.helloSent)) if (k.startsWith(uidPrefix)) this.helloSent.delete(k);
      for (const k of Array.from(this.wireToLocal.keys())) if (k.startsWith(uidPrefix)) this.wireToLocal.delete(k);
      for (const k of Array.from(this.handled)) if (k.startsWith(uidPrefix)) this.handled.delete(k);
      for (const k of Array.from(this.inFlight)) if (k.startsWith(uidPrefix)) this.inFlight.delete(k);
      for (const k of Array.from(this.heldItemsByChat.keys())) if (k.startsWith(uidPrefix)) this.heldItemsByChat.delete(k);
      for (const k of Array.from(this.announceSent)) {
        if (k.startsWith(annA) || k.startsWith(annW)) this.announceSent.delete(k);
      }
      for (const k of Array.from(this.inFlightControls)) {
        if (k.startsWith(annA) || k.startsWith(annW)) this.inFlightControls.delete(k);
      }
      this.v2ControlOutbox = this.v2ControlOutbox.filter((item) => item.ownerUid !== ownerUid.toString());
    };

    stripMaps();

    await this.backend.remove(this.stateSlot(ownerUid)).catch(() => undefined);
    await this.backend.remove(this.outboxSlot(ownerUid)).catch(() => undefined);
    await this.backend.remove(this.heldSlot(ownerUid)).catch(() => undefined);
    await this.clearLegacySharedForAccount(ownerUid);
  }

  private async clearLegacySharedForAccount(ownerUid: bigint): Promise<void> {
    const uidPrefix = `${ownerUid}:`;
    const annA = `a:${ownerUid}:`;
    const annW = `w:${ownerUid}:`;
    const rawState = await this.backend.load(RELAY_STATE_SLOT).catch(() => undefined);
    if (rawState) {
      try {
        const s = JSON.parse(rawState) as StoredRelayState;
        const cursors = Object.fromEntries(
          Object.entries(s.cursors ?? {}).filter(([k]) => !k.startsWith(uidPrefix)),
        );
        const helloSent = (s.helloSent ?? []).filter((k) => !k.startsWith(uidPrefix));
        const announceSent = (s.announceSent ?? []).filter((k) => !k.startsWith(annA) && !k.startsWith(annW));
        const wireToLocal = Object.fromEntries(
          Object.entries(s.wireToLocal ?? {}).filter(([k]) => !k.startsWith(uidPrefix)),
        );
        const hasOther = Object.keys(cursors).length > 0
          || helloSent.length > 0
          || announceSent.length > 0
          || Object.keys(wireToLocal).length > 0;
        if (hasOther) {
          await this.backend.save(RELAY_STATE_SLOT, JSON.stringify({
            cursors,
            helloSent,
            announceSent,
            nextLocalId: s.nextLocalId ?? this.nextLocalId,
            wireToLocal,
          })).catch(() => undefined);
        } else {
          await this.backend.remove(RELAY_STATE_SLOT).catch(() => undefined);
        }
      } catch {
        await quarantineCorruptSlot(this.backend, RELAY_STATE_SLOT, rawState);
      }
    }

    const rawOutbox = await this.backend.load(RELAY_V2_OUTBOX_SLOT).catch(() => undefined);
    if (rawOutbox) {
      try {
        const arr = JSON.parse(rawOutbox) as StoredV2ControlOutboxItem[];
        const rest = Array.isArray(arr) ? arr.filter((i) => i.ownerUid !== ownerUid.toString()) : [];
        if (rest.length > 0) {
          await this.backend.save(RELAY_V2_OUTBOX_SLOT, JSON.stringify(rest)).catch(() => undefined);
        } else {
          await this.backend.remove(RELAY_V2_OUTBOX_SLOT).catch(() => undefined);
        }
      } catch {
        await quarantineCorruptSlot(this.backend, RELAY_V2_OUTBOX_SLOT, rawOutbox);
      }
    }
  }

  async migrateAccount(ownerUid: bigint): Promise<void> {
    if (!this.isAccountActive(ownerUid)) return;
    await this.load({ ownerUid });
    if (!this.isAccountActive(ownerUid)) return;
    const hasLegacyState = (await this.backend.load(RELAY_STATE_SLOT).catch(() => undefined)) !== undefined;
    const hasLegacyOutbox = (await this.backend.load(RELAY_V2_OUTBOX_SLOT).catch(() => undefined)) !== undefined;
    if (!hasLegacyState && !hasLegacyOutbox) return;
    await this.persist(ownerUid);
    await this.persistV2Outbox(ownerUid);
    await this.clearLegacySharedForAccount(ownerUid);
  }

  async reload(opts?: { ownerUid?: bigint }): Promise<void> {
    if (opts?.ownerUid) {
      const uid = opts.ownerUid;
      await this.loadAccountSlot(uid, true);
      return;
    }
    this.loaded = false;
    await this.load();
  }

  wake(): void {
    this.sweepNow = true;
    this.wakePending = true;
    if (this.running && !this.pollInFlight) {
      this.rescheduleSoon();
    }
  }

  private applyStoredRelayState(s: StoredRelayState, filterUid?: bigint): void {
    const uidPrefix = filterUid ? `${filterUid}:` : undefined;
    const annA = filterUid ? `a:${filterUid}:` : undefined;
    const annW = filterUid ? `w:${filterUid}:` : undefined;
    if (s.cursors && typeof s.cursors === 'object') {
      for (const [k, v] of Object.entries(s.cursors)) {
        if ((!uidPrefix || k.startsWith(uidPrefix)) && typeof v === 'number') this.cursors.set(k, v);
      }
    }
    if (Array.isArray(s.helloSent)) {
      for (const k of s.helloSent) {
        if (typeof k === 'string' && (!uidPrefix || k.startsWith(uidPrefix))) this.helloSent.add(k);
      }
    }
    if (Array.isArray(s.announceSent)) {
      for (const k of s.announceSent) {
        if (typeof k === 'string' && (!annA || k.startsWith(annA) || k.startsWith(annW!))) this.announceSent.add(k);
      }
    }
    if (typeof s.nextLocalId === 'number' && s.nextLocalId < this.nextLocalId) {
      this.nextLocalId = s.nextLocalId;
    }
    if (s.wireToLocal && typeof s.wireToLocal === 'object') {
      for (const [k, v] of Object.entries(s.wireToLocal)) {
        if ((!uidPrefix || k.startsWith(uidPrefix)) && typeof v === 'number') this.wireToLocal.set(k, v);
      }
    }
  }

  private async loadAccountSlot(ownerUid: bigint, replaceExisting = false): Promise<void> {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid)) return;
    if (replaceExisting) {
      for (const k of Array.from(this.heldItemsByChat.keys())) if (k.startsWith(`${ownerUid}:`)) this.heldItemsByChat.delete(k);
    }
    await this.loadHeld(ownerUid);
    const slot = this.stateSlot(ownerUid);
    const raw = await this.backend.load(slot).catch(() => undefined);
    const legacyRaw = raw === undefined ? await this.backend.load(RELAY_STATE_SLOT).catch(() => undefined) : undefined;
    const outSlot = this.outboxSlot(ownerUid);
    const rawOutbox = await this.backend.load(outSlot).catch(() => undefined);
    const legacyOut = rawOutbox === undefined ? await this.backend.load(RELAY_V2_OUTBOX_SLOT).catch(() => undefined) : undefined;

    if (this.forgottenAccounts.has(ownerUid)) return;
    if (replaceExisting) {
      const uidPrefix = `${ownerUid}:`;
      const annA = `a:${ownerUid}:`;
      const annW = `w:${ownerUid}:`;
      for (const k of Array.from(this.cursors.keys())) if (k.startsWith(uidPrefix)) this.cursors.delete(k);
      for (const k of Array.from(this.helloSent)) if (k.startsWith(uidPrefix)) this.helloSent.delete(k);
      for (const k of Array.from(this.wireToLocal.keys())) if (k.startsWith(uidPrefix)) this.wireToLocal.delete(k);
      for (const k of Array.from(this.announceSent)) {
        if (k.startsWith(annA) || k.startsWith(annW)) this.announceSent.delete(k);
      }
      this.v2ControlOutbox = this.v2ControlOutbox.filter((i) => i.ownerUid !== ownerUid.toString());
    }

    if (raw !== undefined) {
      try {
        const s = JSON.parse(raw) as StoredRelayState;
        if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error('corrupt relay state');
        this.applyStoredRelayState(s, ownerUid);
      } catch {
        if (this.isAccountActive(ownerUid)) {
          await quarantineCorruptSlot(this.backend, slot, raw);
        }
      }
    } else if (legacyRaw !== undefined) {
      try {
        const s = JSON.parse(legacyRaw) as StoredRelayState;
        if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error('corrupt legacy relay state');
        this.applyStoredRelayState(s, ownerUid);
      } catch {
        await quarantineCorruptSlot(this.backend, RELAY_STATE_SLOT, legacyRaw);
      }
    }

    if (rawOutbox !== undefined) {
      try {
        const arr = JSON.parse(rawOutbox) as StoredV2ControlOutboxItem[];
        if (!Array.isArray(arr)) throw new Error('corrupt relay outbox');
        const uidStr = ownerUid.toString();
        for (const item of arr) {
          if (item && item.ownerUid === uidStr && !this.v2ControlOutbox.some((x) => x.id === item.id)) {
            this.v2ControlOutbox.push(item);
          }
        }
      } catch {
        if (this.isAccountActive(ownerUid)) {
          await quarantineCorruptSlot(this.backend, outSlot, rawOutbox);
        }
      }
    } else if (legacyOut !== undefined) {
      try {
        const arr = JSON.parse(legacyOut) as StoredV2ControlOutboxItem[];
        if (!Array.isArray(arr)) throw new Error('corrupt legacy relay outbox');
        const uidStr = ownerUid.toString();
        for (const item of arr) {
          if (item && item.ownerUid === uidStr && !this.v2ControlOutbox.some((x) => x.id === item.id)) {
            this.v2ControlOutbox.push(item);
          }
        }
      } catch {
        await quarantineCorruptSlot(this.backend, RELAY_V2_OUTBOX_SLOT, legacyOut);
      }
    }
  }

  async load(opts?: { ownerUid?: bigint }): Promise<void> {
    if (opts?.ownerUid) {
      await this.loadAccountSlot(opts.ownerUid);
      this.loaded = true;
      return;
    }
    if (this.loaded) return;
    const uids = new Set<bigint>();
    if (this.activeOwnerUid > 0n) uids.add(this.activeOwnerUid);
    const statePrefix = `${RELAY_STATE_SLOT}_`;
    for (const s of await this.backend.listPrefix?.(statePrefix) ?? []) {
      const uid = parseUid(s.slice(statePrefix.length));
      if (uid) uids.add(uid);
    }
    const outPrefix = `${RELAY_V2_OUTBOX_SLOT}_`;
    for (const s of await this.backend.listPrefix?.(outPrefix) ?? []) {
      const uid = parseUid(s.slice(outPrefix.length));
      if (uid) uids.add(uid);
    }

    const legacyRaw = await this.backend.load(RELAY_STATE_SLOT).catch(() => undefined);
    if (legacyRaw !== undefined) {
      try {
        const s = JSON.parse(legacyRaw) as StoredRelayState;
        if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error('corrupt legacy relay state');
        this.applyStoredRelayState(s);
      } catch {
        await quarantineCorruptSlot(this.backend, RELAY_STATE_SLOT, legacyRaw);
      }
    }
    const legacyOut = await this.backend.load(RELAY_V2_OUTBOX_SLOT).catch(() => undefined);
    if (legacyOut !== undefined) {
      try {
        const arr = JSON.parse(legacyOut) as StoredV2ControlOutboxItem[];
        if (!Array.isArray(arr)) throw new Error('corrupt legacy relay outbox');
        for (const item of arr) {
          if (item && !this.v2ControlOutbox.some((x) => x.id === item.id)) {
            this.v2ControlOutbox.push(item);
          }
        }
      } catch {
        await quarantineCorruptSlot(this.backend, RELAY_V2_OUTBOX_SLOT, legacyOut);
      }
    }

    for (const uid of uids) {
      await this.loadAccountSlot(uid);
    }
    this.loaded = true;
  }

  private collectActiveUids(specificUid?: bigint): bigint[] {
    if (specificUid !== undefined && specificUid !== 0n) return [specificUid];
    const uids = new Set<bigint>();
    if (this.activeOwnerUid > 0n) uids.add(this.activeOwnerUid);
    for (const k of this.cursors.keys()) {
      const u = parseUid(k.split(':')[0]);
      if (u) uids.add(u);
    }
    for (const k of this.helloSent) {
      const u = parseUid(k.split(':')[0]);
      if (u) uids.add(u);
    }
    for (const k of this.announceSent) {
      const u = parseUid(k.split(':')[1]);
      if (u) uids.add(u);
    }
    for (const k of this.wireToLocal.keys()) {
      const u = parseUid(k.split(':')[0]);
      if (u) uids.add(u);
    }
    for (const i of this.v2ControlOutbox) {
      const u = parseUid(i.ownerUid);
      if (u) uids.add(u);
    }
    return Array.from(uids);
  }

  private async persistV2Outbox(ownerUid?: bigint): Promise<void> {
    this.v2ControlOutbox = this.v2ControlOutbox.filter((i) => {
      try {
        return !this.forgottenAccounts.has(BigInt(i.ownerUid));
      } catch {
        return false;
      }
    });
    for (const uid of this.collectActiveUids(ownerUid)) {
      if (!this.isAccountActive(uid)) continue;
      const gen = this.genOf(uid);
      const slot = this.outboxSlot(uid);
      const mine = this.v2ControlOutbox.filter((i) => i.ownerUid === uid.toString());
      if (mine.length === 0) {
        await this.backend.remove(slot).catch(() => undefined);
      } else {
        await this.backend.save(slot, JSON.stringify(mine));
        if (!this.isAccountActive(uid, gen)) {
          await this.backend.remove(slot).catch(() => undefined);
        }
      }
    }
  }

  private async persist(ownerUid?: bigint): Promise<void> {
    for (const uid of this.collectActiveUids(ownerUid)) {
      if (!this.isAccountActive(uid)) continue;
      const gen = this.genOf(uid);
      const uidPrefix = `${uid}:`;
      const annA = `a:${uid}:`;
      const annW = `w:${uid}:`;
      const cursors: Record<string, number> = {};
      for (const [k, v] of this.cursors.entries()) {
        if (k.startsWith(uidPrefix)) cursors[k] = v;
      }
      const helloSent = Array.from(this.helloSent).filter((k) => k.startsWith(uidPrefix)).slice(-500);
      const announceSent = Array.from(this.announceSent).filter((k) => k.startsWith(annA) || k.startsWith(annW)).slice(-500);
      const wireEntries = Array.from(this.wireToLocal.entries())
        .filter(([k]) => k.startsWith(uidPrefix))
        .slice(-4000);
      const slot = this.stateSlot(uid);
      if (Object.keys(cursors).length === 0 && helloSent.length === 0
        && announceSent.length === 0 && wireEntries.length === 0) {
        await this.backend.remove(slot).catch(() => undefined);
        continue;
      }
      const out: StoredRelayState = {
        cursors,
        helloSent,
        announceSent,
        nextLocalId: this.nextLocalId,
        wireToLocal: Object.fromEntries(wireEntries),
      };
      await this.backend.save(slot, JSON.stringify(out));
      if (!this.isAccountActive(uid, gen)) {
        await this.backend.remove(slot).catch(() => undefined);
      }
    }
  }

  getStatus(): RelayStatus {
    return {
      reachable: this.failures < RELAY_MAX_FAILURES,
      failures: this.failures,
      lastAnswerUnix: this.lastAnswerUnix,
      lastError: this.lastError,
    };
  }

  setContext(opts: {
    ownerUid?: bigint;
    openDialogId?: bigint;
    telegramConnected?: boolean;
    windowFocused?: boolean;
  }): void {
    const prevOwner = this.activeOwnerUid;
    const prevDialog = this.activeDialogId;
    const prevConnected = this.telegramConnected;
    const prevFocused = this.windowFocused;
    if (opts.ownerUid !== undefined) this.activeOwnerUid = opts.ownerUid;
    if (opts.openDialogId !== undefined) this.activeDialogId = opts.openDialogId;
    if (opts.telegramConnected !== undefined) this.telegramConnected = opts.telegramConnected;
    if (opts.windowFocused !== undefined) this.windowFocused = opts.windowFocused;

    const openedChat = opts.openDialogId !== undefined && opts.openDialogId !== prevDialog && opts.openDialogId !== 0n;
    const tgDropped = prevOwner !== 0n && opts.telegramConnected === false && prevConnected;
    const refocused = prevOwner !== 0n && opts.windowFocused === true && !prevFocused;
    if (openedChat || tgDropped || refocused) {
      if (tgDropped || refocused) this.sweepNow = true;
      this.wakePending = true;
      if (this.running && !this.pollInFlight) {
        this.rescheduleSoon();
      }
    }
  }

  allocateLocalId(ownerUid: bigint, wireId: string): number {
    const k = `${ownerUid}:${wireId}`;
    const existing = this.wireToLocal.get(k);
    if (existing !== undefined) return existing;
    const id = this.nextLocalId--;
    this.wireToLocal.set(k, id);
    return id;
  }

  getLocalId(ownerUid: bigint, wireId: string): number | undefined {
    return this.wireToLocal.get(`${ownerUid}:${wireId}`);
  }

  /** Computes next poll delay strictly matching (or slower than) Android SpiderRelay.java. */
  computeNextDelayMs(nowMs = Date.now()): number {
    if (this.failures > 0) {
      return Math.min(RELAY_SWEEP_UP_MS, RELAY_RETRY_MS * Math.min(this.failures, 6));
    }
    if (!this.windowFocused) {
      return RELAY_BACKGROUND_SWEEP_MS;
    }
    const nowSec = Math.floor(nowMs / 1000);
    const idleSec = this.lastActivitySec > 0 ? Math.max(0, nowSec - this.lastActivitySec) : 9999;

    const hasOpenEncrypted = this.activeOwnerUid !== 0n
      && this.activeDialogId !== 0n
      && (this.keyStore.keysForChat(this.activeOwnerUid, this.activeDialogId).length > 0
        || (this.v2Bridge?.relayBoxesForDialog(this.activeOwnerUid, this.activeDialogId).length ?? 0) > 0);

    if (!hasOpenEncrypted) {
      return this.telegramConnected ? RELAY_SWEEP_UP_MS : RELAY_SWEEP_DOWN_MS;
    }

    if (!this.telegramConnected) {
      if (idleSec < RELAY_ACTIVE_SECONDS) return RELAY_DOWN_FAST_MS;
      if (idleSec < RELAY_STEADY_SECONDS) return RELAY_DOWN_STEADY_MS;
      return RELAY_DOWN_SLOW_MS;
    }
    return idleSec < RELAY_ACTIVE_SECONDS ? RELAY_UP_FAST_MS : RELAY_UP_SLOW_MS;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.sweepNow = true;
    this.schedule(RELAY_MIN_GAP_MS);
  }

  stop(): void {
    this.running = false;
    this.wakePending = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }

  private rescheduleSoon(): void {
    if (!this.running) return;
    const since = Date.now() - this.lastPollMs;
    const delay = this.lastPollMs === 0
      ? RELAY_MIN_GAP_MS
      : since < 0
        ? 0
        : Math.max(0, RELAY_MIN_GAP_MS - since);
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      void this.pollTick();
    }, delay);
  }

  private schedule(delayMs: number): void {
    if (!this.running) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      void this.pollTick();
    }, Math.max(RELAY_MIN_GAP_MS, delayMs));
  }

  async ping(): Promise<boolean> {
    try {
      const res = await this.http.post(this.url, JSON.stringify({ op: 'ping' }));
      return res.status === 200;
    } catch {
      return false;
    }
  }

  /** Resolves the active sending mailbox (prefers live v2 send epoch box, falls back to newest v1 key). */
  activeSendTarget(ownerUid: bigint, dialogId: bigint): RelayBoxTarget | undefined {
    const v2Box = this.v2Bridge?.activeSendRelayBox(ownerUid, dialogId);
    if (v2Box) {
      return v2BoxToTarget(ownerUid, dialogId, v2Box);
    }
    const v1 = this.keyStore.keysForChat(ownerUid, dialogId)[0];
    return v1 ? v1KeyToTarget(v1) : undefined;
  }

  /** Lists ALL mailboxes (v2 live epochs + legacy v1 keys) for one dialog, optionally excluding one epochHex. */
  allTargetsForDialog(ownerUid: bigint, dialogId: bigint, excludeEpochHex?: string): RelayBoxTarget[] {
    const out: RelayBoxTarget[] = [];
    const seen = new Set<string>();
    const v2Boxes = this.v2Bridge?.relayBoxesForDialog(ownerUid, dialogId) ?? [];
    for (const b of v2Boxes) {
      if (excludeEpochHex && b.epochHex === excludeEpochHex) continue;
      const t = v2BoxToTarget(ownerUid, dialogId, b);
      if (!seen.has(t.boxHex)) {
        seen.add(t.boxHex);
        out.push(t);
      }
    }
    for (const k of this.keyStore.keysForChat(ownerUid, dialogId)) {
      const t = v1KeyToTarget(k);
      if (!seen.has(t.boxHex)) {
        seen.add(t.boxHex);
        out.push(t);
      }
    }
    return out;
  }

  private resolveOwnRelaySigner(ownerUid: bigint): { userId: bigint; deviceId: bigint; ed25519Priv: Uint8Array } | undefined {
    const v2Id = this.v2Bridge?.getOwnIdentityForRelay(ownerUid);
    if (v2Id) return v2Id;
    const id = this.autoEngine.getIdentity(ownerUid);
    if (!id) return undefined;
    return { userId: id.bundle.userId, deviceId: id.bundle.deviceId, ed25519Priv: id.ed25519Private };
  }

  /** Posts a v3 hidden relay item for either a v2 RelayBoxTarget or legacy SpiderChatKey. */
  async sendItem(key: SpiderChatKey | RelayBoxTarget, item: RelayItem, ttlDays?: number): Promise<number | undefined> {
    await this.load();
    const signer = this.resolveOwnRelaySigner(key.ownerUid);
    if (!signer) return undefined;
    const v2 = sealRelayItem(item, key.relayKey, signer.ed25519Priv);
    const v3 = hideRelayItem(v2, key.relayKey, key.itemKey);
    const payload: Record<string, unknown> = {
      op: 'send',
      k: toBase64(key.relayKey),
      d: toBase64(v3),
    };
    if (ttlDays !== undefined) payload.ttl = ttlDays;
    const res = await this.http.post(this.url, JSON.stringify(payload));
    if (res.dateUnix) this.v2Bridge?.onServerTime(res.dateUnix);
    if (res.status !== 200) {
      throw new Error(`relay send HTTP ${res.status}`);
    }
    this.lastActivitySec = Math.floor(Date.now() / 1000);
    const json = JSON.parse(res.body) as { seq?: number };
    return json.seq;
  }

  /** The letter that `sendItem` would put into this mailbox, for the server to put there later: its key and itself. */
  sealItem(key: RelayBoxTarget, item: Omit<RelayItem, 'userId' | 'deviceId'>): { k: string; d: string } | undefined {
    const signer = this.resolveOwnRelaySigner(key.ownerUid);
    if (!signer) return undefined;
    const signed = sealRelayItem(
      { ...item, userId: signer.userId, deviceId: signer.deviceId }, key.relayKey, signer.ed25519Priv,
    );
    return { k: toBase64(key.relayKey), d: toBase64(hideRelayItem(signed, key.relayKey, key.itemKey)) };
  }

  /** One request about messages for later: the answer, or what the server has against it, or nothing if it is not there. */
  async ask(request: Record<string, unknown>): Promise<{ answer?: Record<string, unknown>; error?: string }> {
    try {
      const res = await this.http.post(this.url, JSON.stringify(request));
      if (res.dateUnix) this.v2Bridge?.onServerTime(res.dateUnix);
      let body: Record<string, unknown> | undefined;
      try {
        body = JSON.parse(res.body) as Record<string, unknown>;
      } catch {
        body = undefined;
      }
      if (res.status === 200) return { answer: body };
      return { error: typeof body?.error === 'string' && body.error ? body.error : `HTTP ${res.status}` };
    } catch {
      return {};
    }
  }

  /**
   * Durably enqueues a v2 control packet (MEMBERS_V2 / KEYS_V2) to ALL prior known mailboxes
   * (strictly excluding `excludeEpochHex` so recipients without the new epoch can receive it!),
   * persisted via DPAPI BEFORE returning `true`.
   */
  async postV2ControlDurable(
    ownerUid: bigint,
    dialogId: bigint,
    wire: string,
    extraRelayKeys: Uint8Array[] | undefined,
    excludeEpochHex: string,
  ): Promise<boolean> {
    if (!this.canPollAccount(ownerUid)) return false;
    const gen = this.genOf(ownerUid);
    await this.load();
    if (!this.isAccountActive(ownerUid, gen)) return false;
    const targets = this.allTargetsForDialog(ownerUid, dialogId, excludeEpochHex);
    const extraBoxes: Array<{ relayKey: Uint8Array; itemKey: Uint8Array }> = [];
    const seenHex = new Set(targets.map((t) => toHex(t.relayKey)));
    if (extraRelayKeys) {
      for (const rk of extraRelayKeys) {
        const rkHex = toHex(rk);
        if (seenHex.has(rkHex)) continue;
        // Look up matching itemKey from any known box (v2 or v1)
        const allAll = this.allTargetsForDialog(ownerUid, dialogId);
        const match = allAll.find((t) => toHex(t.relayKey) === rkHex);
        if (match) {
          seenHex.add(rkHex);
          extraBoxes.push({ relayKey: match.relayKey, itemKey: match.itemKey });
        }
      }
    }

    const finalTargets: Array<{ relayKey: Uint8Array; itemKey: Uint8Array }> = [
      ...targets.map((t) => ({ relayKey: t.relayKey, itemKey: t.itemKey })),
      ...extraBoxes,
    ];
    if (finalTargets.length === 0) return false;

    const nowSec = Math.floor(Date.now() / 1000);
    const wid = wireIdHex(wire);
    const trackedIds: string[] = [];
    let added = false;
    for (const ft of finalTargets) {
      const boxId = `${ownerUid}:${dialogId}:${toHex(sha256(ft.relayKey)).slice(0, 16)}:${wid}`;
      trackedIds.push(boxId);
      if (!this.v2ControlOutbox.some((x) => x.id === boxId)) {
        this.v2ControlOutbox.push({
          id: boxId,
          ownerUid: ownerUid.toString(),
          dialogId: dialogId.toString(),
          relayKeyB64: toBase64(ft.relayKey),
          itemKeyB64: toBase64(ft.itemKey),
          wire,
          createdAt: nowSec,
        });
        added = true;
      }
    }
    if (added) {
      await this.persistV2Outbox(ownerUid);
    }
    // R8: Writing to local queue is NOT confirmation — confirm ONLY after relay HTTP 200 delivery!
    await this.flushV2ControlOutbox();
    if (!this.isAccountActive(ownerUid, gen)) return false;
    const stillQueued = new Set(this.v2ControlOutbox.map((x) => x.id));
    return trackedIds.some((id) => !stillQueued.has(id));
  }

  /** Best-effort send of ANNOUNCE_V2 / VOUCH_V2 over current mailboxes (deduplicated per mailbox). Returns true if confirmed on at least one mailbox. */
  async postV2Control(
    ownerUid: bigint,
    dialogId: bigint,
    wire: string,
    extraRelayKeys?: Uint8Array[],
  ): Promise<boolean> {
    if (!this.canPollAccount(ownerUid)) return false;
    const gen = this.genOf(ownerUid);
    await this.load();
    if (!this.isAccountActive(ownerUid, gen)) return false;
    const signer = this.resolveOwnRelaySigner(ownerUid);
    if (!signer) return false;
    const raw = unwrapBytes(wire);
    if (!raw) return false;
    const isRegularAnnounce = raw.length >= 2 && raw[0] === SPIDER_CONTROL && raw[1] === TYPE_ANNOUNCE_V2
      ? parseAnnounceV2(wire)
      : undefined;
    const announceIdentity = isRegularAnnounce && (isRegularAnnounce.flags & ANNOUNCE_FLAG_NEED_EPOCH) === 0
      ? `${isRegularAnnounce.deviceId}:${isRegularAnnounce.preKeyId}`
      : undefined;
    const wid = wireIdHex(wire);

    const targets = this.allTargetsForDialog(ownerUid, dialogId);
    const extraMatched: RelayBoxTarget[] = [];
    if (extraRelayKeys) {
      for (const rk of extraRelayKeys) {
        const rkHex = toHex(rk);
        if (!targets.some((t) => toHex(t.relayKey) === rkHex)) {
          const all = this.allTargetsForDialog(ownerUid, dialogId);
          const m = all.find((t) => toHex(t.relayKey) === rkHex);
          if (m) extraMatched.push(m);
        }
      }
    }
    let stateChanged = false;
    let deliveredAny = false;
    for (const t of [...targets, ...extraMatched]) {
      const dedupKey = announceIdentity
        ? `a:${ownerUid}:${t.boxHex}:${announceIdentity}`
        : `w:${ownerUid}:${t.boxHex}:${wid}`;
      if (this.announceSent.has(dedupKey)) {
        deliveredAny = true;
        continue;
      }
      if (this.inFlightControls.has(dedupKey)) {
        continue;
      }
      this.inFlightControls.add(dedupKey);
      try {
        await this.sendItem(t, {
          type: RELAY_TYPE_CONTROL,
          flags: 0,
          userId: signer.userId,
          deviceId: signer.deviceId,
          date: BigInt(Math.floor(Date.now() / 1000)),
          topicId: 0n,
          replyTo: 0,
          envelope: raw,
        });
        if (!this.isAccountActive(ownerUid, gen)) return false;
        this.announceSent.add(dedupKey);
        if (this.announceSent.size > 500) {
          const oldest = this.announceSent.values().next().value;
          if (oldest) this.announceSent.delete(oldest);
        }
        stateChanged = true;
        deliveredAny = true;
      } catch {
        // Best-effort: failed send stays eligible for retry
      } finally {
        this.inFlightControls.delete(dedupKey);
      }
    }
    if (stateChanged && this.isAccountActive(ownerUid, gen)) {
      await this.persist(ownerUid).catch(() => undefined);
    }
    return deliveredAny;
  }

  /** Flushes persisted v2 control outbox items over HTTP: single concurrent run, removes ONLY sent/expired IDs. */
  async flushV2ControlOutbox(): Promise<void> {
    if (this.v2OutboxFlushPromise) {
      this.v2OutboxFlushRerun = true;
      await this.v2OutboxFlushPromise;
      return;
    }
    const run = async () => {
      do {
        this.v2OutboxFlushRerun = false;
        await this.flushV2ControlOutboxOnce();
      } while (this.v2OutboxFlushRerun && this.v2ControlOutbox.length > 0);
    };
    this.v2OutboxFlushPromise = run().finally(() => {
      this.v2OutboxFlushPromise = undefined;
    });
    await this.v2OutboxFlushPromise;
  }

  private async flushV2ControlOutboxOnce(): Promise<void> {
    if (this.v2ControlOutbox.length === 0) return;
    const removedIds = new Set<string>();
    const deliveredCallbacks: Array<{ ownerUid: bigint; dialogId: bigint; wire: string }> = [];
    const nowSec = Math.floor(Date.now() / 1000);
    const snapshot = [...this.v2ControlOutbox];

    for (const item of snapshot) {
      if (nowSec - item.createdAt > 14 * 86400) {
        removedIds.add(item.id);
        continue;
      }
      const ownerUid = BigInt(item.ownerUid);
      if (this.forgottenAccounts.has(ownerUid)) {
        removedIds.add(item.id);
        continue;
      }
      if (!this.canPollAccount(ownerUid)) {
        continue;
      }
      const gen = this.genOf(ownerUid);
      const dialogId = BigInt(item.dialogId);
      const signer = this.resolveOwnRelaySigner(ownerUid);
      const raw = unwrapBytes(item.wire);
      if (!signer || !raw) {
        removedIds.add(item.id);
        continue;
      }
      const relayKey = fromBase64(item.relayKeyB64);
      const itemKey = fromBase64(item.itemKeyB64);
      const target: RelayBoxTarget = {
        ownerUid,
        dialogId,
        boxHex: toHex(sha256(relayKey)).slice(0, 16),
        relayKey,
        itemKey,
        isV2: true,
      };
      try {
        await this.sendItem(target, {
          type: RELAY_TYPE_CONTROL,
          flags: 0,
          userId: signer.userId,
          deviceId: signer.deviceId,
          date: BigInt(nowSec),
          topicId: 0n,
          replyTo: 0,
          envelope: raw,
        });
        removedIds.add(item.id);
        if (this.isAccountActive(ownerUid, gen)) {
          deliveredCallbacks.push({ ownerUid, dialogId, wire: item.wire });
        }
      } catch {
        if (this.forgottenAccounts.has(ownerUid) || this.genOf(ownerUid) !== gen) {
          removedIds.add(item.id);
        }
      }
    }
    if (removedIds.size > 0) {
      this.v2ControlOutbox = this.v2ControlOutbox.filter((it) => !removedIds.has(it.id));
      await this.persistV2Outbox();
    }
    for (const cb of deliveredCallbacks) {
      await Promise.resolve(this.v2Bridge?.onV2ControlDelivered?.(cb.ownerUid, cb.dialogId, cb.wire)).catch(() => undefined);
    }
  }

  /** Immediate on-demand poll of ALL mailboxes (v2 + v1) for one dialog (used by UNKNOWN_EPOCH). */
  async pollDialogForKeys(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (!this.canPollAccount(ownerUid)) return;
    await this.load();
    if (!this.canPollAccount(ownerUid)) return;
    const targets = this.allTargetsForDialog(ownerUid, dialogId);
    if (targets.length === 0) return;
    for (let i = 0; i < targets.length; i += RELAY_MAX_BOXES) {
      const batch = targets.slice(i, i + RELAY_MAX_BOXES);
      await this.pollBatch(batch).catch(() => undefined);
    }
  }

  /** Sends TYPE_HELLO announcing our honest DESKTOP_CAPS_LEVEL once per mailbox. */
  async sendHelloIfNeeded(key: SpiderChatKey | RelayBoxTarget): Promise<void> {
    if (!this.canPollAccount(key.ownerUid)) return;
    const gen = this.genOf(key.ownerUid);
    const hk = `${key.ownerUid}:${key.boxHex}:${DESKTOP_CAPS_LEVEL}`;
    if (this.helloSent.has(hk)) return;
    const signer = this.resolveOwnRelaySigner(key.ownerUid);
    if (!signer) return;
    try {
      await this.sendItem(key, {
        type: RELAY_TYPE_HELLO,
        flags: 0,
        userId: signer.userId,
        deviceId: signer.deviceId,
        date: BigInt(Math.floor(Date.now() / 1000)),
        topicId: 0n,
        replyTo: 0,
        envelope: new Uint8Array([DESKTOP_CAPS_LEVEL]),
      });
      if (!this.isAccountActive(key.ownerUid, gen)) return;
      this.helloSent.add(hk);
      await this.persist(key.ownerUid);
    } catch {
      // Retry next poll
    }
  }

  /** Sends a live typing/presence packet (unlogged, 90s TTL). */
  async sendLive(key: SpiderChatKey | RelayBoxTarget, action: number, topicId: bigint, quiet = false): Promise<void> {
    const signer = this.resolveOwnRelaySigner(key.ownerUid);
    if (!signer) return;
    let flags = 0;
    if (!this.telegramConnected) flags |= LIVE_NO_TELEGRAM;
    if (quiet) flags |= LIVE_QUIET;
    const raw = sealRelayLive({
      userId: signer.userId,
      deviceId: signer.deviceId,
      flags,
      action,
      topicId,
    }, key.relayKey, key.itemKey);
    const dev = deriveRelayDeviceName(signer.deviceId, key.relayKey);
    const res = await this.http.post(this.url, JSON.stringify({
      op: 'live',
      k: toBase64(key.relayKey),
      dev,
      d: toBase64(raw),
    }));
    if (res.dateUnix) this.v2Bridge?.onServerTime(res.dateUnix);
  }

  /** Sends encrypted reactions over the backup channel. */
  async sendReactions(
    key: SpiderChatKey | RelayBoxTarget,
    topicId: bigint,
    replyWire: Uint8Array,
    reactions: readonly RelayReaction[],
  ): Promise<void> {
    const signer = this.resolveOwnRelaySigner(key.ownerUid);
    if (!signer) return;
    await this.sendItem(key, {
      type: RELAY_TYPE_REACTION,
      flags: 0,
      userId: signer.userId,
      deviceId: signer.deviceId,
      date: BigInt(Math.floor(Date.now() / 1000)),
      topicId,
      replyTo: 0,
      replyWire,
      envelope: packRelayReactions(reactions),
    });
  }

  /** Sends TYPE_READ acknowledgement for relay messages. */
  async sendRead(
    key: SpiderChatKey | RelayBoxTarget,
    topicId: bigint,
    wireIds: readonly Uint8Array[],
    contentRead = false,
  ): Promise<void> {
    const signer = this.resolveOwnRelaySigner(key.ownerUid);
    if (!signer || wireIds.length === 0) return;
    const flat = new Uint8Array(wireIds.length * 16);
    wireIds.forEach((w, i) => flat.set(w.subarray(0, 16), i * 16));
    await this.sendItem(key, {
      type: RELAY_TYPE_READ,
      flags: contentRead ? RELAY_FLAG_CONTENT : 0,
      userId: signer.userId,
      deviceId: signer.deviceId,
      date: BigInt(Math.floor(Date.now() / 1000)),
      topicId,
      replyTo: 0,
      envelope: flat,
    });
  }

  /** Uploads an encrypted attachment (SpiderFile ciphertext) to Yandex Cloud in <= 2 MiB chunks. */
  async uploadAttachment(cipherBytes: Uint8Array): Promise<Uint8Array> {
    const objectId = randomBytes(OBJECT_ID_BYTES);
    const objectHex = toHex(objectId);
    const totalChunks = Math.max(1, Math.ceil(cipherBytes.length / RELAY_CHUNK_MAX));
    for (let n = 0; n < totalChunks; n++) {
      const start = n * RELAY_CHUNK_MAX;
      const chunk = cipherBytes.subarray(start, Math.min(cipherBytes.length, start + RELAY_CHUNK_MAX));
      const status = await this.http.putBytes(`${this.url}?op=put&o=${objectHex}&n=${n}`, chunk);
      if (status !== 200) {
        throw new Error(`relay media upload failed chunk ${n} HTTP ${status}`);
      }
    }
    return objectId;
  }

  /** Downloads an encrypted attachment from Yandex Cloud in chunks and concatenates. */
  async downloadAttachment(objectId: Uint8Array, totalSize: number): Promise<Uint8Array> {
    const objectHex = toHex(objectId);
    const totalChunks = Math.max(1, Math.ceil(totalSize / RELAY_CHUNK_MAX));
    const out = new Uint8Array(totalSize);
    let offset = 0;
    for (let n = 0; n < totalChunks; n++) {
      const chunk = await this.http.getBytes(`${this.url}?op=get&o=${objectHex}&n=${n}`);
      if (offset + chunk.length > totalSize) {
        throw new Error('relay media larger than announced');
      }
      out.set(chunk, offset);
      offset += chunk.length;
    }
    if (offset !== totalSize) {
      throw new Error(`relay media short download ${offset} < ${totalSize}`);
    }
    return out;
  }

  /** Executes one batched poll tick (up to 24 mailboxes per HTTP call). */
  async pollTick(forceFullSweep = false): Promise<void> {
    if (this.pollInFlight) {
      if (forceFullSweep) {
        this.sweepNow = true;
        this.wakePending = true;
      }
      return;
    }
    if (this.activeOwnerUid !== 0n && !this.canPollAccount(this.activeOwnerUid)) return;
    const nowMs = Date.now();
    const since = nowMs - this.lastPollMs;
    if (!forceFullSweep && this.lastPollMs > 0 && since >= 0 && since < RELAY_MIN_GAP_MS) {
      if (this.running) {
        if (this.timer) clearTimeout(this.timer);
        this.timer = setTimeout(() => {
          void this.pollTick();
        }, RELAY_MIN_GAP_MS - since);
      }
      return;
    }
    this.pollInFlight = true;
    this.wakePending = false;
    this.lastPollMs = nowMs;
    const ownerAtStart = this.activeOwnerUid;
    const ownerGen = this.genOf(ownerAtStart);
    let anyMore = false;
    try {
      await this.load();
      await this.flushV2ControlOutbox().catch(() => undefined);
      if (ownerAtStart !== 0n && !this.isAccountActive(ownerAtStart, ownerGen)) return;
      const { targets: boxesToPoll, fullSweep } = this.selectBoxesToPoll(nowMs, forceFullSweep);
      if (boxesToPoll.length === 0) {
        if (ownerAtStart !== 0n && fullSweep && this.isAccountActive(ownerAtStart, ownerGen)) {
          await this.v2Bridge?.onPollFinished(ownerAtStart, true);
        }
        return;
      }

      // Send TYPE_HELLO once per active box
      for (const k of boxesToPoll) {
        if (k.dialogId === this.activeDialogId) {
          void this.sendHelloIfNeeded(k);
        }
      }

      for (let i = 0; i < boxesToPoll.length; i += RELAY_MAX_BOXES) {
        if (ownerAtStart !== 0n && !this.isAccountActive(ownerAtStart, ownerGen)) return;
        const batch = boxesToPoll.slice(i, i + RELAY_MAX_BOXES);
        const batchMore = await this.pollBatch(batch);
        if (batchMore) anyMore = true;
      }
      this.failures = 0;
      this.lastAnswerUnix = Math.floor(Date.now() / 1000);
      this.lastError = undefined;
      this.callbacks.onStatusChanged?.(this.getStatus());
      if (ownerAtStart !== 0n && fullSweep && this.isAccountActive(ownerAtStart, ownerGen)) {
        await this.v2Bridge?.onPollFinished(ownerAtStart, !anyMore);
      }
    } catch (err) {
      this.failures++;
      this.lastError = err instanceof Error ? err.message : String(err);
      this.callbacks.onStatusChanged?.(this.getStatus());
      if (ownerAtStart !== 0n && this.isAccountActive(ownerAtStart, ownerGen)) {
        await this.v2Bridge?.onPollFinished(ownerAtStart, false);
      }
    } finally {
      const woken = this.wakePending;
      this.wakePending = false;
      this.pollInFlight = false;
      if (this.running) {
        if (woken || (anyMore && this.failures === 0)) {
          this.rescheduleSoon();
        } else {
          this.schedule(this.computeNextDelayMs(Date.now()));
        }
      }
    }
  }

  private selectBoxesToPoll(nowMs: number, forceFullSweep = false): { targets: RelayBoxTarget[]; fullSweep: boolean } {
    if (this.activeOwnerUid === 0n) return { targets: [], fullSweep: false };
    const sweepInterval = this.telegramConnected ? RELAY_SWEEP_UP_MS : RELAY_SWEEP_DOWN_MS;
    const doSweep = forceFullSweep || this.sweepNow || (nowMs - this.lastSweepMs >= sweepInterval);
    this.pollCount++;
    const includeOld = forceFullSweep || doSweep || (this.pollCount % RELAY_OLD_BOX_EVERY) === 0;

    let chats: bigint[];
    if (doSweep) {
      const chatSet = new Set<bigint>(this.keyStore.listChats(this.activeOwnerUid));
      for (const d of this.v2Bridge?.listV2Dialogs(this.activeOwnerUid) ?? []) {
        chatSet.add(d);
      }
      chats = Array.from(chatSet);
      this.sweepNow = false;
      this.lastSweepMs = nowMs;
    } else {
      chats = this.activeDialogId !== 0n ? [this.activeDialogId] : [];
    }

    const out: RelayBoxTarget[] = [];
    const seen = new Set<string>();
    for (const did of chats) {
      const v2Boxes = this.v2Bridge?.relayBoxesForDialog(this.activeOwnerUid, did) ?? [];
      const v2Limit = includeOld ? v2Boxes.length : Math.min(1, v2Boxes.length);
      for (let i = 0; i < v2Limit; i++) {
        const t = v2BoxToTarget(this.activeOwnerUid, did, v2Boxes[i]);
        if (!seen.has(t.boxHex)) {
          seen.add(t.boxHex);
          out.push(t);
        }
      }
      const keys = this.keyStore.keysForChat(this.activeOwnerUid, did);
      const limit = includeOld ? Math.min(RELAY_KEYS_PER_CHAT, keys.length) : Math.min(1, keys.length);
      for (let i = 0; i < limit; i++) {
        const t = v1KeyToTarget(keys[i]);
        if (!seen.has(t.boxHex)) {
          seen.add(t.boxHex);
          out.push(t);
        }
      }
    }
    return { targets: out, fullSweep: doSweep };
  }

  private async pollBatch(batch: readonly RelayBoxTarget[]): Promise<boolean> {
    const gens = batch.map((k) => this.genOf(k.ownerUid));
    const reqBoxes = batch.map((k) => ({
      k: toBase64(k.relayKey),
      after: this.cursors.get(`${k.ownerUid}:${k.boxHex}`) ?? 0,
    }));
    const res = await this.postWithTimeout(JSON.stringify({ op: 'poll', boxes: reqBoxes }));
    if (res.dateUnix) this.v2Bridge?.onServerTime(res.dateUnix);
    if (res.status !== 200) {
      throw new Error(`relay poll HTTP ${res.status}`);
    }
    const body = JSON.parse(res.body) as {
      boxes?: Array<{
        last?: number;
        upto?: number;
        more?: boolean;
        items?: Array<{ s: number; d: string }>;
        live?: Array<[number, string]>;
      }>;
    };
    const respBoxes = body.boxes ?? [];
    let cursorsChanged = false;
    let anyMore = false;

    for (let i = 0; i < batch.length && i < respBoxes.length; i++) {
      const key = batch[i];
      const expectedGen = gens[i];
      if (!this.isAccountActive(key.ownerUid, expectedGen)) continue;
      const boxResp = respBoxes[i];
      if (boxResp.more) anyMore = true;
      const cKey = `${key.ownerUid}:${key.boxHex}`;
      let cursor = this.cursors.get(cKey) ?? 0;

      if (boxResp.items && boxResp.items.length > 0) {
        this.lastActivitySec = Math.floor(Date.now() / 1000);
        let boxFailed = false;
        for (const entry of boxResp.items) {
          if (!this.isAccountActive(key.ownerUid, expectedGen)) {
            boxFailed = true;
            break;
          }
          const ok = await this.handleRawItem(key, entry.s, fromBase64(entry.d));
          if (!ok || !this.isAccountActive(key.ownerUid, expectedGen)) {
            boxFailed = true;
            break;
          }
          if (entry.s > cursor) {
            cursor = entry.s;
            cursorsChanged = true;
          }
        }
        if (!boxFailed && typeof boxResp.upto === 'number' && boxResp.upto > cursor) {
          cursor = boxResp.upto;
          cursorsChanged = true;
        }
      } else if (typeof boxResp.upto === 'number' && boxResp.upto > cursor) {
        cursor = boxResp.upto;
        cursorsChanged = true;
      }

      if (typeof boxResp.last === 'number' && boxResp.last > cursor && (!boxResp.items || boxResp.items.length === 0)) {
        cursor = boxResp.last;
        cursorsChanged = true;
      }

      if (this.isAccountActive(key.ownerUid, expectedGen)) {
        this.cursors.set(cKey, cursor);
      }

      if (boxResp.live && boxResp.live.length > 0 && this.isAccountActive(key.ownerUid, expectedGen)) {
        const selfSigner = this.resolveOwnRelaySigner(key.ownerUid);
        for (const [age, b64] of boxResp.live) {
          const live = openRelayLive(fromBase64(b64), key.relayKey, key.itemKey);
          if (live && (!selfSigner || live.deviceId !== selfSigner.deviceId)) {
            this.callbacks.onRelayLive?.({
              ownerUid: key.ownerUid,
              dialogId: key.dialogId,
              ageSeconds: age,
              live,
            });
          }
        }
      }
    }

    if (cursorsChanged) {
      await this.persist().catch(() => undefined);
    }
    return anyMore;
  }

  private markHandled(hKey: string): void {
    this.handled.add(hKey);
    if (this.handled.size > 4000) {
      const first = this.handled.values().next().value;
      if (first) this.handled.delete(first);
    }
  }

  private resolveDeviceTrustState(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): RelayDeviceTrustState {
    if (this.v2Bridge?.isV2Chat?.(ownerUid, dialogId) && this.v2Bridge.getDeviceTrustState) {
      return this.v2Bridge.getDeviceTrustState(ownerUid, dialogId, userId, deviceId);
    }
    const id = this.autoEngine.getIdentity(ownerUid);
    if (id && userId === ownerUid && deviceId === id.bundle.deviceId) return 'self';
    if (this.autoEngine.isUserExcluded(ownerUid, dialogId, userId) !== undefined) return 'excluded';
    const isInDoubt = this.autoEngine.usersInDoubt(ownerUid, dialogId).includes(userId);
    const dk = `${userId}:${deviceId}`;
    const trust = this.autoEngine.computeChatTrust(ownerUid, dialogId);
    if (trust?.rejected.has(dk)) return 'rejected';
    if (trust?.trusted.has(dk)) return isInDoubt ? 'pending' : 'trusted';
    if (this.autoEngine.getPinnedDevice(dk)) return 'pending';
    return 'unknown';
  }

  /** Keeps a letter on disk until its sender is approved or, with `waitsFor`, until that message comes. False: not written. */
  private async holdItem(
    hKey: string, key: RelayBoxTarget, seq: number, raw: Uint8Array, userId: bigint, deviceId: bigint, waitsFor?: string,
  ): Promise<boolean> {
    const chatKey = `${key.ownerUid}:${key.dialogId}`;
    const before = this.heldItemsByChat.get(chatKey);
    const list = this.withoutOldHeld(before);
    const known = list.findIndex((it) => it.hKey === hKey);
    if (known >= 0 && list[known].waitsFor === waitsFor) return true;
    if (known >= 0) {
      list[known] = { ...list[known], waitsFor };
    } else {
      list.push({ hKey, boxHex: key.boxHex, seq, raw: raw.slice(), userId, deviceId, waitsFor, heldAtMs: Date.now() });
    }
    while (list.length > MAX_HELD_ITEMS_PER_CHAT) {
      const counts = new Map<bigint, number>();
      for (const it of list) counts.set(it.userId, (counts.get(it.userId) ?? 0) + 1);
      const most = Math.max(...counts.values());
      list.splice(list.findIndex((it) => counts.get(it.userId) === most), 1);
    }
    this.heldItemsByChat.set(chatKey, list);
    try {
      await this.persistHeld(key.ownerUid);
      return true;
    } catch {
      if (before) this.heldItemsByChat.set(chatKey, before);
      else this.heldItemsByChat.delete(chatKey);
      return false;
    }
  }

  private withoutOldHeld(list?: HeldRelayItem[]): HeldRelayItem[] {
    const now = Date.now();
    return (list ?? []).filter((it) => now - it.heldAtMs <= HELD_ITEM_TTL_MS);
  }

  private async persistHeld(ownerUid: bigint): Promise<void> {
    if (!this.isAccountActive(ownerUid)) return;
    const gen = this.genOf(ownerUid);
    const slot = this.heldSlot(ownerUid);
    const out: StoredHeldItem[] = [];
    for (const [chatKey, list] of this.heldItemsByChat) {
      if (!chatKey.startsWith(`${ownerUid}:`)) continue;
      for (const it of this.withoutOldHeld(list)) {
        out.push({
          d: chatKey.slice(chatKey.indexOf(':') + 1),
          h: it.hKey,
          b: it.boxHex,
          s: it.seq,
          r: toBase64(it.raw),
          u: it.userId.toString(),
          v: it.deviceId.toString(),
          w: it.waitsFor,
          t: it.heldAtMs,
        });
      }
    }
    if (out.length === 0) {
      await this.backend.remove(slot);
      return;
    }
    await this.backend.save(slot, JSON.stringify(out));
    if (!this.isAccountActive(ownerUid, gen)) await this.backend.remove(slot).catch(() => undefined);
  }

  private async loadHeld(ownerUid: bigint): Promise<void> {
    const slot = this.heldSlot(ownerUid);
    const raw = await this.backend.load(slot).catch(() => undefined);
    if (raw === undefined || this.forgottenAccounts.has(ownerUid)) return;
    try {
      for (const it of JSON.parse(raw) as StoredHeldItem[]) {
        const chatKey = `${ownerUid}:${it.d}`;
        const list = this.heldItemsByChat.get(chatKey) ?? [];
        if (list.some((x) => x.hKey === it.h)) continue;
        list.push({
          hKey: it.h,
          boxHex: it.b,
          seq: it.s,
          raw: fromBase64(it.r),
          userId: BigInt(it.u),
          deviceId: BigInt(it.v),
          waitsFor: it.w,
          heldAtMs: it.t,
        });
        this.heldItemsByChat.set(chatKey, list);
      }
    } catch {
      if (this.isAccountActive(ownerUid)) await quarantineCorruptSlot(this.backend, slot, raw);
    }
  }

  isWaitedFor(ownerUid: bigint, dialogId: bigint, wireHex: string): boolean {
    return Boolean(this.heldItemsByChat.get(`${ownerUid}:${dialogId}`)?.some((it) => it.waitsFor === wireHex));
  }

  async replayAllHeldItems(ownerUid: bigint): Promise<void> {
    for (const chatKey of Array.from(this.heldItemsByChat.keys())) {
      if (chatKey.startsWith(`${ownerUid}:`)) {
        await this.replayHeldItemsForChat(ownerUid, BigInt(chatKey.slice(chatKey.indexOf(':') + 1)));
      }
    }
  }

  /** What waited in a chat is looked at again: after a decision about a device, or when message `wireHex` has come. */
  async replayHeldItemsForChat(ownerUid: bigint, dialogId: bigint, wireHex?: string): Promise<void> {
    if (!this.canPollAccount(ownerUid)) return;
    const chatKey = `${ownerUid}:${dialogId}`;
    const had = this.heldItemsByChat.get(chatKey);
    if (!had || had.length === 0) return;
    const targets = this.allTargetsForDialog(ownerUid, dialogId);
    const gone = new Set<string>();
    for (const entry of this.withoutOldHeld(had)) {
      if (!this.canPollAccount(ownerUid)) break;
      if (wireHex && entry.waitsFor !== wireHex) continue;
      const trust = this.resolveDeviceTrustState(ownerUid, dialogId, entry.userId, entry.deviceId);
      if (trust === 'rejected') {
        this.markHandled(entry.hKey);
      } else if (trust === 'self' || trust === 'trusted') {
        const key = targets.find((t) => t.boxHex === entry.boxHex);
        if (key) await this.handleRawItem(key, entry.seq, entry.raw).catch(() => undefined);
      }
      if (this.handled.has(entry.hKey)) gone.add(entry.hKey);
    }
    const now = this.heldItemsByChat.get(chatKey) ?? [];
    const rest = this.withoutOldHeld(now).filter((it) => !gone.has(it.hKey));
    if (rest.length === now.length) return;
    if (rest.length > 0) {
      this.heldItemsByChat.set(chatKey, rest);
    } else {
      this.heldItemsByChat.delete(chatKey);
    }
    await this.persistHeld(ownerUid).catch(() => undefined);
  }

  private async handleRawItem(key: RelayBoxTarget, seq: number, raw: Uint8Array): Promise<boolean> {
    if (!this.canPollAccount(key.ownerUid)) return false;
    const hKey = `${key.ownerUid}:${key.boxHex}:${seq}`;
    if (this.inFlight.has(hKey)) return false;
    if (this.handled.has(hKey)) return true;

    const v2 = isHiddenRelayItem(raw) ? unhideRelayItem(raw, key.relayKey, key.itemKey) : raw;
    if (!v2) {
      this.markHandled(hKey);
      return true;
    }
    const item = parseRelayItem(v2);
    if (!item) {
      this.markHandled(hKey);
      return true;
    }

    const trust = this.resolveDeviceTrustState(key.ownerUid, key.dialogId, item.userId, item.deviceId);
    const isControl = item.type === RELAY_TYPE_CONTROL;
    if (trust === 'rejected' || (trust === 'excluded' && !isControl)) {
      this.markHandled(hKey);
      return true;
    }

    const isService = isControl || item.type === RELAY_TYPE_HELLO;
    const senderDk = `${item.userId}:${item.deviceId}`;
    const pinnedEd = this.v2Bridge?.getPinnedEd25519(key.ownerUid, key.dialogId, item.userId, item.deviceId)
      ?? this.autoEngine.getPinnedDevice(senderDk)?.ed25519;
    if (pinnedEd && !verifyRelayItem(v2, key.relayKey, pinnedEd)) {
      this.markHandled(hKey);
      return true;
    }
    // A device becomes known only through Telegram, which says whose it is. Until then what it sends waits, and its
    // announcement is not needed: Telegram brings the same.
    if (isControl ? !pinnedEd : trust === 'unknown' || (trust === 'pending' && !isService)) {
      const type = item.envelope.length >= 2 && item.envelope[0] === SPIDER_CONTROL ? item.envelope[1] : 0;
      if (isControl && (type === TYPE_ANNOUNCE_V2 || type === TYPE_ANNOUNCE)) {
        this.markHandled(hKey);
        return true;
      }
      return this.holdItem(hKey, key, seq, raw, item.userId, item.deviceId);
    }
    if (!pinnedEd) {
      this.markHandled(hKey);
      return true;
    }

    this.inFlight.add(hKey);
    try {
      if (item.type === RELAY_TYPE_HELLO) {
        if (item.envelope.length >= 1) {
          await this.capsStore.note(item.userId, item.deviceId, item.envelope[0], key.ownerUid);
          this.v2Bridge?.onPeerCaps?.(key.ownerUid, key.dialogId, item.userId, item.deviceId, item.envelope[0]);
        }
      } else if (item.type === RELAY_TYPE_CONTROL) {
        const wire = wrapBytes(item.envelope);
        if (
          item.envelope.length >= 2
          && item.envelope[0] === SPIDER_CONTROL
          && (item.envelope[1] === TYPE_ANNOUNCE_V2
            || item.envelope[1] === TYPE_KEYS_V2
            || item.envelope[1] === TYPE_VOUCH_V2
            || item.envelope[1] === TYPE_MEMBERS_V2)
          && this.v2Bridge
        ) {
          await this.v2Bridge.onControlV2(key.ownerUid, key.dialogId, item.userId, wire, Number(item.date), key.relayKey);
        } else {
          await this.autoEngine.onControlMessage(
            key.ownerUid, key.dialogId, item.userId, wire, item.date, 0n, true, key.relayKey,
          );
        }
      } else if (item.type === RELAY_TYPE_MESSAGE) {
        const wire = wrapBytes(item.envelope);
        const wid = wireIdHex(wire);
        const localId = this.allocateLocalId(key.ownerUid, wid);
        await this.callbacks.onRelayMessage?.({
          ownerUid: key.ownerUid,
          dialogId: key.dialogId,
          key: key.legacyKey,
          boxTarget: key,
          localId,
          wire,
          wireId: wid,
          item,
          relayOnly: (item.flags & RELAY_FLAG_RELAY_ONLY) !== 0,
        });
      } else if (item.type === RELAY_TYPE_EDIT && item.replyWire) {
        const newWire = wrapBytes(item.envelope);
        const target = toHex(item.replyWire);
        if (await this.callbacks.onRelayEdit?.(key.ownerUid, key.dialogId, target, newWire, item) === 'wait') {
          return await this.holdItem(hKey, key, seq, raw, item.userId, item.deviceId, target);
        }
      } else if (item.type === RELAY_TYPE_DELETE) {
        const ids = splitWireIds(item.envelope);
        if (ids.length > 0) {
          await this.callbacks.onRelayDelete?.(
            key.ownerUid, key.dialogId, ids, item.userId, (item.flags & RELAY_FLAG_CONTENT) !== 0,
          );
        }
      } else if (item.type === RELAY_TYPE_READ) {
        const ids = splitWireIds(item.envelope);
        if (ids.length > 0) {
          await this.callbacks.onRelayRead?.(
            key.ownerUid, key.dialogId, ids, item.userId, (item.flags & RELAY_FLAG_CONTENT) !== 0,
          );
        }
      } else if (item.type === RELAY_TYPE_REACTION && item.replyWire) {
        const reacts = unpackRelayReactions(item.envelope);
        if (reacts) {
          const target = toHex(item.replyWire);
          if (await this.callbacks.onRelayReaction?.(key.ownerUid, key.dialogId, target, item.userId, reacts) === 'wait') {
            return await this.holdItem(hKey, key, seq, raw, item.userId, item.deviceId, target);
          }
        }
      } else if (item.type === RELAY_TYPE_BOARD) {
        await this.callbacks.onRelayBoard?.(key.ownerUid, key.dialogId, item.userId, Number(item.date), item.envelope);
      }
    } catch {
      return false;
    } finally {
      this.inFlight.delete(hKey);
    }

    if (!this.canPollAccount(key.ownerUid)) return false;
    this.markHandled(hKey);
    return true;
  }
}

function v2BoxToTarget(ownerUid: bigint, dialogId: bigint, b: V2RelayBox): RelayBoxTarget {
  return {
    ownerUid,
    dialogId,
    boxHex: toHex(sha256(b.relayKey)).slice(0, 16),
    relayKey: b.relayKey,
    itemKey: b.relayItemKey,
    isV2: true,
    epochHex: b.epochHex,
  };
}

function v1KeyToTarget(k: SpiderChatKey): RelayBoxTarget {
  return {
    ownerUid: k.ownerUid,
    dialogId: k.dialogId,
    boxHex: k.boxHex,
    relayKey: k.relayKey,
    itemKey: k.itemKey,
    isV2: false,
    legacyKey: k,
  };
}

function splitWireIds(buf: Uint8Array): string[] {
  const out: string[] = [];
  for (let i = 0; i + 16 <= buf.length; i += 16) {
    out.push(toHex(buf.subarray(i, i + 16)));
  }
  return out;
}
