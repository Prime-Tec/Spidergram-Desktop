/**
 * SpiderRelay engine: Yandex Cloud backup channel ("запасной канал") for encrypted chats
 * when Telegram is unreachable (or as a mirror so peers without VPN receive messages).
 *
 * Strictly honors Android SpiderRelay.java (808ec7f3) polling intervals — NEVER polls more
 * frequently than Android to stay within the Yandex Cloud YDB free tier.
 */
import { fromBase64, toBase64, toHex } from '../core/bytes';
import { DESKTOP_CAPS_LEVEL, type SpiderCapsStore } from '../core/caps';
import { randomBytes } from '../core/crypto';
import type { SecureStoreBackend, SpiderChatKey, SpiderKeyStore } from '../core/keys';
import {
  deriveRelayDeviceName, hideRelayItem, isHiddenRelayItem, LIVE_NO_TELEGRAM, LIVE_QUIET,
  OBJECT_ID_BYTES, openRelayLive, packRelayReactions, parseRelayItem, RELAY_FLAG_CONTENT,
  RELAY_FLAG_RELAY_ONLY, RELAY_TYPE_BOARD, RELAY_TYPE_CONTROL, RELAY_TYPE_DELETE, RELAY_TYPE_EDIT,
  RELAY_TYPE_HELLO, RELAY_TYPE_MESSAGE, RELAY_TYPE_REACTION, RELAY_TYPE_READ, type RelayItem,
  type RelayLive, type RelayReaction, sealRelayItem, sealRelayLive, unhideRelayItem,
  unpackRelayReactions, verifyRelayItem, wireIdHex,
} from '../core/relayCodec';
import { wrapBytes } from '../core/codec';
import { relayHttpGetBytes, relayHttpPost, relayHttpPutBytes } from '../desktop/bridge';
import type { SpiderAutoEngine } from './auto';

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

const RELAY_STATE_SLOT = 'spider_relay_v1';

export interface RelayDeliveredMessage {
  ownerUid: bigint;
  dialogId: bigint;
  key: SpiderChatKey;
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

export interface RelayCallbacks {
  onRelayMessage?(msg: RelayDeliveredMessage): void;
  onRelayEdit?(ownerUid: bigint, dialogId: bigint, replyWireHex: string, newWire: string, item: RelayItem): void;
  onRelayDelete?(ownerUid: bigint, dialogId: bigint, wireIds: string[], senderUid: bigint): void;
  onRelayRead?(ownerUid: bigint, dialogId: bigint, wireIds: string[], readerUid: bigint, contentRead: boolean): void;
  onRelayReaction?(ownerUid: bigint, dialogId: bigint, replyWireHex: string, senderUid: bigint, reactions: RelayReaction[]): void;
  onRelayBoard?(ownerUid: bigint, dialogId: bigint, senderUid: bigint, date: number, envelope: Uint8Array): void;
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
  nextLocalId: number;
  wireToLocal: Record<string, number>;
}

export interface RelayHttpClient {
  post(url: string, bodyJson: string): Promise<{ status: number; body: string }>;
  putBytes(url: string, data: Uint8Array): Promise<number>;
  getBytes(url: string): Promise<Uint8Array>;
}

const DEFAULT_HTTP_CLIENT: RelayHttpClient = {
  post: relayHttpPost,
  putBytes: relayHttpPutBytes,
  getBytes: relayHttpGetBytes,
};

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

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(RELAY_STATE_SLOT);
    if (raw) {
      try {
        const s = JSON.parse(raw) as StoredRelayState;
        if (s.cursors) {
          for (const [k, v] of Object.entries(s.cursors)) this.cursors.set(k, v);
        }
        if (s.helloSent) {
          for (const k of s.helloSent) this.helloSent.add(k);
        }
        if (typeof s.nextLocalId === 'number' && s.nextLocalId < 0) {
          this.nextLocalId = s.nextLocalId;
        }
        if (s.wireToLocal) {
          for (const [k, v] of Object.entries(s.wireToLocal)) this.wireToLocal.set(k, v);
        }
      } catch {
        // Ignore corrupted relay cursor state
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    // Cap wireToLocal map at 4000 entries
    const wireEntries = Array.from(this.wireToLocal.entries()).slice(-4000);
    const out: StoredRelayState = {
      cursors: Object.fromEntries(this.cursors.entries()),
      helloSent: Array.from(this.helloSent).slice(-500),
      nextLocalId: this.nextLocalId,
      wireToLocal: Object.fromEntries(wireEntries),
    };
    await this.backend.save(RELAY_STATE_SLOT, JSON.stringify(out));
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
    const prevDialog = this.activeDialogId;
    if (opts.ownerUid !== undefined) this.activeOwnerUid = opts.ownerUid;
    if (opts.openDialogId !== undefined) this.activeDialogId = opts.openDialogId;
    if (opts.telegramConnected !== undefined) this.telegramConnected = opts.telegramConnected;
    if (opts.windowFocused !== undefined) this.windowFocused = opts.windowFocused;

    if (opts.openDialogId !== undefined && opts.openDialogId !== prevDialog && opts.openDialogId !== 0n) {
      this.rescheduleSoon();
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
      && this.keyStore.keysForChat(this.activeOwnerUid, this.activeDialogId).length > 0;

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
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }

  private rescheduleSoon(): void {
    if (!this.running) return;
    const since = Date.now() - this.lastPollMs;
    const delay = Math.max(0, RELAY_MIN_GAP_MS - since);
    this.schedule(delay);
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

  /** Posts a v3 hidden relay item for the given chat key. */
  async sendItem(key: SpiderChatKey, item: RelayItem, ttlDays?: number): Promise<number | undefined> {
    await this.load();
    const id = this.autoEngine.getIdentity(key.ownerUid);
    if (!id) return undefined;
    const v2 = sealRelayItem(item, key.relayKey, id.ed25519Private);
    const v3 = hideRelayItem(v2, key.relayKey, key.itemKey);
    const payload: Record<string, unknown> = {
      op: 'send',
      k: toBase64(key.relayKey),
      d: toBase64(v3),
    };
    if (ttlDays !== undefined) payload.ttl = ttlDays;
    const res = await this.http.post(this.url, JSON.stringify(payload));
    if (res.status !== 200) {
      throw new Error(`relay send HTTP ${res.status}`);
    }
    this.lastActivitySec = Math.floor(Date.now() / 1000);
    const json = JSON.parse(res.body) as { seq?: number };
    return json.seq;
  }

  /** Sends TYPE_HELLO announcing our honest DESKTOP_CAPS_LEVEL once per chat key. */
  async sendHelloIfNeeded(key: SpiderChatKey): Promise<void> {
    const hk = `${key.ownerUid}:${key.boxHex}:${DESKTOP_CAPS_LEVEL}`;
    if (this.helloSent.has(hk)) return;
    const id = this.autoEngine.getIdentity(key.ownerUid);
    if (!id) return;
    try {
      await this.sendItem(key, {
        type: RELAY_TYPE_HELLO,
        flags: 0,
        userId: id.bundle.userId,
        deviceId: id.bundle.deviceId,
        date: BigInt(Math.floor(Date.now() / 1000)),
        topicId: 0n,
        replyTo: 0,
        envelope: new Uint8Array([DESKTOP_CAPS_LEVEL]),
      });
      this.helloSent.add(hk);
      await this.persist();
    } catch {
      // Retry next poll
    }
  }

  /** Sends a live typing/presence packet (unlogged, 90s TTL). */
  async sendLive(key: SpiderChatKey, action: number, topicId: bigint, quiet = false): Promise<void> {
    const id = this.autoEngine.getIdentity(key.ownerUid);
    if (!id) return;
    let flags = 0;
    if (!this.telegramConnected) flags |= LIVE_NO_TELEGRAM;
    if (quiet) flags |= LIVE_QUIET;
    const raw = sealRelayLive({
      userId: id.bundle.userId,
      deviceId: id.bundle.deviceId,
      flags,
      action,
      topicId,
    }, key.relayKey, key.itemKey);
    const dev = deriveRelayDeviceName(id.bundle.deviceId, key.relayKey);
    await this.http.post(this.url, JSON.stringify({
      op: 'live',
      k: toBase64(key.relayKey),
      dev,
      d: toBase64(raw),
    }));
  }

  /** Sends encrypted reactions over the backup channel. */
  async sendReactions(
    key: SpiderChatKey,
    topicId: bigint,
    replyWire: Uint8Array,
    reactions: readonly RelayReaction[],
  ): Promise<void> {
    const id = this.autoEngine.getIdentity(key.ownerUid);
    if (!id) return;
    await this.sendItem(key, {
      type: RELAY_TYPE_REACTION,
      flags: 0,
      userId: id.bundle.userId,
      deviceId: id.bundle.deviceId,
      date: BigInt(Math.floor(Date.now() / 1000)),
      topicId,
      replyTo: 0,
      replyWire,
      envelope: packRelayReactions(reactions),
    });
  }

  /** Sends TYPE_READ acknowledgement for relay messages. */
  async sendRead(
    key: SpiderChatKey,
    topicId: bigint,
    wireIds: readonly Uint8Array[],
    contentRead = false,
  ): Promise<void> {
    const id = this.autoEngine.getIdentity(key.ownerUid);
    if (!id || wireIds.length === 0) return;
    const flat = new Uint8Array(wireIds.length * 16);
    wireIds.forEach((w, i) => flat.set(w.subarray(0, 16), i * 16));
    await this.sendItem(key, {
      type: RELAY_TYPE_READ,
      flags: contentRead ? RELAY_FLAG_CONTENT : 0,
      userId: id.bundle.userId,
      deviceId: id.bundle.deviceId,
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
  async pollTick(): Promise<void> {
    if (this.pollInFlight) return;
    const nowMs = Date.now();
    if (nowMs - this.lastPollMs < RELAY_MIN_GAP_MS) {
      this.schedule(this.computeNextDelayMs(nowMs));
      return;
    }
    await this.load();
    this.pollInFlight = true;
    this.lastPollMs = nowMs;
    try {
      const keysToPoll = this.selectBoxesToPoll(nowMs);
      if (keysToPoll.length === 0) {
        return;
      }

      // Send TYPE_HELLO once per active key
      for (const k of keysToPoll) {
        if (k.dialogId === this.activeDialogId) {
          void this.sendHelloIfNeeded(k);
        }
      }

      for (let i = 0; i < keysToPoll.length; i += RELAY_MAX_BOXES) {
        const batch = keysToPoll.slice(i, i + RELAY_MAX_BOXES);
        await this.pollBatch(batch);
      }
      this.failures = 0;
      this.lastAnswerUnix = Math.floor(Date.now() / 1000);
      this.lastError = undefined;
      this.callbacks.onStatusChanged?.(this.getStatus());
    } catch (err) {
      this.failures++;
      this.lastError = err instanceof Error ? err.message : String(err);
      this.callbacks.onStatusChanged?.(this.getStatus());
    } finally {
      this.pollInFlight = false;
      if (this.running) {
        this.schedule(this.computeNextDelayMs(Date.now()));
      }
    }
  }

  private selectBoxesToPoll(nowMs: number): SpiderChatKey[] {
    if (this.activeOwnerUid === 0n) return [];
    const sweepInterval = this.telegramConnected ? RELAY_SWEEP_UP_MS : RELAY_SWEEP_DOWN_MS;
    const doSweep = this.sweepNow || (nowMs - this.lastSweepMs >= sweepInterval);
    this.pollCount++;
    const includeOld = (this.pollCount % RELAY_OLD_BOX_EVERY) === 0;

    const chats = doSweep
      ? this.keyStore.listChats(this.activeOwnerUid)
      : (this.activeDialogId !== 0n ? [this.activeDialogId] : []);

    if (doSweep) {
      this.sweepNow = false;
      this.lastSweepMs = nowMs;
    }

    const out: SpiderChatKey[] = [];
    for (const did of chats) {
      const keys = this.keyStore.keysForChat(this.activeOwnerUid, did);
      const limit = includeOld ? Math.min(RELAY_KEYS_PER_CHAT, keys.length) : Math.min(1, keys.length);
      for (let i = 0; i < limit; i++) {
        out.push(keys[i]);
      }
    }
    return out;
  }

  private async pollBatch(batch: readonly SpiderChatKey[]): Promise<void> {
    const reqBoxes = batch.map((k) => ({
      k: toBase64(k.relayKey),
      after: this.cursors.get(`${k.ownerUid}:${k.boxHex}`) ?? 0,
    }));
    const res = await this.http.post(this.url, JSON.stringify({ op: 'poll', boxes: reqBoxes }));
    if (res.status !== 200) {
      throw new Error(`relay poll HTTP ${res.status}`);
    }
    const body = JSON.parse(res.body) as {
      boxes?: Array<{
        last?: number;
        upto?: number;
        items?: Array<{ s: number; d: string }>;
        live?: Array<[number, string]>;
      }>;
    };
    const respBoxes = body.boxes ?? [];
    let cursorsChanged = false;

    for (let i = 0; i < batch.length && i < respBoxes.length; i++) {
      const key = batch[i];
      const boxResp = respBoxes[i];
      const cKey = `${key.ownerUid}:${key.boxHex}`;
      let cursor = this.cursors.get(cKey) ?? 0;

      if (typeof boxResp.upto === 'number' && boxResp.upto > cursor) {
        cursor = boxResp.upto;
        cursorsChanged = true;
      }

      if (boxResp.items && boxResp.items.length > 0) {
        this.lastActivitySec = Math.floor(Date.now() / 1000);
        for (const entry of boxResp.items) {
          if (entry.s > cursor) {
            cursor = entry.s;
            cursorsChanged = true;
          }
          await this.handleRawItem(key, entry.s, fromBase64(entry.d));
        }
      }

      if (typeof boxResp.last === 'number' && boxResp.last > cursor && (!boxResp.items || boxResp.items.length === 0)) {
        cursor = boxResp.last;
        cursorsChanged = true;
      }

      this.cursors.set(cKey, cursor);

      if (boxResp.live && boxResp.live.length > 0) {
        const selfId = this.autoEngine.getIdentity(key.ownerUid);
        for (const [age, b64] of boxResp.live) {
          const live = openRelayLive(fromBase64(b64), key.relayKey, key.itemKey);
          if (live && (!selfId || live.deviceId !== selfId.bundle.deviceId)) {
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
      await this.persist();
    }
  }

  private async handleRawItem(key: SpiderChatKey, seq: number, raw: Uint8Array): Promise<void> {
    const hKey = `${key.ownerUid}:${key.boxHex}:${seq}`;
    if (this.handled.has(hKey)) return;
    this.handled.add(hKey);
    if (this.handled.size > 4000) {
      const first = this.handled.values().next().value;
      if (first) this.handled.delete(first);
    }

    const v2 = isHiddenRelayItem(raw) ? unhideRelayItem(raw, key.relayKey, key.itemKey) : raw;
    if (!v2) return;
    const item = parseRelayItem(v2);
    if (!item) return;

    // Verify Ed25519 signature against pinned device key
    const senderDk = `${item.userId}:${item.deviceId}`;
    const pinned = this.autoEngine.getPinnedDevice(senderDk);
    if (!pinned || !verifyRelayItem(v2, key.relayKey, pinned.ed25519)) {
      return;
    }

    if (item.type === RELAY_TYPE_HELLO) {
      if (item.envelope.length >= 1) {
        await this.capsStore.note(item.userId, item.deviceId, item.envelope[0]);
      }
      return;
    }

    if (item.type === RELAY_TYPE_CONTROL) {
      const wire = wrapBytes(item.envelope);
      await this.autoEngine.onControlMessage(key.ownerUid, key.dialogId, item.userId, wire, item.date);
      return;
    }

    if (item.type === RELAY_TYPE_MESSAGE) {
      const wire = wrapBytes(item.envelope);
      const wid = wireIdHex(wire);
      const localId = this.allocateLocalId(key.ownerUid, wid);
      this.callbacks.onRelayMessage?.({
        ownerUid: key.ownerUid,
        dialogId: key.dialogId,
        key,
        localId,
        wire,
        wireId: wid,
        item,
        relayOnly: (item.flags & RELAY_FLAG_RELAY_ONLY) !== 0,
      });
      return;
    }

    if (item.type === RELAY_TYPE_EDIT && item.replyWire) {
      const newWire = wrapBytes(item.envelope);
      this.callbacks.onRelayEdit?.(key.ownerUid, key.dialogId, toHex(item.replyWire), newWire, item);
      return;
    }

    if (item.type === RELAY_TYPE_DELETE) {
      const ids = splitWireIds(item.envelope);
      if (ids.length > 0) {
        this.callbacks.onRelayDelete?.(key.ownerUid, key.dialogId, ids, item.userId);
      }
      return;
    }

    if (item.type === RELAY_TYPE_READ) {
      const ids = splitWireIds(item.envelope);
      if (ids.length > 0) {
        this.callbacks.onRelayRead?.(
          key.ownerUid, key.dialogId, ids, item.userId, (item.flags & RELAY_FLAG_CONTENT) !== 0,
        );
      }
      return;
    }

    if (item.type === RELAY_TYPE_REACTION && item.replyWire) {
      const reacts = unpackRelayReactions(item.envelope);
      if (reacts) {
        this.callbacks.onRelayReaction?.(key.ownerUid, key.dialogId, toHex(item.replyWire), item.userId, reacts);
      }
      return;
    }

    if (item.type === RELAY_TYPE_BOARD) {
      this.callbacks.onRelayBoard?.(key.ownerUid, key.dialogId, item.userId, Number(item.date), item.envelope);
    }
  }
}

function splitWireIds(buf: Uint8Array): string[] {
  const out: string[] = [];
  for (let i = 0; i + 16 <= buf.length; i += 16) {
    out.push(toHex(buf.subarray(i, i + 16)));
  }
  return out;
}
