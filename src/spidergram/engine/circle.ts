/**
 * "Premium for Spidergram peers" (v2.3): SpiderCircle, SpiderLook, SpiderNotes, SpiderWalls.
 * Ported byte-for-byte from Android SpiderCircle.java, SpiderLook.java, SpiderNotes.java (commit 808ec7f3).
 *
 * Uses the existing Yandex Cloud relay endpoint (never polls more frequently than Android: 60s idle / 20s active).
 * Keys for the circle (Ed25519 signing + X25519 opening) are separate from chat encryption keys and stored via DPAPI.
 */
import {
  asciiBytes, be64, BeReader, BeWriter, concatBytes, fromBase64, readBe64, toBase64, toBase64UrlNoPad, toHex,
} from '../core/bytes';
import { aeadOpen, aeadSeal, hkdfSha256, KEY_BYTES, NONCE_BYTES, randomBytes, sha256, TAG_BYTES } from '../core/crypto';
import type { SecureStoreBackend } from '../core/keys';
import { ed25519Generate, ed25519Sign, ed25519Verify, x25519Agree, x25519Generate } from '../core/pq';
import { relayHttpPost } from '../desktop/bridge';
import { SPIDER_RELAY_URL } from './relay';

const CIRCLE_SLOT = 'spider_circle_v1';
const LOOK_SLOT = 'spider_look_v1';

// Protocol constants (verified against Android 808ec7f3)
export const NOTE_KIND_REACTION = 1;
export const NOTE_KIND_EMOJI = 2;
export const NOTE_KIND_EFFECT = 3;
export const NOTE_KIND_WALLPAPER = 4;

const NOTE_BOX_COMMON = 1;
const NOTE_BOX_LETTER = 2;
const NOTE_VERSION = 1;
const NOTE_TAG_BYTES = 16;
const NOTE_SIG_BYTES = 64;
const NOTE_WRAPPED_BYTES = KEY_BYTES + TAG_BYTES; // 48
const NOTE_MAX_READERS = 16;

const LOOK_VERSION = 1;
const LOOK_TLV_STATUS = 1;
const LOOK_TLV_NAME = 2;
const LOOK_TLV_PROFILE = 3;

const CIRCLE_DEVICE_BYTES = 8 + 4 + 32 + 32; // 76 bytes per device record in "who"
const CIRCLE_POLL_IDLE_MS = 60_000;
const CIRCLE_POLL_OPEN_MS = 20_000;

export interface CircleIdentity {
  uid: bigint;
  device: bigint;
  signing: Uint8Array;
  signingPublic: Uint8Array;
  opening: Uint8Array;
  openingPublic: Uint8Array;
  joinedAt: number;
}

export interface CirclePeerDevice {
  deviceId: bigint;
  joinedAt: number;
  signingPublic: Uint8Array;
  openingPublic: Uint8Array;
}

export interface SpiderLookData {
  at: bigint;
  status: bigint;
  until: number;
  nameColor: number;
  nameIcon: bigint;
  profileColor: number;
  profileIcon: bigint;
}

export interface SpiderNoteRecord {
  author: bigint;
  device: bigint;
  date: number;
  content: bigint;
  kind: number;
  data: Uint8Array;
  signed: Uint8Array;
  signature: Uint8Array;
}

export interface CirclePeerCard {
  uid: bigint;
  devices: CirclePeerDevice[];
  look?: SpiderLookData;
}

// ---- Hash & Identity Helpers (100% compatible with SpiderCircle.java) ----

export function circlePersonOf(uid: bigint): Uint8Array {
  return sha256(asciiBytes('spidergram/people/1'), be64(uid)).slice(0, 16);
}

export function circleBucketOf(person: Uint8Array): number {
  return (((person[0] & 0xff) << 8) | (person[1] & 0xff)) >>> 5;
}

export function circleDeviceHex(device: bigint): string {
  return toHex(be64(device));
}

export function circleJoinStartParam(me: CircleIdentity): string {
  const digest = sha256(asciiBytes('spidergram/join/1'), be64(me.device), me.signingPublic, me.openingPublic);
  return toBase64UrlNoPad(digest);
}

function signWithMe(me: CircleIdentity, domain: string, ...parts: Uint8Array[]): Uint8Array {
  return ed25519Sign(me.signing, concatBytes(asciiBytes(domain), ...parts));
}

// ---- SpiderLook wire codec (matches SpiderLook.java verbatim) ----

export function packSpiderLook(look: SpiderLookData): Uint8Array {
  const out = new BeWriter(9 + 3 * 16);
  out.putByte(LOOK_VERSION);
  out.putInt64(look.at);
  if (look.status !== 0n) {
    out.putByte(LOOK_TLV_STATUS);
    out.putByte(look.until === 0 ? 8 : 12);
    out.putInt64(look.status);
    if (look.until !== 0) out.putInt32(look.until);
  }
  if (look.nameColor >= 0 || look.nameIcon !== 0n) {
    out.putByte(LOOK_TLV_NAME).putByte(12).putInt32(look.nameColor).putInt64(look.nameIcon);
  }
  if (look.profileColor >= 0 || look.profileIcon !== 0n) {
    out.putByte(LOOK_TLV_PROFILE).putByte(12).putInt32(look.profileColor).putInt64(look.profileIcon);
  }
  return out.sliceWritten();
}

export function parseSpiderLook(bytes: Uint8Array | undefined): SpiderLookData | undefined {
  if (!bytes || bytes.length < 9 || bytes[0] !== LOOK_VERSION) return undefined;
  try {
    const r = new BeReader(bytes, 1);
    const at = r.getInt64();
    const look: SpiderLookData = {
      at,
      status: 0n,
      until: 0,
      nameColor: -1,
      nameIcon: 0n,
      profileColor: -1,
      profileIcon: 0n,
    };
    while (r.remaining >= 2) {
      const kind = r.getByte();
      const len = r.getByte();
      if (len > r.remaining) return undefined;
      const body = r.take(len);
      const br = new BeReader(body);
      if (kind === LOOK_TLV_STATUS && (len === 8 || len === 12)) {
        look.status = br.getInt64();
        look.until = len === 12 ? br.getInt32() : 0;
      } else if (kind === LOOK_TLV_NAME && len === 12) {
        look.nameColor = br.getInt32();
        look.nameIcon = br.getInt64();
      } else if (kind === LOOK_TLV_PROFILE && len === 12) {
        look.profileColor = br.getInt32();
        look.profileIcon = br.getInt64();
      }
    }
    return look;
  } catch {
    return undefined;
  }
}

export function parseCircleDevices(bytes: Uint8Array): CirclePeerDevice[] {
  const devices: CirclePeerDevice[] = [];
  if (bytes.length < CIRCLE_DEVICE_BYTES) return devices;
  const r = new BeReader(bytes);
  while (r.remaining >= CIRCLE_DEVICE_BYTES) {
    const deviceId = r.getInt64();
    const joinedAt = r.getInt32();
    const signingPublic = r.take(32);
    const openingPublic = r.take(32);
    devices.push({ deviceId, joinedAt, signingPublic, openingPublic });
  }
  return devices;
}

// ---- SpiderNotes wire codec (matches SpiderNotes.java verbatim) ----

export function deriveNoteAboutSecret(seedBytes: Uint8Array): { tag: Uint8Array; key: Uint8Array } {
  const secret = sha256(asciiBytes('spidergram/note/1'), seedBytes);
  const tag = secret.slice(0, NOTE_TAG_BYTES);
  const key = hkdfSha256(secret.slice(NOTE_TAG_BYTES, 32), new Uint8Array(0), asciiBytes('spidergram/note/1/key'), KEY_BYTES);
  return { tag, key };
}

export function packSpiderNote(
  note: { author: bigint; device: bigint; date: number; content: bigint; kind: number; data: Uint8Array },
  tag: Uint8Array,
  me: CircleIdentity,
): Uint8Array {
  const minSize = 1 + 8 + 8 + 4 + 8 + 1 + 2 + note.data.length;
  const paddedSize = Math.ceil(minSize / 32) * 32;
  const w = new BeWriter(paddedSize);
  w.putByte(NOTE_VERSION)
    .putInt64(note.author)
    .putInt64(note.device)
    .putInt32(note.date)
    .putInt64(note.content)
    .putByte(note.kind)
    .putByte((note.data.length >>> 8) & 0xff)
    .putByte(note.data.length & 0xff)
    .putBytes(note.data);
  const body = w.array(); // Zero-padded to paddedSize
  const sig = note.author < 0n
    ? new Uint8Array(NOTE_SIG_BYTES)
    : signWithMe(me, 'spidergram/about/1', tag, body);
  return concatBytes(body, sig);
}

export function unpackSpiderNote(raw: Uint8Array | undefined): SpiderNoteRecord | undefined {
  if (!raw || raw.length <= NOTE_SIG_BYTES + 32) return undefined;
  try {
    const bodyLen = raw.length - NOTE_SIG_BYTES;
    const signed = raw.slice(0, bodyLen);
    const signature = raw.slice(bodyLen);
    const r = new BeReader(signed);
    if (r.getByte() !== NOTE_VERSION) return undefined;
    const author = r.getInt64();
    const device = r.getInt64();
    const date = r.getInt32();
    const content = r.getInt64();
    const kind = r.getByte();
    const dataLen = ((r.getByte() << 8) | r.getByte()) & 0xffff;
    if (dataLen > r.remaining) return undefined;
    const data = r.take(dataLen);
    return { author, device, date, content, kind, data, signed, signature };
  } catch {
    return undefined;
  }
}

export function verifySpiderNoteSignature(note: SpiderNoteRecord, tag: Uint8Array, signingPublic: Uint8Array): boolean {
  if (note.author < 0n) return true;
  return ed25519Verify(signingPublic, concatBytes(asciiBytes('spidergram/about/1'), tag, note.signed), note.signature);
}

export function sealCommonNote(tag: Uint8Array, key: Uint8Array, packedNote: Uint8Array): Uint8Array {
  const nonce = randomBytes(NONCE_BYTES);
  const ct = aeadSeal(key, nonce, packedNote, tag);
  return concatBytes(new Uint8Array([NOTE_BOX_COMMON]), tag, nonce, ct);
}

export function openCommonNote(tag: Uint8Array, key: Uint8Array, sealed: Uint8Array): Uint8Array | undefined {
  const headerLen = 1 + NOTE_TAG_BYTES + NONCE_BYTES;
  if (sealed.length <= headerLen + TAG_BYTES || sealed[0] !== NOTE_BOX_COMMON) return undefined;
  try {
    const nonce = sealed.slice(1 + NOTE_TAG_BYTES, headerLen);
    const ct = sealed.slice(headerLen);
    return aeadOpen(key, nonce, ct, tag);
  } catch {
    return undefined;
  }
}

function wrapLetterKey(shared: Uint8Array, senderPub: Uint8Array, readerPub: Uint8Array): Uint8Array {
  return hkdfSha256(shared, concatBytes(senderPub, readerPub), asciiBytes('spidergram/note/1/letter'), KEY_BYTES);
}

export function sealLetterNote(readerOpeningPubs: readonly Uint8Array[], tag: Uint8Array, packedNote: Uint8Array): Uint8Array {
  const once = x25519Generate();
  const symKey = randomBytes(KEY_BYTES);
  const n = Math.min(NOTE_MAX_READERS, readerOpeningPubs.length);
  const places = Math.min(NOTE_MAX_READERS, Math.ceil(Math.max(1, n) / 4) * 4);
  const zeroNonce = new Uint8Array(NONCE_BYTES);

  const header = new BeWriter(1 + 32 + 1 + places * NOTE_WRAPPED_BYTES);
  header.putByte(NOTE_BOX_LETTER).putBytes(once.publicKey).putByte(places);
  for (let i = 0; i < places; i++) {
    if (i < n) {
      const shared = x25519Agree(once.privateKey, readerOpeningPubs[i]);
      const wk = wrapLetterKey(shared, once.publicKey, readerOpeningPubs[i]);
      header.putBytes(aeadSeal(wk, zeroNonce, symKey, new Uint8Array(0)));
    } else {
      header.putBytes(randomBytes(NOTE_WRAPPED_BYTES));
    }
  }
  const nonce = randomBytes(NONCE_BYTES);
  const ct = aeadSeal(symKey, nonce, concatBytes(tag, packedNote), once.publicKey);
  return concatBytes(header.array(), nonce, ct);
}

export function openLetterNote(me: CircleIdentity, sealed: Uint8Array): { tag: Uint8Array; noteBytes: Uint8Array } | undefined {
  if (sealed.length < 1 + 32 + 1 + NOTE_WRAPPED_BYTES + NONCE_BYTES + TAG_BYTES || sealed[0] !== NOTE_BOX_LETTER) {
    return undefined;
  }
  try {
    const r = new BeReader(sealed, 1);
    const senderPub = r.take(32);
    const places = r.getByte();
    if (places <= 0 || places > NOTE_MAX_READERS || r.remaining < places * NOTE_WRAPPED_BYTES + NONCE_BYTES + TAG_BYTES) {
      return undefined;
    }
    const wk = wrapLetterKey(x25519Agree(me.opening, senderPub), senderPub, me.openingPublic);
    const zeroNonce = new Uint8Array(NONCE_BYTES);
    let symKey: Uint8Array | undefined;
    for (let i = 0; i < places; i++) {
      const wrapped = r.take(NOTE_WRAPPED_BYTES);
      if (!symKey) {
        try {
          symKey = aeadOpen(wk, zeroNonce, wrapped, new Uint8Array(0));
        } catch {
          // Meant for another device
        }
      }
    }
    if (!symKey) return undefined;
    const nonce = r.take(NONCE_BYTES);
    const ct = r.take(r.remaining);
    const opened = aeadOpen(symKey, nonce, ct, senderPub);
    if (opened.length <= NOTE_TAG_BYTES + NOTE_SIG_BYTES) return undefined;
    return {
      tag: opened.slice(0, NOTE_TAG_BYTES),
      noteBytes: opened.slice(NOTE_TAG_BYTES),
    };
  } catch {
    return undefined;
  }
}

// ---- SpiderCircle Engine ----

interface PersistedCircleState {
  enabled: boolean;
  cursor: number;
  identities: Record<string, {
    device: string;
    signing: string;
    signingPublic: string;
    opening: string;
    openingPublic: string;
    joinedAt: number;
  }>;
}

export class SpiderCircleEngine {
  private readonly backend: SecureStoreBackend;
  private enabled = true;
  private cursor = 0;
  private readonly identities = new Map<string, CircleIdentity>();
  private readonly cards = new Map<string, CirclePeerCard>();
  private readonly ownLooks = new Map<string, SpiderLookData>();
  private readonly wallsByChat = new Map<string, string>();
  private loaded = false;
  private pollTimer: ReturnType<typeof setTimeout> | undefined;
  private activeOwnerUid = 0n;
  private onUpdateCb?: () => void;

  constructor(backend: SecureStoreBackend, onUpdate?: () => void) {
    this.backend = backend;
    this.onUpdateCb = onUpdate;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(CIRCLE_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Partial<PersistedCircleState>;
        this.enabled = parsed.enabled !== false;
        this.cursor = typeof parsed.cursor === 'number' ? parsed.cursor : 0;
        for (const [uidStr, v] of Object.entries(parsed.identities || {})) {
          this.identities.set(uidStr, {
            uid: BigInt(uidStr),
            device: BigInt(v.device),
            signing: fromBase64(v.signing),
            signingPublic: fromBase64(v.signingPublic),
            opening: fromBase64(v.opening),
            openingPublic: fromBase64(v.openingPublic),
            joinedAt: v.joinedAt || 0,
          });
        }
      } catch {
        // Ignore corrupted circle state
      }
    }
    const lookRaw = await this.backend.load(LOOK_SLOT);
    if (lookRaw) {
      try {
        const parsed = JSON.parse(lookRaw) as Record<string, string>;
        for (const [uidStr, b64] of Object.entries(parsed)) {
          const look = parseSpiderLook(fromBase64(b64));
          if (look) this.ownLooks.set(uidStr, look);
        }
      } catch {
        // Ignore corrupted looks
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    const ids: PersistedCircleState['identities'] = {};
    for (const [k, v] of this.identities.entries()) {
      ids[k] = {
        device: v.device.toString(),
        signing: toBase64(v.signing),
        signingPublic: toBase64(v.signingPublic),
        opening: toBase64(v.opening),
        openingPublic: toBase64(v.openingPublic),
        joinedAt: v.joinedAt,
      };
    }
    const state: PersistedCircleState = {
      enabled: this.enabled,
      cursor: this.cursor,
      identities: ids,
    };
    await this.backend.save(CIRCLE_SLOT, JSON.stringify(state));
  }

  private async persistLooks(): Promise<void> {
    const out: Record<string, string> = {};
    for (const [k, v] of this.ownLooks.entries()) {
      out[k] = toBase64(packSpiderLook(v));
    }
    await this.backend.save(LOOK_SLOT, JSON.stringify(out));
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  async setEnabled(next: boolean): Promise<void> {
    await this.load();
    this.enabled = next;
    await this.persist();
    if (!next) this.stopPolling();
    this.onUpdateCb?.();
  }

  async ensureIdentity(uid: bigint): Promise<CircleIdentity> {
    await this.load();
    const k = uid.toString();
    let me = this.identities.get(k);
    if (!me) {
      const ed = ed25519Generate();
      const x = x25519Generate();
      const dev = readBe64(randomBytes(8), 0);
      me = {
        uid,
        device: dev === 0n ? 1n : dev,
        signing: ed.privateKey,
        signingPublic: ed.publicKey,
        opening: x.privateKey,
        openingPublic: x.publicKey,
        joinedAt: 0,
      };
      this.identities.set(k, me);
      await this.persist();
    }
    return me;
  }

  getIdentity(uid: bigint): CircleIdentity | undefined {
    return this.identities.get(uid.toString());
  }

  getLook(uid: bigint): SpiderLookData | undefined {
    return this.ownLooks.get(uid.toString()) ?? this.cards.get(uid.toString())?.look;
  }

  getPeerCard(uid: bigint): CirclePeerCard | undefined {
    return this.cards.get(uid.toString());
  }

  setChatWallpaper(webChatId: string, wallpaperCss: string | undefined): void {
    if (!wallpaperCss) {
      this.wallsByChat.delete(webChatId);
    } else {
      this.wallsByChat.set(webChatId, wallpaperCss);
    }
    this.onUpdateCb?.();
  }

  getChatWallpaper(webChatId: string): string | undefined {
    return this.wallsByChat.get(webChatId);
  }

  /** Saves own SpiderLook (status / name color / profile color) and publishes to Yandex Cloud if joined. */
  async setOwnLook(uid: bigint, look: SpiderLookData): Promise<boolean> {
    await this.load();
    this.ownLooks.set(uid.toString(), look);
    await this.persistLooks();
    this.onUpdateCb?.();

    const me = this.identities.get(uid.toString());
    if (!me || me.joinedAt === 0 || !this.enabled) return false;
    return this.publishLook(me, look);
  }

  async publishLook(me: CircleIdentity, look: SpiderLookData): Promise<boolean> {
    const packed = packSpiderLook(look);
    const person = circlePersonOf(me.uid);
    const sig = signWithMe(me, 'spidergram/look/1', person, be64(me.device), packed);
    const resp = await relayHttpPost(SPIDER_RELAY_URL, JSON.stringify({
      op: 'look',
      h: toHex(person),
      dev: circleDeviceHex(me.device),
      d: toBase64(packed),
      sig: toBase64(sig),
    }));
    return resp.status === 200;
  }

  async publishNote(me: CircleIdentity, sealedNoteBytes: Uint8Array): Promise<boolean> {
    const person = circlePersonOf(me.uid);
    const sig = signWithMe(me, 'spidergram/note/1', person, be64(me.device), sealedNoteBytes);
    const resp = await relayHttpPost(SPIDER_RELAY_URL, JSON.stringify({
      op: 'note',
      h: toHex(person),
      dev: circleDeviceHex(me.device),
      d: toBase64(sealedNoteBytes),
      sig: toBase64(sig),
    }));
    return resp.status === 200;
  }

  /** Fetches Spidergram circle peer cards (devices + look) for up to 100 user IDs via op="who". */
  async fetchWho(uids: readonly bigint[]): Promise<CirclePeerCard[]> {
    if (!this.enabled || uids.length === 0) return [];
    const batch = uids.slice(0, 100);
    const ids = batch.map((u) => toHex(circlePersonOf(u)));
    const resp = await relayHttpPost(SPIDER_RELAY_URL, JSON.stringify({ op: 'who', ids }));
    if (resp.status !== 200) return [];
    try {
      const parsed = JSON.parse(resp.body) as { who?: Array<{ d?: string; l?: string } | null> };
      const out: CirclePeerCard[] = [];
      (parsed.who || []).forEach((item, idx) => {
        const uid = batch[idx];
        if (!item || !item.d) return;
        const devices = parseCircleDevices(fromBase64(item.d));
        if (devices.length === 0) return;
        const look = item.l ? parseSpiderLook(fromBase64(item.l)) : undefined;
        const card: CirclePeerCard = { uid, devices, look };
        this.cards.set(uid.toString(), card);
        out.push(card);
      });
      if (out.length > 0) this.onUpdateCb?.();
      return out;
    } catch {
      return [];
    }
  }

  /** Polls the shared notes box on Yandex Cloud (respecting Android >= 20s/60s cadence). */
  async pollNotesOnce(): Promise<number> {
    if (!this.enabled || this.activeOwnerUid === 0n) return 0;
    const resp = await relayHttpPost(SPIDER_RELAY_URL, JSON.stringify({
      op: 'poll',
      boxes: [],
      notes: this.cursor,
    }));
    if (resp.status !== 200) return 0;
    try {
      const parsed = JSON.parse(resp.body) as { notes?: Array<{ id?: number; d?: string }>; cursor?: number };
      const list = parsed.notes || [];
      if (typeof parsed.cursor === 'number' && parsed.cursor > this.cursor) {
        this.cursor = parsed.cursor;
        await this.persist();
      }
      return list.length;
    } catch {
      return 0;
    }
  }

  startPolling(ownerUid: bigint, hasOpenNotesChat = false): void {
    this.activeOwnerUid = ownerUid;
    if (!this.enabled || ownerUid === 0n) return;
    this.stopPolling();
    const delay = hasOpenNotesChat ? CIRCLE_POLL_OPEN_MS : CIRCLE_POLL_IDLE_MS;
    this.pollTimer = setTimeout(() => {
      void this.pollNotesOnce().finally(() => {
        if (this.enabled && this.activeOwnerUid !== 0n) {
          this.startPolling(this.activeOwnerUid, false);
        }
      });
    }, delay);
  }

  stopPolling(): void {
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = undefined;
    }
  }
}
