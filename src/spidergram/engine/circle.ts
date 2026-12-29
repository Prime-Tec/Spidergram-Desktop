/**
 * "Premium for Spidergram peers" (v2.3): SpiderCircle, SpiderLook, SpiderNotes, SpiderWalls.
 * Ported byte-for-byte from Android SpiderCircle.java, SpiderLook.java, SpiderNotes.java (commit 808ec7f3).
 *
 * Uses the existing Yandex Cloud relay endpoint (never polls more frequently than Android: 60s idle / 20s active).
 * Keys for the circle (Ed25519 signing + X25519 opening) are separate from chat encryption keys and stored via DPAPI.
 */
import { parseUid, quarantineCorruptSlot } from '../core/accountSlots';
import {
  asciiBytes, be64, BeReader, BeWriter, concatBytes, fromBase64, readBe32, readBe64, toBase64, toBase64UrlNoPad,
  toHex, utf8Encode,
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

export const WALLPAPER_TAKEN_OFF = 0;
export const WALLPAPER_FOR_BOTH = 1;

const NOTE_BOX_COMMON = 1;
const NOTE_BOX_LETTER = 2;
const NOTE_VERSION = 1;
const NOTE_TAG_BYTES = 16;
const NOTE_SIG_BYTES = 64;
const NOTE_WRAPPED_BYTES = KEY_BYTES + TAG_BYTES; // 48
const NOTE_MAX_READERS = 16;
const EMOJI_HEAD_BYTES = 4;
const EMOJI_ENTRY_BYTES = 2 + 1 + 2 + 8; // 13
const MAX_EMOJI_NOTES = 230;
const JOIN_AGAIN_SEC = 30 * 24 * 3600;
const JOIN_LASTS_SEC = 95 * 24 * 3600;
const MAX_NOTES_PER_TAG = 128;
const MAX_KEPT_TAGS = 4000;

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

/** Extracts URL-decoded tgWebAppData from a Mini App URL fragment (matches Android SpiderCircle.proofIn). */
export function extractTgWebAppDataFromUrl(url: string | undefined): string | undefined {
  if (!url) return undefined;
  const hashIdx = url.indexOf('#');
  if (hashIdx < 0) return undefined;
  for (const part of url.slice(hashIdx + 1).split('&')) {
    if (part.startsWith('tgWebAppData=')) {
      try {
        return decodeURIComponent(part.slice('tgWebAppData='.length));
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

// ---- SpiderNotes message identification & payload codecs (exact match to Android SpiderNotes.java) ----

export interface MessageAbout {
  secret: Uint8Array;
  tag: Uint8Array;
  nameHex: string; // first 8 bytes hex
  tagHex: string; // full 16 bytes hex
  key: Uint8Array;
  self: bigint;
  partner: bigint;
  sender: bigint;
  anonymous: boolean;
  content: bigint;
  edited: boolean;
}

export interface MessageAboutInput {
  ownerUid: bigint;
  dialogId: bigint;
  msgId: number;
  date: number;
  editDate?: number;
  isOutgoing: boolean;
  senderUid: bigint;
  chatKind: 'private' | 'group' | 'supergroup' | 'channel';
  text?: string;
  photoId?: string;
  documentId?: string;
  hasOtherMedia?: boolean;
  fwdChannelId?: bigint;
  fwdMsgId?: number;
  fwdDate?: number;
}

/** Strips whitespace matching Android SpiderNotes.squeezed(). */
export function squeezeNoteText(text: string | undefined): string {
  if (!text) return '';
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch > 0x20 && !/\s/.test(text[i])) {
      out += text[i];
    }
  }
  return out;
}

function contentHashOf(input: MessageAboutInput): bigint {
  let what: string;
  let isText = false;
  if (input.photoId) {
    what = `p${input.photoId}`;
  } else if (input.documentId) {
    what = `d${input.documentId}`;
  } else if (!input.hasOtherMedia) {
    what = `t${squeezeNoteText(input.text)}`;
    isText = true;
  } else {
    what = 'm';
  }
  const h = readBe64(sha256(utf8Encode(what)), 0);
  return isText ? (h | 1n) : ((h & ~1n) | 2n);
}

/** Computes canonical MessageAbout matching Android SpiderNotes.of(account, message). */
export function computeMessageAbout(input: MessageAboutInput): MessageAbout | undefined {
  if (input.ownerUid <= 0n || input.msgId <= 0 || input.date <= 0 || input.dialogId === 0n) return undefined;
  if (input.dialogId === input.ownerUid) return undefined;

  const w = new BeWriter(33);
  let partner = 0n;
  let sender = 0n;
  let content = 0n;
  let anonymous = false;

  if (input.fwdChannelId && input.fwdChannelId > 0n && input.fwdMsgId && input.fwdDate) {
    w.putByte(0x63) // 'c'
      .putInt64(input.fwdChannelId)
      .putInt64(BigInt(input.fwdMsgId))
      .putInt64(BigInt(input.fwdDate))
      .putInt64(0n);
    anonymous = true;
  } else if (input.chatKind === 'channel' || input.chatKind === 'supergroup') {
    const channelId = input.dialogId < 0n ? -input.dialogId : input.dialogId;
    anonymous = input.chatKind === 'channel';
    sender = anonymous ? 0n : input.senderUid;
    w.putByte(0x63) // 'c'
      .putInt64(channelId)
      .putInt64(BigInt(input.msgId))
      .putInt64(BigInt(input.date))
      .putInt64(sender);
  } else if (input.chatKind === 'group') {
    const chatId = input.dialogId < 0n ? -input.dialogId : input.dialogId;
    sender = input.senderUid;
    content = contentHashOf(input);
    w.putByte(0x67) // 'g'
      .putInt64(chatId)
      .putInt64(0n)
      .putInt64(BigInt(input.date))
      .putInt64(sender);
  } else {
    partner = input.dialogId;
    sender = input.isOutgoing ? input.ownerUid : input.dialogId;
    content = contentHashOf(input);
    const lo = input.ownerUid < partner ? input.ownerUid : partner;
    const hi = input.ownerUid < partner ? partner : input.ownerUid;
    w.putByte(0x75) // 'u'
      .putInt64(lo)
      .putInt64(hi)
      .putInt64(BigInt(input.date))
      .putInt64(sender);
  }

  const secret = sha256(asciiBytes('spidergram/note/1'), w.array());
  const tag = secret.slice(0, NOTE_TAG_BYTES);
  const key = hkdfSha256(secret.slice(NOTE_TAG_BYTES, 32), undefined, asciiBytes('spidergram/note/1/key'), KEY_BYTES);
  return {
    secret,
    tag,
    nameHex: toHex(tag.slice(0, 8)),
    tagHex: toHex(tag),
    key,
    self: partner === 0n ? 0n : input.ownerUid,
    partner,
    sender,
    anonymous,
    content,
    edited: Boolean(input.editDate && input.editDate !== 0),
  };
}

function emojiTextMark(text: string): number {
  return readBe32(sha256(utf8Encode(squeezeNoteText(text))), 0);
}

function emojiSliceCheck(text: string, offset: number, length: number): number {
  const h = sha256(utf8Encode(text.slice(offset, offset + length)));
  return ((h[0] << 8) | h[1]) & 0xffff;
}

export interface CustomEmojiSpan {
  offset: number;
  length: number;
  documentId: string;
}

/** Packs custom emoji entities for NOTE_KIND_EMOJI (matches Android SpiderNotes.packEmoji). */
export function packEmojiNote(text: string, emojis: readonly CustomEmojiSpan[]): Uint8Array {
  const valid = emojis.filter(
    (e) => e.offset >= 0 && e.offset < 0x10000 && e.length > 0 && e.length < 0x100 && e.offset + e.length <= text.length,
  ).slice(0, MAX_EMOJI_NOTES);
  const w = new BeWriter(EMOJI_HEAD_BYTES + valid.length * EMOJI_ENTRY_BYTES);
  w.putInt32(emojiTextMark(text));
  for (const e of valid) {
    let docId = 0n;
    try {
      docId = BigInt(e.documentId);
    } catch {
      continue;
    }
    if (docId === 0n) continue;
    const chk = emojiSliceCheck(text, e.offset, e.length);
    w.putByte((e.offset >>> 8) & 0xff).putByte(e.offset & 0xff)
      .putByte(e.length & 0xff)
      .putByte((chk >>> 8) & 0xff).putByte(chk & 0xff)
      .putInt64(docId);
  }
  return w.array();
}

/** Unpacks custom emoji entities for NOTE_KIND_EMOJI (matches Android SpiderNotes.putEmoji). */
export function unpackEmojiNote(text: string, data: Uint8Array, noteDate: number, editDate = 0): {
  exact: boolean;
  emojis: CustomEmojiSpan[];
} | undefined {
  if (data.length < EMOJI_HEAD_BYTES) return undefined;
  const r = new BeReader(data);
  const mark = r.getInt32();
  const exact = mark === emojiTextMark(text) && editDate <= noteDate + 5;
  const emojis: CustomEmojiSpan[] = [];
  while (r.remaining >= EMOJI_ENTRY_BYTES) {
    const offset = (r.getByte() << 8) | r.getByte();
    const length = r.getByte();
    const check = (r.getByte() << 8) | r.getByte();
    const docId = r.getInt64();
    if (length === 0 || docId === 0n || offset + length > text.length) continue;
    if (emojiSliceCheck(text, offset, length) !== check) continue;
    if (emojis.some((e) => e.offset < offset + length && e.offset + e.length > offset)) continue;
    emojis.push({ offset, length, documentId: docId.toString() });
  }
  return { exact, emojis };
}

export function packEffectNote(effectId: bigint): Uint8Array {
  return be64(effectId);
}

export function unpackEffectNote(data: Uint8Array): bigint | undefined {
  if (data.length !== 8) return undefined;
  return readBe64(data, 0);
}

export function packWallpaperNote(forBoth: boolean): Uint8Array {
  return new Uint8Array([forBoth ? WALLPAPER_FOR_BOTH : WALLPAPER_TAKEN_OFF]);
}

export function unpackWallpaperNote(data: Uint8Array): number | undefined {
  if (data.length < 1) return undefined;
  return data[0];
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
  mapVersion?: number;
  mapB64?: string;
  identities: Record<string, {
    device: string;
    signing: string;
    signingPublic: string;
    opening: string;
    openingPublic: string;
    joinedAt: number;
  }>;
}

export interface CircleHttpResult {
  status: number;
  body: string;
}

export interface CircleTransport {
  resolveBotAndGetInitData?(botUsername: string, startParam: string): Promise<string | undefined>;
  onPeerLookUpdated?(uid: bigint, look: SpiderLookData | undefined): void;
  onNotesUpdated?(tagHexes: readonly string[]): void;
  httpPost?(url: string, bodyJson: string): Promise<CircleHttpResult>;
}

export class SpiderCircleEngine {
  private readonly backend: SecureStoreBackend;
  private enabled = true;
  private cursor = 0;
  private mapVersion = 0;
  private mapBytes: Uint8Array = new Uint8Array(0);
  private readonly peopleCounts = new Map<string, number>();
  private readonly metUids = new Set<bigint>();
  private readonly identities = new Map<string, CircleIdentity>();
  private readonly cards = new Map<string, CirclePeerCard>();
  private readonly ownLooks = new Map<string, SpiderLookData>();
  private readonly wallsByChat = new Map<string, string>();
  /** Unopened COMMON notes indexed by first 8 bytes of tag (nameHex) -> raw sealed bytes */
  private readonly closedCommonByName = new Map<string, Uint8Array[]>();
  /** Opened (or locally created) verified notes indexed by full 16-byte tagHex */
  private readonly openedByTag = new Map<string, SpiderNoteRecord[]>();
  /** Pending unopened LETTER note bytes (from other devices, decrypted when card arrives) */
  private readonly pendingLettersByTag = new Map<string, Array<{ tag: Uint8Array; note: SpiderNoteRecord }>>();
  private loaded = false;
  private pollTimer: ReturnType<typeof setTimeout> | undefined;
  private activeOwnerUid = 0n;
  private joinInFlight = false;
  private lastJoinTryMs = 0;
  private joinFailures = 0;
  private onUpdateCb?: () => void;
  private transport: CircleTransport = {};

  private writeGuard?: (ownerUid: bigint) => boolean;
  private readonly forgottenAccounts = new Set<bigint>();
  private readonly accountGen = new Map<bigint, number>();

  constructor(backend: SecureStoreBackend, onUpdate?: () => void) {
    this.backend = backend;
    this.onUpdateCb = onUpdate;
  }

  setWriteGuard(guard?: (ownerUid: bigint) => boolean): void {
    this.writeGuard = guard;
  }

  setActiveAccount(ownerUid: bigint): void {
    this.activeOwnerUid = ownerUid;
  }

  private genOf(uid: bigint): number {
    return this.accountGen.get(uid) ?? 0;
  }

  private canWrite(uid: bigint): boolean {
    if (uid === 0n || this.forgottenAccounts.has(uid)) return false;
    return !this.writeGuard || this.writeGuard(uid);
  }

  allowAccount(uid: bigint): void {
    if (uid === 0n) return;
    this.forgottenAccounts.delete(uid);
    this.accountGen.set(uid, this.genOf(uid) + 1);
  }

  private circleSlot(uid: bigint): string {
    return `${CIRCLE_SLOT}_${uid}`;
  }

  private lookSlot(uid: bigint): string {
    return `${LOOK_SLOT}_${uid}`;
  }

  setTransport(transport: CircleTransport): void {
    this.transport = transport;
  }

  private async post(body: Record<string, unknown>): Promise<CircleHttpResult> {
    const fn = this.transport.httpPost ?? relayHttpPost;
    return fn(SPIDER_RELAY_URL, JSON.stringify(body));
  }

  private async loadAccountSlot(uid: bigint): Promise<void> {
    if (uid === 0n || this.forgottenAccounts.has(uid)) return;
    const uidStr = uid.toString();
    const cSlot = this.circleSlot(uid);
    const raw = await this.backend.load(cSlot).catch(() => undefined);
    if (raw !== undefined) {
      try {
        const parsed = JSON.parse(raw) as Partial<PersistedCircleState>;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('corrupt circle');
        this.enabled = parsed.enabled !== false;
        if (typeof parsed.cursor === 'number') this.cursor = parsed.cursor;
        if (typeof parsed.mapVersion === 'number') this.mapVersion = parsed.mapVersion;
        if (parsed.mapB64) this.mapBytes = fromBase64(parsed.mapB64);
        const v = parsed.identities?.[uidStr];
        if (v) {
          this.identities.set(uidStr, {
            uid,
            device: BigInt(v.device),
            signing: fromBase64(v.signing),
            signingPublic: fromBase64(v.signingPublic),
            opening: fromBase64(v.opening),
            openingPublic: fromBase64(v.openingPublic),
            joinedAt: v.joinedAt || 0,
          });
        }
      } catch {
        if (this.canWrite(uid)) await quarantineCorruptSlot(this.backend, cSlot, raw);
      }
    }

    const lSlot = this.lookSlot(uid);
    const lookRaw = await this.backend.load(lSlot).catch(() => undefined);
    if (lookRaw !== undefined) {
      try {
        const parsed = JSON.parse(lookRaw) as Record<string, string>;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('corrupt look');
        const b64 = parsed[uidStr];
        if (b64) {
          const look = parseSpiderLook(fromBase64(b64));
          if (look) this.ownLooks.set(uidStr, look);
        }
      } catch {
        if (this.canWrite(uid)) await quarantineCorruptSlot(this.backend, lSlot, lookRaw);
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
    const raw = await this.backend.load(CIRCLE_SLOT).catch(() => undefined);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Partial<PersistedCircleState>;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('corrupt circle');
        this.enabled = parsed.enabled !== false;
        this.cursor = typeof parsed.cursor === 'number' ? parsed.cursor : 0;
        this.mapVersion = typeof parsed.mapVersion === 'number' ? parsed.mapVersion : 0;
        if (parsed.mapB64) this.mapBytes = fromBase64(parsed.mapB64);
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
        await quarantineCorruptSlot(this.backend, CIRCLE_SLOT, raw);
      }
    }
    const lookRaw = await this.backend.load(LOOK_SLOT).catch(() => undefined);
    if (lookRaw) {
      try {
        const parsed = JSON.parse(lookRaw) as Record<string, string>;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('corrupt look');
        for (const [uidStr, b64] of Object.entries(parsed)) {
          const look = parseSpiderLook(fromBase64(b64));
          if (look) this.ownLooks.set(uidStr, look);
        }
      } catch {
        await quarantineCorruptSlot(this.backend, LOOK_SLOT, lookRaw);
      }
    }

    const uids = new Set<bigint>();
    if (this.activeOwnerUid > 0n) uids.add(this.activeOwnerUid);
    const cp = `${CIRCLE_SLOT}_`;
    for (const s of await this.backend.listPrefix?.(cp) ?? []) {
      const uid = parseUid(s.slice(cp.length));
      if (uid) uids.add(uid);
    }
    const lp = `${LOOK_SLOT}_`;
    for (const s of await this.backend.listPrefix?.(lp) ?? []) {
      const uid = parseUid(s.slice(lp.length));
      if (uid) uids.add(uid);
    }
    for (const uid of uids) {
      await this.loadAccountSlot(uid);
    }
    this.loaded = true;
  }

  async reload(opts?: { ownerUid?: bigint }): Promise<void> {
    if (opts?.ownerUid) {
      await this.loadAccountSlot(opts.ownerUid);
      return;
    }
    this.loaded = false;
    await this.load();
  }

  async migrateAccount(uid: bigint): Promise<void> {
    if (!this.canWrite(uid)) return;
    await this.loadAccountSlot(uid);
    const hasLegacyCircle = (await this.backend.load(CIRCLE_SLOT).catch(() => undefined)) !== undefined;
    const hasLegacyLook = (await this.backend.load(LOOK_SLOT).catch(() => undefined)) !== undefined;
    if (!hasLegacyCircle && !hasLegacyLook) return;
    await this.persist(uid);
    await this.persistLooks(uid);
    await this.clearLegacyShared(uid);
  }

  private async clearLegacyShared(uid: bigint): Promise<void> {
    const uidStr = uid.toString();
    const raw = await this.backend.load(CIRCLE_SLOT).catch(() => undefined);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Partial<PersistedCircleState>;
        const ids = { ...(parsed.identities || {}) };
        delete ids[uidStr];
        if (Object.keys(ids).length > 0) {
          await this.backend.save(CIRCLE_SLOT, JSON.stringify({ ...parsed, identities: ids })).catch(() => undefined);
        } else {
          await this.backend.remove(CIRCLE_SLOT).catch(() => undefined);
        }
      } catch {
        await quarantineCorruptSlot(this.backend, CIRCLE_SLOT, raw);
      }
    }
    const lookRaw = await this.backend.load(LOOK_SLOT).catch(() => undefined);
    if (lookRaw) {
      try {
        const parsed = JSON.parse(lookRaw) as Record<string, string>;
        delete parsed[uidStr];
        if (Object.keys(parsed).length > 0) {
          await this.backend.save(LOOK_SLOT, JSON.stringify(parsed)).catch(() => undefined);
        } else {
          await this.backend.remove(LOOK_SLOT).catch(() => undefined);
        }
      } catch {
        await quarantineCorruptSlot(this.backend, LOOK_SLOT, lookRaw);
      }
    }
  }

  async forgetAccount(uid: bigint): Promise<void> {
    if (uid === 0n) return;
    this.forgottenAccounts.add(uid);
    this.accountGen.set(uid, this.genOf(uid) + 1);
    const uidStr = uid.toString();
    if (this.activeOwnerUid === uid) {
      this.stopPolling();
      this.activeOwnerUid = 0n;
    }
    const me = this.identities.get(uidStr);
    if (me) {
      me.signing.fill(0);
      me.opening.fill(0);
      this.identities.delete(uidStr);
    }
    this.ownLooks.delete(uidStr);
    this.cards.clear();
    this.peopleCounts.clear();
    this.metUids.clear();
    this.openedByTag.clear();
    this.pendingLettersByTag.clear();
    this.wallsByChat.clear();
    this.cursor = 0;
    this.mapVersion = 0;
    this.mapBytes = new Uint8Array(0);
    await this.backend.remove(this.circleSlot(uid)).catch(() => undefined);
    await this.backend.remove(this.lookSlot(uid)).catch(() => undefined);
    await this.clearLegacyShared(uid);
  }

  private async persist(uid?: bigint): Promise<void> {
    const target = uid && uid > 0n ? uid : this.activeOwnerUid;
    if (!target || !this.canWrite(target)) return;
    const gen = this.genOf(target);
    const k = target.toString();
    const v = this.identities.get(k);
    const ids: PersistedCircleState['identities'] = {};
    if (v) {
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
      mapVersion: this.mapVersion,
      mapB64: this.mapBytes.length > 0 ? toBase64(this.mapBytes) : undefined,
      identities: ids,
    };
    const slot = this.circleSlot(target);
    await this.backend.save(slot, JSON.stringify(state));
    if (this.genOf(target) !== gen || this.forgottenAccounts.has(target)) {
      await this.backend.remove(slot).catch(() => undefined);
    }
  }

  private async persistLooks(uid?: bigint): Promise<void> {
    const target = uid && uid > 0n ? uid : this.activeOwnerUid;
    if (!target || !this.canWrite(target)) return;
    const gen = this.genOf(target);
    const k = target.toString();
    const v = this.ownLooks.get(k);
    const slot = this.lookSlot(target);
    if (!v) {
      await this.backend.remove(slot).catch(() => undefined);
      return;
    }
    await this.backend.save(slot, JSON.stringify({ [k]: toBase64(packSpiderLook(v)) }));
    if (this.genOf(target) !== gen || this.forgottenAccounts.has(target)) {
      await this.backend.remove(slot).catch(() => undefined);
    }
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  async setEnabled(next: boolean, uid?: bigint): Promise<void> {
    const target = uid && uid > 0n ? uid : this.activeOwnerUid;
    await this.load(target > 0n ? { ownerUid: target } : undefined);
    if (target > 0n && !this.canWrite(target)) return;
    this.enabled = next;
    await this.persist(target);
    if (!next) this.stopPolling();
    this.onUpdateCb?.();
  }

  async ensureIdentity(uid: bigint): Promise<CircleIdentity> {
    await this.load({ ownerUid: uid });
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
      if (this.canWrite(uid)) {
        this.identities.set(k, me);
        await this.persist(uid);
      }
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

  isJoined(uid: bigint): boolean {
    if (!this.enabled || uid <= 0n) return false;
    const me = this.identities.get(uid.toString());
    if (!me || me.joinedAt <= 0) return false;
    const nowSec = Math.floor(Date.now() / 1000);
    return nowSec - me.joinedAt < JOIN_LASTS_SEC;
  }

  /** Notes a Telegram user ID seen in UI/chats so askAboutPeople() checks whether they are in SpiderCircle. */
  meetUser(uid: bigint): void {
    if (uid > 0n && this.metUids.size < 20_000) {
      this.metUids.add(uid);
    }
  }

  /**
   * Joins SpiderCircle via Telegram Mini App proof (exact port of Android SpiderCircle.join/requestProof/prove):
   * 1. Ask server { op: "join" } for bot username.
   * 2. Request Telegram RequestMainWebView(bot, startParam = circleJoinStartParam(me)) and extract tgWebAppData.
   * 3. Submit { op: "join", init, dev, ed, x } -> save joinedAt in DPAPI.
   */
  async ensureJoined(uid: bigint, force = false): Promise<boolean> {
    await this.load();
    if (!this.enabled || uid <= 0n) return false;
    const me = await this.ensureIdentity(uid);
    const nowSec = Math.floor(Date.now() / 1000);
    const due = force || me.joinedAt <= 0 || nowSec - me.joinedAt > JOIN_AGAIN_SEC;
    if (!due) return true;
    if (this.joinInFlight || !this.transport.resolveBotAndGetInitData) return false;

    const nowMs = Date.now();
    const waitMs = this.joinFailures === 0 ? 60_000 : Math.min(24 * 3600_000, 300_000 << Math.min(this.joinFailures, 10));
    if (!force && this.lastJoinTryMs > 0 && nowMs - this.lastJoinTryMs < waitMs) return false;

    this.joinInFlight = true;
    this.lastJoinTryMs = nowMs;
    try {
      const botResp = await this.post({ op: 'join' });
      if (botResp.status !== 200) {
        this.joinFailures += 1;
        return false;
      }
      const botData = JSON.parse(botResp.body) as { bot?: string };
      const botUsername = botData.bot?.trim();
      if (!botUsername) {
        this.joinFailures += 1;
        return false;
      }

      const startParam = circleJoinStartParam(me);
      const initData = await this.transport.resolveBotAndGetInitData(botUsername, startParam);
      if (!initData) {
        this.joinFailures += 1;
        return false;
      }

      const proveResp = await this.post({
        op: 'join',
        init: initData,
        dev: circleDeviceHex(me.device),
        ed: toBase64(me.signingPublic),
        x: toBase64(me.openingPublic),
      });
      if (proveResp.status !== 200) {
        this.joinFailures += 1;
        return false;
      }
      const proveData = JSON.parse(proveResp.body) as { at?: number };
      me.joinedAt = typeof proveData.at === 'number' && proveData.at > 0 ? proveData.at : nowSec;
      this.joinFailures = 0;
      await this.persist(uid);
      this.meetUser(uid);

      // Publish own look immediately if already configured
      const ownLook = this.ownLooks.get(uid.toString());
      if (ownLook) {
        void this.publishLook(me, ownLook).catch(() => undefined);
      }
      this.onUpdateCb?.();
      return true;
    } catch {
      this.joinFailures += 1;
      return false;
    } finally {
      this.joinInFlight = false;
    }
  }

  /** Saves own SpiderLook (status / name color / profile color) and publishes to Yandex Cloud if joined. */
  async setOwnLook(uid: bigint, look: SpiderLookData): Promise<boolean> {
    await this.load({ ownerUid: uid });
    if (!this.canWrite(uid)) return false;
    this.ownLooks.set(uid.toString(), look);
    await this.persistLooks(uid);
    this.transport.onPeerLookUpdated?.(uid, look);
    this.onUpdateCb?.();

    const me = this.identities.get(uid.toString());
    if (!me || !this.enabled) return false;
    if (me.joinedAt <= 0) {
      await this.ensureJoined(uid);
    }
    if (me.joinedAt <= 0) return false;
    return this.publishLook(me, look);
  }

  async publishLook(me: CircleIdentity, look: SpiderLookData): Promise<boolean> {
    const packed = packSpiderLook(look);
    const person = circlePersonOf(me.uid);
    const sig = signWithMe(me, 'spidergram/look/1', person, be64(me.device), packed);
    const resp = await this.post({
      op: 'look',
      h: toHex(person),
      dev: circleDeviceHex(me.device),
      d: toBase64(packed),
      sig: toBase64(sig),
    });
    if (resp.status === 404) {
      me.joinedAt = 0;
      await this.persist(me.uid);
    }
    return resp.status === 200;
  }

  async publishNote(me: CircleIdentity, sealedNoteBytes: Uint8Array): Promise<boolean> {
    const person = circlePersonOf(me.uid);
    const sig = signWithMe(me, 'spidergram/note/1', person, be64(me.device), sealedNoteBytes);
    const resp = await this.post({
      op: 'note',
      h: toHex(person),
      dev: circleDeviceHex(me.device),
      d: toBase64(sealedNoteBytes),
      sig: toBase64(sig),
    });
    if (resp.status === 404) {
      me.joinedAt = 0;
      await this.persist(me.uid);
    }
    return resp.status === 200;
  }

  /** Fetches Spidergram circle peer cards (devices + look) for up to 100 user IDs via op="who". */
  async fetchWho(uids: readonly bigint[], counts?: Map<string, number>): Promise<CirclePeerCard[]> {
    if (!this.enabled || uids.length === 0) return [];
    const batch = uids.slice(0, 100);
    const ids = batch.map((u) => toHex(circlePersonOf(u)));
    const resp = await this.post({ op: 'who', ids });
    if (resp.status !== 200) return [];
    try {
      const parsed = JSON.parse(resp.body) as { who?: Array<{ d?: string; l?: string } | null> };
      const out: CirclePeerCard[] = [];
      const changedTags = new Set<string>();
      (parsed.who || []).forEach((item, idx) => {
        const uid = batch[idx];
        const k = uid.toString();
        if (counts?.has(k)) this.peopleCounts.set(k, counts.get(k)!);
        if (!item || !item.d) {
          if (this.cards.delete(k)) {
            this.transport.onPeerLookUpdated?.(uid, undefined);
          }
          return;
        }
        const devices = parseCircleDevices(fromBase64(item.d));
        if (devices.length === 0) return;
        const look = item.l ? parseSpiderLook(fromBase64(item.l)) : undefined;
        const card: CirclePeerCard = { uid, devices, look };
        this.cards.set(k, card);
        this.transport.onPeerLookUpdated?.(uid, look);
        out.push(card);
        // Re-verify any pending letter notes authored by this peer
        for (const [tagHex, list] of this.pendingLettersByTag.entries()) {
          for (let i = list.length - 1; i >= 0; i--) {
            const pending = list[i];
            if (pending.note.author === uid && this.verifyAuthorDevice(pending.note, pending.tag)) {
              this.storeOpenedNote(tagHex, pending.note);
              list.splice(i, 1);
              changedTags.add(tagHex);
            }
          }
          if (list.length === 0) this.pendingLettersByTag.delete(tagHex);
        }
      });
      if (changedTags.size > 0) {
        this.transport.onNotesUpdated?.(Array.from(changedTags));
      }
      if (out.length > 0) this.onUpdateCb?.();
      return out;
    } catch {
      return [];
    }
  }

  private async askAboutPeople(): Promise<void> {
    if (!this.enabled || this.mapBytes.length === 0) return;
    if (this.activeOwnerUid > 0n) this.metUids.add(this.activeOwnerUid);
    const toAsk: bigint[] = [];
    const counts = new Map<string, number>();

    for (const uid of this.metUids) {
      const bucket = circleBucketOf(circlePersonOf(uid));
      const count = bucket < this.mapBytes.length ? this.mapBytes[bucket] : 0;
      const k = uid.toString();
      if (count === 0) {
        this.peopleCounts.set(k, 0);
        if (this.cards.delete(k)) {
          this.transport.onPeerLookUpdated?.(uid, undefined);
        }
      } else if (this.peopleCounts.get(k) !== count) {
        toAsk.push(uid);
        counts.set(k, count);
      }
    }
    this.metUids.clear();

    for (let i = 0; i < toAsk.length; i += 100) {
      await this.fetchWho(toAsk.slice(i, i + 100), counts);
    }
  }

  private verifyAuthorDevice(note: SpiderNoteRecord, tag: Uint8Array): boolean {
    if (note.author < 0n) return true; // anonymous channel post
    const me = this.activeOwnerUid > 0n ? this.identities.get(this.activeOwnerUid.toString()) : undefined;
    if (me && note.author === me.uid && note.device === me.device) {
      return verifySpiderNoteSignature(note, tag, me.signingPublic);
    }
    const card = this.cards.get(note.author.toString());
    if (!card) return false;
    const dev = card.devices.find((d) => d.deviceId === note.device);
    if (!dev) return false;
    return verifySpiderNoteSignature(note, tag, dev.signingPublic);
  }

  private storeOpenedNote(tagHex: string, note: SpiderNoteRecord): void {
    let list = this.openedByTag.get(tagHex);
    if (!list) {
      list = [];
      this.openedByTag.set(tagHex, list);
      if (this.openedByTag.size > MAX_KEPT_TAGS) {
        const oldest = this.openedByTag.keys().next().value;
        if (oldest !== undefined) this.openedByTag.delete(oldest);
      }
    }
    const idx = list.findIndex(
      (r) => r.author === note.author && r.kind === note.kind && r.content === note.content,
    );
    if (idx >= 0) {
      if (list[idx].date >= note.date) return;
      list[idx] = note;
    } else if (list.length < MAX_NOTES_PER_TAG) {
      list.push(note);
    }
  }

  /** Processes one raw sealed note item arrived from server poll (COMMON or LETTER). */
  ingestRawNoteBytes(raw: Uint8Array, changedTags?: Set<string>): void {
    if (!raw || raw.length < 2) return;
    const boxType = raw[0];
    if (boxType === NOTE_BOX_COMMON && raw.length > 1 + NOTE_TAG_BYTES + NONCE_BYTES + TAG_BYTES) {
      const nameHex = toHex(raw.slice(1, 9));
      let bucket = this.closedCommonByName.get(nameHex);
      if (!bucket) {
        bucket = [];
        this.closedCommonByName.set(nameHex, bucket);
        if (this.closedCommonByName.size > MAX_KEPT_TAGS) {
          const oldest = this.closedCommonByName.keys().next().value;
          if (oldest !== undefined) this.closedCommonByName.delete(oldest);
        }
      }
      if (bucket.length < MAX_NOTES_PER_TAG) {
        bucket.push(raw);
      }
      changedTags?.add(nameHex);
      return;
    }
    if (boxType === NOTE_BOX_LETTER) {
      for (const me of this.identities.values()) {
        const opened = openLetterNote(me, raw);
        if (!opened) continue;
        const note = unpackSpiderNote(opened.noteBytes);
        if (!note) continue;
        const tagHex = toHex(opened.tag);
        if (this.verifyAuthorDevice(note, opened.tag)) {
          this.storeOpenedNote(tagHex, note);
          changedTags?.add(tagHex);
        } else {
          if (note.author > 0n) this.meetUser(note.author);
          const list = this.pendingLettersByTag.get(tagHex) || [];
          if (list.length < 32) {
            list.push({ tag: opened.tag, note });
            this.pendingLettersByTag.set(tagHex, list);
          }
        }
        break;
      }
    }
  }

  /**
   * Opens any waiting COMMON notes matching this message and returns the winning verified notes
   * (latest per author + kind, matching Android SpiderNotes.about()).
   */
  getNotesForMessage(about: MessageAbout): SpiderNoteRecord[] {
    if (!this.enabled) return [];
    const closed = this.closedCommonByName.get(about.nameHex);
    if (closed && closed.length > 0) {
      const keep: Uint8Array[] = [];
      for (const sealed of closed) {
        const plain = openCommonNote(about.tag, about.key, sealed);
        if (!plain) {
          keep.push(sealed);
          continue;
        }
        const note = unpackSpiderNote(plain);
        if (!note) continue;
        if (note.author < 0n && !about.anonymous) continue;
        if (this.verifyAuthorDevice(note, about.tag)) {
          this.storeOpenedNote(about.tagHex, note);
        } else {
          if (note.author > 0n) this.meetUser(note.author);
          keep.push(sealed); // retry once peer card arrives
        }
      }
      if (keep.length > 0) this.closedCommonByName.set(about.nameHex, keep);
      else this.closedCommonByName.delete(about.nameHex);
    }

    const rows = this.openedByTag.get(about.tagHex);
    if (!rows || rows.length === 0) return [];

    const out: SpiderNoteRecord[] = [];
    for (const r of rows) {
      const fits = about.content === 0n
        || r.content === about.content
        || (about.edited && (r.content & 1n) === 1n && (about.content & 1n) === 1n);
      if (!fits) continue;
      // In private chats, only self and partner may attach notes
      if (about.partner !== 0n && r.author !== about.self && r.author !== about.partner) continue;
      // Emoji/Effect/Wallpaper notes are only valid from the message sender (except wallpaper take-off)
      if ((r.kind === NOTE_KIND_EMOJI || r.kind === NOTE_KIND_EFFECT) && about.sender !== 0n && r.author !== about.sender) {
        continue;
      }
      let better = true;
      for (let i = out.length - 1; i >= 0 && better; i--) {
        const o = out[i];
        if (o.author === r.author && o.kind === r.kind) {
          better = o.content === about.content
            ? (r.content === about.content && r.date > o.date)
            : (r.content === about.content || r.date > o.date);
          if (better) out.splice(i, 1);
        }
      }
      if (better) out.push(r);
    }
    return out;
  }

  /** Creates, signs, stores locally, and publishes a SpiderNote (LETTER for DM, COMMON for group/channel). */
  async sendNoteForMessage(
    ownerUid: bigint,
    about: MessageAbout,
    kind: number,
    data: Uint8Array,
  ): Promise<boolean> {
    await this.load();
    if (!this.enabled || ownerUid <= 0n) return false;
    const me = await this.ensureIdentity(ownerUid);
    if (me.joinedAt <= 0) {
      await this.ensureJoined(ownerUid);
    }
    if (me.joinedAt <= 0) return false;

    const nowSec = Math.floor(Date.now() / 1000);
    const author = about.anonymous ? -1n : me.uid;
    const packed = packSpiderNote({
      author,
      device: me.device,
      date: nowSec,
      content: about.content,
      kind,
      data,
    }, about.tag, me);

    const parsedSelf = unpackSpiderNote(packed);
    if (parsedSelf) {
      this.storeOpenedNote(about.tagHex, parsedSelf);
    }

    let sealed: Uint8Array;
    if (about.partner !== 0n) {
      // Private chat: seal as LETTER for partner's devices + own other devices
      if (!this.cards.has(about.partner.toString())) {
        await this.fetchWho([about.partner, ownerUid]);
      }
      const readerPubs: Uint8Array[] = [];
      for (const targetUid of [about.partner, ownerUid]) {
        const card = this.cards.get(targetUid.toString());
        if (!card) continue;
        for (const dev of card.devices) {
          if (dev.deviceId !== me.device) {
            readerPubs.push(dev.openingPublic);
          }
        }
      }
      if (readerPubs.length === 0) {
        // Still keep locally for this device even if partner hasn't joined circle yet
        return false;
      }
      sealed = sealLetterNote(readerPubs, about.tag, packed);
    } else {
      sealed = sealCommonNote(about.tag, about.key, packed);
    }

    return this.publishNote(me, sealed);
  }

  /**
   * Polls the shared notes box & 2048-bucket people map on Yandex Cloud
   * (exact format of relay-yc/index.py: "notes":{"last":n,"upto":u,"items":[{"s":seq,"d":b64}]},"map":{"v":ver,"d":b64}).
   */
  async pollNotesOnce(): Promise<number> {
    await this.load();
    if (!this.enabled || this.activeOwnerUid === 0n) return 0;

    // Ensure joined before polling
    await this.ensureJoined(this.activeOwnerUid);
    if (!this.isJoined(this.activeOwnerUid)) return 0;

    const resp = await this.post({
      op: 'poll',
      boxes: [],
      notes: this.cursor,
      map: this.mapVersion,
    });
    if (resp.status !== 200) return 0;
    try {
      const parsed = JSON.parse(resp.body) as {
        map?: { v?: number; d?: string };
        notes?: {
          last?: number;
          upto?: number;
          items?: Array<{ s?: number; d?: string }>;
        };
        more?: boolean;
      };

      let dirty = false;
      if (parsed.map && typeof parsed.map.d === 'string' && typeof parsed.map.v === 'number') {
        this.mapBytes = fromBase64(parsed.map.d);
        this.mapVersion = parsed.map.v;
        // Re-check known users whenever map updates
        for (const k of this.cards.keys()) this.metUids.add(BigInt(k));
        dirty = true;
      }

      const changedTags = new Set<string>();
      let count = 0;
      if (parsed.notes && typeof parsed.notes === 'object') {
        const last = typeof parsed.notes.last === 'number' ? parsed.notes.last : 0;
        let at = this.cursor > last ? 0 : this.cursor;
        const items = Array.isArray(parsed.notes.items) ? parsed.notes.items : [];
        for (const it of items) {
          if (it && typeof it.d === 'string') {
            this.ingestRawNoteBytes(fromBase64(it.d), changedTags);
            count += 1;
            if (typeof it.s === 'number' && it.s > at) at = it.s;
          }
        }
        if (typeof parsed.notes.upto === 'number' && parsed.notes.upto > at) {
          at = parsed.notes.upto;
        }
        if (at !== this.cursor) {
          this.cursor = at;
          dirty = true;
        }
      }

      if (dirty) await this.persist(this.activeOwnerUid);
      await this.askAboutPeople();
      if (changedTags.size > 0) {
        this.transport.onNotesUpdated?.(Array.from(changedTags));
      }
      return count;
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
