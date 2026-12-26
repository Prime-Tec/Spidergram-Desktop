/**
 * SpiderCodec: wire format of an encrypted Spidergram message.
 * Ported verbatim from Android SpiderCodec.java (808ec7f3) + key derivation from SpiderKeys.java / wireChatId from Spidergram.java.
 */
import { deflateSync, Inflate } from 'fflate';

import { asciiBytes, BeWriter, readBe32, readBe64, sliceBytes } from './bytes';
import {
  aeadOpen, aeadSeal, hkdfSha256, KEY_BYTES, NONCE_BYTES, randomBytes, sha256, SpiderAuthenticationError, TAG_BYTES,
} from './crypto';
import { spiderPack, spiderUnpack } from './pack';

export const SPIDER_MARKER = '\uD83D\uDD12'; // 🔒
export const SPIDER_VERSION = 1;
export const SPIDER_CONTROL = 2;

export const CONTEXT_MESSAGE = 1;
export const CONTEXT_DRAFT = 2;
export const CONTEXT_FILE = 3;
export const CONTEXT_FORWARD = 4;
export const CONTEXT_PLAYLIST = 5;
export const CONTEXT_CALL = 6;

export const HEADER_BYTES = 1 + 4 + NONCE_BYTES; // 17
const AAD_LABEL = asciiBytes('spidergram/1');
const PRIVATE_CHAT_LABEL = asciiBytes('spidergram/private-chat/1');
const CJK_BASE = 0x4e00;
const BITS_PER_CHAR = 14;
const MAX_WIRE_CHARS = 80_000;
export const MAX_BODY_BYTES = 256 * 1024;

const FLAG_DEFLATE = 1;
const FLAG_MEDIA = 2;
const FLAG_PACKED = 4;

export interface SpiderEnvelope {
  readonly keyId: number;
  readonly header: Uint8Array;
  readonly nonce: Uint8Array;
  readonly sealed: Uint8Array;
}

export interface SpiderOpened {
  readonly media: boolean;
  readonly body: Uint8Array;
}

export function spiderLabel(name: string): Uint8Array {
  return asciiBytes(`spidergram/1/${name}`);
}

export function deriveKeyId(secret: Uint8Array): number {
  return readBe32(hkdfSha256(secret, undefined, spiderLabel('key-id'), 4), 0);
}

export function deriveAeadKey(secret: Uint8Array): Uint8Array {
  return hkdfSha256(secret, undefined, spiderLabel('aead'), KEY_BYTES);
}

export function deriveKeyFingerprint(secret: Uint8Array): string {
  const f = hkdfSha256(secret, undefined, spiderLabel('fingerprint'), 6);
  let out = '';
  for (let i = 0; i < f.length; i++) {
    if (i > 0 && i % 2 === 0) {
      out += '-';
    }
    out += f[i].toString(16).padStart(2, '0').toUpperCase();
  }
  return out;
}

/**
 * The chat id that goes into encrypted data and key-exchange messages:
 * a group's own negative id; for a private chat (> 0), a symmetric id computed from both user ids.
 */
export function wireChatId(ownerUid: bigint, dialogId: bigint): bigint {
  if (dialogId <= 0n) {
    return dialogId;
  }
  const a = ownerUid < dialogId ? ownerUid : dialogId;
  const b = ownerUid < dialogId ? dialogId : ownerUid;
  const buf = new BeWriter(16).putInt64(a).putInt64(b).array();
  const h = sha256(PRIVATE_CHAT_LABEL, buf);
  const raw = readBe64(h, 0);
  return (raw & 0x3fffffffffffffffn) | 0x4000000000000000n;
}

/** Cheap check, done for every message the app reads. */
export function looksEncrypted(text: string | undefined): boolean {
  return Boolean(text && text.length > SPIDER_MARKER.length + 8 && text.startsWith(SPIDER_MARKER));
}

/** First byte of the envelope: VERSION (1) for messages, CONTROL (2) for key exchange; -1 if not ours. */
export function envelopeKind(text: string | undefined): number {
  if (!looksEncrypted(text) || !text) {
    return -1;
  }
  const v = text.charCodeAt(SPIDER_MARKER.length) - CJK_BASE;
  if (v < 0 || v > 0x3fff) {
    return -1;
  }
  return v >>> (BITS_PER_CHAR - 8);
}

export function encodeCjk(data: Uint8Array): string {
  const out: string[] = [];
  let acc = 0;
  let accBits = 0;
  for (let i = 0; i < data.length; i++) {
    acc = (acc << 8) | data[i];
    accBits += 8;
    if (accBits >= BITS_PER_CHAR) {
      accBits -= BITS_PER_CHAR;
      out.push(String.fromCharCode(CJK_BASE + ((acc >>> accBits) & 0x3fff)));
      acc &= (1 << accBits) - 1;
    }
  }
  if (accBits > 0) {
    out.push(String.fromCharCode(CJK_BASE + ((acc << (BITS_PER_CHAR - accBits)) & 0x3fff)));
  }
  return out.join('');
}

export function decodeCjk(text: string, from: number): Uint8Array | undefined {
  const chars = text.length - from;
  const out = new Uint8Array(Math.floor((chars * BITS_PER_CHAR) / 8));
  let pos = 0;
  let acc = 0;
  let accBits = 0;
  for (let i = from; i < text.length; i++) {
    const v = text.charCodeAt(i) - CJK_BASE;
    if (v < 0 || v > 0x3fff) {
      return undefined;
    }
    acc = (acc << BITS_PER_CHAR) | v;
    accBits += BITS_PER_CHAR;
    while (accBits >= 8 && pos < out.length) {
      accBits -= 8;
      out[pos++] = (acc >>> accBits) & 0xff;
      acc &= (1 << accBits) - 1;
    }
  }
  return out;
}

/** MARKER + cjk14(raw || 0x80 || 0x00*). */
export function wrapBytes(raw: Uint8Array): string {
  const out = new Uint8Array(raw.length + 1);
  out.set(raw, 0);
  out[raw.length] = 0x80;
  return SPIDER_MARKER + encodeCjk(out);
}

/** Inverse of wrapBytes; undefined if not a well-formed wrapping. */
export function unwrapBytes(text: string | undefined): Uint8Array | undefined {
  if (!looksEncrypted(text) || !text || text.length > MAX_WIRE_CHARS) {
    return undefined;
  }
  const padded = decodeCjk(text, SPIDER_MARKER.length);
  if (!padded) {
    return undefined;
  }
  let end = padded.length;
  while (end > 0 && padded[end - 1] === 0) {
    end--;
  }
  if (end === 0 || padded[end - 1] !== 0x80) {
    return undefined;
  }
  return sliceBytes(padded, 0, end - 1);
}

export function parseEnvelope(text: string | undefined): SpiderEnvelope | undefined {
  const raw = unwrapBytes(text);
  if (!raw || raw.length < HEADER_BYTES + TAG_BYTES + 1 || raw[0] !== SPIDER_VERSION) {
    return undefined;
  }
  const header = sliceBytes(raw, 0, HEADER_BYTES);
  const nonce = sliceBytes(raw, 5, NONCE_BYTES);
  const sealed = sliceBytes(raw, HEADER_BYTES, raw.length - HEADER_BYTES);
  const keyId = readBe32(raw, 1);
  return {
    keyId, header, nonce, sealed,
  };
}

export function parseRawEnvelope(raw: Uint8Array | undefined): SpiderEnvelope | undefined {
  if (!raw || raw.length < HEADER_BYTES + TAG_BYTES + 1 || raw[0] !== SPIDER_VERSION) {
    return undefined;
  }
  const header = sliceBytes(raw, 0, HEADER_BYTES);
  const nonce = sliceBytes(raw, 5, NONCE_BYTES);
  const sealed = sliceBytes(raw, HEADER_BYTES, raw.length - HEADER_BYTES);
  const keyId = readBe32(raw, 1);
  return {
    keyId, header, nonce, sealed,
  };
}

export function paddedSize(size: number): number {
  if (size <= 32) {
    return 32;
  }
  let step = 16;
  while (step * 16 < size) {
    step *= 2;
  }
  return Math.floor((size + step - 1) / step) * step;
}

export function maxBodyBytes(maxChars: number): number {
  const bits = (maxChars - SPIDER_MARKER.length) * BITS_PER_CHAR;
  const cap = Math.min(Math.floor(bits / 8) - 1 - HEADER_BYTES - TAG_BYTES, MAX_BODY_BYTES);
  let plain = Math.max(0, cap);
  while (plain > 0 && paddedSize(plain) > cap) {
    plain--;
  }
  return Math.max(0, plain - 1);
}

function buildAad(header: Uint8Array, context: number, chatId: bigint, senderId: bigint): Uint8Array {
  return new BeWriter(AAD_LABEL.length + header.length + 1 + 8 + 8)
    .putBytes(AAD_LABEL)
    .putBytes(header)
    .putByte(context)
    .putInt64(chatId)
    .putInt64(senderId)
    .array();
}

function rawDeflate(data: Uint8Array): Uint8Array | undefined {
  try {
    const out = deflateSync(data, { level: 9 });
    if (out.length > data.length + 64) {
      return undefined;
    }
    return out;
  } catch {
    return undefined;
  }
}

/**
 * Inflates a raw deflate stream that may be followed by zero padding bytes (from SpiderCodec padding).
 * Stops cleanly at end-of-stream and caps output at MAX_BODY_BYTES.
 */
function rawInflate(data: Uint8Array): Uint8Array | undefined {
  try {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let finished = false;
    let overflow = false;

    const infl = new Inflate((chunk, final) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        overflow = true;
        return;
      }
      chunks.push(chunk);
      if (final) {
        finished = true;
      }
    });
    infl.push(data, true);
    if (overflow || !finished) {
      return undefined;
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      out.set(c, at);
      at += c.length;
    }
    return out;
  } catch {
    return undefined;
  }
}

function buildPlaintext(body: Uint8Array, context: number, media: boolean, pack: boolean): Uint8Array {
  if (body.length > MAX_BODY_BYTES) {
    throw new Error('body too large');
  }
  let flags = media ? FLAG_MEDIA : 0;
  let payload = body;
  const deflated = rawDeflate(body);
  if (deflated && deflated.length < payload.length) {
    flags |= FLAG_DEFLATE;
    payload = deflated;
  }
  if (pack) {
    const packed = spiderPack(body);
    if (packed && packed.length < payload.length) {
      flags = (flags & ~FLAG_DEFLATE) | FLAG_PACKED;
      payload = packed;
    }
  }
  const plainLen = context === CONTEXT_FILE ? 1 + payload.length : paddedSize(1 + payload.length);
  const plaintext = new Uint8Array(plainLen);
  plaintext[0] = flags;
  plaintext.set(payload, 1);
  return plaintext;
}

export function sealEnvelopeRaw(
  aeadKey: Uint8Array,
  keyId: number,
  context: number,
  chatId: bigint,
  senderId: bigint,
  body: Uint8Array,
  media = false,
  pack = false,
  nonceOverride?: Uint8Array,
): Uint8Array {
  const nonce = nonceOverride ?? randomBytes(NONCE_BYTES);
  const header = new BeWriter(HEADER_BYTES)
    .putByte(SPIDER_VERSION)
    .putInt32(keyId)
    .putBytes(nonce)
    .array();
  const plaintext = buildPlaintext(body, context, media, pack);
  const sealed = aeadSeal(aeadKey, nonce, plaintext, buildAad(header, context, chatId, senderId));
  const out = new Uint8Array(header.length + sealed.length);
  out.set(header, 0);
  out.set(sealed, header.length);
  return out;
}

export function sealEnvelope(
  aeadKey: Uint8Array,
  keyId: number,
  context: number,
  chatId: bigint,
  senderId: bigint,
  body: Uint8Array,
  media = false,
  pack = false,
  nonceOverride?: Uint8Array,
): string {
  return wrapBytes(sealEnvelopeRaw(aeadKey, keyId, context, chatId, senderId, body, media, pack, nonceOverride));
}

export function wireLength(body: Uint8Array, media: boolean, pack: boolean): number {
  const bytes = HEADER_BYTES + buildPlaintext(body, CONTEXT_MESSAGE, media, pack).length + TAG_BYTES + 1;
  return SPIDER_MARKER.length + Math.floor((bytes * 8 + BITS_PER_CHAR - 1) / BITS_PER_CHAR);
}

export function openEnvelopeAny(
  envelope: SpiderEnvelope,
  aeadKey: Uint8Array,
  context: number,
  chatId: bigint,
  senderId: bigint,
): SpiderOpened {
  const plaintext = aeadOpen(aeadKey, envelope.nonce, envelope.sealed, buildAad(envelope.header, context, chatId, senderId));
  if (plaintext.length < 1) {
    throw new SpiderAuthenticationError();
  }
  const flags = plaintext[0];
  let payload = sliceBytes(plaintext, 1, plaintext.length - 1);
  if ((flags & ~(FLAG_DEFLATE | FLAG_MEDIA | FLAG_PACKED)) !== 0
    || (flags & (FLAG_DEFLATE | FLAG_PACKED)) === (FLAG_DEFLATE | FLAG_PACKED)) {
    throw new SpiderAuthenticationError();
  }
  if ((flags & (FLAG_DEFLATE | FLAG_PACKED)) !== 0) {
    const unpacked = (flags & FLAG_DEFLATE) !== 0
      ? rawInflate(payload)
      : spiderUnpack(payload, MAX_BODY_BYTES);
    if (!unpacked) {
      throw new SpiderAuthenticationError();
    }
    payload = unpacked;
  }
  return {
    media: (flags & FLAG_MEDIA) !== 0,
    body: payload,
  };
}

export function openEnvelope(
  envelope: SpiderEnvelope,
  aeadKey: Uint8Array,
  context: number,
  chatId: bigint,
  senderId: bigint,
): Uint8Array {
  const opened = openEnvelopeAny(envelope, aeadKey, context, chatId, senderId);
  if (opened.media) {
    throw new SpiderAuthenticationError();
  }
  return opened.body;
}
