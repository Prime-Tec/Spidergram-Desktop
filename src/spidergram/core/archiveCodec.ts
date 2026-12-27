/**
 * Binary record layout and AES-256-GCM sealing for the per-account encrypted message archive (A3)
 * and backup stream (A4). Byte-identical to Android SpiderArchiveCodec.java.
 */
import { gcm } from '@noble/ciphers/aes.js';

import {
  asciiBytes,
  be64,
  BeReader,
  BeWriter,
  bytesEqual,
  concatBytes,
  toHex,
} from './bytes';
import { randomBytes } from './crypto';

export const ARCHIVE_RECORD_VERSION = 1;

export const ARCHIVE_FLAG_RELAY_ONLY = 1;
export const ARCHIVE_FLAG_OUT = 1 << 1;
export const ARCHIVE_FLAG_FORWARDED = 1 << 2;
export const ARCHIVE_FLAG_IS_MEDIA = 1 << 3;
export const ARCHIVE_FLAG_IS_CHANNEL = 1 << 4;
/** Set when channel vs DM/basic-group classification was known for certain at write time. */
export const ARCHIVE_FLAG_CHANNEL_KNOWN = 1 << 5;
/** v2 chat received a legacy v1 envelope after upgrade (shown as «старый формат», no trusted lock). */
export const ARCHIVE_FLAG_LEGACY_FORMAT = 1 << 6;
/** Author not verified / untrusted lock (never shows the normal trusted E2E lock). */
export const ARCHIVE_FLAG_UNTRUSTED_LOCK = 1 << 7;
/** Imported via admin 30-day history transfer without verified original v2Auth (shown as «передано админом»). */
export const ARCHIVE_FLAG_ADMIN_TRANSFERRED = 1 << 8;

export const ARCHIVE_LOCK_TELEGRAM = 1;
export const ARCHIVE_LOCK_RELAY_ONLY = 2;
export const ARCHIVE_LOCK_FORWARDED = 3;
export const ARCHIVE_LOCK_V2_VERIFIED = 4;

export const ARCHIVE_WIRE_ID_BYTES = 16;
export const ARCHIVE_OBJECT_ID_BYTES = 16;
export const ARCHIVE_KEY_BYTES = 32;
export const ARCHIVE_NONCE_BYTES = 12;
export const ARCHIVE_TAG_BYTES = 16;
export const ARCHIVE_MAX_BODY_BYTES = 2 * 1024 * 1024;
export const ARCHIVE_MAX_V2_AUTH_BYTES = 1024;

const AAD_PREFIX = asciiBytes('spidergram/archive/1');
const MEDIA_AAD_PREFIX = asciiBytes('spidergram/archive-media/1');
const STORE_AAD_PREFIX = asciiBytes('spidergram/v2-store/1');
const PLAYLIST_AAD_PREFIX = asciiBytes('spidergram/playlist/2');

/**
 * Synchronous AES-256-GCM sealing for v2 store blobs (device, chat, epoch key, sent cache, pending wire).
 * Synchronous so callers can encrypt BEFORE opening an IndexedDB readwrite transaction (zero await inside tx).
 */
export function sealStoreBlob(
  archiveKey: Uint8Array,
  kind: string,
  ownerUid: bigint,
  scope: Uint8Array | undefined,
  plain: Uint8Array,
): Uint8Array {
  if (archiveKey.length !== ARCHIVE_KEY_BYTES) throw new Error('bad archive key');
  const nonce = randomBytes(ARCHIVE_NONCE_BYTES);
  const aad = scope && scope.length > 0
    ? concatBytes(STORE_AAD_PREFIX, asciiBytes(kind), be64(ownerUid), scope)
    : concatBytes(STORE_AAD_PREFIX, asciiBytes(kind), be64(ownerUid));
  const ct = gcm(archiveKey, nonce, aad).encrypt(plain);
  return concatBytes(nonce, ct);
}

/** Synchronous AES-256-GCM opening for v2 store blobs. */
export function openStoreBlob(
  archiveKey: Uint8Array,
  kind: string,
  ownerUid: bigint,
  scope: Uint8Array | undefined,
  sealed: Uint8Array,
): Uint8Array | undefined {
  if (archiveKey.length !== ARCHIVE_KEY_BYTES || sealed.length < ARCHIVE_NONCE_BYTES + ARCHIVE_TAG_BYTES) {
    return undefined;
  }
  try {
    const nonce = sealed.subarray(0, ARCHIVE_NONCE_BYTES);
    const ct = sealed.subarray(ARCHIVE_NONCE_BYTES);
    const aad = scope && scope.length > 0
      ? concatBytes(STORE_AAD_PREFIX, asciiBytes(kind), be64(ownerUid), scope)
      : concatBytes(STORE_AAD_PREFIX, asciiBytes(kind), be64(ownerUid));
    return gcm(archiveKey, nonce, aad).decrypt(ct);
  } catch {
    return undefined;
  }
}

/** Seals a playlist marker payload (`sppl2:`) under the per-account archive key (v2 — replaces legacy v1 `sppl1:`). */
export function sealPlaylistMarker(archiveKey: Uint8Array, ownerUid: bigint, plain: Uint8Array): Uint8Array {
  if (archiveKey.length !== ARCHIVE_KEY_BYTES) throw new Error('bad archive key');
  const nonce = randomBytes(ARCHIVE_NONCE_BYTES);
  const aad = concatBytes(PLAYLIST_AAD_PREFIX, be64(ownerUid));
  const ct = gcm(archiveKey, nonce, aad).encrypt(plain);
  return concatBytes(nonce, ct);
}

/** Opens a v2 playlist marker payload (`sppl2:`). */
export function openPlaylistMarker(archiveKey: Uint8Array, ownerUid: bigint, sealed: Uint8Array): Uint8Array | undefined {
  if (archiveKey.length !== ARCHIVE_KEY_BYTES || sealed.length < ARCHIVE_NONCE_BYTES + ARCHIVE_TAG_BYTES) {
    return undefined;
  }
  try {
    const nonce = sealed.subarray(0, ARCHIVE_NONCE_BYTES);
    const ct = sealed.subarray(ARCHIVE_NONCE_BYTES);
    const aad = concatBytes(PLAYLIST_AAD_PREFIX, be64(ownerUid));
    return gcm(archiveKey, nonce, aad).decrypt(ct);
  } catch {
    return undefined;
  }
}

/**
 * Tri-state channel classification matching Android SpiderArchiveCodec.Record.channelState():
 *  1 = channel/supergroup,
 *  0 = confirmed non-channel (DM or basic group),
 * -1 = unknown (never affected by dialogId == undefined DM deletion updates).
 */
export function recordChannelState(r: Pick<SpiderArchiveRecord, 'dialogId' | 'flags'>): 1 | 0 | -1 {
  if ((r.flags & ARCHIVE_FLAG_CHANNEL_KNOWN) !== 0) {
    return (r.flags & ARCHIVE_FLAG_IS_CHANNEL) !== 0 ? 1 : 0;
  }
  if ((r.flags & ARCHIVE_FLAG_IS_CHANNEL) !== 0) {
    return 1;
  }
  return r.dialogId > 0n ? 0 : -1;
}

export interface DecryptedArchiveMedia {
  name: string;
  mimeType: string;
  data: Uint8Array;
}

/** Seals a decrypted media attachment under the per-account archive key (AES-256-GCM) for persistent storage. */
export function sealArchiveMediaBlob(
  archiveKey: Uint8Array,
  ownerUid: bigint,
  wireHex: string,
  name: string,
  mimeType: string,
  data: Uint8Array,
): Uint8Array {
  const nameBytes = new TextEncoder().encode(name || 'file');
  const mimeBytes = new TextEncoder().encode(mimeType || 'application/octet-stream');
  const plain = new BeWriter(2 + nameBytes.length + 2 + mimeBytes.length + 4 + data.length)
    .putByte((nameBytes.length >>> 8) & 0xff)
    .putByte(nameBytes.length & 0xff)
    .putBytes(nameBytes)
    .putByte((mimeBytes.length >>> 8) & 0xff)
    .putByte(mimeBytes.length & 0xff)
    .putBytes(mimeBytes)
    .putInt32(data.length)
    .putBytes(data)
    .array();
  const nonce = randomBytes(ARCHIVE_NONCE_BYTES);
  const aad = concatBytes(MEDIA_AAD_PREFIX, be64(ownerUid), asciiBytes(wireHex));
  const ct = gcm(archiveKey, nonce, aad).encrypt(plain);
  return concatBytes(nonce, ct);
}

/** Opens an encrypted persisted media attachment bound to (ownerUid, wireHex). */
export function openArchiveMediaBlob(
  archiveKey: Uint8Array,
  ownerUid: bigint,
  wireHex: string,
  sealed: Uint8Array,
): DecryptedArchiveMedia | undefined {
  if (sealed.length < ARCHIVE_NONCE_BYTES + ARCHIVE_TAG_BYTES + 8) return undefined;
  try {
    const nonce = sealed.subarray(0, ARCHIVE_NONCE_BYTES);
    const ct = sealed.subarray(ARCHIVE_NONCE_BYTES);
    const aad = concatBytes(MEDIA_AAD_PREFIX, be64(ownerUid), asciiBytes(wireHex));
    const plain = gcm(archiveKey, nonce, aad).decrypt(ct);
    const rd = new BeReader(plain);
    const nameLen = (rd.getByte() << 8) | rd.getByte();
    const name = new TextDecoder().decode(rd.take(nameLen));
    const mimeLen = (rd.getByte() << 8) | rd.getByte();
    const mimeType = new TextDecoder().decode(rd.take(mimeLen));
    const dataLen = rd.getInt32() >>> 0;
    const data = rd.take(dataLen);
    if (rd.remaining !== 0) return undefined;
    return { name, mimeType, data };
  } catch {
    return undefined;
  }
}

export interface SpiderArchiveRecord {
  wireId: Uint8Array;
  dialogId: bigint;
  topicId: bigint;
  msgId: number;
  senderId: bigint;
  date: number;
  editDate: number;
  replyToMsgId: number;
  groupedId: bigint;
  replyWire?: Uint8Array;
  relayObjectId?: Uint8Array;
  relayObjectSize?: bigint;
  lockKind: number;
  flags: number;
  body: Uint8Array;
  v2Auth?: Uint8Array;
}

export function packArchiveRecord(r: SpiderArchiveRecord): Uint8Array {
  if (!r.wireId || r.wireId.length !== ARCHIVE_WIRE_ID_BYTES) {
    throw new Error('wireId must be 16 bytes');
  }
  const body = r.body ?? new Uint8Array(0);
  if (body.length > ARCHIVE_MAX_BODY_BYTES) {
    throw new Error('archive record body too large');
  }
  const v2Auth = r.v2Auth ?? new Uint8Array(0);
  if (v2Auth.length > ARCHIVE_MAX_V2_AUTH_BYTES) {
    throw new Error('archive record v2Auth too large');
  }
  const hasReplyWire = Boolean(r.replyWire && r.replyWire.length === ARCHIVE_WIRE_ID_BYTES);
  const hasRelayObj = Boolean(
    r.relayObjectId && r.relayObjectId.length === ARCHIVE_OBJECT_ID_BYTES
    && r.relayObjectSize !== undefined && r.relayObjectSize > 0n,
  );

  const size = 1 + 4 + 1 + ARCHIVE_WIRE_ID_BYTES + 8 + 8 + 4 + 8 + 4 + 4 + 4 + 8
    + 1 + (hasReplyWire ? ARCHIVE_WIRE_ID_BYTES : 0)
    + 1 + (hasRelayObj ? ARCHIVE_OBJECT_ID_BYTES + 8 : 0)
    + 4 + body.length
    + 2 + v2Auth.length;

  const w = new BeWriter(size);
  w.putByte(ARCHIVE_RECORD_VERSION);
  w.putInt32(r.flags);
  w.putByte(r.lockKind & 0xff);
  w.putBytes(r.wireId);
  w.putInt64(r.dialogId);
  w.putInt64(r.topicId);
  w.putInt32(r.msgId);
  w.putInt64(r.senderId);
  w.putInt32(r.date);
  w.putInt32(r.editDate);
  w.putInt32(r.replyToMsgId);
  w.putInt64(r.groupedId);

  if (hasReplyWire && r.replyWire) {
    w.putByte(ARCHIVE_WIRE_ID_BYTES);
    w.putBytes(r.replyWire);
  } else {
    w.putByte(0);
  }

  if (hasRelayObj && r.relayObjectId && r.relayObjectSize !== undefined) {
    w.putByte(ARCHIVE_OBJECT_ID_BYTES);
    w.putBytes(r.relayObjectId);
    w.putInt64(r.relayObjectSize);
  } else {
    w.putByte(0);
  }

  w.putInt32(body.length);
  w.putBytes(body);
  w.putByte((v2Auth.length >>> 8) & 0xff);
  w.putByte(v2Auth.length & 0xff);
  if (v2Auth.length > 0) {
    w.putBytes(v2Auth);
  }
  return w.array();
}

export function unpackArchiveRecord(raw: Uint8Array): SpiderArchiveRecord | undefined {
  const minLen = 1 + 4 + 1 + ARCHIVE_WIRE_ID_BYTES + 8 + 8 + 4 + 8 + 4 + 4 + 4 + 8 + 1 + 1 + 4 + 2;
  if (!raw || raw.length < minLen) return undefined;
  try {
    const rd = new BeReader(raw);
    if (rd.getByte() !== ARCHIVE_RECORD_VERSION) return undefined;
    const flags = rd.getInt32();
    const lockKind = rd.getByte();
    const wireId = rd.take(ARCHIVE_WIRE_ID_BYTES);
    const dialogId = rd.getInt64();
    const topicId = rd.getInt64();
    const msgId = rd.getInt32();
    const senderId = rd.getInt64();
    const date = rd.getInt32();
    const editDate = rd.getInt32();
    const replyToMsgId = rd.getInt32();
    const groupedId = rd.getInt64();

    const replyWireLen = rd.getByte();
    let replyWire: Uint8Array | undefined;
    if (replyWireLen === ARCHIVE_WIRE_ID_BYTES) {
      replyWire = rd.take(ARCHIVE_WIRE_ID_BYTES);
    } else if (replyWireLen !== 0) {
      return undefined;
    }

    const relayObjLen = rd.getByte();
    let relayObjectId: Uint8Array | undefined;
    let relayObjectSize: bigint | undefined;
    if (relayObjLen === ARCHIVE_OBJECT_ID_BYTES) {
      relayObjectId = rd.take(ARCHIVE_OBJECT_ID_BYTES);
      relayObjectSize = rd.getInt64();
      if (relayObjectSize < 0n) return undefined;
    } else if (relayObjLen !== 0) {
      return undefined;
    }

    const bodyLen = rd.getInt32();
    if (bodyLen < 0 || bodyLen > ARCHIVE_MAX_BODY_BYTES || rd.remaining < bodyLen + 2) {
      return undefined;
    }
    const body = rd.take(bodyLen);

    const v2AuthLen = (rd.getByte() << 8) | rd.getByte();
    if (v2AuthLen > ARCHIVE_MAX_V2_AUTH_BYTES || rd.remaining !== v2AuthLen) {
      return undefined;
    }
    const v2Auth = v2AuthLen > 0 ? rd.take(v2AuthLen) : undefined;

    return {
      wireId,
      dialogId,
      topicId,
      msgId,
      senderId,
      date,
      editDate,
      replyToMsgId,
      groupedId,
      replyWire,
      relayObjectId,
      relayObjectSize,
      lockKind,
      flags,
      body,
      v2Auth,
    };
  } catch {
    return undefined;
  }
}

export function archiveRecordAad(ownerUid: bigint, wireId: Uint8Array): Uint8Array {
  if (wireId.length !== ARCHIVE_WIRE_ID_BYTES) {
    throw new Error('wireId must be 16 bytes');
  }
  return concatBytes(AAD_PREFIX, be64(ownerUid), wireId);
}

export function sealArchiveRecord(
  archiveKey: Uint8Array,
  ownerUid: bigint,
  record: SpiderArchiveRecord,
  nonce: Uint8Array = randomBytes(ARCHIVE_NONCE_BYTES),
): Uint8Array {
  if (archiveKey.length !== ARCHIVE_KEY_BYTES) throw new Error('bad archive key');
  if (nonce.length !== ARCHIVE_NONCE_BYTES) throw new Error('bad nonce');
  const plain = packArchiveRecord(record);
  const aad = archiveRecordAad(ownerUid, record.wireId);
  const ct = gcm(archiveKey, nonce, aad).encrypt(plain);
  return concatBytes(nonce, ct);
}

export function openArchiveRecord(
  archiveKey: Uint8Array,
  ownerUid: bigint,
  wireId: Uint8Array,
  blob: Uint8Array,
): SpiderArchiveRecord | undefined {
  if (archiveKey.length !== ARCHIVE_KEY_BYTES || wireId.length !== ARCHIVE_WIRE_ID_BYTES
    || blob.length < ARCHIVE_NONCE_BYTES + ARCHIVE_TAG_BYTES) {
    return undefined;
  }
  try {
    const nonce = blob.subarray(0, ARCHIVE_NONCE_BYTES);
    const ct = blob.subarray(ARCHIVE_NONCE_BYTES);
    const aad = archiveRecordAad(ownerUid, wireId);
    const plain = gcm(archiveKey, nonce, aad).decrypt(ct);
    const rec = unpackArchiveRecord(plain);
    if (!rec || !bytesEqual(rec.wireId, wireId)) return undefined;
    return rec;
  } catch {
    return undefined;
  }
}
