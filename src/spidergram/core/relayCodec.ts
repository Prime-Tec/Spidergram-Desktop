/**
 * SpiderRelayCodec: backup channel ("запасной канал") item framing (v1/v2/v3 hidden),
 * live typing/presence packets, reactions packing, mailbox hashing, wireId fingerprints.
 * Ported verbatim from Android SpiderRelayCodec.java (808ec7f3).
 */
import {
  asciiBytes, BeReader, BeWriter, concatBytes, readBe32, sliceBytes, toHex, utf8Decode, utf8Encode,
} from './bytes';
import {
  aeadOpen, aeadSeal, hkdfSha256, KEY_BYTES, NONCE_BYTES, randomBytes, sha256, TAG_BYTES,
} from './crypto';
import { ED25519_SIGNATURE_BYTES, ed25519Sign, ed25519Verify } from './pq';

export const RELAY_VERSION = 2;
const RELAY_VERSION_1 = 1;
const RELAY_VERSION_HIDDEN = 3;

export const RELAY_TYPE_MESSAGE = 1;
export const RELAY_TYPE_CONTROL = 2;
export const RELAY_TYPE_DELETE = 3;
export const RELAY_TYPE_ACK = 4;
export const RELAY_TYPE_READ = 5;
export const RELAY_TYPE_EDIT = 6;
export const RELAY_TYPE_REACTION = 7;
export const RELAY_TYPE_HELLO = 8;
export const RELAY_TYPE_BOARD = 9;
const RELAY_TYPE_LAST = RELAY_TYPE_BOARD;

export const RELAY_FLAG_RELAY_ONLY = 1;
export const RELAY_FLAG_REPLY_WIRE = 2;
export const RELAY_FLAG_OBJECT = 4;
export const RELAY_FLAG_CONTENT = 8;
const KNOWN_FLAGS = RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_REPLY_WIRE | RELAY_FLAG_OBJECT | RELAY_FLAG_CONTENT;

export const RELAY_KEY_BYTES = KEY_BYTES;
export const WIRE_ID_BYTES = 16;
export const OBJECT_ID_BYTES = 16;
export const MAX_RELAY_ENVELOPE = 15 * 1024;
export const MAX_RELAY_REACTIONS = 8;

const HEADER_V1 = 1 + 1 + 8 + 8 + 8 + 8 + 4 + 4;
const HEADER_V2 = 1 + 1 + 1 + 8 + 8 + 8 + 8 + 4 + 4;
const SIG_BYTES = ED25519_SIGNATURE_BYTES;

const SIG_LABEL = asciiBytes('spidergram/relay/1');
const BOX_LABEL = asciiBytes('spidergram/relay-box/1');
const DEVICE_LABEL = asciiBytes('spidergram/relay-device/1');
const KEY_LABEL = asciiBytes('spidergram/1/relay');
const HIDDEN_LABEL = asciiBytes('spidergram/relay/3');
const LIVE_LABEL = asciiBytes('spidergram/relay-live/1');
const ITEM_KEY_LABEL = asciiBytes('spidergram/1/relay-item');

export const LIVE_NO_TELEGRAM = 1;
export const LIVE_QUIET = 2;

export interface RelayItem {
  type: number;
  flags: number;
  userId: bigint;
  deviceId: bigint;
  date: bigint;
  topicId: bigint;
  replyTo: number;
  replyWire?: Uint8Array;
  objectId?: Uint8Array;
  objectSize?: bigint;
  envelope: Uint8Array;
}

export interface RelayLive {
  userId: bigint;
  deviceId: bigint;
  flags: number;
  action: number;
  topicId: bigint;
}

export interface RelayReaction {
  emoji?: string;
  document: bigint;
  told?: boolean;
}

export function deriveRelayKey(groupSecret: Uint8Array): Uint8Array {
  return hkdfSha256(groupSecret, undefined, KEY_LABEL, RELAY_KEY_BYTES);
}

export function deriveRelayItemKey(groupSecret: Uint8Array): Uint8Array {
  return hkdfSha256(groupSecret, undefined, ITEM_KEY_LABEL, RELAY_KEY_BYTES);
}

export function deriveRelayBox(relayKey: Uint8Array): Uint8Array {
  return sha256(BOX_LABEL, relayKey);
}

export function deriveRelayDeviceName(deviceId: bigint, relayKey: Uint8Array): string {
  const devBuf = new BeWriter(8).putInt64(deviceId).array();
  const h = sha256(DEVICE_LABEL, devBuf, deriveRelayBox(relayKey));
  return toHex(sliceBytes(h, 0, 8));
}

export function wireIdBytes(wire: string): Uint8Array {
  return sliceBytes(sha256(utf8Encode(wire)), 0, WIRE_ID_BYTES);
}

export function wireIdHex(wire: string): string {
  return toHex(wireIdBytes(wire));
}

export function isHiddenRelayItem(raw: Uint8Array | undefined): boolean {
  return Boolean(raw && raw.length > 0 && raw[0] === RELAY_VERSION_HIDDEN);
}

function hiddenSize(size: number): number {
  if (size <= 256) {
    return 256;
  }
  let step = 64;
  while (step * 16 < size) {
    step *= 2;
  }
  return Math.floor((size + step - 1) / step) * step;
}

export function hideRelayItem(
  v2: Uint8Array,
  relayKey: Uint8Array,
  itemKey: Uint8Array,
  nonceOverride?: Uint8Array,
): Uint8Array {
  const nonce = nonceOverride ?? randomBytes(NONCE_BYTES);
  const plain = new BeWriter(hiddenSize(4 + v2.length)).putInt32(v2.length).putBytes(v2).array();
  const sealed = aeadSeal(itemKey, nonce, plain, concatBytes(HIDDEN_LABEL, deriveRelayBox(relayKey)));
  return concatBytes(new Uint8Array([RELAY_VERSION_HIDDEN]), nonce, sealed);
}

export function unhideRelayItem(
  raw: Uint8Array | undefined,
  relayKey: Uint8Array,
  itemKey: Uint8Array,
): Uint8Array | undefined {
  const head = 1 + NONCE_BYTES;
  if (!raw || !isHiddenRelayItem(raw) || raw.length < head + TAG_BYTES + 4) {
    return undefined;
  }
  try {
    const plain = aeadOpen(
      itemKey,
      sliceBytes(raw, 1, NONCE_BYTES),
      sliceBytes(raw, head, raw.length - head),
      concatBytes(HIDDEN_LABEL, deriveRelayBox(relayKey)),
    );
    const length = readBe32(plain, 0);
    if (length <= 0 || length > plain.length - 4) {
      return undefined;
    }
    return sliceBytes(plain, 4, length);
  } catch {
    return undefined;
  }
}

export function sealRelayLive(
  live: RelayLive,
  relayKey: Uint8Array,
  itemKey: Uint8Array,
  nonceOverride?: Uint8Array,
): Uint8Array {
  const nonce = nonceOverride ?? randomBytes(NONCE_BYTES);
  const plain = new BeWriter(32)
    .putInt64(live.userId)
    .putInt64(live.deviceId)
    .putByte(live.flags)
    .putByte(live.action)
    .putInt64(live.topicId)
    .array();
  const sealed = aeadSeal(itemKey, nonce, plain, concatBytes(LIVE_LABEL, deriveRelayBox(relayKey)));
  return concatBytes(nonce, sealed);
}

export function openRelayLive(
  raw: Uint8Array | undefined,
  relayKey: Uint8Array,
  itemKey: Uint8Array,
): RelayLive | undefined {
  if (!raw || raw.length !== NONCE_BYTES + 32 + TAG_BYTES) {
    return undefined;
  }
  try {
    const plain = aeadOpen(
      itemKey,
      sliceBytes(raw, 0, NONCE_BYTES),
      sliceBytes(raw, NONCE_BYTES, raw.length - NONCE_BYTES),
      concatBytes(LIVE_LABEL, deriveRelayBox(relayKey)),
    );
    const b = new BeReader(plain);
    return {
      userId: b.getInt64(),
      deviceId: b.getInt64(),
      flags: b.getByte(),
      action: b.getByte(),
      topicId: b.getInt64(),
    };
  } catch {
    return undefined;
  }
}

export function packRelayReactions(list: readonly RelayReaction[]): Uint8Array {
  const b = new BeWriter(2 + MAX_RELAY_REACTIONS * 66);
  const n = Math.min(MAX_RELAY_REACTIONS, list.length);
  b.putByte(n);
  for (let i = 0; i < n; i++) {
    const r = list[i];
    if (r.emoji !== undefined) {
      const text = utf8Encode(r.emoji);
      const length = Math.min(64, text.length);
      b.putByte(1).putByte(length).putBytes(text.subarray(0, length));
    } else {
      b.putByte(2).putInt64(r.document);
    }
  }
  for (let i = 0; i < n; i++) {
    if (list[i].told) {
      b.putByte(i + 1);
      break;
    }
  }
  return b.sliceWritten();
}

export function unpackRelayReactions(envelope: Uint8Array): RelayReaction[] | undefined {
  try {
    const b = new BeReader(envelope);
    const n = b.getSignedByte();
    if (n < 0 || n > MAX_RELAY_REACTIONS) {
      return undefined;
    }
    const out: RelayReaction[] = [];
    for (let i = 0; i < n; i++) {
      const kind = b.getByte();
      if (kind === 1) {
        const len = b.getByte() & 0x7f;
        const text = b.take(len);
        out.push({ emoji: utf8Decode(text), document: 0n });
      } else if (kind === 2) {
        out.push({ document: b.getInt64() });
      } else {
        return undefined;
      }
    }
    const told = b.remaining > 0 ? b.getSignedByte() : 0;
    if (told > 0 && told <= n) {
      out[told - 1].told = true;
    }
    return out;
  } catch {
    return undefined;
  }
}

export function sealRelayItem(item: RelayItem, relayKey: Uint8Array, ed25519Private: Uint8Array): Uint8Array {
  if (!item.envelope || item.envelope.length === 0 || item.envelope.length > MAX_RELAY_ENVELOPE) {
    throw new Error('envelope');
  }
  let flags = item.flags & KNOWN_FLAGS;
  const hasReplyWire = Boolean(item.replyWire && item.replyWire.length === WIRE_ID_BYTES);
  const hasObject = Boolean(item.objectId && item.objectId.length === OBJECT_ID_BYTES);
  flags = hasReplyWire ? (flags | RELAY_FLAG_REPLY_WIRE) : (flags & ~RELAY_FLAG_REPLY_WIRE);
  flags = hasObject ? (flags | RELAY_FLAG_OBJECT) : (flags & ~RELAY_FLAG_OBJECT);

  const size = HEADER_V2 + item.envelope.length + SIG_BYTES
    + (hasReplyWire ? WIRE_ID_BYTES : 0)
    + (hasObject ? OBJECT_ID_BYTES + 8 : 0);
  const b = new BeWriter(size);
  b.putByte(RELAY_VERSION).putByte(item.type).putByte(flags)
    .putInt64(item.userId).putInt64(item.deviceId).putInt64(item.date)
    .putInt64(item.topicId).putInt32(item.replyTo);
  if (hasReplyWire && item.replyWire) {
    b.putBytes(item.replyWire);
  }
  if (hasObject && item.objectId) {
    b.putBytes(item.objectId).putInt64(item.objectSize ?? 0n);
  }
  b.putInt32(item.envelope.length).putBytes(item.envelope);
  const signed = b.sliceWritten();
  b.putBytes(ed25519Sign(ed25519Private, concatBytes(SIG_LABEL, deriveRelayBox(relayKey), signed)));
  return b.array();
}

export function parseRelayItem(raw: Uint8Array | undefined): RelayItem | undefined {
  if (!raw || raw.length < 1) {
    return undefined;
  }
  try {
    if (raw[0] === RELAY_VERSION_1) {
      if (raw.length < HEADER_V1 + 1 + SIG_BYTES) {
        return undefined;
      }
      const b = new BeReader(raw);
      b.getByte();
      const type = b.getByte();
      const userId = b.getInt64();
      const deviceId = b.getInt64();
      const date = b.getInt64();
      const topicId = b.getInt64();
      const replyTo = b.getInt32();
      return readEnvelope(raw, b, {
        type, flags: 0, userId, deviceId, date, topicId, replyTo, envelope: new Uint8Array(0),
      });
    }
    if (raw[0] === RELAY_VERSION) {
      if (raw.length < HEADER_V2 + 1 + SIG_BYTES) {
        return undefined;
      }
      const b = new BeReader(raw);
      b.getByte();
      const type = b.getByte();
      const flags = b.getByte();
      if ((flags & ~KNOWN_FLAGS) !== 0) {
        return undefined;
      }
      const userId = b.getInt64();
      const deviceId = b.getInt64();
      const date = b.getInt64();
      const topicId = b.getInt64();
      const replyTo = b.getInt32();
      let replyWire: Uint8Array | undefined;
      let objectId: Uint8Array | undefined;
      let objectSize: bigint | undefined;
      if ((flags & RELAY_FLAG_REPLY_WIRE) !== 0) {
        replyWire = b.take(WIRE_ID_BYTES);
      }
      if ((flags & RELAY_FLAG_OBJECT) !== 0) {
        objectId = b.take(OBJECT_ID_BYTES);
        objectSize = b.getInt64();
        if (objectSize <= 0n) {
          return undefined;
        }
      }
      return readEnvelope(raw, b, {
        type, flags, userId, deviceId, date, topicId, replyTo, replyWire, objectId, objectSize,
        envelope: new Uint8Array(0),
      });
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function readEnvelope(raw: Uint8Array, b: BeReader, item: RelayItem): RelayItem | undefined {
  const length = b.getInt32();
  if (length <= 0 || length > MAX_RELAY_ENVELOPE || raw.length !== b.position + length + SIG_BYTES) {
    return undefined;
  }
  if (item.type < RELAY_TYPE_MESSAGE || item.type > RELAY_TYPE_LAST) {
    return undefined;
  }
  item.envelope = b.take(length);
  return item;
}

export function verifyRelayItem(
  raw: Uint8Array | undefined,
  relayKey: Uint8Array,
  ed25519Public: Uint8Array | undefined,
): boolean {
  if (!raw || raw.length <= SIG_BYTES || !ed25519Public) {
    return false;
  }
  const signedLength = raw.length - SIG_BYTES;
  const signed = sliceBytes(raw, 0, signedLength);
  const sig = sliceBytes(raw, signedLength, SIG_BYTES);
  return ed25519Verify(ed25519Public, concatBytes(SIG_LABEL, deriveRelayBox(relayKey), signed), sig);
}
