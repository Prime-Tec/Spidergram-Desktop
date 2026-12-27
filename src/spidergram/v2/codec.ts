/**
 * Spidergram v2: pure binary protocol codec & cryptographic derivations (B1, B2, B3).
 * Byte-for-byte identical to Android SpiderV2Codec.java; uses only audited @noble primitives.
 */
import { deflateSync, Inflate } from 'fflate';

import {
  asciiBytes,
  be64,
  BeReader,
  BeWriter,
  bytesEqual,
  concatBytes,
  readBe32,
  readBeU64,
  sliceBytes,
} from '../core/bytes';
import {
  MAX_BODY_BYTES,
  paddedSize,
  SPIDER_CONTROL,
  SPIDER_MARKER,
  unwrapBytes,
  wrapBytes,
} from '../core/codec';
import {
  aeadOpen,
  aeadSeal,
  hkdfSha256,
  KEY_BYTES,
  NONCE_BYTES,
  randomBytes,
  sha256,
  TAG_BYTES,
} from '../core/crypto';
import { spiderPack, spiderUnpack } from '../core/pack';
import {
  ED25519_PUBLIC_BYTES,
  ED25519_SIGNATURE_BYTES,
  ed25519Sign,
  ed25519Verify,
  isValidMlKemPublic,
  isValidX25519Public,
  MLKEM_CIPHERTEXT_BYTES,
  MLKEM_PUBLIC_BYTES,
  mlKemDecapsulate,
  mlKemEncapsulate,
  X25519_BYTES,
  x25519Agree,
  x25519Generate,
} from '../core/pq';
import { wireIdBytes } from '../core/relayCodec';

export const VERSION_MSG_V2 = 3;
export const VERSION_SVC_V2 = 4;

export const TYPE_ANNOUNCE_V2 = 0x11;
export const TYPE_KEYS_V2 = 0x12;
export const TYPE_VOUCH_V2 = 0x13;
export const TYPE_MEMBERS_V2 = 0x14;

export const CAPS_LEVEL_V2 = 4;

export const ANNOUNCE_FLAG_NEED_EPOCH = 1;
export const KEYS_FLAG_MEMBERS_INLINE = 1;

export const VERDICT_APPROVE = 1;
export const VERDICT_REJECT = 2;

export const EPOCH_ID_BYTES = 8;
export const MEMBERS_HASH_BYTES = 32;
export const MSG_RAND_BYTES = 8;
export const MEMBER_ENTRY_BYTES = 8 + 8 + ED25519_PUBLIC_BYTES; // 48
export const V2_AUTH_BYTES = 1 + 1 + 8 + 4 + 32 + 8 + 2 + 4 + 1 + 8 + 32 + 64; // 165
export const V2_AUTH_VERSION = 1;

export const MAX_MEMBERS = 4096;
export const INLINE_MEMBERS_LIMIT = 32;
export const MAX_ENTRIES_INLINE = 3;
export const MAX_ENTRIES_EXTERNAL = 4;
export const MAX_CHAIN_INDEX = 16384;

const FLAG_DEFLATE = 1;
const FLAG_MEDIA = 2;
const FLAG_PACKED = 4;

const MSG_HEADER_BYTES = 1 + EPOCH_ID_BYTES + 2 + 4; // 15
const SVC_HEADER_BYTES = 1 + 1 + EPOCH_ID_BYTES + NONCE_BYTES; // 22
const KEYS_ENTRY_BYTES = 8 + 8 + 4 + MLKEM_CIPHERTEXT_BYTES + KEY_BYTES + TAG_BYTES; // 1156
const ANNOUNCE_V2_BYTES = 2 + 8 + 8 + 8 + 8 + 2 + 1
  + ED25519_PUBLIC_BYTES + 4 + 8 + X25519_BYTES + MLKEM_PUBLIC_BYTES + ED25519_SIGNATURE_BYTES; // 1361
const VOUCH_V2_BYTES = 2 + 8 + 8 + 8 + ED25519_PUBLIC_BYTES
  + 1 + 8 + 8 + 32 + 8 + ED25519_SIGNATURE_BYTES; // 179

const ZERO_NONCE = new Uint8Array(NONCE_BYTES);

const LBL_IDENTITY = asciiBytes('spidergram/2/identity');
const LBL_CODE = asciiBytes('spidergram/2/code');
const LBL_MEMBERS = asciiBytes('spidergram/2/members');
const LBL_EPOCH_ID = asciiBytes('spidergram/2/epoch-id');
const LBL_CHAIN = asciiBytes('spidergram/2/chain');
const LBL_MSG_KEY = asciiBytes('spidergram/2/msg');
const LBL_NEXT_KEY = asciiBytes('spidergram/2/next');
const LBL_RELAY = asciiBytes('spidergram/2/relay');
const LBL_RELAY_ITEM = asciiBytes('spidergram/2/relay-item');
const LBL_DRAFT = asciiBytes('spidergram/2/draft');
const LBL_CALL = asciiBytes('spidergram/2/call');
const LBL_ANNOUNCE = asciiBytes('spidergram/2/announce');
const LBL_VOUCH = asciiBytes('spidergram/2/vouch');
const LBL_KEYS = asciiBytes('spidergram/2/keys');
const LBL_MEMBERS_PKT = asciiBytes('spidergram/2/members-pkt');
const LBL_KEK = asciiBytes('spidergram/2/kek');
const LBL_ENTRY = asciiBytes('spidergram/2/entry');
const LBL_SIG = asciiBytes('spidergram/2/sig');
const LBL_SVC = asciiBytes('spidergram/2/svc');

// ---- Data models ------------------------------------------------------------------------------

export interface V2Member {
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly ed25519Pub: Uint8Array;
}

export interface V2RecipientPreKey {
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly preKeyId: number;
  readonly x25519Pub: Uint8Array;
  readonly mlkemPub: Uint8Array;
}

export interface V2PreKeySecret {
  readonly preKeyId: number;
  readonly x25519Priv: Uint8Array;
  readonly x25519Pub: Uint8Array;
  readonly mlkemPriv: Uint8Array;
  readonly mlkemPub: Uint8Array;
}

export type V2PreKeyResolver = (preKeyId: number) => V2PreKeySecret | undefined;

export interface V2ServiceKeys {
  readonly relayKey: Uint8Array;
  readonly relayItemKey: Uint8Array;
  readonly draftKey: Uint8Array;
  readonly callKey: Uint8Array;
}

export interface V2Announce {
  readonly chatId: bigint;
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly created: bigint;
  readonly capsLevel: number;
  readonly flags: number;
  readonly ed25519Pub: Uint8Array;
  readonly preKeyId: number;
  readonly preKeyCreated: bigint;
  readonly x25519Pub: Uint8Array;
  readonly mlkemPub: Uint8Array;
}

export interface V2Vouch {
  readonly chatId: bigint;
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly ed25519Pub: Uint8Array;
  readonly verdict: number;
  readonly targetUserId: bigint;
  readonly targetDeviceId: bigint;
  readonly targetIdentityHash: Uint8Array;
  readonly created: bigint;
}

export interface V2MembersPacket {
  readonly chatId: bigint;
  readonly senderUserId: bigint;
  readonly senderDeviceId: bigint;
  readonly senderEd25519: Uint8Array;
  readonly epochId: Uint8Array;
  readonly membersHash: Uint8Array;
  readonly members: V2Member[];
}

export interface V2KeysPacket {
  readonly chatId: bigint;
  readonly senderUserId: bigint;
  readonly senderDeviceId: bigint;
  readonly senderEd25519: Uint8Array;
  readonly senderCapsLevel: number;
  readonly senderPreKeyId: number;
  readonly senderPreKeyCreated: bigint;
  readonly senderX25519: Uint8Array;
  readonly senderMlKem: Uint8Array;
  readonly epochSeq: number;
  readonly epochCreated: bigint;
  readonly epochId: Uint8Array;
  readonly membersHash: Uint8Array;
  readonly partIndex: number;
  readonly partTotal: number;
  readonly inlineMembers?: V2Member[];
  readonly recipients: Array<{ userId: bigint; deviceId: bigint; preKeyId: number }>;
  epochSecretForMe?: Uint8Array;
  matchedPreKeyId: number;
  myEntryFound: boolean;
}

export interface V2SealedMessage {
  readonly wire: string;
  readonly raw: Uint8Array;
  readonly wireId: Uint8Array;
  readonly v2Auth: Uint8Array;
  readonly msgRand: Uint8Array;
}

export interface V2ParsedMessage {
  readonly epochId: Uint8Array;
  readonly senderIdx: number;
  readonly msgIndex: number;
  readonly header: Uint8Array;
  readonly sealed: Uint8Array;
}

export type V2OpenStatus = 'OK' | 'DECRYPT_FAILED' | 'INVALID_SIGNATURE';

export interface V2OpenedMessage {
  readonly status: V2OpenStatus;
  readonly body?: Uint8Array;
  readonly isMedia: boolean;
  readonly v2Auth?: Uint8Array;
  readonly msgRand?: Uint8Array;
}

// ---- Helpers for uint16 on BeWriter/BeReader --------------------------------------------------

function putU16(w: BeWriter, v: number): void {
  w.putByte((v >>> 8) & 0xff);
  w.putByte(v & 0xff);
}

function getU16(r: BeReader): number {
  const hi = r.getByte();
  const lo = r.getByte();
  return (hi << 8) | lo;
}

// ---- Identity & safety codes ------------------------------------------------------------------

export function v2IdentityHash(userId: bigint, deviceId: bigint, ed25519Pub: Uint8Array): Uint8Array {
  if (ed25519Pub.length !== ED25519_PUBLIC_BYTES) {
    throw new Error('bad ed25519Pub');
  }
  return sha256(LBL_IDENTITY, be64(userId), be64(deviceId), ed25519Pub);
}

export function v2SafetyCode16(ed25519Pub: Uint8Array): string {
  const h = sha256(LBL_CODE, ed25519Pub);
  const v = readBeU64(h, 0);
  const digits = (v % 10_000_000_000_000_000n).toString().padStart(16, '0');
  return `${digits.slice(0, 4)}\u00a0${digits.slice(4, 8)}\u00a0${digits.slice(8, 12)}\u00a0${digits.slice(12, 16)}`;
}

export function v2FullSafetyCode24(ed25519Pub: Uint8Array): string {
  const h = sha256(LBL_CODE, ed25519Pub);
  const more = ((readBeU64(h, 8) >> 1n) % 100_000_000n).toString().padStart(8, '0');
  return `${v2SafetyCode16(ed25519Pub)} ${more.slice(0, 4)} ${more.slice(4, 8)}`;
}

// ---- Canonical D list, membersHash, epochId, key derivations ----------------------------------

export function canonicalMembers(input: readonly V2Member[]): V2Member[] {
  if (input.length === 0 || input.length > MAX_MEMBERS) {
    throw new Error('invalid member count');
  }
  const sorted = input.map((m) => {
    if (m.ed25519Pub.length !== ED25519_PUBLIC_BYTES) throw new Error('bad ed25519Pub');
    return { userId: m.userId, deviceId: m.deviceId, ed25519Pub: m.ed25519Pub.slice() };
  });
  sorted.sort((a, b) => {
    if (a.userId !== b.userId) return a.userId < b.userId ? -1 : 1;
    if (a.deviceId !== b.deviceId) return a.deviceId < b.deviceId ? -1 : 1;
    return 0;
  });
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i - 1].userId === sorted[i].userId && sorted[i - 1].deviceId === sorted[i].deviceId) {
      throw new Error('duplicate member in D');
    }
  }
  return sorted;
}

export function isCanonicalOrder(members: readonly V2Member[]): boolean {
  if (members.length === 0 || members.length > MAX_MEMBERS) return false;
  for (let i = 1; i < members.length; i++) {
    const prev = members[i - 1];
    const cur = members[i];
    if (prev.userId > cur.userId) return false;
    if (prev.userId === cur.userId && prev.deviceId >= cur.deviceId) return false;
  }
  return true;
}

export function computeMembersHash(canonical: readonly V2Member[]): Uint8Array {
  if (!isCanonicalOrder(canonical)) throw new Error('members must be canonical');
  const w = new BeWriter(LBL_MEMBERS.length + 2 + canonical.length * MEMBER_ENTRY_BYTES);
  w.putBytes(LBL_MEMBERS);
  putU16(w, canonical.length);
  for (const m of canonical) {
    w.putInt64(m.userId).putInt64(m.deviceId).putBytes(m.ed25519Pub);
  }
  return sha256(w.array());
}

export function computeEpochId(
  chatId: bigint,
  epochSeq: number,
  epochCreated: bigint,
  creatorUserId: bigint,
  creatorDeviceId: bigint,
  membersHash: Uint8Array,
  epochSecret: Uint8Array,
): Uint8Array {
  if (membersHash.length !== MEMBERS_HASH_BYTES || epochSecret.length !== KEY_BYTES) {
    throw new Error('bad epochId inputs');
  }
  const w = new BeWriter(LBL_EPOCH_ID.length + 8 + 4 + 8 + 8 + 8 + 32 + 32);
  w.putBytes(LBL_EPOCH_ID)
    .putInt64(chatId)
    .putInt32(epochSeq)
    .putInt64(epochCreated)
    .putInt64(creatorUserId)
    .putInt64(creatorDeviceId)
    .putBytes(membersHash)
    .putBytes(epochSecret);
  return sliceBytes(sha256(w.array()), 0, EPOCH_ID_BYTES);
}

export function deriveChainKey0(
  epochSecret: Uint8Array,
  chatId: bigint,
  epochId: Uint8Array,
  epochSeq: number,
  membersHash: Uint8Array,
  member: V2Member,
  idx: number,
): Uint8Array {
  const w = new BeWriter(LBL_CHAIN.length + 8 + EPOCH_ID_BYTES + 4 + MEMBERS_HASH_BYTES + 8 + 8 + 2);
  w.putBytes(LBL_CHAIN)
    .putInt64(chatId)
    .putBytes(epochId)
    .putInt32(epochSeq)
    .putBytes(membersHash)
    .putInt64(member.userId)
    .putInt64(member.deviceId);
  putU16(w, idx);
  return hkdfSha256(epochSecret, undefined, w.array(), KEY_BYTES);
}

export function deriveServiceKeys(epochSecret: Uint8Array, chatId: bigint, epochId: Uint8Array): V2ServiceKeys {
  const one = (label: Uint8Array): Uint8Array => {
    const w = new BeWriter(label.length + 8 + EPOCH_ID_BYTES);
    w.putBytes(label).putInt64(chatId).putBytes(epochId);
    return hkdfSha256(epochSecret, undefined, w.array(), KEY_BYTES);
  };
  return {
    relayKey: one(LBL_RELAY),
    relayItemKey: one(LBL_RELAY_ITEM),
    draftKey: one(LBL_DRAFT),
    callKey: one(LBL_CALL),
  };
}

export function deriveMsgKey(
  chainKey: Uint8Array,
  chatId: bigint,
  epochId: Uint8Array,
  senderIdx: number,
  msgIndex: number,
): Uint8Array {
  return stepKey(chainKey, LBL_MSG_KEY, chatId, epochId, senderIdx, msgIndex);
}

export function deriveNextChainKey(
  chainKey: Uint8Array,
  chatId: bigint,
  epochId: Uint8Array,
  senderIdx: number,
  msgIndex: number,
): Uint8Array {
  return stepKey(chainKey, LBL_NEXT_KEY, chatId, epochId, senderIdx, msgIndex);
}

function stepKey(
  chainKey: Uint8Array,
  label: Uint8Array,
  chatId: bigint,
  epochId: Uint8Array,
  senderIdx: number,
  msgIndex: number,
): Uint8Array {
  const w = new BeWriter(label.length + 8 + EPOCH_ID_BYTES + 2 + 4);
  w.putBytes(label).putInt64(chatId).putBytes(epochId);
  putU16(w, senderIdx);
  w.putInt32(msgIndex);
  return hkdfSha256(chainKey, undefined, w.array(), KEY_BYTES);
}

// ---- ANNOUNCE_V2 (0x02 0x11) ------------------------------------------------------------------

export function buildAnnounceV2(params: {
  chatId: bigint;
  userId: bigint;
  deviceId: bigint;
  created: bigint;
  capsLevel: number;
  flags: number;
  ed25519Pub: Uint8Array;
  ed25519Priv: Uint8Array;
  preKeyId: number;
  preKeyCreated: bigint;
  x25519Pub: Uint8Array;
  mlkemPub: Uint8Array;
}): string {
  if (params.preKeyId <= 0 || !isValidX25519Public(params.x25519Pub) || !isValidMlKemPublic(params.mlkemPub)) {
    throw new Error('invalid preKey');
  }
  const w = new BeWriter(ANNOUNCE_V2_BYTES);
  w.putByte(SPIDER_CONTROL).putByte(TYPE_ANNOUNCE_V2);
  w.putInt64(params.chatId).putInt64(params.userId).putInt64(params.deviceId).putInt64(params.created);
  putU16(w, params.capsLevel);
  w.putByte(params.flags);
  w.putBytes(params.ed25519Pub);
  w.putInt32(params.preKeyId).putInt64(params.preKeyCreated).putBytes(params.x25519Pub).putBytes(params.mlkemPub);
  const signed = w.sliceWritten();
  w.putBytes(ed25519Sign(params.ed25519Priv, concatBytes(LBL_ANNOUNCE, signed)));
  return wrapBytes(w.array());
}

export function parseAnnounceV2(wire: string): V2Announce | undefined {
  const raw = unwrapBytes(wire);
  return raw ? parseAnnounceV2Bytes(raw) : undefined;
}

export function parseAnnounceV2Bytes(raw: Uint8Array): V2Announce | undefined {
  if (raw.length !== ANNOUNCE_V2_BYTES || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_ANNOUNCE_V2) {
    return undefined;
  }
  const r = new BeReader(raw, 2);
  const chatId = r.getInt64();
  const userId = r.getInt64();
  const deviceId = r.getInt64();
  const created = r.getInt64();
  const capsLevel = getU16(r);
  const flags = r.getByte();
  const ed25519Pub = r.take(ED25519_PUBLIC_BYTES);
  const preKeyId = r.getInt32();
  const preKeyCreated = r.getInt64();
  const x25519Pub = r.take(X25519_BYTES);
  const mlkemPub = r.take(MLKEM_PUBLIC_BYTES);
  const signedLen = r.position;
  const sig = r.take(ED25519_SIGNATURE_BYTES);
  if (preKeyId <= 0 || capsLevel < CAPS_LEVEL_V2) return undefined;
  if (!ed25519Verify(ed25519Pub, concatBytes(LBL_ANNOUNCE, sliceBytes(raw, 0, signedLen)), sig)) return undefined;
  if (!isValidX25519Public(x25519Pub) || !isValidMlKemPublic(mlkemPub)) return undefined;
  return { chatId, userId, deviceId, created, capsLevel, flags, ed25519Pub, preKeyId, preKeyCreated, x25519Pub, mlkemPub };
}

// ---- VOUCH_V2 (0x02 0x13) ---------------------------------------------------------------------

export function buildVouchV2(params: {
  chatId: bigint;
  userId: bigint;
  deviceId: bigint;
  ed25519Pub: Uint8Array;
  ed25519Priv: Uint8Array;
  verdict: number;
  targetUserId: bigint;
  targetDeviceId: bigint;
  targetEd25519Pub: Uint8Array;
  created: bigint;
}): string {
  if (params.verdict !== VERDICT_APPROVE && params.verdict !== VERDICT_REJECT) {
    throw new Error('bad verdict');
  }
  const targetHash = v2IdentityHash(params.targetUserId, params.targetDeviceId, params.targetEd25519Pub);
  const w = new BeWriter(VOUCH_V2_BYTES);
  w.putByte(SPIDER_CONTROL).putByte(TYPE_VOUCH_V2);
  w.putInt64(params.chatId).putInt64(params.userId).putInt64(params.deviceId).putBytes(params.ed25519Pub);
  w.putByte(params.verdict).putInt64(params.targetUserId).putInt64(params.targetDeviceId).putBytes(targetHash).putInt64(params.created);
  const signed = w.sliceWritten();
  w.putBytes(ed25519Sign(params.ed25519Priv, concatBytes(LBL_VOUCH, signed)));
  return wrapBytes(w.array());
}

export function parseVouchV2(wire: string): V2Vouch | undefined {
  const raw = unwrapBytes(wire);
  return raw ? parseVouchV2Bytes(raw) : undefined;
}

export function parseVouchV2Bytes(raw: Uint8Array): V2Vouch | undefined {
  if (raw.length !== VOUCH_V2_BYTES || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_VOUCH_V2) {
    return undefined;
  }
  const r = new BeReader(raw, 2);
  const chatId = r.getInt64();
  const userId = r.getInt64();
  const deviceId = r.getInt64();
  const ed25519Pub = r.take(ED25519_PUBLIC_BYTES);
  const verdict = r.getByte();
  const targetUserId = r.getInt64();
  const targetDeviceId = r.getInt64();
  const targetIdentityHash = r.take(32);
  const created = r.getInt64();
  const signedLen = r.position;
  const sig = r.take(ED25519_SIGNATURE_BYTES);
  if (verdict !== VERDICT_APPROVE && verdict !== VERDICT_REJECT) return undefined;
  if (!ed25519Verify(ed25519Pub, concatBytes(LBL_VOUCH, sliceBytes(raw, 0, signedLen)), sig)) return undefined;
  return { chatId, userId, deviceId, ed25519Pub, verdict, targetUserId, targetDeviceId, targetIdentityHash, created };
}

// ---- MEMBERS_V2 (0x02 0x14) -------------------------------------------------------------------

export function buildMembersV2(params: {
  chatId: bigint;
  senderUserId: bigint;
  senderDeviceId: bigint;
  senderEd25519Pub: Uint8Array;
  senderEd25519Priv: Uint8Array;
  epochId: Uint8Array;
  canonicalMembers: readonly V2Member[];
}): string {
  const mHash = computeMembersHash(params.canonicalMembers);
  const size = 2 + 8 + 8 + 8 + ED25519_PUBLIC_BYTES + EPOCH_ID_BYTES + MEMBERS_HASH_BYTES
    + 2 + params.canonicalMembers.length * MEMBER_ENTRY_BYTES + ED25519_SIGNATURE_BYTES;
  const w = new BeWriter(size);
  w.putByte(SPIDER_CONTROL).putByte(TYPE_MEMBERS_V2);
  w.putInt64(params.chatId).putInt64(params.senderUserId).putInt64(params.senderDeviceId).putBytes(params.senderEd25519Pub);
  w.putBytes(params.epochId).putBytes(mHash);
  putU16(w, params.canonicalMembers.length);
  for (const m of params.canonicalMembers) {
    w.putInt64(m.userId).putInt64(m.deviceId).putBytes(m.ed25519Pub);
  }
  const signed = w.sliceWritten();
  w.putBytes(ed25519Sign(params.senderEd25519Priv, concatBytes(LBL_MEMBERS_PKT, signed)));
  return wrapBytes(w.array());
}

export function parseMembersV2(wire: string): V2MembersPacket | undefined {
  const raw = unwrapBytes(wire);
  return raw ? parseMembersV2Bytes(raw) : undefined;
}

export function parseMembersV2Bytes(raw: Uint8Array): V2MembersPacket | undefined {
  const minBytes = 2 + 8 + 8 + 8 + ED25519_PUBLIC_BYTES + EPOCH_ID_BYTES + MEMBERS_HASH_BYTES + 2 + ED25519_SIGNATURE_BYTES;
  if (raw.length < minBytes || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_MEMBERS_V2) return undefined;
  const r = new BeReader(raw, 2);
  const chatId = r.getInt64();
  const senderUserId = r.getInt64();
  const senderDeviceId = r.getInt64();
  const senderEd25519 = r.take(ED25519_PUBLIC_BYTES);
  const epochId = r.take(EPOCH_ID_BYTES);
  const membersHash = r.take(MEMBERS_HASH_BYTES);
  const count = getU16(r);
  if (count === 0 || count > MAX_MEMBERS || raw.length !== minBytes + count * MEMBER_ENTRY_BYTES) return undefined;
  const members: V2Member[] = [];
  for (let i = 0; i < count; i++) {
    const userId = r.getInt64();
    const deviceId = r.getInt64();
    const ed25519Pub = r.take(ED25519_PUBLIC_BYTES);
    members.push({ userId, deviceId, ed25519Pub });
  }
  const signedLen = r.position;
  const sig = r.take(ED25519_SIGNATURE_BYTES);
  if (!ed25519Verify(senderEd25519, concatBytes(LBL_MEMBERS_PKT, sliceBytes(raw, 0, signedLen)), sig)) return undefined;
  if (!isCanonicalOrder(members) || !bytesEqual(computeMembersHash(members), membersHash)) return undefined;
  return { chatId, senderUserId, senderDeviceId, senderEd25519, epochId, membersHash, members };
}

// ---- KEYS_V2 (0x02 0x12) ----------------------------------------------------------------------

export function buildKeysV2Packets(params: {
  chatId: bigint;
  senderUserId: bigint;
  senderDeviceId: bigint;
  senderEd25519Pub: Uint8Array;
  senderEd25519Priv: Uint8Array;
  senderCapsLevel: number;
  senderPreKeyId: number;
  senderPreKeyCreated: bigint;
  senderX25519Pub: Uint8Array;
  senderMlKemPub: Uint8Array;
  epochSeq: number;
  epochCreated: bigint;
  epochSecret: Uint8Array;
  canonicalMembers: readonly V2Member[];
  recipients: readonly V2RecipientPreKey[];
}): string[] {
  if (params.epochSeq <= 0 || params.epochSecret.length !== KEY_BYTES) {
    throw new Error('bad epoch params');
  }
  const mHash = computeMembersHash(params.canonicalMembers);
  const epochId = computeEpochId(
    params.chatId, params.epochSeq, params.epochCreated,
    params.senderUserId, params.senderDeviceId, mHash, params.epochSecret,
  );
  const inlineMembers = params.canonicalMembers.length <= INLINE_MEMBERS_LIMIT;
  const maxPerMsg = inlineMembers ? MAX_ENTRIES_INLINE : MAX_ENTRIES_EXTERNAL;

  const valid = params.recipients.filter(
    (r) => r.preKeyId > 0 && isValidX25519Public(r.x25519Pub) && isValidMlKemPublic(r.mlkemPub),
  );
  const out: string[] = [];
  if (!inlineMembers) {
    out.push(buildMembersV2({
      chatId: params.chatId,
      senderUserId: params.senderUserId,
      senderDeviceId: params.senderDeviceId,
      senderEd25519Pub: params.senderEd25519Pub,
      senderEd25519Priv: params.senderEd25519Priv,
      epochId,
      canonicalMembers: params.canonicalMembers,
    }));
  }
  if (valid.length === 0) return out;

  const totalParts = Math.ceil(valid.length / maxPerMsg);
  const entryAad = concatBytes(LBL_ENTRY, epochId, mHash);

  for (let p = 0; p < totalParts; p++) {
    const slice = valid.slice(p * maxPerMsg, (p + 1) * maxPerMsg);
    const eph = x25519Generate();
    const entries: Uint8Array[] = [];
    for (const r of slice) {
      try {
        const kem = mlKemEncapsulate(r.mlkemPub);
        const ssX = x25519Agree(eph.privateKey, r.x25519Pub);
        const kek = deriveKekV2(
          kem.sharedSecret, ssX, eph.publicKey, r.x25519Pub, kem.cipherText,
          params.chatId, params.senderUserId, params.senderDeviceId,
          r.userId, r.deviceId, r.preKeyId, epochId, params.epochSeq, mHash,
        );
        const wrapped = aeadSeal(kek, ZERO_NONCE, params.epochSecret, entryAad);
        ssX.fill(0);
        kem.sharedSecret.fill(0);
        kek.fill(0);

        const ew = new BeWriter(KEYS_ENTRY_BYTES);
        ew.putInt64(r.userId).putInt64(r.deviceId).putInt32(r.preKeyId).putBytes(kem.cipherText).putBytes(wrapped);
        entries.push(ew.array());
      } catch {
        // Skip invalid recipient key
      }
    }
    eph.privateKey.fill(0);
    if (entries.length === 0) continue;

    const inlineBytes = inlineMembers ? (2 + params.canonicalMembers.length * MEMBER_ENTRY_BYTES) : 0;
    const totalBytes = 2 + 8 + 8 + 8 + ED25519_PUBLIC_BYTES + 2
      + 4 + 8 + X25519_BYTES + MLKEM_PUBLIC_BYTES
      + 4 + 8 + EPOCH_ID_BYTES + MEMBERS_HASH_BYTES
      + 1 + 1 + 1 + inlineBytes
      + X25519_BYTES + 1 + entries.length * KEYS_ENTRY_BYTES
      + ED25519_SIGNATURE_BYTES;
    const w = new BeWriter(totalBytes);
    w.putByte(SPIDER_CONTROL).putByte(TYPE_KEYS_V2);
    w.putInt64(params.chatId).putInt64(params.senderUserId).putInt64(params.senderDeviceId).putBytes(params.senderEd25519Pub);
    putU16(w, params.senderCapsLevel);
    w.putInt32(params.senderPreKeyId).putInt64(params.senderPreKeyCreated)
      .putBytes(params.senderX25519Pub).putBytes(params.senderMlKemPub);
    w.putInt32(params.epochSeq).putInt64(params.epochCreated).putBytes(epochId).putBytes(mHash);
    w.putByte(p).putByte(totalParts).putByte(inlineMembers ? KEYS_FLAG_MEMBERS_INLINE : 0);
    if (inlineMembers) {
      putU16(w, params.canonicalMembers.length);
      for (const m of params.canonicalMembers) {
        w.putInt64(m.userId).putInt64(m.deviceId).putBytes(m.ed25519Pub);
      }
    }
    w.putBytes(eph.publicKey).putByte(entries.length);
    for (const entry of entries) w.putBytes(entry);
    const signed = w.sliceWritten();
    w.putBytes(ed25519Sign(params.senderEd25519Priv, concatBytes(LBL_KEYS, signed)));
    out.push(wrapBytes(w.array()));
  }
  return out;
}

export function parseKeysV2(
  wire: string,
  myUserId: bigint,
  myDeviceId: bigint,
  resolver?: V2PreKeyResolver,
): V2KeysPacket | undefined {
  const raw = unwrapBytes(wire);
  return raw ? parseKeysV2Bytes(raw, myUserId, myDeviceId, resolver) : undefined;
}

export function parseKeysV2Bytes(
  raw: Uint8Array,
  myUserId: bigint,
  myDeviceId: bigint,
  resolver?: V2PreKeyResolver,
): V2KeysPacket | undefined {
  const fixedHead = 2 + 8 + 8 + 8 + ED25519_PUBLIC_BYTES + 2
    + 4 + 8 + X25519_BYTES + MLKEM_PUBLIC_BYTES
    + 4 + 8 + EPOCH_ID_BYTES + MEMBERS_HASH_BYTES + 3;
  if (raw.length < fixedHead + X25519_BYTES + 1 + ED25519_SIGNATURE_BYTES
    || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_KEYS_V2) {
    return undefined;
  }
  const r = new BeReader(raw, 2);
  const chatId = r.getInt64();
  const senderUserId = r.getInt64();
  const senderDeviceId = r.getInt64();
  const senderEd25519 = r.take(ED25519_PUBLIC_BYTES);
  const senderCapsLevel = getU16(r);
  const senderPreKeyId = r.getInt32();
  const senderPreKeyCreated = r.getInt64();
  const senderX25519 = r.take(X25519_BYTES);
  const senderMlKem = r.take(MLKEM_PUBLIC_BYTES);
  const epochSeq = r.getInt32();
  const epochCreated = r.getInt64();
  const epochId = r.take(EPOCH_ID_BYTES);
  const membersHash = r.take(MEMBERS_HASH_BYTES);
  const partIndex = r.getByte();
  const partTotal = r.getByte();
  const flags = r.getByte();

  if (epochSeq <= 0 || senderPreKeyId <= 0 || senderCapsLevel < CAPS_LEVEL_V2
    || partTotal === 0 || partIndex >= partTotal) {
    return undefined;
  }
  let inlineMembers: V2Member[] | undefined;
  if ((flags & KEYS_FLAG_MEMBERS_INLINE) !== 0) {
    if (r.remaining < 2) return undefined;
    const mCount = getU16(r);
    if (mCount === 0 || mCount > INLINE_MEMBERS_LIMIT
      || r.remaining < mCount * MEMBER_ENTRY_BYTES + X25519_BYTES + 1 + ED25519_SIGNATURE_BYTES) {
      return undefined;
    }
    inlineMembers = [];
    for (let i = 0; i < mCount; i++) {
      const userId = r.getInt64();
      const deviceId = r.getInt64();
      const ed25519Pub = r.take(ED25519_PUBLIC_BYTES);
      inlineMembers.push({ userId, deviceId, ed25519Pub });
    }
  }
  if (r.remaining < X25519_BYTES + 1 + ED25519_SIGNATURE_BYTES) return undefined;
  const ephPub = r.take(X25519_BYTES);
  const entryCount = r.getByte();
  const maxEntries = inlineMembers ? MAX_ENTRIES_INLINE : MAX_ENTRIES_EXTERNAL;
  if (entryCount === 0 || entryCount > maxEntries) return undefined;
  if (r.remaining !== entryCount * KEYS_ENTRY_BYTES + ED25519_SIGNATURE_BYTES) return undefined;

  const signedLen = r.position + entryCount * KEYS_ENTRY_BYTES;
  const sig = sliceBytes(raw, signedLen, ED25519_SIGNATURE_BYTES);
  if (!ed25519Verify(senderEd25519, concatBytes(LBL_KEYS, sliceBytes(raw, 0, signedLen)), sig)) return undefined;
  if (!isValidX25519Public(senderX25519) || !isValidMlKemPublic(senderMlKem) || !isValidX25519Public(ephPub)) {
    return undefined;
  }
  if (inlineMembers) {
    if (!isCanonicalOrder(inlineMembers) || !bytesEqual(computeMembersHash(inlineMembers), membersHash)) {
      return undefined;
    }
  }

  const res: V2KeysPacket = {
    chatId,
    senderUserId,
    senderDeviceId,
    senderEd25519,
    senderCapsLevel,
    senderPreKeyId,
    senderPreKeyCreated,
    senderX25519,
    senderMlKem,
    epochSeq,
    epochCreated,
    epochId,
    membersHash,
    partIndex,
    partTotal,
    inlineMembers,
    recipients: [],
    matchedPreKeyId: 0,
    myEntryFound: false,
  };
  const entryAad = concatBytes(LBL_ENTRY, epochId, membersHash);

  for (let i = 0; i < entryCount; i++) {
    const rUid = r.getInt64();
    const rDid = r.getInt64();
    const rPreKeyId = r.getInt32();
    const ct = r.take(MLKEM_CIPHERTEXT_BYTES);
    const wrapped = r.take(KEY_BYTES + TAG_BYTES);
    res.recipients.push({ userId: rUid, deviceId: rDid, preKeyId: rPreKeyId });
    if (rUid === myUserId && rDid === myDeviceId && !res.myEntryFound) {
      res.myEntryFound = true;
      res.matchedPreKeyId = rPreKeyId;
      const pk = resolver?.(rPreKeyId);
      if (pk) {
        try {
          const ssKem = mlKemDecapsulate(pk.mlkemPriv, ct);
          const ssX = x25519Agree(pk.x25519Priv, ephPub);
          const kek = deriveKekV2(
            ssKem, ssX, ephPub, pk.x25519Pub, ct,
            chatId, senderUserId, senderDeviceId, rUid, rDid, rPreKeyId, epochId, epochSeq, membersHash,
          );
          const opened = aeadOpen(kek, ZERO_NONCE, wrapped, entryAad);
          ssKem.fill(0);
          ssX.fill(0);
          kek.fill(0);
          if (opened.length === KEY_BYTES) {
            const expectedId = computeEpochId(chatId, epochSeq, epochCreated, senderUserId, senderDeviceId, membersHash, opened);
            if (bytesEqual(expectedId, epochId)) {
              res.epochSecretForMe = opened;
            } else {
              opened.fill(0);
            }
          }
        } catch {
          // Authentication failed
        }
      }
    }
  }
  return res;
}

function deriveKekV2(
  ssKem: Uint8Array,
  ssX: Uint8Array,
  ephPub: Uint8Array,
  recipX: Uint8Array,
  kemCt: Uint8Array,
  chatId: bigint,
  senderUser: bigint,
  senderDevice: bigint,
  recipUser: bigint,
  recipDevice: bigint,
  recipPreKeyId: number,
  epochId: Uint8Array,
  epochSeq: number,
  membersHash: Uint8Array,
): Uint8Array {
  const ctHash = sha256(kemCt);
  const w = new BeWriter(LBL_KEK.length + 32 + 32 + 32 + 8 * 5 + 4 + EPOCH_ID_BYTES + 4 + MEMBERS_HASH_BYTES);
  w.putBytes(LBL_KEK)
    .putBytes(ephPub)
    .putBytes(recipX)
    .putBytes(ctHash)
    .putInt64(chatId)
    .putInt64(senderUser)
    .putInt64(senderDevice)
    .putInt64(recipUser)
    .putInt64(recipDevice)
    .putInt32(recipPreKeyId)
    .putBytes(epochId)
    .putInt32(epochSeq)
    .putBytes(membersHash);
  return hkdfSha256(concatBytes(ssKem, ssX), undefined, w.array(), KEY_BYTES);
}

// ---- MSG_V2 (0x03) + Ed25519 signature + v2Auth -----------------------------------------------

export function sealMessageV2(params: {
  msgKey: Uint8Array;
  senderEd25519Priv: Uint8Array;
  context: number;
  chatId: bigint;
  epochId: Uint8Array;
  epochSeq: number;
  membersHash: Uint8Array;
  sender: V2Member;
  senderIdx: number;
  msgIndex: number;
  body: Uint8Array;
  isMedia: boolean;
  canPack: boolean;
  explicitMsgRand?: Uint8Array;
}): V2SealedMessage {
  if (params.msgKey.length !== KEY_BYTES) throw new Error('bad msgKey');
  if (params.body.length > MAX_BODY_BYTES) throw new Error('body too large');
  if (params.msgIndex < 0 || params.msgIndex >= MAX_CHAIN_INDEX) throw new Error('msgIndex out of bounds');
  const msgRand = params.explicitMsgRand ? params.explicitMsgRand.slice() : randomBytes(MSG_RAND_BYTES);
  if (msgRand.length !== MSG_RAND_BYTES) throw new Error('bad msgRand');

  const semanticFlags = params.isMedia ? FLAG_MEDIA : 0;
  const sigInput = buildSigInput(
    params.context, params.chatId, params.epochId, params.epochSeq, params.membersHash,
    params.sender.userId, params.sender.deviceId, params.senderIdx, params.msgIndex,
    semanticFlags, msgRand, params.body,
  );
  const signature = ed25519Sign(params.senderEd25519Priv, sigInput);

  let flags = params.isMedia ? FLAG_MEDIA : 0;
  let payload: Uint8Array = params.body;
  const compressed = deflateRaw(params.body);
  if (compressed && compressed.length < payload.length) {
    flags |= FLAG_DEFLATE;
    payload = compressed;
  }
  if (params.canPack && params.body.length >= 32) {
    const packed = spiderPack(params.body);
    if (packed && packed.length < payload.length) {
      flags = (flags & ~FLAG_DEFLATE) | FLAG_PACKED;
      payload = packed;
    }
  }

  const coreLen = 1 + MSG_RAND_BYTES + 4 + payload.length + ED25519_SIGNATURE_BYTES;
  const pt = new BeWriter(paddedSize(coreLen));
  pt.putByte(flags).putBytes(msgRand).putInt32(payload.length).putBytes(payload).putBytes(signature);

  const header = buildMsgHeader(params.epochId, params.senderIdx, params.msgIndex);
  const aad = buildMsgAad(header, params.context, params.chatId, params.epochSeq, params.membersHash, params.sender);
  const sealed = aeadSeal(params.msgKey, ZERO_NONCE, pt.array(), aad);
  const raw = concatBytes(header, sealed);
  const wire = wrapBytes(raw);
  const wireId = wireIdBytes(wire);
  const v2Auth = packV2Auth(
    params.context, params.epochId, params.epochSeq, params.membersHash,
    params.sender.deviceId, params.senderIdx, params.msgIndex, semanticFlags,
    msgRand, params.sender.ed25519Pub, signature,
  );
  return { wire, raw, wireId, v2Auth, msgRand };
}

export function parseMessageV2(wire: string): V2ParsedMessage | undefined {
  const raw = unwrapBytes(wire);
  return raw ? parseMessageV2Bytes(raw) : undefined;
}

export function parseMessageV2Bytes(raw: Uint8Array): V2ParsedMessage | undefined {
  if (raw.length < MSG_HEADER_BYTES + TAG_BYTES + 1 + MSG_RAND_BYTES + 4 + ED25519_SIGNATURE_BYTES
    || raw[0] !== VERSION_MSG_V2) {
    return undefined;
  }
  const header = sliceBytes(raw, 0, MSG_HEADER_BYTES);
  const r = new BeReader(header, 1);
  const epochId = r.take(EPOCH_ID_BYTES);
  const senderIdx = getU16(r);
  const msgIndex = r.getInt32();
  if (msgIndex < 0 || msgIndex >= MAX_CHAIN_INDEX) return undefined;
  const sealed = sliceBytes(raw, MSG_HEADER_BYTES, raw.length - MSG_HEADER_BYTES);
  return { epochId, senderIdx, msgIndex, header, sealed };
}

export function openMessageV2(params: {
  parsed: V2ParsedMessage;
  msgKey: Uint8Array;
  expectedContext: number;
  expectedChatId: bigint;
  epochSeq: number;
  membersHash: Uint8Array;
  sender: V2Member;
}): V2OpenedMessage {
  if (params.msgKey.length !== KEY_BYTES) return { status: 'DECRYPT_FAILED', isMedia: false };
  const aad = buildMsgAad(
    params.parsed.header, params.expectedContext, params.expectedChatId,
    params.epochSeq, params.membersHash, params.sender,
  );
  let plain: Uint8Array;
  try {
    plain = aeadOpen(params.msgKey, ZERO_NONCE, params.parsed.sealed, aad);
  } catch {
    return { status: 'DECRYPT_FAILED', isMedia: false };
  }
  const minPlain = 1 + MSG_RAND_BYTES + 4 + ED25519_SIGNATURE_BYTES;
  if (plain.length < minPlain) return { status: 'DECRYPT_FAILED', isMedia: false };
  const flags = plain[0];
  if ((flags & ~(FLAG_DEFLATE | FLAG_MEDIA | FLAG_PACKED)) !== 0
    || ((flags & FLAG_DEFLATE) !== 0 && (flags & FLAG_PACKED) !== 0)) {
    return { status: 'DECRYPT_FAILED', isMedia: false };
  }
  const msgRand = sliceBytes(plain, 1, MSG_RAND_BYTES);
  const payloadLen = readBe32(plain, 1 + MSG_RAND_BYTES);
  const payloadStart = 1 + MSG_RAND_BYTES + 4;
  if (payloadLen < 0 || payloadStart + payloadLen + ED25519_SIGNATURE_BYTES > plain.length) {
    return { status: 'DECRYPT_FAILED', isMedia: false };
  }
  const payload = sliceBytes(plain, payloadStart, payloadLen);
  const sig = sliceBytes(plain, payloadStart + payloadLen, ED25519_SIGNATURE_BYTES);
  for (let i = payloadStart + payloadLen + ED25519_SIGNATURE_BYTES; i < plain.length; i++) {
    if (plain[i] !== 0) return { status: 'DECRYPT_FAILED', isMedia: false };
  }

  let body: Uint8Array | undefined;
  if ((flags & FLAG_PACKED) !== 0) {
    body = spiderUnpack(payload, MAX_BODY_BYTES);
  } else if ((flags & FLAG_DEFLATE) !== 0) {
    body = inflateRaw(payload, MAX_BODY_BYTES);
  } else {
    body = payload;
  }
  if (!body || body.length > MAX_BODY_BYTES) return { status: 'DECRYPT_FAILED', isMedia: false };

  const isMedia = (flags & FLAG_MEDIA) !== 0;
  const semanticFlags = isMedia ? FLAG_MEDIA : 0;
  const sigInput = buildSigInput(
    params.expectedContext, params.expectedChatId, params.parsed.epochId, params.epochSeq, params.membersHash,
    params.sender.userId, params.sender.deviceId, params.parsed.senderIdx, params.parsed.msgIndex,
    semanticFlags, msgRand, body,
  );
  if (!ed25519Verify(params.sender.ed25519Pub, sigInput, sig)) {
    return { status: 'INVALID_SIGNATURE', isMedia: false };
  }
  const v2Auth = packV2Auth(
    params.expectedContext, params.parsed.epochId, params.epochSeq, params.membersHash,
    params.sender.deviceId, params.parsed.senderIdx, params.parsed.msgIndex,
    semanticFlags, msgRand, params.sender.ed25519Pub, sig,
  );
  return { status: 'OK', body, isMedia, v2Auth, msgRand };
}

export type V2AuthVerifyStatus = 'VERIFIED_PINNED' | 'UNVERIFIED_UNKNOWN_DEVICE' | 'INVALID';

export interface V2AuthVerifyResult {
  readonly status: V2AuthVerifyStatus;
  readonly senderDeviceId: bigint;
  readonly senderEd25519?: Uint8Array;
  readonly epochId?: Uint8Array;
  readonly epochSeq: number;
  readonly senderIdx: number;
  readonly msgIndex: number;
}

export function extractV2AuthDeviceId(v2Auth: Uint8Array | undefined): bigint | undefined {
  if (!v2Auth || v2Auth.length !== V2_AUTH_BYTES || v2Auth[0] !== V2_AUTH_VERSION) return undefined;
  const r = new BeReader(v2Auth, 1 + 1 + EPOCH_ID_BYTES + 4 + MEMBERS_HASH_BYTES);
  return r.getInt64();
}

/**
 * Verifies an archived message's Ed25519 signature against an externally pinned sender public key.
 * - VERIFIED_PINNED: signature valid AND key matches `expectedSenderEd25519`.
 * - UNVERIFIED_UNKNOWN_DEVICE: signature mathematically valid, but `expectedSenderEd25519` is absent
 *   (device not pinned locally; UI must display "forwarded by admin", never "verified").
 * - INVALID: malformed, bad signature, or key mismatches the pinned key.
 */
export function verifyV2Auth(
  chatId: bigint,
  senderUserId: bigint,
  body: Uint8Array,
  isMedia: boolean,
  v2Auth: Uint8Array | undefined,
  expectedSenderEd25519?: Uint8Array,
): V2AuthVerifyResult {
  const invalid: V2AuthVerifyResult = { status: 'INVALID', senderDeviceId: 0n, epochSeq: 0, senderIdx: -1, msgIndex: -1 };
  if (!v2Auth || v2Auth.length !== V2_AUTH_BYTES || v2Auth[0] !== V2_AUTH_VERSION) return invalid;
  const r = new BeReader(v2Auth, 1);
  const context = r.getByte();
  const epochId = r.take(EPOCH_ID_BYTES);
  const epochSeq = r.getInt32();
  const membersHash = r.take(MEMBERS_HASH_BYTES);
  const senderDeviceId = r.getInt64();
  const senderIdx = getU16(r);
  const msgIndex = r.getInt32();
  const semanticFlags = r.getByte();
  const msgRand = r.take(MSG_RAND_BYTES);
  const senderEd25519 = r.take(ED25519_PUBLIC_BYTES);
  const signature = r.take(ED25519_SIGNATURE_BYTES);
  const expectedSemantic = isMedia ? FLAG_MEDIA : 0;
  if (semanticFlags !== expectedSemantic) return invalid;
  if (expectedSenderEd25519 && !bytesEqual(senderEd25519, expectedSenderEd25519)) {
    return invalid;
  }
  const sigInput = buildSigInput(
    context, chatId, epochId, epochSeq, membersHash,
    senderUserId, senderDeviceId, senderIdx, msgIndex, semanticFlags, msgRand, body,
  );
  if (!ed25519Verify(senderEd25519, sigInput, signature)) return invalid;
  return {
    status: expectedSenderEd25519 ? 'VERIFIED_PINNED' : 'UNVERIFIED_UNKNOWN_DEVICE',
    senderDeviceId,
    senderEd25519,
    epochId,
    epochSeq,
    senderIdx,
    msgIndex,
  };
}

export function wireLengthV2(body: Uint8Array, isMedia: boolean, canPack: boolean): number {
  let payload: Uint8Array = body;
  const compressed = deflateRaw(body);
  if (compressed && compressed.length < payload.length) payload = compressed;
  if (canPack && body.length >= 32) {
    const packed = spiderPack(body);
    if (packed && packed.length < payload.length) payload = packed;
  }
  void isMedia;
  const coreLen = 1 + MSG_RAND_BYTES + 4 + payload.length + ED25519_SIGNATURE_BYTES;
  const rawBytes = MSG_HEADER_BYTES + paddedSize(coreLen) + TAG_BYTES + 1;
  return SPIDER_MARKER.length + Math.ceil((rawBytes * 8) / 14);
}

// ---- SERVICE_V2 (0x04) for drafts and voice calls ---------------------------------------------

export function sealServiceV2(params: {
  svcKey: Uint8Array;
  subtype: number;
  epochId: Uint8Array;
  scopeId: bigint;
  senderId: bigint;
  body: Uint8Array;
  canPack: boolean;
  explicitNonce?: Uint8Array;
}): string {
  if (params.svcKey.length !== KEY_BYTES || params.epochId.length !== EPOCH_ID_BYTES || params.body.length > 65000) {
    throw new Error('bad service v2 params');
  }
  const nonce = params.explicitNonce ? params.explicitNonce.slice() : randomBytes(NONCE_BYTES);
  let flags = 0;
  let payload: Uint8Array = params.body;
  const compressed = deflateRaw(params.body);
  if (compressed && compressed.length < payload.length) {
    flags |= FLAG_DEFLATE;
    payload = compressed;
  }
  if (params.canPack && params.body.length >= 32) {
    const packed = spiderPack(params.body);
    if (packed && packed.length < payload.length) {
      flags = (flags & ~FLAG_DEFLATE) | FLAG_PACKED;
      payload = packed;
    }
  }
  if (payload.length > 65535) throw new Error('service payload too large');
  const pt = new BeWriter(paddedSize(3 + payload.length));
  pt.putByte(flags);
  putU16(pt, payload.length);
  pt.putBytes(payload);

  const hw = new BeWriter(SVC_HEADER_BYTES);
  hw.putByte(VERSION_SVC_V2).putByte(params.subtype).putBytes(params.epochId).putBytes(nonce);
  const header = hw.array();
  const sealed = aeadSeal(params.svcKey, nonce, pt.array(), buildSvcAad(header, params.scopeId, params.senderId));
  return wrapBytes(concatBytes(header, sealed));
}

export function openServiceV2(params: {
  wire: string;
  svcKey: Uint8Array;
  expectedSubtype: number;
  expectedEpochId: Uint8Array;
  expectedScopeId: bigint;
  expectedSenderId: bigint;
}): Uint8Array | undefined {
  const raw = unwrapBytes(params.wire);
  if (!raw || raw.length < SVC_HEADER_BYTES + TAG_BYTES + 3
    || raw[0] !== VERSION_SVC_V2 || raw[1] !== params.expectedSubtype) {
    return undefined;
  }
  const header = sliceBytes(raw, 0, SVC_HEADER_BYTES);
  const epochId = sliceBytes(header, 2, EPOCH_ID_BYTES);
  if (!bytesEqual(epochId, params.expectedEpochId)) return undefined;
  const nonce = sliceBytes(header, 2 + EPOCH_ID_BYTES, NONCE_BYTES);
  const sealed = sliceBytes(raw, SVC_HEADER_BYTES, raw.length - SVC_HEADER_BYTES);
  let plain: Uint8Array;
  try {
    plain = aeadOpen(params.svcKey, nonce, sealed, buildSvcAad(header, params.expectedScopeId, params.expectedSenderId));
  } catch {
    return undefined;
  }
  if (plain.length < 3) return undefined;
  const flags = plain[0];
  if ((flags & ~(FLAG_DEFLATE | FLAG_PACKED)) !== 0 || ((flags & FLAG_DEFLATE) !== 0 && (flags & FLAG_PACKED) !== 0)) {
    return undefined;
  }
  const payloadLen = (plain[1] << 8) | plain[2];
  if (3 + payloadLen > plain.length) return undefined;
  for (let i = 3 + payloadLen; i < plain.length; i++) {
    if (plain[i] !== 0) return undefined;
  }
  const payload = sliceBytes(plain, 3, payloadLen);
  if ((flags & FLAG_PACKED) !== 0) return spiderUnpack(payload, 65535);
  if ((flags & FLAG_DEFLATE) !== 0) return inflateRaw(payload, 65535);
  return payload;
}

export function peekServiceEpochId(wire: string): Uint8Array | undefined {
  const raw = unwrapBytes(wire);
  if (!raw || raw.length < SVC_HEADER_BYTES || raw[0] !== VERSION_SVC_V2) return undefined;
  return sliceBytes(raw, 2, EPOCH_ID_BYTES);
}

// ---- Internal builders & compression helpers --------------------------------------------------

function buildMsgHeader(epochId: Uint8Array, senderIdx: number, msgIndex: number): Uint8Array {
  const w = new BeWriter(MSG_HEADER_BYTES);
  w.putByte(VERSION_MSG_V2).putBytes(epochId);
  putU16(w, senderIdx);
  w.putInt32(msgIndex);
  return w.array();
}

function buildMsgAad(
  header: Uint8Array,
  context: number,
  chatId: bigint,
  epochSeq: number,
  membersHash: Uint8Array,
  sender: V2Member,
): Uint8Array {
  const w = new BeWriter(
    LBL_MSG_KEY.length + MSG_HEADER_BYTES + 1 + 8 + 4 + MEMBERS_HASH_BYTES + 8 + 8 + ED25519_PUBLIC_BYTES,
  );
  w.putBytes(LBL_MSG_KEY)
    .putBytes(header)
    .putByte(context)
    .putInt64(chatId)
    .putInt32(epochSeq)
    .putBytes(membersHash)
    .putInt64(sender.userId)
    .putInt64(sender.deviceId)
    .putBytes(sender.ed25519Pub);
  return w.array();
}

function buildSigInput(
  context: number,
  chatId: bigint,
  epochId: Uint8Array,
  epochSeq: number,
  membersHash: Uint8Array,
  senderUserId: bigint,
  senderDeviceId: bigint,
  senderIdx: number,
  msgIndex: number,
  semanticFlags: number,
  msgRand: Uint8Array,
  body: Uint8Array,
): Uint8Array {
  const w = new BeWriter(
    LBL_SIG.length + 1 + 8 + EPOCH_ID_BYTES + 4 + MEMBERS_HASH_BYTES + 8 + 8 + 2 + 4 + 1 + MSG_RAND_BYTES + 4 + body.length,
  );
  w.putBytes(LBL_SIG)
    .putByte(context)
    .putInt64(chatId)
    .putBytes(epochId)
    .putInt32(epochSeq)
    .putBytes(membersHash)
    .putInt64(senderUserId)
    .putInt64(senderDeviceId);
  putU16(w, senderIdx);
  w.putInt32(msgIndex)
    .putByte(semanticFlags)
    .putBytes(msgRand)
    .putInt32(body.length)
    .putBytes(body);
  return w.array();
}

function packV2Auth(
  context: number,
  epochId: Uint8Array,
  epochSeq: number,
  membersHash: Uint8Array,
  senderDeviceId: bigint,
  senderIdx: number,
  msgIndex: number,
  semanticFlags: number,
  msgRand: Uint8Array,
  senderEd25519: Uint8Array,
  signature: Uint8Array,
): Uint8Array {
  const w = new BeWriter(V2_AUTH_BYTES);
  w.putByte(V2_AUTH_VERSION)
    .putByte(context)
    .putBytes(epochId)
    .putInt32(epochSeq)
    .putBytes(membersHash)
    .putInt64(senderDeviceId);
  putU16(w, senderIdx);
  w.putInt32(msgIndex)
    .putByte(semanticFlags)
    .putBytes(msgRand)
    .putBytes(senderEd25519)
    .putBytes(signature);
  return w.array();
}

function buildSvcAad(header: Uint8Array, scopeId: bigint, senderId: bigint): Uint8Array {
  const w = new BeWriter(LBL_SVC.length + SVC_HEADER_BYTES + 8 + 8);
  w.putBytes(LBL_SVC).putBytes(header).putInt64(scopeId).putInt64(senderId);
  return w.array();
}

function deflateRaw(input: Uint8Array): Uint8Array | undefined {
  if (input.length < 32) return undefined;
  try {
    return deflateSync(input, { level: 9 });
  } catch {
    return undefined;
  }
}

function inflateRaw(input: Uint8Array, maxSize: number): Uint8Array | undefined {
  try {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let overflow = false;
    let finished = false;
    const inf = new Inflate((chunk, final) => {
      total += chunk.length;
      if (total > maxSize) {
        overflow = true;
        return;
      }
      chunks.push(chunk.slice());
      if (final) finished = true;
    });
    inf.push(input, true);
    if (overflow || !finished) return undefined;
    return concatBytes(...chunks);
  } catch {
    return undefined;
  }
}

export function compareEpochIdUnsigned(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < EPOCH_ID_BYTES; i++) {
    const d = a[i] - b[i];
    if (d !== 0) return d;
  }
  return 0;
}
