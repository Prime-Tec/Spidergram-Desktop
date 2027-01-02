/**
 * SpiderControl: key-exchange packets (ANNOUNCE, KEYS, VOUCH) with hybrid X25519 + ML-KEM-768 KEM
 * and Ed25519 signatures. Ported verbatim from Android SpiderControl.java (808ec7f3).
 */
import {
  BeReader, BeWriter, concatBytes, readBe64, readBeU64, sliceBytes, toHex,
} from './bytes';
import {
  SPIDER_CONTROL, spiderLabel, unwrapBytes, wrapBytes,
} from './codec';
import {
  aeadOpen, aeadSeal, hkdfSha256, KEY_BYTES, NONCE_BYTES, randomBytes, sha256, TAG_BYTES,
} from './crypto';
import {
  ED25519_PUBLIC_BYTES, ED25519_SIGNATURE_BYTES, ed25519Generate, ed25519Sign, ed25519Verify,
  isValidMlKemPublic, isValidX25519Public, MLKEM_CIPHERTEXT_BYTES, MLKEM_PUBLIC_BYTES,
  mlKemDecapsulate, mlKemEncapsulate, mlKemGenerate, X25519_BYTES, x25519Agree, x25519Generate,
} from './pq';

export const TYPE_ANNOUNCE = 1;
export const TYPE_KEYS = 2;
export const TYPE_VOUCH = 3;

export const VERDICT_APPROVE = 1;
export const VERDICT_REJECT = 2;

export const MAX_ENTRIES_PER_MESSAGE = 4;

const ENTRY_BYTES = 8 + 8 + MLKEM_CIPHERTEXT_BYTES + KEY_BYTES + TAG_BYTES;
const ANNOUNCE_BYTES = 2 + 8 * 4 + ED25519_PUBLIC_BYTES + X25519_BYTES + MLKEM_PUBLIC_BYTES + ED25519_SIGNATURE_BYTES;
const KEYS_FIXED_BYTES = 2 + 8 * 3 + ED25519_PUBLIC_BYTES + X25519_BYTES + MLKEM_PUBLIC_BYTES
  + 8 + 4 + X25519_BYTES + 1 + ED25519_SIGNATURE_BYTES;
export const VOUCH_BYTES = 2 + 8 * 3 + ED25519_PUBLIC_BYTES + 1 + 8 + 8 + 32 + 8 + ED25519_SIGNATURE_BYTES;

const ZERO_NONCE = new Uint8Array(NONCE_BYTES);

export interface DeviceBundle {
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly ed25519: Uint8Array;
  readonly x25519: Uint8Array;
  readonly mlkem: Uint8Array;
}

export interface DeviceIdentity {
  readonly bundle: DeviceBundle;
  readonly ed25519Private: Uint8Array;
  readonly x25519Private: Uint8Array;
  readonly mlkemPrivate: Uint8Array;
}

export interface AnnouncePacket {
  readonly chatId: bigint;
  readonly created: bigint;
  readonly bundle: DeviceBundle;
}

export interface KeysPacket {
  readonly chatId: bigint;
  readonly sender: DeviceBundle;
  readonly epochCreated: bigint;
  readonly epochKeyId: number;
  readonly recipients: Array<[bigint, bigint]>;
  secretForMe?: Uint8Array;
}

export interface VouchPacket {
  readonly chatId: bigint;
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly ed25519: Uint8Array;
  readonly verdict: number;
  readonly targetUserId: bigint;
  readonly targetDeviceId: bigint;
  readonly targetHash: Uint8Array;
  readonly created: bigint;
  readonly raw: Uint8Array;
}

export function deviceKey(userId: bigint, deviceId: bigint): string {
  return `${userId}:${deviceId}`;
}

export function bundleKey(bundle: DeviceBundle): string {
  return deviceKey(bundle.userId, bundle.deviceId);
}

export function bundleHash(bundle: DeviceBundle): Uint8Array {
  const ids = new BeWriter(16).putInt64(bundle.userId).putInt64(bundle.deviceId).array();
  return sha256(spiderLabel('bundle'), ids, bundle.ed25519, bundle.x25519, bundle.mlkem);
}

/** 16 digits in groups of four separated by NBSP (U+00A0), matching SpiderControl.Bundle.code(). */
export function bundleCode(bundle: DeviceBundle): string {
  const h = sha256(spiderLabel('code'), bundle.ed25519, bundle.x25519, bundle.mlkem);
  const v = readBeU64(h, 0);
  const r = (((v >> 1n) % 5_000_000_000_000_000n) * 2n + (v & 1n)) % 10_000_000_000_000_000n;
  const digits = r.toString().padStart(16, '0');
  return `${digits.slice(0, 4)}\u00A0${digits.slice(4, 8)}\u00A0${digits.slice(8, 12)}\u00A0${digits.slice(12, 16)}`;
}

/** 24-digit safety code (16 + 8), matching SpiderControl.Bundle.fullCode(). */
export function bundleFullCode(bundle: DeviceBundle): string {
  const h = sha256(spiderLabel('code'), bundle.ed25519, bundle.x25519, bundle.mlkem);
  const more = ((readBeU64(h, 8) >> 1n) % 100_000_000n).toString().padStart(8, '0');
  return `${bundleCode(bundle)} ${more.slice(0, 4)} ${more.slice(4, 8)}`;
}

export function generateIdentity(userId: bigint): DeviceIdentity {
  const ed = ed25519Generate();
  const x = x25519Generate();
  const kem = mlKemGenerate();
  const deviceId = readBe64(randomBytes(8), 0) & 0x7fffffffffffffffn;
  return {
    bundle: {
      userId,
      deviceId,
      ed25519: ed.publicKey,
      x25519: x.publicKey,
      mlkem: kem.publicKey,
    },
    ed25519Private: ed.privateKey,
    x25519Private: x.privateKey,
    mlkemPrivate: kem.privateKey,
  };
}

export function vouchKey(v: VouchPacket): string {
  return deviceKey(v.userId, v.deviceId);
}

export function vouchTargetKey(v: VouchPacket): string {
  return deviceKey(v.targetUserId, v.targetDeviceId);
}

export function vouchId(v: VouchPacket): string {
  return `${vouchKey(v)}>${vouchTargetKey(v)}:${v.verdict}:${toHex(v.targetHash)}`;
}

function deriveKek(
  ssKem: Uint8Array,
  ssX: Uint8Array,
  ephPub: Uint8Array,
  recipientX: Uint8Array,
  kemCt: Uint8Array,
  chatId: bigint,
  senderUser: bigint,
  senderDevice: bigint,
  userId: bigint,
  deviceId: bigint,
  epochKeyId: number,
): Uint8Array {
  const kekLabel = spiderLabel('kek');
  const info = new BeWriter(kekLabel.length + 32 + 32 + 32 + 8 * 5 + 4)
    .putBytes(kekLabel)
    .putBytes(ephPub)
    .putBytes(recipientX)
    .putBytes(sha256(kemCt))
    .putInt64(chatId)
    .putInt64(senderUser)
    .putInt64(senderDevice)
    .putInt64(userId)
    .putInt64(deviceId)
    .putInt32(epochKeyId)
    .array();
  return hkdfSha256(concatBytes(ssKem, ssX), undefined, info, KEY_BYTES);
}

// ---- VOUCH ----

export function createVouchBytes(
  me: DeviceIdentity,
  chatId: bigint,
  target: DeviceBundle,
  verdict: number,
  created: bigint,
): Uint8Array {
  const b = new BeWriter(VOUCH_BYTES);
  b.putByte(SPIDER_CONTROL).putByte(TYPE_VOUCH);
  b.putInt64(chatId).putInt64(me.bundle.userId).putInt64(me.bundle.deviceId).putBytes(me.bundle.ed25519);
  b.putByte(verdict).putInt64(target.userId).putInt64(target.deviceId).putBytes(bundleHash(target)).putInt64(created);
  const signed = b.sliceWritten();
  b.putBytes(ed25519Sign(me.ed25519Private, concatBytes(spiderLabel('vouch'), signed)));
  return b.array();
}

export function createVouch(
  me: DeviceIdentity,
  chatId: bigint,
  target: DeviceBundle,
  verdict: number,
  created: bigint,
): string {
  return wrapBytes(createVouchBytes(me, chatId, target, verdict, created));
}

export function parseVouch(raw: Uint8Array | undefined): VouchPacket | undefined {
  if (!raw || raw.length !== VOUCH_BYTES || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_VOUCH) {
    return undefined;
  }
  const b = new BeReader(raw, 2);
  const chatId = b.getInt64();
  const userId = b.getInt64();
  const deviceId = b.getInt64();
  const ed = b.take(ED25519_PUBLIC_BYTES);
  const verdict = b.getByte();
  const targetUserId = b.getInt64();
  const targetDeviceId = b.getInt64();
  const targetHash = b.take(32);
  const created = b.getInt64();
  const signedLength = b.position;
  const sig = b.take(ED25519_SIGNATURE_BYTES);
  if (verdict !== VERDICT_APPROVE && verdict !== VERDICT_REJECT) {
    return undefined;
  }
  if (!ed25519Verify(ed, concatBytes(spiderLabel('vouch'), sliceBytes(raw, 0, signedLength)), sig)) {
    return undefined;
  }
  return {
    chatId,
    userId,
    deviceId,
    ed25519: ed,
    verdict,
    targetUserId,
    targetDeviceId,
    targetHash,
    created,
    raw: raw.slice(),
  };
}

// ---- ANNOUNCE ----

export function createAnnounceBytes(me: DeviceIdentity, chatId: bigint, created: bigint): Uint8Array {
  const b = new BeWriter(ANNOUNCE_BYTES);
  b.putByte(SPIDER_CONTROL).putByte(TYPE_ANNOUNCE);
  b.putInt64(chatId).putInt64(me.bundle.userId).putInt64(me.bundle.deviceId).putInt64(created);
  b.putBytes(me.bundle.ed25519).putBytes(me.bundle.x25519).putBytes(me.bundle.mlkem);
  const signed = b.sliceWritten();
  b.putBytes(ed25519Sign(me.ed25519Private, concatBytes(spiderLabel('announce'), signed)));
  return b.array();
}

export function createAnnounce(me: DeviceIdentity, chatId: bigint, created: bigint): string {
  return wrapBytes(createAnnounceBytes(me, chatId, created));
}

export function parseAnnounce(raw: Uint8Array | undefined): AnnouncePacket | undefined {
  if (!raw || raw.length !== ANNOUNCE_BYTES || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_ANNOUNCE) {
    return undefined;
  }
  const b = new BeReader(raw, 2);
  const chatId = b.getInt64();
  const userId = b.getInt64();
  const deviceId = b.getInt64();
  const created = b.getInt64();
  const ed = b.take(ED25519_PUBLIC_BYTES);
  const x = b.take(X25519_BYTES);
  const kem = b.take(MLKEM_PUBLIC_BYTES);
  const signedLength = b.position;
  const sig = b.take(ED25519_SIGNATURE_BYTES);
  if (!ed25519Verify(ed, concatBytes(spiderLabel('announce'), sliceBytes(raw, 0, signedLength)), sig)) {
    return undefined;
  }
  if (!isValidX25519Public(x) || !isValidMlKemPublic(kem)) {
    return undefined;
  }
  return {
    chatId,
    created,
    bundle: {
      userId,
      deviceId,
      ed25519: ed,
      x25519: x,
      mlkem: kem,
    },
  };
}

// ---- KEYS ----

function createKeysMessageBytes(
  me: DeviceIdentity,
  chatId: bigint,
  epochCreated: bigint,
  groupSecret: Uint8Array,
  epochKeyId: number,
  part: readonly DeviceBundle[],
): Uint8Array | undefined {
  const eph = x25519Generate();
  const entries: Uint8Array[] = [];
  for (const r of part) {
    try {
      const kem = mlKemEncapsulate(r.mlkem);
      const ssX = x25519Agree(eph.privateKey, r.x25519);
      const kek = deriveKek(
        kem.sharedSecret, ssX, eph.publicKey, r.x25519, kem.cipherText,
        chatId, me.bundle.userId, me.bundle.deviceId, r.userId, r.deviceId, epochKeyId,
      );
      const wrapped = aeadSeal(kek, ZERO_NONCE, groupSecret, spiderLabel('entry'));
      const eb = new BeWriter(ENTRY_BYTES)
        .putInt64(r.userId)
        .putInt64(r.deviceId)
        .putBytes(kem.cipherText)
        .putBytes(wrapped)
        .array();
      entries.push(eb);
    } catch {
      // Skip corrupted recipient key
    }
  }
  if (entries.length === 0) {
    return undefined;
  }
  const b = new BeWriter(KEYS_FIXED_BYTES + entries.length * ENTRY_BYTES);
  b.putByte(SPIDER_CONTROL).putByte(TYPE_KEYS);
  b.putInt64(chatId).putInt64(me.bundle.userId).putInt64(me.bundle.deviceId)
    .putBytes(me.bundle.ed25519).putBytes(me.bundle.x25519).putBytes(me.bundle.mlkem);
  b.putInt64(epochCreated).putInt32(epochKeyId).putBytes(eph.publicKey).putByte(entries.length);
  for (const entry of entries) {
    b.putBytes(entry);
  }
  const signed = b.sliceWritten();
  b.putBytes(ed25519Sign(me.ed25519Private, concatBytes(spiderLabel('keys'), signed)));
  return b.array();
}

export function createKeysMessages(
  me: DeviceIdentity,
  chatId: bigint,
  epochCreated: bigint,
  groupSecret: Uint8Array,
  epochKeyId: number,
  recipients: readonly DeviceBundle[],
): string[] {
  const valid = recipients.filter((r) => isValidX25519Public(r.x25519) && isValidMlKemPublic(r.mlkem));
  const out: string[] = [];
  for (let from = 0; from < valid.length; from += MAX_ENTRIES_PER_MESSAGE) {
    const part = valid.slice(from, Math.min(valid.length, from + MAX_ENTRIES_PER_MESSAGE));
    const msg = createKeysMessageBytes(me, chatId, epochCreated, groupSecret, epochKeyId, part);
    if (msg) {
      out.push(wrapBytes(msg));
    }
  }
  return out;
}

export function parseKeys(raw: Uint8Array | undefined, me?: DeviceIdentity): KeysPacket | undefined {
  if (!raw || raw.length < KEYS_FIXED_BYTES || raw[0] !== SPIDER_CONTROL || raw[1] !== TYPE_KEYS) {
    return undefined;
  }
  const b = new BeReader(raw, 2);
  const chatId = b.getInt64();
  const senderUser = b.getInt64();
  const senderDevice = b.getInt64();
  const senderEd = b.take(ED25519_PUBLIC_BYTES);
  const senderX = b.take(X25519_BYTES);
  const senderKem = b.take(MLKEM_PUBLIC_BYTES);
  const epochCreated = b.getInt64();
  const epochKeyId = b.getInt32();
  const ephPub = b.take(X25519_BYTES);
  const count = b.getByte();
  if (count === 0 || count > MAX_ENTRIES_PER_MESSAGE || raw.length !== KEYS_FIXED_BYTES + count * ENTRY_BYTES) {
    return undefined;
  }
  const entriesAt = b.position;
  const signedLength = entriesAt + count * ENTRY_BYTES;
  const sig = sliceBytes(raw, signedLength, ED25519_SIGNATURE_BYTES);
  if (!ed25519Verify(senderEd, concatBytes(spiderLabel('keys'), sliceBytes(raw, 0, signedLength)), sig)) {
    return undefined;
  }
  if (!isValidX25519Public(senderX) || !isValidMlKemPublic(senderKem)) {
    return undefined;
  }
  const packet: KeysPacket = {
    chatId,
    sender: {
      userId: senderUser,
      deviceId: senderDevice,
      ed25519: senderEd,
      x25519: senderX,
      mlkem: senderKem,
    },
    epochCreated,
    epochKeyId,
    recipients: [],
  };
  for (let i = 0; i < count; i++) {
    const userId = b.getInt64();
    const deviceId = b.getInt64();
    const ct = b.take(MLKEM_CIPHERTEXT_BYTES);
    const wrapped = b.take(KEY_BYTES + TAG_BYTES);
    packet.recipients.push([userId, deviceId]);
    if (
      me
      && userId === me.bundle.userId
      && deviceId === me.bundle.deviceId
      && !packet.secretForMe
      && me.x25519Private.some((b) => b !== 0)
      && me.mlkemPrivate.some((b) => b !== 0)
    ) {
      try {
        const ssKem = mlKemDecapsulate(me.mlkemPrivate, ct);
        const ssX = x25519Agree(me.x25519Private, ephPub);
        const kek = deriveKek(
          ssKem, ssX, ephPub, me.bundle.x25519, ct,
          chatId, senderUser, senderDevice, userId, deviceId, epochKeyId,
        );
        const opened = aeadOpen(kek, ZERO_NONCE, wrapped, spiderLabel('entry'));
        if (opened.length === KEY_BYTES) {
          packet.secretForMe = opened;
        }
      } catch {
        // Not decryptable for us
      }
    }
  }
  return packet;
}

export function isValidControl(wire: string | undefined): boolean {
  const raw = unwrapBytes(wire);
  if (!raw || raw.length < 2 || raw[0] !== SPIDER_CONTROL) {
    return false;
  }
  if (raw[1] === TYPE_ANNOUNCE) {
    return Boolean(parseAnnounce(raw));
  }
  if (raw[1] === TYPE_KEYS) {
    return Boolean(parseKeys(raw));
  }
  if (raw[1] === TYPE_VOUCH) {
    return Boolean(parseVouch(raw));
  }
  return false;
}

export function controlChatIdOf(wire: string | undefined): bigint {
  const raw = unwrapBytes(wire);
  if (!raw || raw.length < 10 || raw[0] !== SPIDER_CONTROL) {
    return 0n;
  }
  const t = raw[1];
  if (t !== TYPE_ANNOUNCE && t !== TYPE_KEYS && t !== TYPE_VOUCH) {
    return 0n;
  }
  return readBe64(raw, 2);
}
