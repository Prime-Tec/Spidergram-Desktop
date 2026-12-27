/**
 * Encrypted archive transfer to own new device (A2) using hybrid X25519 + ML-KEM-768
 * and Ed25519 sender signature. Byte-identical to Android SpiderHistoryTransfer.java.
 */
import { gcm } from '@noble/ciphers/aes.js';
import { unzlibSync, zlibSync } from 'fflate';

import { packArchiveRecord, type SpiderArchiveRecord, unpackArchiveRecord } from './archiveCodec';
import {
  asciiBytes,
  be32,
  BeReader,
  BeWriter,
  bytesEqual,
  concatBytes,
} from './bytes';
import type { DeviceBundle, DeviceIdentity } from './control';
import { aeadOpen, aeadSeal, hkdfSha256, KEY_BYTES, NONCE_BYTES, randomBytes, TAG_BYTES } from './crypto';
import {
  ED25519_SIGNATURE_BYTES,
  ed25519Sign,
  ed25519Verify,
  MLKEM_CIPHERTEXT_BYTES,
  mlKemDecapsulate,
  mlKemEncapsulate,
  X25519_BYTES,
  x25519Agree,
  x25519Generate,
} from './pq';

export const HISTORY_TRANSFER_MAGIC = asciiBytes('SPHT');
export const HISTORY_TRANSFER_VERSION = 1;
export const HISTORY_KIND_OWN_DEVICE = 1;
export const HISTORY_KIND_ADMIN_GROUP = 2;

const HEADER_BYTES = 4 + 1 + 1 + 8 + 8 + 8 + 8 + 8 + 8 + 12; // 66 bytes
const KEK_LABEL = asciiBytes('spidergram/history-kek/1');
const WRAP_LABEL = asciiBytes('spidergram/history-wrap/1');
const SIG_LABEL = asciiBytes('spidergram/history-transfer/1');
const ZERO_NONCE = new Uint8Array(NONCE_BYTES);

export interface OpenedHistoryTransfer {
  kind: number;
  dialogId: bigint;
  senderUid: bigint;
  senderDeviceId: bigint;
  targetUid: bigint;
  targetDeviceId: bigint;
  createdAt: bigint;
  records: SpiderArchiveRecord[];
}

function deriveKek(
  ssKem: Uint8Array,
  ssX: Uint8Array,
  header: Uint8Array,
  ephPub: Uint8Array,
  targetX: Uint8Array,
  kemCt: Uint8Array,
): Uint8Array {
  return hkdfSha256(
    concatBytes(ssKem, ssX),
    undefined,
    concatBytes(KEK_LABEL, header, ephPub, targetX, kemCt),
    KEY_BYTES,
  );
}

function encodeRecordsList(records: readonly SpiderArchiveRecord[]): Uint8Array {
  const parts: Uint8Array[] = [be32(records.length)];
  for (const r of records) {
    const packed = packArchiveRecord(r);
    parts.push(be32(packed.length), packed);
  }
  return concatBytes(...parts);
}

function decodeRecordsList(raw: Uint8Array): SpiderArchiveRecord[] {
  const rd = new BeReader(raw);
  const cnt = rd.getInt32();
  if (cnt < 0 || cnt > 2_000_000) throw new Error('bad count');
  const out: SpiderArchiveRecord[] = [];
  for (let i = 0; i < cnt; i++) {
    const len = rd.getInt32();
    if (len < 0 || rd.remaining < len) throw new Error('truncated record');
    const rec = unpackArchiveRecord(rd.take(len));
    if (!rec) throw new Error('malformed record');
    out.push(rec);
  }
  return out;
}

function sealHistoryInternal(
  kind: number,
  sender: DeviceIdentity,
  target: DeviceBundle,
  dialogId: bigint,
  records: readonly SpiderArchiveRecord[],
  createdAt: bigint,
): Uint8Array {
  if (sender.bundle.userId === target.userId && sender.bundle.deviceId === target.deviceId) {
    throw new Error('cannot transfer history to self');
  }
  if (kind === HISTORY_KIND_OWN_DEVICE && sender.bundle.userId !== target.userId) {
    throw new Error('own-device history transfer only allowed for same userId');
  }

  const nonce = randomBytes(12);
  const hw = new BeWriter(HEADER_BYTES);
  hw.putBytes(HISTORY_TRANSFER_MAGIC);
  hw.putByte(HISTORY_TRANSFER_VERSION);
  hw.putByte(kind & 0xff);
  hw.putInt64(dialogId);
  hw.putInt64(sender.bundle.userId);
  hw.putInt64(sender.bundle.deviceId);
  hw.putInt64(target.userId);
  hw.putInt64(target.deviceId);
  hw.putInt64(createdAt);
  hw.putBytes(nonce);
  const header = hw.array();

  const transferKey = randomBytes(KEY_BYTES);
  const eph = x25519Generate();
  const ephPriv = eph.privateKey;
  const ephPub = eph.publicKey;
  const encap = mlKemEncapsulate(target.mlkem);
  const ssX = x25519Agree(ephPriv, target.x25519);
  const kek = deriveKek(encap.sharedSecret, ssX, header, ephPub, target.x25519, encap.cipherText);
  const wrappedKey = aeadSeal(kek, ZERO_NONCE, transferKey, WRAP_LABEL);

  const plainList = encodeRecordsList(records);
  const deflated = zlibSync(plainList, { level: 6 });
  const cipherBody = gcm(transferKey, nonce, header).encrypt(deflated);

  transferKey.fill(0);
  ephPriv.fill(0);
  ssX.fill(0);
  kek.fill(0);

  const unsignedBytes = concatBytes(
    header,
    ephPub,
    encap.cipherText,
    wrappedKey,
    be32(cipherBody.length),
    cipherBody,
  );
  const sig = ed25519Sign(sender.ed25519Private, concatBytes(SIG_LABEL, unsignedBytes));
  return concatBytes(unsignedBytes, sig);
}

export function sealHistoryForOwnDevice(
  sender: DeviceIdentity,
  target: DeviceBundle,
  dialogId: bigint,
  records: readonly SpiderArchiveRecord[],
  createdAt: bigint = BigInt(Math.floor(Date.now() / 1000)),
): Uint8Array {
  return sealHistoryInternal(HISTORY_KIND_OWN_DEVICE, sender, target, dialogId, records, createdAt);
}

/**
 * Seals up to 30 days of group archive records by a group admin for a newly approved participant
 * device (Release B, explicit click only, never view-once). Byte-identical to Android SpiderHistoryTransfer.java.
 */
export function sealHistoryForAdminGroup(
  sender: DeviceIdentity,
  target: DeviceBundle,
  dialogId: bigint,
  records: readonly SpiderArchiveRecord[],
  createdAt: bigint = BigInt(Math.floor(Date.now() / 1000)),
): Uint8Array {
  if (dialogId >= 0n) {
    throw new Error('admin group history transfer only allowed for group chats');
  }
  const cutoff = Number(createdAt) - 30 * 86400;
  const filtered = records.filter((r) => r.dialogId === dialogId && r.date >= cutoff);
  return sealHistoryInternal(HISTORY_KIND_ADMIN_GROUP, sender, target, dialogId, filtered, createdAt);
}

export function openHistoryTransfer(
  packet: Uint8Array,
  recipient: DeviceIdentity,
  trustedSenderBundle: DeviceBundle,
): OpenedHistoryTransfer | undefined {
  const minLen = HEADER_BYTES + X25519_BYTES + MLKEM_CIPHERTEXT_BYTES
    + KEY_BYTES + TAG_BYTES + 4 + TAG_BYTES + ED25519_SIGNATURE_BYTES;
  if (!packet || packet.length < minLen) return undefined;
  try {
    const unsignedLen = packet.length - ED25519_SIGNATURE_BYTES;
    const unsignedBytes = packet.subarray(0, unsignedLen);
    const sig = packet.subarray(unsignedLen);
    if (!ed25519Verify(trustedSenderBundle.ed25519, concatBytes(SIG_LABEL, unsignedBytes), sig)) {
      return undefined;
    }

    const rd = new BeReader(unsignedBytes);
    if (!bytesEqual(rd.take(4), HISTORY_TRANSFER_MAGIC)) return undefined;
    if (rd.getByte() !== HISTORY_TRANSFER_VERSION) return undefined;
    const kind = rd.getByte();
    const dialogId = rd.getInt64();
    const senderUid = rd.getInt64();
    const senderDeviceId = rd.getInt64();
    const targetUid = rd.getInt64();
    const targetDeviceId = rd.getInt64();
    const createdAt = rd.getInt64();
    const nonce = rd.take(12);
    const header = unsignedBytes.subarray(0, HEADER_BYTES);

    if (targetUid !== recipient.bundle.userId || targetDeviceId !== recipient.bundle.deviceId) {
      return undefined;
    }
    if (senderUid !== trustedSenderBundle.userId || senderDeviceId !== trustedSenderBundle.deviceId) {
      return undefined;
    }
    if (kind === HISTORY_KIND_OWN_DEVICE && senderUid !== recipient.bundle.userId) {
      return undefined;
    }

    const ephPub = rd.take(X25519_BYTES);
    const kemCt = rd.take(MLKEM_CIPHERTEXT_BYTES);
    const wrappedKey = rd.take(KEY_BYTES + TAG_BYTES);
    const cipherLen = rd.getInt32();
    if (cipherLen < TAG_BYTES || rd.remaining !== cipherLen) return undefined;
    const cipherBody = rd.take(cipherLen);

    const ssKem = mlKemDecapsulate(recipient.mlkemPrivate, kemCt);
    const ssX = x25519Agree(recipient.x25519Private, ephPub);
    const kek = deriveKek(ssKem, ssX, header, ephPub, recipient.bundle.x25519, kemCt);
    const transferKey = aeadOpen(kek, ZERO_NONCE, wrappedKey, WRAP_LABEL);
    ssKem.fill(0);
    ssX.fill(0);
    kek.fill(0);

    const deflated = gcm(transferKey, nonce, header).decrypt(cipherBody);
    transferKey.fill(0);
    const plainList = unzlibSync(deflated);
    const records = decodeRecordsList(plainList);
    return {
      kind,
      dialogId,
      senderUid,
      senderDeviceId,
      targetUid,
      targetDeviceId,
      createdAt,
      records,
    };
  } catch {
    return undefined;
  }
}
