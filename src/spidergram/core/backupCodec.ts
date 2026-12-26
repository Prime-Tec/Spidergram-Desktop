/**
 * Encrypted backup codec (.spiderbackup, format v1) for A4.
 * Byte-identical to Android SpiderBackupCodec.java:
 * a backup created in Java opens in TypeScript and vice versa.
 */
import { gcm } from '@noble/ciphers/aes.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { unzlibSync, zlibSync } from 'fflate';

import { packArchiveRecord, type SpiderArchiveRecord, unpackArchiveRecord } from './archiveCodec';
import {
  asciiBytes,
  be32,
  be64,
  BeReader,
  BeWriter,
  bytesEqual,
  concatBytes,
  utf8Decode,
  utf8Encode,
} from './bytes';
import { randomBytes } from './crypto';
import {
  fileChunkCount,
  fileChunkNonce,
  paddedFileLength,
  plainLengthFromCipher,
  SPIDER_FILE_CHUNK,
  SPIDER_FILE_TAG,
} from './file';

export const BACKUP_MAGIC = asciiBytes('SPBK');
export const BACKUP_FORMAT_VERSION = 1;
export const BACKUP_INNER_VERSION = 1;

export const BACKUP_HEADER_BYTES = 48;
export const BACKUP_SALT_BYTES = 16;
export const BACKUP_ID_BYTES = 16;
export const BACKUP_TRAILER_BYTES = 32;
export const BACKUP_KEY_BYTES = 32;

export const DEFAULT_ARGON_MEM_KIB = 64 * 1024;
export const DEFAULT_ARGON_ITER = 3;
export const DEFAULT_ARGON_PAR = 1;

export const MIN_ARGON_MEM_KIB = 1024;
export const MAX_ARGON_MEM_KIB = 256 * 1024;
export const MIN_ARGON_ITER = 1;
export const MAX_ARGON_ITER = 16;
export const MIN_ARGON_PAR = 1;
export const MAX_ARGON_PAR = 8;

export const DEFAULT_MAX_PART_BYTES = 1900 * 1024 * 1024;
export const RECOVERY_CODE_DIGITS = 30;

export const TAG_END = 0;
export const TAG_RECORD = 1;
export const TAG_CHAT_SETTING = 2;
export const TAG_VERIFIED_DEVICE = 3;
export const TAG_FILE_BLOB = 4;

export const MEDIA_PHOTOS = 0;
export const MEDIA_VIDEOS = 1;
export const MEDIA_ROUNDS = 2;
export const MEDIA_VOICES = 3;
export const MEDIA_MUSIC = 4;
export const MEDIA_DOCUMENTS = 5;
export const MEDIA_STICKERS_GIFS = 6;
export const MEDIA_CATEGORY_COUNT = 7;

export const FILE_POLICY_RELAY_ONLY = 0;
export const FILE_POLICY_ALL = 1;
export const FILE_POLICY_NONE = 2;

export const CHAT_FLAG_SEND = 1;
export const CHAT_FLAG_NO_COPY_ME = 1 << 1;
export const CHAT_FLAG_NO_COPY_THEM = 1 << 2;
export const CHAT_FLAG_ALWAYS_ENCRYPT = 1 << 3;
export const CHAT_FLAG_NO_SCREENSHOTS = 1 << 4;
export const CHAT_FLAG_NO_KB_LEARN = 1 << 5;
export const CHAT_FLAG_MAX_PROTECTION = 1 << 6;
export const CHAT_FLAG_CONFIRM_DEVICES = 1 << 7;

const HKDF_INFO_PREFIX = asciiBytes('spidergram/backup/1');

export type BackupErrorCode =
  | 'WRONG_CODE'
  | 'CORRUPTED'
  | 'WRONG_ACCOUNT'
  | 'UNSUPPORTED_VERSION'
  | 'INCOMPLETE_PARTS';

export class SpiderBackupError extends Error {
  constructor(public readonly code: BackupErrorCode, message: string) {
    super(message);
    this.name = 'SpiderBackupError';
  }
}

export interface BackupKdfParams {
  memKiB: number;
  iterations: number;
  parallelism: number;
}

export const DEFAULT_BACKUP_KDF: BackupKdfParams = {
  memKiB: DEFAULT_ARGON_MEM_KIB,
  iterations: DEFAULT_ARGON_ITER,
  parallelism: DEFAULT_ARGON_PAR,
};

export interface BackupHeader {
  version: number;
  memKiB: number;
  iterations: number;
  parallelism: number;
  partIndex: number;
  partCount: number;
  salt: Uint8Array;
  backupId: Uint8Array;
  raw: Uint8Array;
}

export interface BackupChatSetting {
  dialogId: bigint;
  flags: number;
  notifyMode: number;
  plainTopics: bigint[];
}

export interface BackupVerifiedDevice {
  dialogId: bigint;
  userId: bigint;
  deviceId: bigint;
  verified: boolean;
  ed25519Public: Uint8Array;
  label: string;
}

export interface BackupFileBlob {
  id: Uint8Array; // 16 bytes
  category: number;
  name: string;
  data: Uint8Array;
}

export interface BackupPayload {
  ownerUid: bigint;
  createdAt: bigint;
  records: SpiderArchiveRecord[];
  chatSettings: BackupChatSetting[];
  verifiedDevices: BackupVerifiedDevice[];
  files: BackupFileBlob[];
}

// ---- Recovery code (30 digits, 6 groups of 5, rejection sampling -> zero modulo bias) --------

export function generateRecoveryCode(): string {
  const digits: string[] = [];
  while (digits.length < RECOVERY_CODE_DIGITS) {
    const buf = randomBytes(64);
    for (let i = 0; i < buf.length && digits.length < RECOVERY_CODE_DIGITS; i++) {
      if (buf[i] < 250) { // 250 is exact multiple of 10 -> unbiased
        digits.push(String(buf[i] % 10));
      }
    }
  }
  const raw = digits.join('');
  return formatRecoveryCode(raw)!;
}

export function normalizeRecoveryCode(input: string): string | undefined {
  if (!input) return undefined;
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (c >= '0' && c <= '9') {
      out += c;
    } else if (c === '-' || c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\u2013' || c === '\u2014') {
      // Allowed separator
    } else {
      return undefined;
    }
  }
  return out.length === RECOVERY_CODE_DIGITS ? out : undefined;
}

export function formatRecoveryCode(input: string): string | undefined {
  const norm = normalizeRecoveryCode(input);
  if (!norm) return undefined;
  return norm.replace(/(.{5})(?=.)/g, '$1-');
}

// ---- KDF: Argon2id + HKDF-SHA256 --------------------------------------------------------------

export function deriveBackupKey(
  recoveryCode: string,
  headerRaw: Uint8Array,
  memKiB: number,
  iterations: number,
  parallelism: number,
  salt: Uint8Array,
): Uint8Array {
  const norm = normalizeRecoveryCode(recoveryCode);
  if (!norm) {
    throw new SpiderBackupError('WRONG_CODE', 'invalid recovery code');
  }
  const pwd = asciiBytes(norm);
  const ikm = argon2id(pwd, salt, {
    m: memKiB,
    t: iterations,
    p: parallelism,
    dkLen: BACKUP_KEY_BYTES,
  });
  try {
    const info = concatBytes(HKDF_INFO_PREFIX, headerRaw);
    return hkdf(sha256, ikm, undefined, info, BACKUP_KEY_BYTES);
  } finally {
    ikm.fill(0);
    pwd.fill(0);
  }
}

// ---- Header -----------------------------------------------------------------------------------

export function packBackupHeader(
  memKiB: number,
  iterations: number,
  parallelism: number,
  partIndex: number,
  partCount: number,
  salt: Uint8Array,
  backupId: Uint8Array,
): Uint8Array {
  if (salt.length !== BACKUP_SALT_BYTES || backupId.length !== BACKUP_ID_BYTES) {
    throw new Error('bad salt or backupId');
  }
  const w = new BeWriter(BACKUP_HEADER_BYTES);
  w.putBytes(BACKUP_MAGIC);
  w.putByte(BACKUP_FORMAT_VERSION);
  w.putInt32(memKiB);
  w.putByte((iterations >>> 8) & 0xff).putByte(iterations & 0xff);
  w.putByte(parallelism & 0xff);
  w.putByte((partIndex >>> 8) & 0xff).putByte(partIndex & 0xff);
  w.putByte((partCount >>> 8) & 0xff).putByte(partCount & 0xff);
  w.putBytes(salt);
  w.putBytes(backupId);
  return w.array();
}

export function parseBackupHeader(fileBytes: Uint8Array): BackupHeader {
  if (!fileBytes || fileBytes.length < BACKUP_HEADER_BYTES + SPIDER_FILE_TAG + BACKUP_TRAILER_BYTES) {
    throw new SpiderBackupError('CORRUPTED', 'backup file too short');
  }
  if (!bytesEqual(fileBytes.subarray(0, 4), BACKUP_MAGIC)) {
    throw new SpiderBackupError('CORRUPTED', 'invalid backup magic');
  }
  const version = fileBytes[4];
  if (version !== BACKUP_FORMAT_VERSION) {
    throw new SpiderBackupError('UNSUPPORTED_VERSION', `unsupported backup version ${version}`);
  }
  const rd = new BeReader(fileBytes, 5);
  const memKiB = rd.getInt32();
  const iterations = (rd.getByte() << 8) | rd.getByte();
  const parallelism = rd.getByte();
  const partIndex = (rd.getByte() << 8) | rd.getByte();
  const partCount = (rd.getByte() << 8) | rd.getByte();
  const salt = rd.take(BACKUP_SALT_BYTES);
  const backupId = rd.take(BACKUP_ID_BYTES);

  if (memKiB < MIN_ARGON_MEM_KIB || memKiB > MAX_ARGON_MEM_KIB
    || iterations < MIN_ARGON_ITER || iterations > MAX_ARGON_ITER
    || parallelism < MIN_ARGON_PAR || parallelism > MAX_ARGON_PAR
    || partCount <= 0 || partIndex >= partCount) {
    throw new SpiderBackupError('CORRUPTED', 'invalid header parameters');
  }
  return {
    version,
    memKiB,
    iterations,
    parallelism,
    partIndex,
    partCount,
    salt,
    backupId,
    raw: fileBytes.slice(0, BACKUP_HEADER_BYTES),
  };
}

// ---- Inner TLV encoding / decoding ------------------------------------------------------------

function makeFrame(tag: number, payload: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([tag]), be32(payload.length), payload);
}

export function encodeBackupInner(p: BackupPayload): Uint8Array {
  const chunks: Uint8Array[] = [
    new Uint8Array([BACKUP_INNER_VERSION]),
    be64(p.ownerUid),
    be64(p.createdAt),
  ];

  for (const cs of p.chatSettings) {
    const cnt = Math.min(65535, cs.plainTopics.length);
    const w = new BeWriter(8 + 4 + 1 + 2 + cnt * 8);
    w.putInt64(cs.dialogId);
    w.putInt32(cs.flags);
    w.putByte(cs.notifyMode & 0xff);
    w.putByte((cnt >>> 8) & 0xff).putByte(cnt & 0xff);
    for (let i = 0; i < cnt; i++) {
      w.putInt64(cs.plainTopics[i]);
    }
    chunks.push(makeFrame(TAG_CHAT_SETTING, w.array()));
  }

  for (const vd of p.verifiedDevices) {
    const pub = vd.ed25519Public ?? new Uint8Array(0);
    const lbl = utf8Encode(vd.label || '');
    const w = new BeWriter(8 + 8 + 8 + 1 + 2 + pub.length + 2 + lbl.length);
    w.putInt64(vd.dialogId);
    w.putInt64(vd.userId);
    w.putInt64(vd.deviceId);
    w.putByte(vd.verified ? 1 : 0);
    w.putByte((pub.length >>> 8) & 0xff).putByte(pub.length & 0xff);
    w.putBytes(pub);
    w.putByte((lbl.length >>> 8) & 0xff).putByte(lbl.length & 0xff);
    w.putBytes(lbl);
    chunks.push(makeFrame(TAG_VERIFIED_DEVICE, w.array()));
  }

  for (const r of p.records) {
    chunks.push(makeFrame(TAG_RECORD, packArchiveRecord(r)));
  }

  for (const fb of p.files) {
    if (!fb || fb.id.length !== 16) continue;
    const nameBytes = utf8Encode(fb.name || '');
    const w = new BeWriter(16 + 1 + 2 + nameBytes.length + fb.data.length);
    w.putBytes(fb.id);
    w.putByte(fb.category & 0xff);
    w.putByte((nameBytes.length >>> 8) & 0xff).putByte(nameBytes.length & 0xff);
    w.putBytes(nameBytes);
    w.putBytes(fb.data);
    chunks.push(makeFrame(TAG_FILE_BLOB, w.array()));
  }

  chunks.push(makeFrame(TAG_END, new Uint8Array(0)));
  return concatBytes(...chunks);
}

export function decodeBackupInner(raw: Uint8Array): BackupPayload {
  if (!raw || raw.length < 1 + 8 + 8 + 5) {
    throw new SpiderBackupError('CORRUPTED', 'inner payload too short');
  }
  const rd = new BeReader(raw);
  const ver = rd.getByte();
  if (ver !== BACKUP_INNER_VERSION) {
    throw new SpiderBackupError('UNSUPPORTED_VERSION', `unsupported inner version ${ver}`);
  }
  const ownerUid = rd.getInt64();
  const createdAt = rd.getInt64();
  const records: SpiderArchiveRecord[] = [];
  const chatSettings: BackupChatSetting[] = [];
  const verifiedDevices: BackupVerifiedDevice[] = [];
  const files: BackupFileBlob[] = [];

  let sawEnd = false;
  while (rd.remaining >= 5) {
    const tag = rd.getByte();
    const len = rd.getInt32();
    if (len < 0 || rd.remaining < len) {
      throw new SpiderBackupError('CORRUPTED', 'truncated TLV frame');
    }
    const frame = rd.take(len);
    if (tag === TAG_END) {
      if (len !== 0) throw new SpiderBackupError('CORRUPTED', 'non-empty TAG_END');
      sawEnd = true;
      break;
    } else if (tag === TAG_RECORD) {
      const rec = unpackArchiveRecord(frame);
      if (!rec) throw new SpiderBackupError('CORRUPTED', 'malformed archive record');
      records.push(rec);
    } else if (tag === TAG_CHAT_SETTING) {
      if (frame.length < 15) throw new SpiderBackupError('CORRUPTED', 'malformed chat setting');
      const fr = new BeReader(frame);
      const dialogId = fr.getInt64();
      const flags = fr.getInt32();
      const notifyMode = fr.getByte();
      const cnt = (fr.getByte() << 8) | fr.getByte();
      if (fr.remaining !== cnt * 8) throw new SpiderBackupError('CORRUPTED', 'malformed plain topics');
      const plainTopics: bigint[] = [];
      for (let i = 0; i < cnt; i++) plainTopics.push(fr.getInt64());
      chatSettings.push({ dialogId, flags, notifyMode, plainTopics });
    } else if (tag === TAG_VERIFIED_DEVICE) {
      if (frame.length < 29) throw new SpiderBackupError('CORRUPTED', 'malformed verified device');
      const fr = new BeReader(frame);
      const dialogId = fr.getInt64();
      const userId = fr.getInt64();
      const deviceId = fr.getInt64();
      const verified = fr.getByte() !== 0;
      const pubLen = (fr.getByte() << 8) | fr.getByte();
      if (fr.remaining < pubLen + 2) throw new SpiderBackupError('CORRUPTED', 'malformed device pubkey');
      const ed25519Public = fr.take(pubLen);
      const lblLen = (fr.getByte() << 8) | fr.getByte();
      if (fr.remaining !== lblLen) throw new SpiderBackupError('CORRUPTED', 'malformed device label');
      const label = utf8Decode(fr.take(lblLen));
      verifiedDevices.push({ dialogId, userId, deviceId, verified, ed25519Public, label });
    } else if (tag === TAG_FILE_BLOB) {
      if (frame.length < 19) throw new SpiderBackupError('CORRUPTED', 'malformed file blob');
      const fr = new BeReader(frame);
      const id = fr.take(16);
      const category = fr.getByte();
      const nLen = (fr.getByte() << 8) | fr.getByte();
      if (fr.remaining < nLen) throw new SpiderBackupError('CORRUPTED', 'malformed file name');
      const name = utf8Decode(fr.take(nLen));
      const data = fr.take(fr.remaining);
      files.push({ id, category, name, data });
    }
  }
  if (!sawEnd || rd.remaining !== 0) {
    throw new SpiderBackupError('CORRUPTED', 'missing TAG_END or trailing data');
  }
  return { ownerUid, createdAt, records, chatSettings, verifiedDevices, files };
}

// ---- Seal / Open single-part & multi-part .spiderbackup ---------------------------------------

export function sealBackupSinglePart(
  payload: BackupPayload,
  recoveryCode: string,
  kdf: BackupKdfParams = DEFAULT_BACKUP_KDF,
  salt: Uint8Array = randomBytes(BACKUP_SALT_BYTES),
  backupId: Uint8Array = randomBytes(BACKUP_ID_BYTES),
  partIndex = 0,
  partCount = 1,
): Uint8Array {
  const header = packBackupHeader(kdf.memKiB, kdf.iterations, kdf.parallelism, partIndex, partCount, salt, backupId);
  const key = deriveBackupKey(recoveryCode, header, kdf.memKiB, kdf.iterations, kdf.parallelism, salt);
  try {
    const inner = encodeBackupInner(payload);
    const deflated = zlibSync(inner, { level: 6 });
    const unpaddedLen = BigInt(8 + deflated.length);
    const paddedLen = Number(paddedFileLength(unpaddedLen));
    const padded = new Uint8Array(paddedLen);
    padded.set(be64(BigInt(deflated.length)), 0);
    padded.set(deflated, 8);

    const totalChunks = Number(fileChunkCount(BigInt(padded.length)));
    const outParts: Uint8Array[] = [header];
    for (let i = 0; i < totalChunks; i++) {
      const off = i * SPIDER_FILE_CHUNK;
      const slice = padded.subarray(off, Math.min(padded.length, off + SPIDER_FILE_CHUNK));
      const last = i === totalChunks - 1;
      const nonce = fileChunkNonce(BigInt(i), last);
      outParts.push(gcm(key, nonce, header).encrypt(slice));
    }
    const headerAndBody = concatBytes(...outParts);
    const trailer = sha256(headerAndBody);
    return concatBytes(headerAndBody, trailer);
  } finally {
    key.fill(0);
  }
}

export function sealBackupMultiPart(
  payload: BackupPayload,
  recoveryCode: string,
  kdf: BackupKdfParams = DEFAULT_BACKUP_KDF,
  maxPartBytes = DEFAULT_MAX_PART_BYTES,
): Uint8Array[] {
  const budget = Math.max(64 * 1024, Math.floor(maxPartBytes * 0.85));
  const parts: BackupPayload[] = [];
  const first: BackupPayload = {
    ownerUid: payload.ownerUid,
    createdAt: payload.createdAt,
    records: payload.records,
    chatSettings: payload.chatSettings,
    verifiedDevices: payload.verifiedDevices,
    files: [],
  };

  let curSize = 64 + first.records.reduce((s, r) => s + 128 + r.body.length, 0)
    + first.chatSettings.length * 64 + first.verifiedDevices.length * 128;
  let current = first;
  parts.push(current);

  for (const fb of payload.files) {
    const fSize = fb.data.length + 64;
    if (current.files.length > 0 && curSize + fSize > budget) {
      current = {
        ownerUid: payload.ownerUid,
        createdAt: payload.createdAt,
        records: [],
        chatSettings: [],
        verifiedDevices: [],
        files: [],
      };
      parts.push(current);
      curSize = 64;
    }
    current.files.push(fb);
    curSize += fSize;
  }

  const backupId = randomBytes(BACKUP_ID_BYTES);
  return parts.map((part, idx) => sealBackupSinglePart(
    part,
    recoveryCode,
    kdf,
    randomBytes(BACKUP_SALT_BYTES),
    backupId,
    idx,
    parts.length,
  ));
}

export function openBackupSinglePart(
  fileBytes: Uint8Array,
  recoveryCode: string,
  expectedOwnerUid = 0n,
): BackupPayload {
  const h = parseBackupHeader(fileBytes);
  const payloadEnd = fileBytes.length - BACKUP_TRAILER_BYTES;
  const expectedTrailer = fileBytes.subarray(payloadEnd);
  const actualTrailer = sha256(fileBytes.subarray(0, payloadEnd));
  if (!bytesEqual(expectedTrailer, actualTrailer)) {
    throw new SpiderBackupError('CORRUPTED', 'backup checksum mismatch');
  }
  const cipherLen = BigInt(payloadEnd - BACKUP_HEADER_BYTES);
  const plainLenBig = plainLengthFromCipher(cipherLen);
  if (plainLenBig < 8n) {
    throw new SpiderBackupError('CORRUPTED', 'invalid ciphertext length');
  }
  const plainLen = Number(plainLenBig);

  const norm = normalizeRecoveryCode(recoveryCode);
  if (!norm) {
    throw new SpiderBackupError('WRONG_CODE', 'invalid recovery code');
  }
  const key = deriveBackupKey(norm, h.raw, h.memKiB, h.iterations, h.parallelism, h.salt);
  try {
    const padded = new Uint8Array(plainLen);
    const chunkCipherLen = SPIDER_FILE_CHUNK + SPIDER_FILE_TAG;
    const totalChunks = Number(fileChunkCount(plainLenBig));
    let inOff = BACKUP_HEADER_BYTES;
    let outOff = 0;
    for (let i = 0; i < totalChunks; i++) {
      const last = i === totalChunks - 1;
      const cLen = last ? (payloadEnd - inOff) : chunkCipherLen;
      if (cLen < SPIDER_FILE_TAG) {
        throw new SpiderBackupError('CORRUPTED', 'short chunk');
      }
      const nonce = fileChunkNonce(BigInt(i), last);
      let pt: Uint8Array;
      try {
        pt = gcm(key, nonce, h.raw).decrypt(fileBytes.subarray(inOff, inOff + cLen));
      } catch {
        throw new SpiderBackupError('WRONG_CODE', 'wrong recovery code');
      }
      padded.set(pt, outOff);
      inOff += cLen;
      outOff += pt.length;
    }

    const rdLen = new BeReader(padded, 0);
    const compLenBig = rdLen.getInt64();
    if (compLenBig <= 0n || 8n + compLenBig > BigInt(padded.length)
      || paddedFileLength(8n + compLenBig) !== BigInt(padded.length)) {
      throw new SpiderBackupError('CORRUPTED', 'invalid padded length');
    }
    const compLen = Number(compLenBig);
    for (let i = 8 + compLen; i < padded.length; i++) {
      if (padded[i] !== 0) {
        throw new SpiderBackupError('CORRUPTED', 'non-zero padding');
      }
    }
    let inner: Uint8Array;
    try {
      inner = unzlibSync(padded.subarray(8, 8 + compLen));
    } catch {
      throw new SpiderBackupError('CORRUPTED', 'decompression failed');
    }
    const payload = decodeBackupInner(inner);
    if (expectedOwnerUid !== 0n && payload.ownerUid !== expectedOwnerUid) {
      throw new SpiderBackupError('WRONG_ACCOUNT', 'backup belongs to another account');
    }
    return payload;
  } finally {
    key.fill(0);
  }
}

export function openBackupMultiPart(
  partFiles: readonly Uint8Array[],
  recoveryCode: string,
  expectedOwnerUid = 0n,
): BackupPayload {
  if (!partFiles || partFiles.length === 0) {
    throw new SpiderBackupError('CORRUPTED', 'no backup parts');
  }
  const firstHeader = parseBackupHeader(partFiles[0]);
  const expectedCount = firstHeader.partCount;
  if (partFiles.length !== expectedCount) {
    throw new SpiderBackupError('INCOMPLETE_PARTS', `expected ${expectedCount} parts, got ${partFiles.length}`);
  }
  const opened: Array<BackupPayload | undefined> = new Array(expectedCount);
  for (const pf of partFiles) {
    const h = parseBackupHeader(pf);
    if (!bytesEqual(h.backupId, firstHeader.backupId) || h.partCount !== expectedCount) {
      throw new SpiderBackupError('CORRUPTED', 'mismatched backupId across parts');
    }
    if (opened[h.partIndex]) {
      throw new SpiderBackupError('CORRUPTED', `duplicate partIndex ${h.partIndex}`);
    }
    opened[h.partIndex] = openBackupSinglePart(pf, recoveryCode, expectedOwnerUid);
  }
  const merged: BackupPayload = {
    ownerUid: opened[0]!.ownerUid,
    createdAt: opened[0]!.createdAt,
    records: [],
    chatSettings: [],
    verifiedDevices: [],
    files: [],
  };
  for (const part of opened) {
    if (!part || part.ownerUid !== merged.ownerUid) {
      throw new SpiderBackupError('CORRUPTED', 'mismatched ownerUid across parts');
    }
    merged.records.push(...part.records);
    merged.chatSettings.push(...part.chatSettings);
    merged.verifiedDevices.push(...part.verifiedDevices);
    merged.files.push(...part.files);
  }
  return merged;
}
