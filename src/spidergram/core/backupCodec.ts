/**
 * Streaming encrypted backup codec (.spiderbackup, format v1) for A4.
 * Byte-identical to Android SpiderBackupCodec.java:
 * a backup created in Java opens in TypeScript and vice versa,
 * streaming both write and two-pass Verify->Apply restore with O(64 KiB) working RAM.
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
export const BACKUP_RAW_BLOCK_BYTES = 64 * 1024;
export const BACKUP_MAX_COMP_BLOCK_BYTES = 128 * 1024;
export const BACKUP_FILE_IO_CHUNK_BYTES = 32 * 1024;
export const BACKUP_MAX_METADATA_FRAME_BYTES = 16 * 1024 * 1024;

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

// 2-bit tri-state per-chat A5 overrides (0=INHERIT, 1=ON, 2=OFF) in flags bits 8..17
export const CHAT_OV_SHIFT_ALWAYS_ENCRYPT = 8;
export const CHAT_OV_SHIFT_NO_SCREENSHOTS = 10;
export const CHAT_OV_SHIFT_NO_KB_LEARN = 12;
export const CHAT_OV_SHIFT_MAX_PROTECTION = 14;
export const CHAT_OV_SHIFT_CONFIRM_DEVICES = 16;

export function packChatOverrideBits(
  ovAlways: number,
  ovNoShot: number,
  ovNoKb: number,
  ovMax: number,
  ovConfirm: number,
): number {
  return ((ovAlways & 3) << CHAT_OV_SHIFT_ALWAYS_ENCRYPT)
    | ((ovNoShot & 3) << CHAT_OV_SHIFT_NO_SCREENSHOTS)
    | ((ovNoKb & 3) << CHAT_OV_SHIFT_NO_KB_LEARN)
    | ((ovMax & 3) << CHAT_OV_SHIFT_MAX_PROTECTION)
    | ((ovConfirm & 3) << CHAT_OV_SHIFT_CONFIRM_DEVICES);
}

export function extractChatOverride(flags: number, shift: number): number {
  const v = (flags >>> shift) & 3;
  return (v === 1 || v === 2) ? v : 0;
}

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

// ---- Streaming I/O interfaces -----------------------------------------------------------------

/** Random-access or chunked binary source for one .spiderbackup part (File/Blob, Uint8Array, or disk). */
export interface BackupPartSource {
  readonly size: number;
  readSlice(offset: number, length: number): Promise<Uint8Array>;
}

/** Streaming destination receiving encrypted chunks of one .spiderbackup part. */
export interface BackupPartSink {
  write(chunk: Uint8Array): Promise<void>;
}

/** Lazy streamable media entry for backup creation (reads in <=32 KiB chunks). */
export interface BackupFileStreamEntry {
  readonly id: Uint8Array; // 16 bytes
  readonly category: number;
  readonly name: string;
  readonly size: number;
  readChunk(offset: number, length: number): Promise<Uint8Array>;
  onFinished?: () => Promise<void> | void;
}

export interface BackupStreamEmitter {
  emitChatSetting(cs: BackupChatSetting): Promise<void>;
  emitVerifiedDevice(vd: BackupVerifiedDevice): Promise<void>;
  emitRecord(rec: SpiderArchiveRecord): Promise<void>;
  emitFile(file: BackupFileStreamEntry): Promise<void>;
}

export interface BackupRestoreSink {
  onChatSetting(cs: BackupChatSetting): Promise<void> | void;
  onVerifiedDevice(vd: BackupVerifiedDevice): Promise<void> | void;
  onRecord(rec: SpiderArchiveRecord): Promise<void> | void;
  onFileStart(id: Uint8Array, category: number, name: string, dataSize: number): Promise<void> | void;
  onFileChunk(chunk: Uint8Array): Promise<void> | void;
  onFileEnd(id: Uint8Array, category: number, name: string): Promise<void> | void;
  onFileAbort?: (id: Uint8Array) => Promise<void> | void;
}

export interface VerifiedBackupStream {
  readonly ownerUid: bigint;
  readonly createdAt: bigint;
  readonly partCount: number;
  readonly recordCount: number;
  readonly fileCount: number;
  readonly orderedSources: BackupPartSource[];
  readonly orderedHeaders: BackupHeader[];
  readonly derivedKeys: Uint8Array[];
  wipeKeys(): void;
}

export function bytesPartSource(bytes: Uint8Array): BackupPartSource {
  return {
    size: bytes.length,
    readSlice(offset: number, length: number): Promise<Uint8Array> {
      const end = Math.min(bytes.length, offset + length);
      return Promise.resolve(bytes.subarray(offset, end));
    },
  };
}

export function blobPartSource(blob: Blob): BackupPartSource {
  return {
    size: blob.size,
    async readSlice(offset: number, length: number): Promise<Uint8Array> {
      const buf = await blob.slice(offset, Math.min(blob.size, offset + length)).arrayBuffer();
      return new Uint8Array(buf);
    },
  };
}

export function bytesFileStreamEntry(
  id: Uint8Array,
  category: number,
  name: string,
  data: Uint8Array,
): BackupFileStreamEntry {
  return {
    id,
    category,
    name,
    size: data.length,
    readChunk(offset: number, length: number): Promise<Uint8Array> {
      return Promise.resolve(data.subarray(offset, Math.min(data.length, offset + length)));
    },
  };
}

export function collectChunksSink(): { sink: BackupPartSink; toUint8Array(): Uint8Array; toBlob(): Blob } {
  const parts: Uint8Array[] = [];
  return {
    sink: {
      write(chunk: Uint8Array): Promise<void> {
        parts.push(chunk.slice());
        return Promise.resolve();
      },
    },
    toUint8Array(): Uint8Array {
      return concatBytes(...parts);
    },
    toBlob(): Blob {
      return new Blob(parts as BlobPart[], { type: 'application/octet-stream' });
    },
  };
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

export function parseBackupHeader(fileBytes: Uint8Array, totalLength = fileBytes.length): BackupHeader {
  if (!fileBytes || fileBytes.length < BACKUP_HEADER_BYTES
    || totalLength < BACKUP_HEADER_BYTES + SPIDER_FILE_TAG + BACKUP_TRAILER_BYTES) {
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

export async function parseBackupHeaderFromSource(src: BackupPartSource): Promise<BackupHeader> {
  if (src.size < BACKUP_HEADER_BYTES + SPIDER_FILE_TAG + BACKUP_TRAILER_BYTES) {
    throw new SpiderBackupError('CORRUPTED', 'backup file too short');
  }
  const hdr = await src.readSlice(0, BACKUP_HEADER_BYTES);
  return parseBackupHeader(hdr, src.size);
}

// ---- Frame encoders / decoders ----------------------------------------------------------------

function encodeChatSettingFrame(cs: BackupChatSetting): Uint8Array {
  const cnt = Math.min(65535, cs.plainTopics.length);
  const w = new BeWriter(8 + 4 + 1 + 2 + cnt * 8);
  w.putInt64(cs.dialogId);
  w.putInt32(cs.flags);
  w.putByte(cs.notifyMode & 0xff);
  w.putByte((cnt >>> 8) & 0xff).putByte(cnt & 0xff);
  for (let i = 0; i < cnt; i++) {
    w.putInt64(cs.plainTopics[i]);
  }
  return w.array();
}

function decodeChatSettingFrame(frame: Uint8Array): BackupChatSetting {
  const fr = new BeReader(frame);
  const dialogId = fr.getInt64();
  const flags = fr.getInt32();
  const notifyMode = fr.getByte();
  const cnt = (fr.getByte() << 8) | fr.getByte();
  if (fr.remaining !== cnt * 8) throw new SpiderBackupError('CORRUPTED', 'malformed plain topics');
  const plainTopics: bigint[] = [];
  for (let i = 0; i < cnt; i++) plainTopics.push(fr.getInt64());
  return { dialogId, flags, notifyMode, plainTopics };
}

function encodeVerifiedDeviceFrame(vd: BackupVerifiedDevice): Uint8Array {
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
  return w.array();
}

function decodeVerifiedDeviceFrame(frame: Uint8Array): BackupVerifiedDevice {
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
  return { dialogId, userId, deviceId, verified, ed25519Public, label };
}

// ---- Streaming Writer (O(64 KiB) RAM) ---------------------------------------------------------

class ChunkedGcmWriter {
  private readonly buf = new Uint8Array(SPIDER_FILE_CHUNK);
  private filled = 0;
  private chunkIndex = 0n;
  private finished = false;

  constructor(
    private readonly sink: BackupPartSink,
    private readonly sha: ReturnType<typeof sha256.create>,
    private readonly key: Uint8Array,
    private readonly headerAad: Uint8Array,
  ) {}

  async write(data: Uint8Array): Promise<void> {
    let pos = 0;
    while (pos < data.length) {
      if (this.filled === SPIDER_FILE_CHUNK) {
        await this.flushChunk(false);
      }
      const take = Math.min(SPIDER_FILE_CHUNK - this.filled, data.length - pos);
      this.buf.set(data.subarray(pos, pos + take), this.filled);
      this.filled += take;
      pos += take;
    }
  }

  async finish(): Promise<void> {
    if (this.finished) return;
    this.finished = true;
    await this.flushChunk(true);
  }

  private async flushChunk(last: boolean): Promise<void> {
    const nonce = fileChunkNonce(this.chunkIndex++, last);
    const ct = gcm(this.key, nonce, this.headerAad).encrypt(this.buf.subarray(0, this.filled));
    this.sha.update(ct);
    await this.sink.write(ct);
    this.filled = 0;
  }
}

class BlockZlibWriter {
  private readonly rawBuf = new Uint8Array(BACKUP_RAW_BLOCK_BYTES);
  private filled = 0;
  private bytesEmitted = 0n;

  constructor(private readonly out: ChunkedGcmWriter) {}

  async write(data: Uint8Array): Promise<void> {
    let pos = 0;
    while (pos < data.length) {
      const take = Math.min(BACKUP_RAW_BLOCK_BYTES - this.filled, data.length - pos);
      this.rawBuf.set(data.subarray(pos, pos + take), this.filled);
      this.filled += take;
      pos += take;
      if (this.filled === BACKUP_RAW_BLOCK_BYTES) {
        await this.flushBlock();
      }
    }
  }

  private async flushBlock(): Promise<void> {
    if (this.filled === 0) return;
    const comp = zlibSync(this.rawBuf.subarray(0, this.filled), { level: 6 });
    await this.out.write(be32(comp.length));
    await this.out.write(comp);
    this.bytesEmitted += 4n + BigInt(comp.length);
    this.filled = 0;
  }

  async finishAndPad(): Promise<void> {
    if (this.filled > 0) {
      await this.flushBlock();
    }
    // u32(0) block-stream terminator
    await this.out.write(be32(0));
    this.bytesEmitted += 4n;

    const paddedLen = paddedFileLength(this.bytesEmitted);
    let padRem = Number(paddedLen - this.bytesEmitted);
    if (padRem > 0) {
      const zeros = new Uint8Array(Math.min(BACKUP_FILE_IO_CHUNK_BYTES, padRem));
      while (padRem > 0) {
        const take = Math.min(zeros.length, padRem);
        await this.out.write(take === zeros.length ? zeros : zeros.subarray(0, take));
        padRem -= take;
      }
    }
  }
}

export async function sealBackupPartStream(
  ownerUid: bigint,
  createdAt: bigint,
  feed: (emitter: BackupStreamEmitter) => Promise<void>,
  recoveryCode: string,
  sink: BackupPartSink,
  kdf: BackupKdfParams = DEFAULT_BACKUP_KDF,
  salt: Uint8Array = randomBytes(BACKUP_SALT_BYTES),
  backupId: Uint8Array = randomBytes(BACKUP_ID_BYTES),
  partIndex = 0,
  partCount = 1,
): Promise<void> {
  const header = packBackupHeader(kdf.memKiB, kdf.iterations, kdf.parallelism, partIndex, partCount, salt, backupId);
  const key = deriveBackupKey(recoveryCode, header, kdf.memKiB, kdf.iterations, kdf.parallelism, salt);
  try {
    const sha = sha256.create();
    sha.update(header);
    await sink.write(header);

    const gcmWriter = new ChunkedGcmWriter(sink, sha, key, header);
    const zlibWriter = new BlockZlibWriter(gcmWriter);

    await zlibWriter.write(concatBytes(new Uint8Array([BACKUP_INNER_VERSION]), be64(ownerUid), be64(createdAt)));

    const emitter: BackupStreamEmitter = {
      async emitChatSetting(cs: BackupChatSetting): Promise<void> {
        const frame = encodeChatSettingFrame(cs);
        await zlibWriter.write(concatBytes(new Uint8Array([TAG_CHAT_SETTING]), be32(frame.length), frame));
      },
      async emitVerifiedDevice(vd: BackupVerifiedDevice): Promise<void> {
        const frame = encodeVerifiedDeviceFrame(vd);
        await zlibWriter.write(concatBytes(new Uint8Array([TAG_VERIFIED_DEVICE]), be32(frame.length), frame));
      },
      async emitRecord(rec: SpiderArchiveRecord): Promise<void> {
        const packed = packArchiveRecord(rec);
        await zlibWriter.write(concatBytes(new Uint8Array([TAG_RECORD]), be32(packed.length), packed));
      },
      async emitFile(file: BackupFileStreamEntry): Promise<void> {
        if (!file || file.id.length !== 16) return;
        try {
          let nameBytes = utf8Encode(file.name || '');
          if (nameBytes.length > 65535) {
            nameBytes = nameBytes.subarray(0, 65535);
          }
          const frameLen = 16 + 1 + 2 + nameBytes.length + file.size;
          if (file.size < 0 || frameLen > 0x7fffffff) {
            throw new Error('file blob exceeds single part frame limit');
          }
          const hdr = new BeWriter(1 + 4 + 16 + 1 + 2 + nameBytes.length);
          hdr.putByte(TAG_FILE_BLOB);
          hdr.putInt32(frameLen);
          hdr.putBytes(file.id);
          hdr.putByte(file.category & 0xff);
          hdr.putByte((nameBytes.length >>> 8) & 0xff).putByte(nameBytes.length & 0xff);
          hdr.putBytes(nameBytes);
          await zlibWriter.write(hdr.array());

          let offset = 0;
          while (offset < file.size) {
            const want = Math.min(BACKUP_FILE_IO_CHUNK_BYTES, file.size - offset);
            const chunk = await file.readChunk(offset, want);
            if (chunk.length === 0) {
              throw new Error('file ended early while streaming backup');
            }
            await zlibWriter.write(chunk);
            offset += chunk.length;
          }
        } finally {
          if (file.onFinished) {
            await file.onFinished();
          }
        }
      },
    };

    await feed(emitter);

    // TAG_END
    await zlibWriter.write(concatBytes(new Uint8Array([TAG_END]), be32(0)));

    await zlibWriter.finishAndPad();
    await gcmWriter.finish();
    const trailer = sha.digest();
    await sink.write(trailer);
  } finally {
    key.fill(0);
  }
}

export function partitionFilesForBackupParts<T extends { id: Uint8Array; size: number }>(
  estimatedCoreBytes: number,
  files: readonly T[],
  maxPartBytes = DEFAULT_MAX_PART_BYTES,
): T[][] {
  const limit = maxPartBytes > 0 ? maxPartBytes : DEFAULT_MAX_PART_BYTES;
  const budget = Math.max(64 * 1024, Math.floor(limit * 0.85));
  const buckets: T[][] = [[]];
  let curSize = Math.max(64, estimatedCoreBytes);

  for (const f of files) {
    if (!f || f.id.length !== 16) continue;
    const fSize = Math.max(0, f.size) + 64;
    const current = buckets[buckets.length - 1];
    if (current.length > 0 && curSize + fSize > budget) {
      buckets.push([f]);
      curSize = 64 + fSize;
    } else {
      current.push(f);
      curSize += fSize;
    }
  }
  return buckets;
}

// ---- Two-pass Streaming Reader (Pass 1 Verify -> Pass 2 Apply, 1x Argon2id per part) ----------

class ChunkedGcmReader {
  private fileOffset = BACKUP_HEADER_BYTES;
  private chunkIndex = 0n;
  private readonly totalChunks: bigint;
  private readonly payloadEnd: number;
  private plainBuf: Uint8Array = new Uint8Array(0);
  private plainPos = 0;
  private totalPlainRead = 0n;

  constructor(
    private readonly src: BackupPartSource,
    private readonly key: Uint8Array,
    private readonly headerAad: Uint8Array,
    expectedPlainLen: bigint,
  ) {
    this.payloadEnd = src.size - BACKUP_TRAILER_BYTES;
    this.totalChunks = fileChunkCount(expectedPlainLen);
  }

  get bytesRead(): bigint {
    return this.totalPlainRead;
  }

  async readUpTo(maxLen: number): Promise<Uint8Array | undefined> {
    if (this.plainPos >= this.plainBuf.length) {
      const ok = await this.refill();
      if (!ok) return undefined;
    }
    const take = Math.min(maxLen, this.plainBuf.length - this.plainPos);
    const slice = this.plainBuf.subarray(this.plainPos, this.plainPos + take);
    this.plainPos += take;
    this.totalPlainRead += BigInt(take);
    return slice;
  }

  async readExact(len: number): Promise<Uint8Array> {
    const out = new Uint8Array(len);
    let pos = 0;
    while (pos < len) {
      const chunk = await this.readUpTo(len - pos);
      if (!chunk) {
        throw new SpiderBackupError('CORRUPTED', 'unexpected EOF in encrypted stream');
      }
      out.set(chunk, pos);
      pos += chunk.length;
    }
    return out;
  }

  private async refill(): Promise<boolean> {
    if (this.chunkIndex >= this.totalChunks) return false;
    const last = this.chunkIndex === this.totalChunks - 1n;
    const cLen = last ? (this.payloadEnd - this.fileOffset) : (SPIDER_FILE_CHUNK + SPIDER_FILE_TAG);
    if (cLen < SPIDER_FILE_TAG || this.fileOffset + cLen > this.payloadEnd) {
      throw new SpiderBackupError('CORRUPTED', 'short chunk');
    }
    const ct = await this.src.readSlice(this.fileOffset, cLen);
    if (ct.length !== cLen) {
      throw new SpiderBackupError('CORRUPTED', 'unexpected EOF reading chunk');
    }
    this.fileOffset += cLen;
    const nonce = fileChunkNonce(this.chunkIndex++, last);
    try {
      this.plainBuf = gcm(this.key, nonce, this.headerAad).decrypt(ct);
    } catch {
      throw new SpiderBackupError('WRONG_CODE', 'wrong recovery code');
    }
    this.plainPos = 0;
    return true;
  }
}

class BlockZlibReader {
  private rawBuf: Uint8Array = new Uint8Array(0);
  private rawPos = 0;
  private sawZeroTerminator = false;

  constructor(
    private readonly gcmIn: ChunkedGcmReader,
    private readonly totalPaddedLen: bigint,
  ) {}

  async readExact(len: number): Promise<Uint8Array> {
    const out = new Uint8Array(len);
    let pos = 0;
    while (pos < len) {
      if (this.rawPos >= this.rawBuf.length) {
        const ok = await this.refillBlock();
        if (!ok) {
          throw new SpiderBackupError('CORRUPTED', 'truncated inner TLV stream');
        }
      }
      const take = Math.min(len - pos, this.rawBuf.length - this.rawPos);
      out.set(this.rawBuf.subarray(this.rawPos, this.rawPos + take), pos);
      this.rawPos += take;
      pos += take;
    }
    return out;
  }

  private async refillBlock(): Promise<boolean> {
    if (this.sawZeroTerminator) return false;
    const lenBytes = await this.gcmIn.readExact(4);
    const compLen = new BeReader(lenBytes).getInt32();
    if (compLen === 0) {
      this.sawZeroTerminator = true;
      return false;
    }
    if (compLen < 0 || compLen > BACKUP_MAX_COMP_BLOCK_BYTES) {
      throw new SpiderBackupError('CORRUPTED', 'invalid compressed block size');
    }
    const comp = await this.gcmIn.readExact(compLen);
    let inflated: Uint8Array;
    try {
      inflated = unzlibSync(comp);
    } catch {
      throw new SpiderBackupError('CORRUPTED', 'decompression failed');
    }
    if (inflated.length === 0 || inflated.length > BACKUP_RAW_BLOCK_BYTES) {
      throw new SpiderBackupError('CORRUPTED', 'invalid decompressed block size');
    }
    this.rawBuf = inflated;
    this.rawPos = 0;
    return true;
  }

  async verifyExactEndAndPadding(): Promise<void> {
    if (this.rawPos < this.rawBuf.length) {
      throw new SpiderBackupError('CORRUPTED', 'trailing data after TAG_END');
    }
    if (!this.sawZeroTerminator) {
      if (await this.refillBlock()) {
        throw new SpiderBackupError('CORRUPTED', 'extra compressed block after TAG_END');
      }
    }
    const unpaddedEnd = this.gcmIn.bytesRead;
    if (paddedFileLength(unpaddedEnd) !== this.totalPaddedLen) {
      throw new SpiderBackupError('CORRUPTED', 'invalid padded length');
    }
    let padRem = Number(this.totalPaddedLen - unpaddedEnd);
    while (padRem > 0) {
      const want = Math.min(4096, padRem);
      const pad = await this.gcmIn.readExact(want);
      for (let i = 0; i < pad.length; i++) {
        if (pad[i] !== 0) {
          throw new SpiderBackupError('CORRUPTED', 'non-zero padding');
        }
      }
      padRem -= pad.length;
    }
    if ((await this.gcmIn.readUpTo(1)) !== undefined) {
      throw new SpiderBackupError('CORRUPTED', 'unexpected extra plaintext bytes');
    }
  }
}

async function verifyPartTrailerStream(src: BackupPartSource): Promise<void> {
  const payloadEnd = src.size - BACKUP_TRAILER_BYTES;
  if (payloadEnd < BACKUP_HEADER_BYTES + SPIDER_FILE_TAG) {
    throw new SpiderBackupError('CORRUPTED', 'backup file too short');
  }
  const sha = sha256.create();
  let offset = 0;
  while (offset < payloadEnd) {
    const want = Math.min(SPIDER_FILE_CHUNK, payloadEnd - offset);
    const slice = await src.readSlice(offset, want);
    if (slice.length !== want) {
      throw new SpiderBackupError('CORRUPTED', 'unexpected EOF while hashing');
    }
    sha.update(slice);
    offset += slice.length;
  }
  const expectedTrailer = await src.readSlice(payloadEnd, BACKUP_TRAILER_BYTES);
  if (expectedTrailer.length !== BACKUP_TRAILER_BYTES) {
    throw new SpiderBackupError('CORRUPTED', 'truncated trailer');
  }
  const actual = sha.digest();
  if (!bytesEqual(expectedTrailer, actual)) {
    throw new SpiderBackupError('CORRUPTED', 'backup checksum mismatch');
  }
}

async function readAndProcessPartStream(
  src: BackupPartSource,
  h: BackupHeader,
  key: Uint8Array,
  expectedOwnerUid: bigint,
  sink?: BackupRestoreSink,
): Promise<{ ownerUid: bigint; createdAt: bigint; recordCount: number; fileCount: number }> {
  const payloadEnd = src.size - BACKUP_TRAILER_BYTES;
  const cipherLen = BigInt(payloadEnd - BACKUP_HEADER_BYTES);
  const plainLenBig = plainLengthFromCipher(cipherLen);
  if (plainLenBig < 4n) {
    throw new SpiderBackupError('CORRUPTED', 'invalid ciphertext length');
  }

  const gcmIn = new ChunkedGcmReader(src, key, h.raw, plainLenBig);
  const plainIn = new BlockZlibReader(gcmIn, plainLenBig);

  const innerHdr = await plainIn.readExact(17);
  const rdHdr = new BeReader(innerHdr);
  const ver = rdHdr.getByte();
  if (ver !== BACKUP_INNER_VERSION) {
    throw new SpiderBackupError('UNSUPPORTED_VERSION', `unsupported inner version ${ver}`);
  }
  const ownerUid = rdHdr.getInt64();
  const createdAt = rdHdr.getInt64();
  if (expectedOwnerUid !== 0n && ownerUid !== expectedOwnerUid) {
    throw new SpiderBackupError('WRONG_ACCOUNT', 'backup belongs to another account');
  }

  let recordCount = 0;
  let fileCount = 0;
  let sawEnd = false;

  while (true) {
    const tlvHdr = await plainIn.readExact(5);
    const tr = new BeReader(tlvHdr);
    const tag = tr.getByte();
    const len = tr.getInt32();
    if (len < 0) {
      throw new SpiderBackupError('CORRUPTED', 'negative TLV frame length');
    }
    if (tag === TAG_END) {
      if (len !== 0) throw new SpiderBackupError('CORRUPTED', 'non-empty TAG_END');
      sawEnd = true;
      break;
    } else if (tag === TAG_CHAT_SETTING) {
      if (len < 15 || len > BACKUP_MAX_METADATA_FRAME_BYTES) {
        throw new SpiderBackupError('CORRUPTED', 'malformed chat setting');
      }
      const frame = await plainIn.readExact(len);
      const cs = decodeChatSettingFrame(frame);
      if (sink) await sink.onChatSetting(cs);
    } else if (tag === TAG_VERIFIED_DEVICE) {
      if (len < 29 || len > BACKUP_MAX_METADATA_FRAME_BYTES) {
        throw new SpiderBackupError('CORRUPTED', 'malformed verified device');
      }
      const frame = await plainIn.readExact(len);
      const vd = decodeVerifiedDeviceFrame(frame);
      if (sink) await sink.onVerifiedDevice(vd);
    } else if (tag === TAG_RECORD) {
      if (len === 0 || len > BACKUP_MAX_METADATA_FRAME_BYTES) {
        throw new SpiderBackupError('CORRUPTED', 'malformed archive record');
      }
      const frame = await plainIn.readExact(len);
      const rec = unpackArchiveRecord(frame);
      if (!rec) throw new SpiderBackupError('CORRUPTED', 'malformed archive record');
      recordCount++;
      if (sink) await sink.onRecord(rec);
    } else if (tag === TAG_FILE_BLOB) {
      if (len < 19) throw new SpiderBackupError('CORRUPTED', 'malformed file blob');
      const fh = await plainIn.readExact(19);
      const fr = new BeReader(fh);
      const id = fr.take(16);
      const category = fr.getByte();
      const nLen = (fr.getByte() << 8) | fr.getByte();
      if (len - 19 < nLen) throw new SpiderBackupError('CORRUPTED', 'malformed file name');
      const nameBytes = nLen > 0 ? await plainIn.readExact(nLen) : new Uint8Array(0);
      const name = utf8Decode(nameBytes);
      const dataSize = len - 19 - nLen;
      fileCount++;

      let started = false;
      try {
        if (sink) {
          await sink.onFileStart(id, category, name, dataSize);
          started = true;
        }
        let rem = dataSize;
        while (rem > 0) {
          const want = Math.min(BACKUP_FILE_IO_CHUNK_BYTES, rem);
          const chunk = await plainIn.readExact(want);
          if (sink) await sink.onFileChunk(chunk);
          rem -= want;
        }
        if (sink) await sink.onFileEnd(id, category, name);
      } catch (err) {
        if (started && sink?.onFileAbort) {
          await sink.onFileAbort(id);
        }
        throw err;
      }
    } else {
      // Forward-compatible skip of unknown future tags without buffering
      let rem = len;
      while (rem > 0) {
        const want = Math.min(BACKUP_FILE_IO_CHUNK_BYTES, rem);
        await plainIn.readExact(want);
        rem -= want;
      }
    }
  }

  if (!sawEnd) {
    throw new SpiderBackupError('CORRUPTED', 'missing TAG_END');
  }
  await plainIn.verifyExactEndAndPadding();
  return { ownerUid, createdAt, recordCount, fileCount };
}

/**
 * Pass 1: fully verifies headers, SHA-256 trailers, Argon2id key, every AES-256-GCM chunk,
 * every zlib block, zero padding, TLV structure, and expectedOwnerUid across ALL parts
 * with O(64 KiB) RAM and WITHOUT applying anything yet.
 */
export async function verifyBackupPartsStream(
  partSources: readonly BackupPartSource[],
  recoveryCode: string,
  expectedOwnerUid = 0n,
): Promise<VerifiedBackupStream> {
  if (!partSources || partSources.length === 0) {
    throw new SpiderBackupError('CORRUPTED', 'no backup parts');
  }
  const norm = normalizeRecoveryCode(recoveryCode);
  if (!norm) {
    throw new SpiderBackupError('WRONG_CODE', 'invalid recovery code');
  }

  // 1. Parse headers & verify transport SHA-256 trailer on every supplied part BEFORE checking partCount / Argon2id
  const rawHeaders: BackupHeader[] = [];
  for (const src of partSources) {
    rawHeaders.push(await parseBackupHeaderFromSource(src));
    await verifyPartTrailerStream(src);
  }

  const firstHeader = rawHeaders[0];
  const expectedCount = firstHeader.partCount;
  if (partSources.length !== expectedCount) {
    throw new SpiderBackupError('INCOMPLETE_PARTS', `expected ${expectedCount} parts, got ${partSources.length}`);
  }

  const orderedSources: Array<BackupPartSource | undefined> = new Array(expectedCount);
  const orderedHeaders: Array<BackupHeader | undefined> = new Array(expectedCount);
  for (let i = 0; i < partSources.length; i++) {
    const h = rawHeaders[i];
    if (!bytesEqual(h.backupId, firstHeader.backupId) || h.partCount !== expectedCount) {
      throw new SpiderBackupError('CORRUPTED', 'mismatched backupId across parts');
    }
    if (orderedSources[h.partIndex]) {
      throw new SpiderBackupError('CORRUPTED', `duplicate partIndex ${h.partIndex}`);
    }
    orderedSources[h.partIndex] = partSources[i];
    orderedHeaders[h.partIndex] = h;
  }

  const keys: Uint8Array[] = [];
  let ok = false;
  try {
    let commonOwnerUid = 0n;
    let commonCreatedAt = 0n;
    let recordCount = 0;
    let fileCount = 0;

    // 2. Derive Argon2id key once per part and verify every GCM chunk, zlib block, padding & TLV
    for (let i = 0; i < expectedCount; i++) {
      const h = orderedHeaders[i]!;
      const key = deriveBackupKey(norm, h.raw, h.memKiB, h.iterations, h.parallelism, h.salt);
      keys.push(key);
      const stats = await readAndProcessPartStream(orderedSources[i]!, h, key, expectedOwnerUid);
      if (i === 0) {
        commonOwnerUid = stats.ownerUid;
        commonCreatedAt = stats.createdAt;
      } else if (stats.ownerUid !== commonOwnerUid) {
        throw new SpiderBackupError('CORRUPTED', 'mismatched ownerUid across parts');
      }
      recordCount += stats.recordCount;
      fileCount += stats.fileCount;
    }

    ok = true;
    return {
      ownerUid: commonOwnerUid,
      createdAt: commonCreatedAt,
      partCount: expectedCount,
      recordCount,
      fileCount,
      orderedSources: orderedSources as BackupPartSource[],
      orderedHeaders: orderedHeaders as BackupHeader[],
      derivedKeys: keys,
      wipeKeys(): void {
        for (const k of keys) k.fill(0);
      },
    };
  } finally {
    if (!ok) {
      for (const k of keys) k.fill(0);
    }
  }
}

/** Pass 2: streams already-verified parts into sink using cached Argon2id keys. */
export async function applyVerifiedBackupStream(
  verified: VerifiedBackupStream,
  sink: BackupRestoreSink,
): Promise<void> {
  for (let i = 0; i < verified.partCount; i++) {
    await readAndProcessPartStream(
      verified.orderedSources[i],
      verified.orderedHeaders[i],
      verified.derivedKeys[i],
      verified.ownerUid,
      sink,
    );
  }
}

// ---- Convenience sync/async wrappers for in-memory payloads (backed by identical format) ------

function sealSinglePartSync(
  payload: BackupPayload,
  recoveryCode: string,
  kdf: BackupKdfParams,
  salt: Uint8Array,
  backupId: Uint8Array,
  partIndex: number,
  partCount: number,
): Uint8Array {
  const header = packBackupHeader(kdf.memKiB, kdf.iterations, kdf.parallelism, partIndex, partCount, salt, backupId);
  const key = deriveBackupKey(recoveryCode, header, kdf.memKiB, kdf.iterations, kdf.parallelism, salt);
  try {
    const rawBuf = new Uint8Array(BACKUP_RAW_BLOCK_BYTES);
    let rawFilled = 0;
    const gcmBuf = new Uint8Array(SPIDER_FILE_CHUNK);
    let gcmFilled = 0;
    let chunkIndex = 0n;
    let blocksEmitted = 0n;
    const sha = sha256.create();
    const outChunks: Uint8Array[] = [header];
    sha.update(header);

    const pushGcm = (bytes: Uint8Array): void => {
      let pos = 0;
      while (pos < bytes.length) {
        if (gcmFilled === SPIDER_FILE_CHUNK) {
          const ct = gcm(key, fileChunkNonce(chunkIndex++, false), header).encrypt(gcmBuf);
          sha.update(ct);
          outChunks.push(ct);
          gcmFilled = 0;
        }
        const take = Math.min(SPIDER_FILE_CHUNK - gcmFilled, bytes.length - pos);
        gcmBuf.set(bytes.subarray(pos, pos + take), gcmFilled);
        gcmFilled += take;
        pos += take;
      }
    };

    const flushZlibBlock = (): void => {
      if (rawFilled === 0) return;
      const comp = zlibSync(rawBuf.subarray(0, rawFilled), { level: 6 });
      pushGcm(be32(comp.length));
      pushGcm(comp);
      blocksEmitted += 4n + BigInt(comp.length);
      rawFilled = 0;
    };

    const pushRaw = (bytes: Uint8Array): void => {
      let pos = 0;
      while (pos < bytes.length) {
        const take = Math.min(BACKUP_RAW_BLOCK_BYTES - rawFilled, bytes.length - pos);
        rawBuf.set(bytes.subarray(pos, pos + take), rawFilled);
        rawFilled += take;
        pos += take;
        if (rawFilled === BACKUP_RAW_BLOCK_BYTES) flushZlibBlock();
      }
    };

    const pushFrame = (tag: number, frame: Uint8Array): void => {
      pushRaw(new Uint8Array([tag]));
      pushRaw(be32(frame.length));
      if (frame.length > 0) pushRaw(frame);
    };

    pushRaw(new Uint8Array([BACKUP_INNER_VERSION]));
    pushRaw(be64(payload.ownerUid));
    pushRaw(be64(payload.createdAt));

    for (const cs of payload.chatSettings) {
      pushFrame(TAG_CHAT_SETTING, encodeChatSettingFrame(cs));
    }
    for (const vd of payload.verifiedDevices) {
      pushFrame(TAG_VERIFIED_DEVICE, encodeVerifiedDeviceFrame(vd));
    }
    for (const r of payload.records) {
      pushFrame(TAG_RECORD, packArchiveRecord(r));
    }
    for (const fb of payload.files) {
      if (!fb || fb.id.length !== 16) continue;
      let nameBytes = utf8Encode(fb.name || '');
      if (nameBytes.length > 65535) nameBytes = nameBytes.subarray(0, 65535);
      const frameLen = 16 + 1 + 2 + nameBytes.length + fb.data.length;
      const fh = new BeWriter(1 + 4 + 16 + 1 + 2 + nameBytes.length);
      fh.putByte(TAG_FILE_BLOB);
      fh.putInt32(frameLen);
      fh.putBytes(fb.id);
      fh.putByte(fb.category & 0xff);
      fh.putByte((nameBytes.length >>> 8) & 0xff).putByte(nameBytes.length & 0xff);
      fh.putBytes(nameBytes);
      pushRaw(fh.array());
      pushRaw(fb.data);
    }
    pushFrame(TAG_END, new Uint8Array(0));

    flushZlibBlock();
    pushGcm(be32(0));
    blocksEmitted += 4n;

    const paddedLen = paddedFileLength(blocksEmitted);
    let padRem = Number(paddedLen - blocksEmitted);
    if (padRem > 0) {
      const zeros = new Uint8Array(Math.min(BACKUP_FILE_IO_CHUNK_BYTES, padRem));
      while (padRem > 0) {
        const take = Math.min(zeros.length, padRem);
        pushGcm(take === zeros.length ? zeros : zeros.subarray(0, take));
        padRem -= take;
      }
    }

    const lastCt = gcm(key, fileChunkNonce(chunkIndex++, true), header).encrypt(gcmBuf.subarray(0, gcmFilled));
    sha.update(lastCt);
    outChunks.push(lastCt);
    outChunks.push(sha.digest());
    return concatBytes(...outChunks);
  } finally {
    key.fill(0);
  }
}

export function sealBackupSinglePart(
  payload: BackupPayload,
  recoveryCode: string,
  kdf: BackupKdfParams = DEFAULT_BACKUP_KDF,
  salt: Uint8Array = randomBytes(BACKUP_SALT_BYTES),
  backupId: Uint8Array = randomBytes(BACKUP_ID_BYTES),
  partIndex = 0,
  partCount = 1,
): Uint8Array {
  return sealSinglePartSync(payload, recoveryCode, kdf, salt, backupId, partIndex, partCount);
}

export function sealBackupMultiPart(
  payload: BackupPayload,
  recoveryCode: string,
  kdf: BackupKdfParams = DEFAULT_BACKUP_KDF,
  maxPartBytes = DEFAULT_MAX_PART_BYTES,
): Uint8Array[] {
  const estCore = 64
    + payload.records.reduce((s, r) => s + 128 + r.body.length, 0)
    + payload.chatSettings.length * 64
    + payload.verifiedDevices.length * 128;
  const wrappedFiles = payload.files.map((fb) => ({ id: fb.id, size: fb.data.length, fb }));
  const buckets = partitionFilesForBackupParts(estCore, wrappedFiles, maxPartBytes);
  const backupId = randomBytes(BACKUP_ID_BYTES);
  return buckets.map((bucket, idx) => sealSinglePartSync(
    {
      ownerUid: payload.ownerUid,
      createdAt: payload.createdAt,
      records: idx === 0 ? payload.records : [],
      chatSettings: idx === 0 ? payload.chatSettings : [],
      verifiedDevices: idx === 0 ? payload.verifiedDevices : [],
      files: bucket.map((x) => x.fb),
    },
    recoveryCode,
    kdf,
    randomBytes(BACKUP_SALT_BYTES),
    backupId,
    idx,
    buckets.length,
  ));
}

export async function openBackupSinglePart(
  fileBytes: Uint8Array,
  recoveryCode: string,
  expectedOwnerUid = 0n,
): Promise<BackupPayload> {
  return openBackupMultiPart([fileBytes], recoveryCode, expectedOwnerUid);
}

export async function openBackupMultiPart(
  partFiles: readonly Uint8Array[],
  recoveryCode: string,
  expectedOwnerUid = 0n,
): Promise<BackupPayload> {
  const sources = partFiles.map(bytesPartSource);
  const verified = await verifyBackupPartsStream(sources, recoveryCode, expectedOwnerUid);
  try {
    const merged: BackupPayload = {
      ownerUid: verified.ownerUid,
      createdAt: verified.createdAt,
      records: [],
      chatSettings: [],
      verifiedDevices: [],
      files: [],
    };
    let curChunks: Uint8Array[] = [];
    await applyVerifiedBackupStream(verified, {
      onChatSetting: (cs) => { merged.chatSettings.push(cs); },
      onVerifiedDevice: (vd) => { merged.verifiedDevices.push(vd); },
      onRecord: (rec) => { merged.records.push(rec); },
      onFileStart: () => { curChunks = []; },
      onFileChunk: (chunk) => { curChunks.push(chunk.slice()); },
      onFileEnd: (id, category, name) => {
        merged.files.push({ id, category, name, data: concatBytes(...curChunks) });
        curChunks = [];
      },
    });
    return merged;
  } finally {
    verified.wipeKeys();
  }
}
