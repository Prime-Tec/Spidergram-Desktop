/**
 * SpiderFile: STREAM AES-256-GCM encryption for attachments (64 KiB chunks, Signal-style 5% padding,
 * optional zlib compression). Ported verbatim from Android SpiderFile.java (808ec7f3).
 */
import { unzlibSync, zlibSync } from 'fflate';

import { asciiBytes } from './bytes';
import { gcmOpen, gcmSeal, KEY_BYTES, NONCE_BYTES, SpiderAuthenticationError, TAG_BYTES } from './crypto';

export const SPIDER_FILE_KEY_BYTES = KEY_BYTES;
export const SPIDER_FILE_CHUNK = 64 * 1024;
export const SPIDER_FILE_TAG = TAG_BYTES;
const MIN_PADDED = 541n;
const FILE_AAD = asciiBytes('spidergram/file/1');

const SAMPLE = 128 * 1024;
const MIN_PACK = 1024;
const MAX_PACK = 200 * 1024 * 1024;
const HARD_PACK = 20 * 1024 * 1024;

export function paddedFileLength(length: bigint): bigint {
  if (length < 0n) {
    throw new RangeError('negative length');
  }
  let bucket = MIN_PADDED;
  while (bucket < length) {
    const step = bucket / 20n;
    bucket += step > 1n ? step : 1n;
  }
  return bucket;
}

export function fileChunkCount(plainLength: bigint): bigint {
  const chunk = BigInt(SPIDER_FILE_CHUNK);
  return plainLength === 0n ? 1n : (plainLength + chunk - 1n) / chunk;
}

export function fileCipherLength(plainLength: bigint): bigint {
  if (plainLength < 0n) {
    throw new RangeError('negative length');
  }
  return plainLength + fileChunkCount(plainLength) * BigInt(SPIDER_FILE_TAG);
}

export function encryptedFileLength(length: bigint): bigint {
  return fileCipherLength(paddedFileLength(length));
}

export function largestFileForCipherLimit(cipherLimit: bigint): bigint {
  let bucket = MIN_PADDED;
  while (true) {
    const step = bucket / 20n;
    const next = bucket + (step > 1n ? step : 1n);
    if (fileCipherLength(next) > cipherLimit) {
      return bucket;
    }
    bucket = next;
  }
}

export function plainLengthFromCipher(cipherLength: bigint): bigint {
  const tag = BigInt(SPIDER_FILE_TAG);
  if (cipherLength < tag) {
    return -1n;
  }
  const full = BigInt(SPIDER_FILE_CHUNK + SPIDER_FILE_TAG);
  const chunks = (cipherLength + full - 1n) / full;
  const plain = cipherLength - chunks * tag;
  if (plain < 0n || fileChunkCount(plain) !== chunks) {
    return -1n;
  }
  return plain;
}

export function fileChunkNonce(index: bigint, last: boolean): Uint8Array {
  const n = new Uint8Array(NONCE_BYTES);
  n[0] = last ? 1 : 0;
  let v = BigInt.asUintN(64, index);
  for (let i = 0; i < 8; i++) {
    n[NONCE_BYTES - 1 - i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return n;
}

/** Checks if zlib-compressing this buffer saves at least 10% (same 3-sample heuristic as SpiderFile.java). */
export function isFileCompressible(data: Uint8Array): boolean {
  const len = data.length;
  if (len < MIN_PACK || len > MAX_PACK) {
    return false;
  }
  const pieceLen = Math.min(SAMPLE, len);
  const count = len > SAMPLE ? 3 : 1;
  let before = 0;
  let after = 0;
  for (let i = 0; i < count; i++) {
    const start = Math.floor(((len - pieceLen) * i) / 2);
    const piece = data.subarray(start, start + pieceLen);
    const z = zlibSync(piece, { level: 1 });
    after += z.length;
    before += piece.length;
  }
  return after < Math.floor(before / 10) * 9;
}

/** Zlib-compresses the file if it saves at least 10%, else returns undefined. */
export function packFileBytes(data: Uint8Array): Uint8Array | undefined {
  if (!isFileCompressible(data)) {
    return undefined;
  }
  const level = data.length <= HARD_PACK ? 9 : 6;
  const packed = zlibSync(data, { level });
  if (packed.length < Math.floor(data.length / 10) * 9) {
    return packed;
  }
  return undefined;
}

export function encryptFileBytes(plain: Uint8Array, key: Uint8Array): Uint8Array {
  if (key.length !== SPIDER_FILE_KEY_BYTES) {
    throw new Error('bad key');
  }
  const length = BigInt(plain.length);
  const padded = Number(paddedFileLength(length));
  const chunks = Number(fileChunkCount(BigInt(padded)));
  const out = new Uint8Array(Number(fileCipherLength(BigInt(padded))));

  let done = 0;
  let outPos = 0;
  for (let i = 0; i < chunks; i++) {
    const size = Math.min(SPIDER_FILE_CHUNK, padded - done);
    const real = Math.max(0, Math.min(size, plain.length - done));
    const chunkIn = new Uint8Array(size);
    if (real > 0) {
      chunkIn.set(plain.subarray(done, done + real), 0);
    }
    const sealed = gcmSeal(key, fileChunkNonce(BigInt(i), i === chunks - 1), chunkIn, FILE_AAD);
    out.set(sealed, outPos);
    outPos += sealed.length;
    done += size;
  }
  return out;
}

/**
 * Decrypts a STREAM-encrypted SpiderFile buffer.
 * If unpackedLength >= 0, also zlib-inflates and verifies exact unpackedLength.
 */
export function decryptFileBytes(
  cipher: Uint8Array,
  key: Uint8Array,
  plainLength: number,
  unpackedLength = -1,
): Uint8Array {
  if (key.length !== SPIDER_FILE_KEY_BYTES) {
    throw new Error('bad key');
  }
  const cipherLen = BigInt(cipher.length);
  const expectedPlain = BigInt(plainLength);
  const padded = plainLengthFromCipher(cipherLen);
  if (padded < 0n || expectedPlain < 0n || padded !== paddedFileLength(expectedPlain)) {
    throw new SpiderAuthenticationError('wrong size');
  }

  const chunks = Number(fileChunkCount(padded));
  const out = new Uint8Array(plainLength);
  let inPos = 0;
  let written = 0;

  for (let i = 0; i < chunks; i++) {
    const size = Math.min(SPIDER_FILE_CHUNK + SPIDER_FILE_TAG, cipher.length - inPos);
    const slice = cipher.subarray(inPos, inPos + size);
    inPos += size;
    const chunk = gcmOpen(key, fileChunkNonce(BigInt(i), i === chunks - 1), slice, FILE_AAD);
    const real = Math.max(0, Math.min(chunk.length, plainLength - written));
    for (let k = real; k < chunk.length; k++) {
      if (chunk[k] !== 0) {
        throw new SpiderAuthenticationError('bad padding');
      }
    }
    if (real > 0) {
      out.set(chunk.subarray(0, real), written);
      written += real;
    }
  }

  if (inPos !== cipher.length || written !== plainLength) {
    throw new SpiderAuthenticationError('trailing data');
  }

  if (unpackedLength >= 0) {
    let inflated: Uint8Array;
    try {
      inflated = unzlibSync(out, { out: new Uint8Array(unpackedLength) });
    } catch {
      throw new SpiderAuthenticationError('bad compressed file');
    }
    if (inflated.length !== unpackedLength) {
      throw new SpiderAuthenticationError('wrong unpacked size');
    }
    return inflated;
  }

  return out;
}

/**
 * Forward-only streaming encryptor for large files or pieces (SpiderParts),
 * preventing any chunk from ever being encrypted twice with the same nonce.
 */
export class SpiderFileChunkEncryptor {
  readonly plainLength: bigint;
  readonly paddedLength: bigint;
  readonly cipherLength: bigint;
  readonly totalChunks: bigint;
  private readonly key: Uint8Array;
  private highestIndex = -1n;

  constructor(plainLength: bigint, key: Uint8Array) {
    if (key.length !== SPIDER_FILE_KEY_BYTES) {
      throw new Error('bad key');
    }
    this.plainLength = plainLength;
    this.paddedLength = paddedFileLength(plainLength);
    this.cipherLength = fileCipherLength(this.paddedLength);
    this.totalChunks = fileChunkCount(this.paddedLength);
    this.key = key.slice();
  }

  encryptChunk(index: bigint, plainChunk: Uint8Array): Uint8Array {
    if (index <= this.highestIndex || index < 0n || index >= this.totalChunks) {
      throw new Error(`invalid or repeated chunk index ${index}`);
    }
    const start = index * BigInt(SPIDER_FILE_CHUNK);
    const size = Number(
      this.paddedLength - start < BigInt(SPIDER_FILE_CHUNK)
        ? this.paddedLength - start
        : BigInt(SPIDER_FILE_CHUNK),
    );
    const real = Number(
      this.plainLength <= start
        ? 0n
        : (this.plainLength - start < BigInt(size) ? this.plainLength - start : BigInt(size)),
    );
    if (plainChunk.length !== real) {
      throw new Error(`expected ${real} plaintext bytes for chunk ${index}, got ${plainChunk.length}`);
    }
    const buf = new Uint8Array(size);
    if (real > 0) {
      buf.set(plainChunk, 0);
    }
    this.highestIndex = index;
    return gcmSeal(this.key, fileChunkNonce(index, index === this.totalChunks - 1n), buf, FILE_AAD);
  }
}
