/**
 * SpiderStickers: gzip container holding a Premium sticker's big animation in FEXTRA/FCOMMENT
 * ('SP' sub-field), ported byte-for-byte from Android SpiderStickers.java (808ec7f3).
 */
import { deflateSync, gunzipSync, gzipSync } from 'fflate';

import { sha256 } from './crypto';

const GZIP_EXTRA = 4;
const GZIP_NAME = 8;
const GZIP_COMMENT = 16;
const MAX_EXTRA = 0xffff - 4;
const MAX_PACKED_EFFECT = 1024 * 1024;
export const STICKER_HASH_BYTES = 16;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** Truncated 16-byte SHA-256 hash of raw sticker/effect bytes (matches Android SpiderStickers.hash). */
export function stickerContentHash(content: Uint8Array): Uint8Array {
  return sha256(content).slice(0, STICKER_HASH_BYTES);
}

/** Unpacks a gzipped .tgs file to raw JSON bytes, or returns input if not gzipped. */
export function unpackTgsIfGzip(bytes: Uint8Array): Uint8Array {
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    return gunzipSync(bytes);
  }
  return bytes;
}

/** Packs raw effect bytes as gzip (used inside the 'SP' container header). */
export function packEffectGzip(rawEffect: Uint8Array): Uint8Array {
  if (rawEffect.length >= 2 && rawEffect[0] === 0x1f && rawEffect[1] === 0x8b) {
    return rawEffect;
  }
  return gzipSync(rawEffect);
}

/**
 * Builds a valid gzip .tgs file whose header embeds a packed Premium sticker big animation:
 * first 65531 bytes in FEXTRA sub-field 'SP', remainder (zero-escaped) in FCOMMENT.
 * Matches Android SpiderStickers.container(byte[] sticker, byte[] effect).
 */
export function packSpiderStickerContainer(stickerRawJson: Uint8Array, packedEffect?: Uint8Array): Uint8Array {
  const effect = packedEffect && packedEffect.length > 0 && packedEffect.length <= MAX_PACKED_EFFECT
    ? packedEffect
    : undefined;
  const first = effect ? Math.min(effect.length, MAX_EXTRA) : 0;
  const more = Boolean(effect && effect.length > first);

  const header: number[] = [
    0x1f, 0x8b, 8,
    (effect ? GZIP_EXTRA : 0) | (more ? GZIP_COMMENT : 0),
    0, 0, 0, 0, 2, 0xff,
  ];

  if (effect) {
    const xlen = first + 4;
    header.push(xlen & 0xff, (xlen >>> 8) & 0xff);
    header.push(0x53, 0x50); // 'S', 'P'
    header.push(first & 0xff, (first >>> 8) & 0xff);
    for (let i = 0; i < first; i++) {
      header.push(effect[i]);
    }
    if (more) {
      for (let i = first; i < effect.length; i++) {
        let b = effect[i];
        if (b < 2) {
          header.push(1);
          b += 1;
        }
        header.push(b);
      }
      header.push(0);
    }
  }

  const deflated = deflateSync(stickerRawJson, { level: 9 });
  const c = crc32(stickerRawJson);
  const len = stickerRawJson.length >>> 0;

  const out = new Uint8Array(header.length + deflated.length + 8);
  out.set(header, 0);
  out.set(deflated, header.length);
  const tail = header.length + deflated.length;
  out[tail] = c & 0xff;
  out[tail + 1] = (c >>> 8) & 0xff;
  out[tail + 2] = (c >>> 16) & 0xff;
  out[tail + 3] = (c >>> 24) & 0xff;
  out[tail + 4] = len & 0xff;
  out[tail + 5] = (len >>> 8) & 0xff;
  out[tail + 6] = (len >>> 16) & 0xff;
  out[tail + 7] = (len >>> 24) & 0xff;
  return out;
}

/**
 * Extracts the packed (gzipped) big animation hidden in a Spidergram .tgs container header,
 * or undefined if none is present. Matches Android SpiderStickers.hidden(InputStream).
 */
export function extractSpiderStickerEffect(container: Uint8Array): Uint8Array | undefined {
  if (container.length < 10 || container[0] !== 0x1f || container[1] !== 0x8b || container[2] !== 8) {
    return undefined;
  }
  const flags = container[3];
  let pos = 10;
  const out: number[] = [];
  let found = false;

  if ((flags & GZIP_EXTRA) !== 0) {
    if (pos + 2 > container.length) return undefined;
    let left = container[pos] | (container[pos + 1] << 8);
    pos += 2;
    if (pos + left > container.length) return undefined;
    while (left >= 4) {
      const ours = container[pos] === 0x53 && container[pos + 1] === 0x50;
      const length = container[pos + 2] | (container[pos + 3] << 8);
      pos += 4;
      left -= 4 + length;
      if (left < 0 || pos + length > container.length) return undefined;
      if (ours) {
        out.length = 0;
        for (let i = 0; i < length; i++) out.push(container[pos + i]);
        found = true;
      }
      pos += length;
    }
    pos += left;
  }

  if (!found) return undefined;

  if ((flags & GZIP_NAME) !== 0) {
    while (pos < container.length && container[pos] !== 0) pos++;
    pos++;
  }

  if ((flags & GZIP_COMMENT) !== 0) {
    while (pos < container.length) {
      let b = container[pos++];
      if (b === 0) break;
      if (b === 1) {
        if (pos >= container.length) return undefined;
        b = container[pos++] - 1;
      }
      if (b < 0 || out.length >= MAX_PACKED_EFFECT) return undefined;
      out.push(b);
    }
  }

  return out.length > 0 ? new Uint8Array(out) : undefined;
}
