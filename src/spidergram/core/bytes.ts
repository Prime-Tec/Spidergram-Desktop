/**
 * Byte manipulation helpers matching Java ByteBuffer (big-endian) and little-endian TL layouts.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    out[i] = s.charCodeAt(i) & 0xff;
  }
  return out;
}

export function utf8Encode(s: string): Uint8Array {
  return textEncoder.encode(s);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    total += p.length;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function sliceBytes(src: Uint8Array, from: number, length: number): Uint8Array {
  const out = new Uint8Array(length);
  out.set(src.subarray(from, from + length), 0);
  return out;
}

export function be32(v: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setInt32(0, v | 0, false);
  return out;
}

export function readBe32(buf: Uint8Array, offset = 0): number {
  return new DataView(buf.buffer, buf.byteOffset + offset, 4).getInt32(0, false);
}

export function be64(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, BigInt.asIntN(64, v), false);
  return out;
}

export function readBe64(buf: Uint8Array, offset = 0): bigint {
  return new DataView(buf.buffer, buf.byteOffset + offset, 8).getBigInt64(0, false);
}

export function readBeU64(buf: Uint8Array, offset = 0): bigint {
  return new DataView(buf.buffer, buf.byteOffset + offset, 8).getBigUint64(0, false);
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function fromHex(hex: string): Uint8Array | undefined {
  if (hex.length % 2 !== 0) {
    return undefined;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = parseInt(hex[i * 2], 16);
    const lo = parseInt(hex[i * 2 + 1], 16);
    if (Number.isNaN(hi) || Number.isNaN(lo)) {
      return undefined;
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function toBase64UrlNoPad(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64UrlNoPad(b64url: string): Uint8Array | undefined {
  try {
    let s = b64url.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4 !== 0) {
      s += '=';
    }
    return fromBase64(s);
  } catch {
    return undefined;
  }
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Big-endian mutable byte buffer writer (Java ByteBuffer equivalent). */
export class BeWriter {
  private readonly buf: Uint8Array;
  private readonly view: DataView;
  private pos = 0;

  constructor(size: number) {
    this.buf = new Uint8Array(size);
    this.view = new DataView(this.buf.buffer);
  }

  get position(): number {
    return this.pos;
  }

  putByte(v: number): this {
    this.buf[this.pos++] = v & 0xff;
    return this;
  }

  putInt32(v: number): this {
    this.view.setInt32(this.pos, v | 0, false);
    this.pos += 4;
    return this;
  }

  putInt64(v: bigint): this {
    this.view.setBigInt64(this.pos, BigInt.asIntN(64, v), false);
    this.pos += 8;
    return this;
  }

  putBytes(bytes: Uint8Array): this {
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
    return this;
  }

  sliceWritten(): Uint8Array {
    return sliceBytes(this.buf, 0, this.pos);
  }

  array(): Uint8Array {
    return this.buf;
  }
}

/** Big-endian byte buffer reader (Java ByteBuffer equivalent). */
export class BeReader {
  private readonly buf: Uint8Array;
  private readonly view: DataView;
  private pos: number;

  constructor(buf: Uint8Array, offset = 0) {
    this.buf = buf;
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.pos = offset;
  }

  get position(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  getByte(): number {
    if (this.pos >= this.buf.length) {
      throw new RangeError('EOF');
    }
    return this.buf[this.pos++];
  }

  getSignedByte(): number {
    const v = this.getByte();
    return v > 127 ? v - 256 : v;
  }

  getInt32(): number {
    if (this.pos + 4 > this.buf.length) {
      throw new RangeError('EOF');
    }
    const v = this.view.getInt32(this.pos, false);
    this.pos += 4;
    return v;
  }

  getInt64(): bigint {
    if (this.pos + 8 > this.buf.length) {
      throw new RangeError('EOF');
    }
    const v = this.view.getBigInt64(this.pos, false);
    this.pos += 8;
    return v;
  }

  take(n: number): Uint8Array {
    if (n < 0 || this.pos + n > this.buf.length) {
      throw new RangeError('EOF');
    }
    const out = sliceBytes(this.buf, this.pos, n);
    this.pos += n;
    return out;
  }
}
