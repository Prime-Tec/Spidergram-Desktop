/**
 * SpiderCrypto: AES-256-GCM-SIV (RFC 8452), AES-256-GCM, HKDF-SHA256 (RFC 5869), SHA-256.
 * Built strictly on audited @noble libraries; verified byte-for-byte against Android SpiderCrypto.java (808ec7f3).
 */
import { gcm, gcmsiv } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';

import { bytesEqual, concatBytes } from './bytes';

export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;

export class SpiderAuthenticationError extends Error {
  constructor(message = 'authentication failed') {
    super(message);
    this.name = 'SpiderAuthenticationError';
  }
}

export function randomBytes(count: number): Uint8Array {
  const out = new Uint8Array(count);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function sha256(...parts: readonly Uint8Array[]): Uint8Array {
  if (parts.length === 1) {
    return nobleSha256(parts[0]);
  }
  return nobleSha256(concatBytes(...parts));
}

/** HKDF-SHA256. Undefined salt means HashLen (32) zero bytes, matching Bouncy Castle HKDFParameters(ikm, null, info). */
export function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array | undefined,
  length: number,
): Uint8Array {
  return hkdf(nobleSha256, ikm, salt, info, length);
}

/** AES-256-GCM-SIV seal (RFC 8452). */
export function aeadSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== KEY_BYTES || nonce.length !== NONCE_BYTES) {
    throw new Error('bad key or nonce size');
  }
  return gcmsiv(key, nonce, aad).encrypt(plaintext);
}

/** AES-256-GCM-SIV open (RFC 8452). Throws SpiderAuthenticationError on failure. */
export function aeadOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== KEY_BYTES || nonce.length !== NONCE_BYTES) {
    throw new Error('bad key or nonce size');
  }
  if (ciphertext.length < TAG_BYTES) {
    throw new SpiderAuthenticationError();
  }
  try {
    return gcmsiv(key, nonce, aad).decrypt(ciphertext);
  } catch {
    throw new SpiderAuthenticationError();
  }
}

/** Standard AES-256-GCM seal (used by SpiderFile STREAM chunks). */
export function gcmSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== KEY_BYTES || nonce.length !== NONCE_BYTES) {
    throw new Error('bad key or nonce size');
  }
  return gcm(key, nonce, aad).encrypt(plaintext);
}

/** Standard AES-256-GCM open (used by SpiderFile STREAM chunks). */
export function gcmOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== KEY_BYTES || nonce.length !== NONCE_BYTES) {
    throw new Error('bad key or nonce size');
  }
  if (ciphertext.length < TAG_BYTES) {
    throw new SpiderAuthenticationError();
  }
  try {
    return gcm(key, nonce, aad).decrypt(ciphertext);
  } catch {
    throw new SpiderAuthenticationError();
  }
}

export function constantTimeEquals(a: Uint8Array, b: Uint8Array): boolean {
  return bytesEqual(a, b);
}
