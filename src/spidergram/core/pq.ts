/**
 * SpiderPq: X25519, Ed25519 and ML-KEM-768 (FIPS 203).
 * Built strictly on @noble/curves and @noble/post-quantum; verified byte-for-byte against Android SpiderPq.java (808ec7f3).
 */
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

import { randomBytes, SpiderAuthenticationError } from './crypto';

export const X25519_BYTES = 32;
export const ED25519_PUBLIC_BYTES = 32;
export const ED25519_SIGNATURE_BYTES = 64;
export const MLKEM_PUBLIC_BYTES = 1184;
export const MLKEM_CIPHERTEXT_BYTES = 1088;

/** Fixed valid X25519 scalar used only to validate incoming X25519 public keys against low-order points. */
const X25519_CHECK_SCALAR = new Uint8Array([
  0x48, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
  0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x0f,
  0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x07,
  0x08, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x5f,
]);

export interface KeyPair {
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

export function isValidX25519Public(publicKey: Uint8Array | undefined): boolean {
  if (!publicKey || publicKey.length !== X25519_BYTES) {
    return false;
  }
  try {
    x25519Agree(X25519_CHECK_SCALAR, publicKey);
    return true;
  } catch {
    return false;
  }
}

/** FIPS 203 ML-KEM-768 encapsulation key check: exact length and every 12-bit coefficient < 3329. */
export function isValidMlKemPublic(publicKey: Uint8Array | undefined): boolean {
  if (!publicKey || publicKey.length !== MLKEM_PUBLIC_BYTES) {
    return false;
  }
  for (let i = 0; i < 1152; i += 3) {
    const b0 = publicKey[i];
    const b1 = publicKey[i + 1];
    const b2 = publicKey[i + 2];
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >>> 4) | (b2 << 4);
    if (c0 >= 3329 || c1 >= 3329) {
      return false;
    }
  }
  return true;
}

export function x25519Generate(): KeyPair {
  const privateKey = randomBytes(X25519_BYTES);
  const publicKey = x25519.getPublicKey(privateKey);
  return { privateKey, publicKey };
}

export function x25519Public(privateKey: Uint8Array): Uint8Array {
  return x25519.getPublicKey(privateKey);
}

/** Rejects the all-zero output of low-order public keys. */
export function x25519Agree(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  if (privateKey.length !== X25519_BYTES || publicKey.length !== X25519_BYTES) {
    throw new SpiderAuthenticationError();
  }
  let out: Uint8Array;
  try {
    out = x25519.getSharedSecret(privateKey, publicKey);
  } catch {
    throw new SpiderAuthenticationError();
  }
  let acc = 0;
  for (let i = 0; i < out.length; i++) {
    acc |= out[i];
  }
  if (acc === 0) {
    throw new SpiderAuthenticationError();
  }
  return out;
}

export function ed25519Generate(): KeyPair {
  const privateKey = randomBytes(ED25519_PUBLIC_BYTES);
  const publicKey = ed25519.getPublicKey(privateKey);
  return { privateKey, publicKey };
}

export function ed25519Public(privateKey: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(privateKey);
}

export function ed25519Sign(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, privateKey);
}

export function ed25519Verify(
  publicKey: Uint8Array | undefined,
  message: Uint8Array,
  signature: Uint8Array | undefined,
): boolean {
  if (!publicKey || !signature
    || publicKey.length !== ED25519_PUBLIC_BYTES
    || signature.length !== ED25519_SIGNATURE_BYTES) {
    return false;
  }
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

export function mlKemGenerate(): KeyPair {
  const { publicKey, secretKey } = ml_kem768.keygen();
  return { privateKey: secretKey, publicKey };
}

export interface MlKemEncapsulation {
  readonly cipherText: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

export function mlKemEncapsulate(publicKey: Uint8Array): MlKemEncapsulation {
  if (publicKey.length !== MLKEM_PUBLIC_BYTES) {
    throw new Error('bad ML-KEM public key');
  }
  return ml_kem768.encapsulate(publicKey);
}

export function mlKemDecapsulate(privateKey: Uint8Array, cipherText: Uint8Array): Uint8Array {
  if (cipherText.length !== MLKEM_CIPHERTEXT_BYTES) {
    throw new SpiderAuthenticationError();
  }
  try {
    return ml_kem768.decapsulate(cipherText, privateKey);
  } catch {
    throw new SpiderAuthenticationError();
  }
}
