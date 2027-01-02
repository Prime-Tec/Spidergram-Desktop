/**
 * SpiderUpdateVerify: Ed25519 verification of signed update manifests (`update.json` + `update.json.sig`).
 * Byte-identical framing to Android `SpiderUpdateVerify.java` and Desktop Rust `tauri/src/updater.rs`.
 */
import { asciiBytes, concatBytes, fromBase64 } from './bytes';
import { ED25519_PUBLIC_BYTES, ED25519_SIGNATURE_BYTES, ed25519Sign, ed25519Verify } from './pq';

export const UPDATE_PLATFORM_ANDROID = 'android';
export const UPDATE_PLATFORM_DESKTOP = 'desktop';

const UPDATE_DOMAIN_PREFIX = asciiBytes('spidergram/update/1\0');
const MAX_SIG_BYTES = 512;

/**
 * Primary and backup 32-byte Ed25519 release verification public keys (64 hex chars).
 * Matches Android `SpiderUpdateVerify.java` and Desktop Rust `tauri/src/updater.rs`.
 * All-zero keys fail closed and reject every signature.
 */
export const PRIMARY_UPDATE_PUBLIC_KEY_HEX =
  'c1c5e87fae8e1f1f9bf615dd515648ad683e0d4aca9f59f3c18089450d6f2ae2';
export const BACKUP_UPDATE_PUBLIC_KEY_HEX =
  '36652680195e85338a8b8bffc258949b3c37942c6b3d4b62006c07d418fb964d';

export function parseHexBytes(hex: string, expectedLen: number): Uint8Array | undefined {
  if (hex.length !== expectedLen * 2) return undefined;
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    const hi = parseInt(hex[i * 2], 16);
    const lo = parseInt(hex[i * 2 + 1], 16);
    if (Number.isNaN(hi) || Number.isNaN(lo)) return undefined;
    out[i] = (hi << 4) | lo;
  }
  return out;
}

const PRIMARY_KEY = parseHexBytes(PRIMARY_UPDATE_PUBLIC_KEY_HEX, ED25519_PUBLIC_BYTES)!;
const BACKUP_KEY = parseHexBytes(BACKUP_UPDATE_PUBLIC_KEY_HEX, ED25519_PUBLIC_BYTES)!;

export function isAllZeroBytes(bytes: Uint8Array | undefined): boolean {
  if (!bytes || bytes.length === 0) return true;
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

/** True once at least one non-zero 32-byte Ed25519 release public key is embedded. */
export function hasConfiguredUpdateKeys(): boolean {
  return !isAllZeroBytes(PRIMARY_KEY) || !isAllZeroBytes(BACKUP_KEY);
}

export function buildUpdateSigningPayload(
  platform: string,
  updateJsonBytes: Uint8Array,
): Uint8Array | undefined {
  if (updateJsonBytes.length === 0) return undefined;
  if (platform !== UPDATE_PLATFORM_ANDROID && platform !== UPDATE_PLATFORM_DESKTOP) {
    return undefined;
  }
  return concatBytes(UPDATE_DOMAIN_PREFIX, asciiBytes(platform), new Uint8Array([0]), updateJsonBytes);
}

export function parseUpdateSignature(raw: Uint8Array | string | undefined): Uint8Array | undefined {
  if (!raw) return undefined;
  if (raw instanceof Uint8Array) {
    if (raw.length === 0 || raw.length > MAX_SIG_BYTES) return undefined;
    if (raw.length === ED25519_SIGNATURE_BYTES) return raw.slice();
    return parseUpdateSignature(new TextDecoder().decode(raw));
  }
  const clean = raw.replace(/\s+/g, '');
  if (!clean) return undefined;
  if (clean.length === 128) {
    const hex = parseHexBytes(clean, ED25519_SIGNATURE_BYTES);
    if (hex) return hex;
  }
  try {
    const norm = clean.replace(/-/g, '+').replace(/_/g, '/');
    const pad = norm.length % 4 === 2 ? '==' : norm.length % 4 === 3 ? '=' : '';
    const decoded = fromBase64(norm + pad);
    return decoded.length === ED25519_SIGNATURE_BYTES ? decoded : undefined;
  } catch {
    return undefined;
  }
}

export function verifyUpdateSignature(
  updateJsonBytes: Uint8Array,
  sigBytes: Uint8Array | string | undefined,
  platform: string,
): boolean {
  return verifyUpdateSignatureWithKeys(updateJsonBytes, sigBytes, platform, PRIMARY_KEY, BACKUP_KEY);
}

export function verifyUpdateSignatureWithKeys(
  updateJsonBytes: Uint8Array,
  sigBytes: Uint8Array | string | undefined,
  platform: string,
  primaryPub: Uint8Array | undefined,
  backupPub: Uint8Array | undefined,
): boolean {
  const sig = parseUpdateSignature(sigBytes);
  if (!sig) return false;
  const payload = buildUpdateSigningPayload(platform, updateJsonBytes);
  if (!payload) return false;
  for (const key of [primaryPub, backupPub]) {
    if (!key || key.length !== ED25519_PUBLIC_BYTES || isAllZeroBytes(key)) continue;
    if (ed25519Verify(key, payload, sig)) return true;
  }
  return false;
}

export function signUpdatePayload(
  ed25519Seed: Uint8Array,
  platform: string,
  updateJsonBytes: Uint8Array,
): Uint8Array | undefined {
  const payload = buildUpdateSigningPayload(platform, updateJsonBytes);
  if (!payload) return undefined;
  return ed25519Sign(ed25519Seed, payload);
}
