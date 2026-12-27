/**
 * SpiderCaps: tracks what protocol level other approved devices in each chat support.
 * Ported from Android SpiderCaps.java (808ec7f3).
 *
 * Levels:
 *   2 (PACK): SpiderPack texts, compressed files, v3 hidden mailbox items.
 *   3 (NO_COPY / PARTS / EFFECTS): honors SpiderNoCopy, joins SpiderParts, reads message effects.
 */
import type { SecureStoreBackend } from './keys';

export const CAPS_PACK = 2;
export const CAPS_NO_COPY = 3;
export const CAPS_PARTS = 3;
export const CAPS_EFFECTS = 3;
export const CAPS_V2 = 4;

/**
 * Honest capability level announced by this Desktop build in TYPE_HELLO and ANNOUNCE_V2.
 * Level 4 requires full v2 per-message forward secrecy, post-quantum pre-keys, Ed25519 author
 * authentication, atomic commitBatch storage, and seamless v1 -> v2 upgrade.
 */
export const DESKTOP_CAPS_LEVEL = 4;

const PATIENCE_SECONDS = 10n * 24n * 3600n;
const CAPS_SLOT = 'spider_caps_v1';

interface StoredCaps {
  levels: Record<string, number>;
  since: Record<string, string>;
}

export class SpiderCapsStore {
  private readonly backend: SecureStoreBackend;
  private readonly levels = new Map<string, number>();
  private readonly since = new Map<string, bigint>();
  private loaded = false;
  private nowFn: () => bigint;

  constructor(backend: SecureStoreBackend, nowFn: () => bigint = () => BigInt(Math.floor(Date.now() / 1000))) {
    this.backend = backend;
    this.nowFn = nowFn;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(CAPS_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as StoredCaps;
        if (parsed.levels) {
          for (const [k, v] of Object.entries(parsed.levels)) {
            this.levels.set(k, v);
          }
        }
        if (parsed.since) {
          for (const [k, v] of Object.entries(parsed.since)) {
            this.since.set(k, BigInt(v));
          }
        }
      } catch {
        // Ignore corrupted caps cache
      }
    }
    this.loaded = true;
  }

  async reload(): Promise<void> {
    this.levels.clear();
    this.since.clear();
    this.loaded = false;
    await this.load();
  }

  private async persist(): Promise<void> {
    const out: StoredCaps = {
      levels: Object.fromEntries(this.levels.entries()),
      since: Object.fromEntries(Array.from(this.since.entries(), ([k, v]) => [k, v.toString()])),
    };
    await this.backend.save(CAPS_SLOT, JSON.stringify(out));
  }

  async note(userId: bigint, deviceId: bigint, level: number): Promise<void> {
    const k = `${userId}:${deviceId}`;
    const prev = this.levels.get(k);
    if (prev === undefined || prev < level) {
      this.levels.set(k, level);
      await this.persist();
    }
  }

  levelOf(userId: bigint, deviceId: bigint): number {
    return this.levels.get(`${userId}:${deviceId}`) ?? 0;
  }

  /** May texts and files of this chat be packed with SpiderPack / compressed files (level 2)? */
  canPack(ownerUid: bigint, dialogId: bigint, trustedOthers: readonly string[] | undefined): boolean {
    if (ownerUid === 0n || !trustedOthers) return false;
    const ck = `${ownerUid}:${dialogId}`;
    let first = this.since.get(ck);
    if (first === undefined) {
      first = this.nowFn();
      this.since.set(ck, first);
      void this.persist();
    }
    if (this.nowFn() - first > PATIENCE_SECONDS) {
      return true;
    }
    for (const dev of trustedOthers) {
      const lvl = this.levels.get(dev);
      if (lvl === undefined || lvl < CAPS_PACK) {
        return false;
      }
    }
    return true;
  }

  /** Strict check without patience timeout (used for NO_COPY, PARTS, EFFECTS). */
  everybodyHas(trustedOthers: readonly string[] | undefined, wanted: number): boolean {
    if (!trustedOthers) return false;
    for (const dev of trustedOthers) {
      const lvl = this.levels.get(dev);
      if (lvl === undefined || lvl < wanted) {
        return false;
      }
    }
    return true;
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    const prefix = `${ownerUid}:`;
    let changed = false;
    for (const k of Array.from(this.since.keys())) {
      if (k.startsWith(prefix)) {
        this.since.delete(k);
        changed = true;
      }
    }
    if (changed) await this.persist();
  }
}
