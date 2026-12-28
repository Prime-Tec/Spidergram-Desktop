/**
 * SpiderCaps: tracks what protocol level other approved devices in each chat support.
 * Ported from Android SpiderCaps.java (808ec7f3).
 *
 * Levels:
 *   2 (PACK): SpiderPack texts, compressed files, v3 hidden mailbox items.
 *   3 (NO_COPY / PARTS / EFFECTS): honors SpiderNoCopy, joins SpiderParts, reads message effects.
 */
import type { SecureStoreBackend } from './keys';

import { AccountSlotStore, deletePrefixedKeys, omitAccountEntries, parseUid, pickAccountEntries } from './accountSlots';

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

export class SpiderCapsStore extends AccountSlotStore<StoredCaps> {
  private readonly levels = new Map<string, number>();
  private readonly since = new Map<string, bigint>();
  private readonly nowFn: () => bigint;

  constructor(backend: SecureStoreBackend, nowFn: () => bigint = () => BigInt(Math.floor(Date.now() / 1000))) {
    super(backend, CAPS_SLOT);
    this.nowFn = nowFn;
  }

  protected parseAccount(_ownerUid: bigint, data: Partial<StoredCaps>): StoredCaps {
    const { levels = {}, since = {} } = data;
    Object.values(since).forEach(BigInt);
    return { levels, since };
  }

  protected applyAccount(ownerUid: bigint, account: StoredCaps | undefined): void {
    deletePrefixedKeys(this.since, `${ownerUid}:`);
    if (!account) return;
    for (const [k, v] of Object.entries(account.levels)) this.raiseLevel(k, v);
    for (const [k, v] of Object.entries(account.since)) this.since.set(k, BigInt(v));
  }

  protected serializeAccount(ownerUid: bigint): StoredCaps {
    const since = pickAccountEntries(Object.fromEntries(this.since), `${ownerUid}:`);
    return {
      levels: Object.fromEntries(this.levels),
      since: Object.fromEntries(Object.entries(since).map(([k, v]) => [k, v.toString()])),
    };
  }

  protected sharedAccountUids(shared: Partial<StoredCaps>): bigint[] {
    return Object.keys(shared.since ?? {}).map((k) => parseUid(k.split(':')[0])).filter((uid) => uid !== undefined);
  }

  // Protocol levels describe other people's devices and are not tied to an account, so every account takes all of them
  protected pickShared(shared: Partial<StoredCaps>, ownerUid: bigint) {
    return { levels: shared.levels, since: pickAccountEntries(shared.since, `${ownerUid}:`) };
  }

  protected omitShared(shared: Partial<StoredCaps>, ownerUid: bigint) {
    return { levels: shared.levels, since: omitAccountEntries(shared.since, `${ownerUid}:`) };
  }

  private raiseLevel(device: string, level: number): boolean {
    if ((this.levels.get(device) ?? 0) >= level) return false;
    this.levels.set(device, level);
    return true;
  }

  async note(userId: bigint, deviceId: bigint, level: number, ownerUid: bigint): Promise<void> {
    return this.enqueueWrite(ownerUid, undefined, async () => {
      if (this.raiseLevel(`${userId}:${deviceId}`, level)) await this.persistAccountLocked(ownerUid);
    });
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
      const startedAt = first;
      this.enqueueWrite(ownerUid, undefined, async () => {
        if (this.since.has(ck)) return;
        this.since.set(ck, startedAt);
        await this.persistAccountLocked(ownerUid);
      }).catch(() => undefined);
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
}
