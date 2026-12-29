/**
 * AccountSlotStore: keeps the state of every Telegram account in its own protected slot (`<slot>_<userId>`).
 * Data written by earlier builds to the shared slot (`<slot>`) is read as a fallback and moved out by `migrateAccount`.
 */
import type { SecureStoreBackend } from './keys';

export interface AccountLoadOptions {
  ownerUid?: bigint;
}

type JsonObject = Record<string, unknown>;

function parseJsonObject(raw: string, slot: string): JsonObject {
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`corrupt slot ${slot}`);
  }
  return parsed as JsonObject;
}

export function parseUid(text: string): bigint | undefined {
  return /^\d+$/.test(text) ? BigInt(text) : undefined;
}

/** Entries of an object keyed by `<userId><separator>...` that belong to one account. */
export function pickAccountEntries<V>(entries: Record<string, V> | undefined, prefix: string): Record<string, V> {
  return Object.fromEntries(Object.entries(entries ?? {}).filter(([k]) => k.startsWith(prefix)));
}

export function omitAccountEntries<V>(entries: Record<string, V> | undefined, prefix: string): Record<string, V> {
  return Object.fromEntries(Object.entries(entries ?? {}).filter(([k]) => !k.startsWith(prefix)));
}

export function deletePrefixedKeys(target: Map<string, unknown> | Set<string>, prefix: string): void {
  for (const k of Array.from(target.keys())) {
    if (k.startsWith(prefix)) target.delete(k);
  }
}

/** Moves an unreadable secondary slot aside (`<slot>.corrupt_<ts>`) and clears the broken slot. */
export async function quarantineCorruptSlot(
  backend: SecureStoreBackend,
  slot: string,
  raw?: string,
): Promise<void> {
  try {
    const content = raw !== undefined ? raw : await backend.load(slot).catch(() => undefined);
    if (content !== undefined) {
      await backend.save(`${slot}.corrupt_${Date.now()}`, content).catch(() => undefined);
    }
    await backend.remove(slot).catch(() => undefined);
  } catch {
    // Never let quarantine itself block startup
  }
}

function withSharedSlotLock<T>(slot: string, task: () => Promise<T>): Promise<T> {
  const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined;
  if (!locks) return task();
  return locks.request(`spidergram-slot-${slot}`, task);
}

const DEFAULT_FORGET_DRAIN_TIMEOUT_MS = 500;

async function waitForQueueWithTimeout(promise: Promise<unknown>, timeoutMs: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const waited = promise.then(() => true, () => true);
  const timeout = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), timeoutMs);
  });
  try {
    return await Promise.race([waited, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export abstract class AccountSlotStore<T> {
  private readonly readableAccounts = new Map<bigint, boolean>();
  /** Accounts whose live state holds a change that did not reach the disk. */
  private readonly unsavedAccounts = new Set<bigint>();
  private readonly accountGen = new Map<bigint, number>();
  private readonly forgottenAccounts = new Set<bigint>();
  private forgetDrainTimeoutMs = DEFAULT_FORGET_DRAIN_TIMEOUT_MS;
  private hasLoadedAll = false;
  private writeGuard?: (ownerUid: bigint) => boolean;
  private onMutated?: (ownerUid: bigint) => void;
  private opQueue: Promise<unknown> = Promise.resolve();

  protected constructor(
    protected readonly backend: SecureStoreBackend,
    private readonly slot: string,
    private readonly quarantineOnCorrupt = false,
  ) {}

  setForgetDrainTimeoutForTest(ms: number): void {
    this.forgetDrainTimeoutMs = Math.max(10, ms);
  }

  private genOf(ownerUid: bigint): number {
    return this.accountGen.get(ownerUid) ?? 0;
  }

  allowAccount(ownerUid: bigint): void {
    if (ownerUid === 0n) return;
    this.forgottenAccounts.delete(ownerUid);
    this.accountGen.set(ownerUid, this.genOf(ownerUid) + 1);
  }

  /** Must throw on data that cannot be fully understood, and must not touch the live state. */
  protected abstract parseAccount(ownerUid: bigint, data: JsonObject): T;
  /** Replaces the live state of one account synchronously. */
  protected abstract applyAccount(ownerUid: bigint, account: T | undefined): void;
  protected abstract serializeAccount(ownerUid: bigint): unknown;
  protected abstract sharedAccountUids(shared: JsonObject): Iterable<bigint>;
  /** Part of the shared slot that belongs to one account, in the format of an account slot. */
  protected abstract pickShared(shared: JsonObject, ownerUid: bigint): JsonObject | undefined;
  /** Shared slot without one account, or `undefined` when nothing worth keeping is left. */
  protected abstract omitShared(shared: JsonObject, ownerUid: bigint): JsonObject | undefined;

  /** Called after each saved change so that sibling windows can refresh. */
  setOnMutated(cb?: (ownerUid: bigint) => void): void {
    this.onMutated = cb;
  }

  /** Only the window that owns the account may write its slot. */
  setWriteGuard(guard?: (ownerUid: bigint) => boolean): void {
    this.writeGuard = guard;
  }

  protected canWrite(ownerUid: bigint): boolean {
    return ownerUid !== 0n && !this.forgottenAccounts.has(ownerUid) && (!this.writeGuard || this.writeGuard(ownerUid));
  }

  protected enqueueOp<R>(task: () => Promise<R>): Promise<R> {
    const next = this.opQueue.then(task, task);
    this.opQueue = next.then(() => undefined, () => undefined);
    return next;
  }

  /** Queues a change that is skipped with `fallback` in a window that does not own the account. */
  protected async enqueueWrite<R>(ownerUid: bigint, fallback: R, task: () => Promise<R>): Promise<R> {
    if (!this.canWrite(ownerUid)) return fallback;
    const gen = this.genOf(ownerUid);
    return this.enqueueOp(async () => {
      if (this.genOf(ownerUid) !== gen || !this.canWrite(ownerUid)) return fallback;
      await this.loadAccountLocked(ownerUid);
      if (this.genOf(ownerUid) !== gen || !this.canWrite(ownerUid)) return fallback;
      return this.runChangeLocked(ownerUid, task);
    });
  }

  /** Queues a change whose result is used right away, so it must not be lost silently. */
  protected enqueueRequiredWrite<R>(ownerUid: bigint, task: () => Promise<R>): Promise<R> {
    const gen = this.genOf(ownerUid);
    return this.enqueueOp(async () => {
      if (this.genOf(ownerUid) !== gen || this.forgottenAccounts.has(ownerUid)) throw new Error('account logged out');
      if (!this.canWrite(ownerUid)) throw new Error('standby');
      await this.loadAccountLocked(ownerUid);
      if (this.genOf(ownerUid) !== gen || this.forgottenAccounts.has(ownerUid)) throw new Error('account logged out');
      if (!this.canWrite(ownerUid)) throw new Error('standby');
      return this.runChangeLocked(ownerUid, task);
    });
  }

  /** Returns to the saved state when a change fails. */
  protected async runChangeLocked<R>(ownerUid: bigint, task: () => Promise<R>): Promise<R> {
    try {
      return await task();
    } catch (err) {
      if (!this.forgottenAccounts.has(ownerUid)) {
        this.unsavedAccounts.add(ownerUid);
        await this.loadAccountLocked(ownerUid, true).catch(() => undefined);
      }
      throw err;
    }
  }

  /** False from a failed change until the disk is read again; meanwhile nothing may be sent by the live state. */
  isSaved(ownerUid: bigint): boolean {
    return !this.unsavedAccounts.has(ownerUid);
  }

  /** True when the account's slot has been successfully read from disk without a corruption/load error. */
  isReadable(ownerUid: bigint): boolean {
    return this.readableAccounts.get(ownerUid) === true;
  }

  /** Waits for the queued changes and rereads the disk if one of them failed. */
  whenSaved(ownerUid: bigint): Promise<void> {
    return this.enqueueOp(async () => {
      if (!this.isSaved(ownerUid)) await this.loadAccountLocked(ownerUid, true);
    });
  }

  load(opts?: AccountLoadOptions): Promise<void> {
    return this.enqueueOp(() => (
      opts?.ownerUid ? this.loadAccountLocked(opts.ownerUid) : this.loadAllLocked()
    ));
  }

  /** Rereads the disk. An account that cannot be read keeps its previous state. */
  reload(opts?: AccountLoadOptions): Promise<void> {
    return this.enqueueOp(() => (
      opts?.ownerUid ? this.loadAccountLocked(opts.ownerUid, true) : this.loadAllLocked(true)
    ));
  }

  private accountSlot(ownerUid: bigint): string {
    return `${this.slot}_${ownerUid}`;
  }

  private async loadAllLocked(shouldReload = false): Promise<void> {
    if (this.hasLoadedAll && !shouldReload) return;
    const uids = new Set(this.readableAccounts.keys());
    const prefix = `${this.slot}_`;
    for (const slot of await this.backend.listPrefix?.(prefix) ?? []) {
      const uid = parseUid(slot.slice(prefix.length));
      if (uid) uids.add(uid);
    }
    try {
      const shared = await this.readShared();
      if (shared) {
        for (const uid of this.sharedAccountUids(shared)) uids.add(uid);
      }
    } catch {
      // Accounts that depend on the shared slot report the failure when they are opened
    }
    for (const uid of uids) {
      // One damaged slot must not lock the other accounts
      await this.loadAccountLocked(uid, shouldReload).catch(() => undefined);
    }
    this.hasLoadedAll = true;
  }

  protected async loadAccountLocked(ownerUid: bigint, shouldReload = false): Promise<void> {
    if (this.forgottenAccounts.has(ownerUid)) return;
    if (this.readableAccounts.get(ownerUid) && !shouldReload) return;
    const gen = this.genOf(ownerUid);
    let account: T | undefined;
    try {
      account = await this.readAccount(ownerUid);
    } catch (err) {
      if (this.genOf(ownerUid) === gen && !this.forgottenAccounts.has(ownerUid)) {
        this.readableAccounts.set(ownerUid, false);
      }
      throw err;
    }
    if (this.genOf(ownerUid) !== gen || this.forgottenAccounts.has(ownerUid)) return;
    this.applyAccount(ownerUid, account);
    this.readableAccounts.set(ownerUid, true);
    this.unsavedAccounts.delete(ownerUid);
  }

  private async readShared(): Promise<JsonObject | undefined> {
    const raw = await this.backend.load(this.slot);
    if (raw === undefined) return undefined;
    try {
      return parseJsonObject(raw, this.slot);
    } catch (err) {
      if (this.quarantineOnCorrupt) {
        await quarantineCorruptSlot(this.backend, this.slot, raw);
        return undefined;
      }
      throw err;
    }
  }

  private async readAccount(ownerUid: bigint): Promise<T | undefined> {
    let shared: JsonObject | undefined;
    let sharedError: Error | undefined;
    // The shared slot goes first because `migrateAccount` in another window fills the account slot before clearing it
    try {
      shared = await this.readShared();
    } catch (err) {
      sharedError = err as Error;
    }
    const slot = this.accountSlot(ownerUid);
    const raw = await this.backend.load(slot);
    if (raw !== undefined) {
      try {
        return this.parseAccount(ownerUid, parseJsonObject(raw, slot));
      } catch (err) {
        if (this.quarantineOnCorrupt) {
          if (this.canWrite(ownerUid)) {
            await quarantineCorruptSlot(this.backend, slot, raw);
          }
          return undefined;
        }
        throw err;
      }
    }
    if (sharedError) throw sharedError;
    const data = shared && this.pickShared(shared, ownerUid);
    if (!data) return undefined;
    try {
      return this.parseAccount(ownerUid, data);
    } catch (err) {
      if (this.quarantineOnCorrupt) return undefined;
      throw err;
    }
  }

  protected async persistAccountLocked(ownerUid: bigint): Promise<void> {
    if (!this.canWrite(ownerUid)) return;
    const gen = this.genOf(ownerUid);
    const slot = this.accountSlot(ownerUid);
    await this.backend.save(slot, JSON.stringify(this.serializeAccount(ownerUid)));
    if (this.genOf(ownerUid) !== gen || this.forgottenAccounts.has(ownerUid)) {
      await this.backend.remove(slot).catch(() => undefined);
      return;
    }
    this.onMutated?.(ownerUid);
  }

  /** Moves the account out of the shared slot, so that erased data does not survive there. */
  migrateAccount(ownerUid: bigint): Promise<void> {
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const shared = await this.readShared().catch(() => undefined);
      if (!shared || !this.pickShared(shared, ownerUid)) return;
      const slot = this.accountSlot(ownerUid);
      if (await this.backend.load(slot) === undefined) {
        const data = JSON.stringify(this.serializeAccount(ownerUid));
        await this.backend.save(slot, data);
        if (await this.backend.load(slot) !== data) throw new Error(`slot ${slot} was not saved`);
      }
      await this.clearSharedLocked(ownerUid);
    });
  }

  private clearSharedLocked(ownerUid: bigint): Promise<void> {
    return withSharedSlotLock(this.slot, async () => {
      const shared = await this.readShared().catch(() => undefined);
      if (!shared || !this.pickShared(shared, ownerUid)) return;
      const rest = this.omitShared(shared, ownerUid);
      const data = rest && JSON.stringify(rest);
      if (data === JSON.stringify(shared)) return;
      if (data) {
        await this.backend.save(this.slot, data);
      } else {
        await this.backend.remove(this.slot);
      }
    });
  }

  /** Erases everything about the account. Works in any window, because the account is being signed out. */
  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const wipeGen = this.genOf(ownerUid) + 1;
    this.accountGen.set(ownerUid, wipeGen);
    this.forgottenAccounts.add(ownerUid);
    this.applyAccount(ownerUid, undefined);
    this.readableAccounts.delete(ownerUid);
    this.unsavedAccounts.delete(ownerUid);

    const prevQueue = this.opQueue;
    const drained = await waitForQueueWithTimeout(prevQueue, this.forgetDrainTimeoutMs);
    if (!drained && this.opQueue === prevQueue) {
      this.opQueue = Promise.resolve();
    }

    this.applyAccount(ownerUid, undefined);
    this.readableAccounts.delete(ownerUid);
    this.unsavedAccounts.delete(ownerUid);
    // The shared slot goes first, otherwise an interrupted erase would bring its older copy back
    const sharedError = await this.clearSharedLocked(ownerUid).then(() => undefined, (err: Error) => err);
    await this.backend.remove(this.accountSlot(ownerUid));

    if (!drained) {
      void prevQueue.finally(() => {
        if (this.genOf(ownerUid) === wipeGen && this.forgottenAccounts.has(ownerUid)) {
          this.applyAccount(ownerUid, undefined);
          this.readableAccounts.delete(ownerUid);
          this.unsavedAccounts.delete(ownerUid);
          void this.backend.remove(this.accountSlot(ownerUid)).catch(() => undefined);
        }
      });
    }
    if (sharedError) throw sharedError;
  }
}
