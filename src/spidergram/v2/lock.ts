/**
 * Single-core-per-account ownership lock for Spidergram Desktop (v2).
 *
 * Ensures strictly ONE active SpiderV2Engine instance per Telegram account across:
 *   1. Multiple OS processes (via Tauri Rust exclusive Windows file lock `share_mode(0)`),
 *   2. Multiple Tauri windows / browser tabs in the same WebView2 profile (via Web Locks API
 *      `navigator.locks` + `BroadcastChannel` leadership handover).
 *
 * When a primary window closes or crashes:
 *   - Windows immediately frees the exclusive file handle;
 *   - Chromium/WebView2 immediately frees the `navigator.locks` lock;
 *   - A standby window waiting on the lock wakes up, invokes `onBecameLeader`, reloads fresh
 *     state from IndexedDB, and takes over seamlessly.
 */
import { acquireAccountProcessLock, releaseAccountProcessLock } from '../desktop/bridge';

export interface AccountLockProvider {
  acquireProcessLock(ownerUid: bigint, instanceId: string): Promise<boolean>;
  releaseProcessLock(ownerUid: bigint, instanceId: string): Promise<void>;
  /** Acquires a cross-tab exclusive lock; returns a release fn once held, or undefined if immediately unavailable (when ifAvailable=true). */
  acquireWebLock(name: string, ifAvailable: boolean): Promise<(() => void) | undefined>;
}

function defaultWebLockProvider(): AccountLockProvider['acquireWebLock'] {
  return async (name: string, ifAvailable: boolean) => {
    const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined;
    if (!locks || typeof locks.request !== 'function') {
      return () => undefined;
    }
    return new Promise<(() => void) | undefined>((resolve) => {
      let resolved = false;
      void locks.request(
        name,
        ifAvailable ? { mode: 'exclusive', ifAvailable: true } : { mode: 'exclusive' },
        (lock) => {
          if (!lock) {
            if (!resolved) {
              resolved = true;
              resolve(undefined);
            }
            return Promise.resolve();
          }
          return new Promise<void>((releaseLock) => {
            if (!resolved) {
              resolved = true;
              resolve(releaseLock);
            }
          });
        },
      ).catch(() => {
        if (!resolved) {
          resolved = true;
          resolve(undefined);
        }
      });
    });
  };
}

export const defaultAccountLockProvider: AccountLockProvider = {
  acquireProcessLock: acquireAccountProcessLock,
  releaseProcessLock: releaseAccountProcessLock,
  acquireWebLock: defaultWebLockProvider(),
};

/** In-memory deterministic lock provider for unit & multi-window handover tests. */
export function createMemoryAccountLockProvider(): AccountLockProvider {
  const heldProcess = new Map<string, string>();
  const heldWeb = new Map<string, { waiters: Array<() => void> }>();
  return {
    async acquireProcessLock(ownerUid: bigint, instanceId: string): Promise<boolean> {
      const k = ownerUid.toString();
      const cur = heldProcess.get(k);
      if (cur && cur !== instanceId) return false;
      heldProcess.set(k, instanceId);
      return true;
    },
    async releaseProcessLock(ownerUid: bigint, instanceId: string): Promise<void> {
      const k = ownerUid.toString();
      if (heldProcess.get(k) === instanceId) {
        heldProcess.delete(k);
      }
    },
    async acquireWebLock(name: string, ifAvailable: boolean): Promise<(() => void) | undefined> {
      const makeRelease = () => {
        let released = false;
        return () => {
          if (released) return;
          released = true;
          const entry = heldWeb.get(name);
          if (!entry) return;
          const next = entry.waiters.shift();
          if (next) {
            next();
          } else {
            heldWeb.delete(name);
          }
        };
      };
      const cur = heldWeb.get(name);
      if (!cur) {
        heldWeb.set(name, { waiters: [] });
        return makeRelease();
      }
      if (ifAvailable) {
        return undefined;
      }
      await new Promise<void>((resolve) => {
        cur.waiters.push(resolve);
      });
      return makeRelease();
    },
  };
}

const STANDBY_POLL_MS = 2000;
const STANDBY_POLL_MAX_MS = 60_000;

export class AccountCoreLock {
  readonly instanceId: string;
  private held = false;
  private closed = false;
  private releaseWebLock?: () => void;
  private channel?: BroadcastChannel;
  private unloadHandler?: () => void;
  private isWaitingForWebLock = false;
  private isOwnedElsewhere = false;
  private failedTakeovers = 0;
  private standbyRetryTimer?: ReturnType<typeof setTimeout>;

  constructor(
    readonly ownerUid: bigint,
    private readonly provider: AccountLockProvider = defaultAccountLockProvider,
    private readonly onLeadershipChanged?: (isLeader: boolean) => void,
    instanceId?: string,
  ) {
    this.instanceId = instanceId ?? `win_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
  }

  isLeader(): boolean {
    return this.held && !this.closed;
  }

  /** False when nobody owns the account, for example because its data could not be read here. */
  isHeldElsewhere(): boolean {
    return this.isOwnedElsewhere && !this.held;
  }

  /**
   * Attempts immediate acquisition. If another window/process currently owns this account's core,
   * returns `false` and automatically enters standby takeover mode so leadership transfers the
   * moment the current leader closes or crashes.
   */
  async acquireOrStandby(): Promise<boolean> {
    if (this.closed) return false;
    if (this.held) return true;

    const webName = `spidergram-v2-core-${this.ownerUid.toString()}`;
    const releaseWeb = await this.provider.acquireWebLock(webName, true);
    this.isOwnedElsewhere = !releaseWeb;
    if (releaseWeb && await this.completeAcquisition(releaseWeb)) return true;

    // Another window or process currently owns the v2 core: start passive takeover watcher
    this.startStandbyTakeover(webName);
    this.onLeadershipChanged?.(false);
    return false;
  }

  /** Turns a granted web lock into ownership, or gives the web lock back. */
  private async completeAcquisition(releaseWeb: () => void): Promise<boolean> {
    if (this.closed || this.held) {
      releaseWeb();
      return false;
    }
    let isRefused = false;
    const hasProcessLock = await this.provider.acquireProcessLock(this.ownerUid, this.instanceId).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[Spidergram] account lock call failed:', err);
      isRefused = true;
      return false;
    });
    if (!hasProcessLock || this.closed) {
      if (hasProcessLock) await this.releaseProcessLock();
      this.isOwnedElsewhere = !hasProcessLock && !isRefused;
      // Only the poll notices when another process lets the account go, so it must be quick again
      if (isRefused) this.failedTakeovers++;
      else if (!hasProcessLock) this.failedTakeovers = 0;
      releaseWeb();
      return false;
    }
    this.clearStandbyTimer();
    this.releaseWebLock = releaseWeb;
    this.isOwnedElsewhere = false;
    this.held = true;
    this.attachLifecycleListeners();
    this.onLeadershipChanged?.(true);
    return true;
  }

  private async releaseProcessLock(): Promise<void> {
    await this.provider.releaseProcessLock(this.ownerUid, this.instanceId).catch(() => undefined);
  }

  private startStandbyTakeover(webName: string): void {
    if (this.closed) return;
    // 1. Wait on blocking Web Lock so takeover is instant when sibling tab/window closes
    this.waitForWebLock(webName);
    // 2. Also listen on BroadcastChannel for explicit release notifications
    if (typeof BroadcastChannel !== 'undefined' && !this.channel) {
      try {
        this.channel = new BroadcastChannel(`spidergram-v2-leader-${this.ownerUid.toString()}`);
        this.channel.onmessage = (ev) => {
          if (ev.data?.type === 'released' && !this.held && !this.closed) {
            void this.acquireOrStandby();
          }
        };
      } catch {
        // BroadcastChannel optional
      }
    }
    this.ensureStandbyPoll(webName);
  }

  private waitForWebLock(webName: string): void {
    if (this.isWaitingForWebLock) return;
    this.isWaitingForWebLock = true;
    void this.provider.acquireWebLock(webName, false).then(async (releaseWeb) => {
      this.isWaitingForWebLock = false;
      if (releaseWeb && !await this.completeAcquisition(releaseWeb)) this.ensureStandbyPoll(webName);
    });
  }

  private ensureStandbyPoll(webName: string): void {
    if (this.standbyRetryTimer || this.closed || this.held) return;
    // Every failed takeover rereads the whole account, so the pause grows with each of them
    const delay = Math.min(STANDBY_POLL_MS * 2 ** Math.max(0, this.failedTakeovers - 1), STANDBY_POLL_MAX_MS);
    this.standbyRetryTimer = setTimeout(() => {
      this.standbyRetryTimer = undefined;
      if (this.closed || this.held) return;
      void this.provider.acquireWebLock(webName, true).then(async (releaseWeb) => {
        if (releaseWeb) {
          await this.completeAcquisition(releaseWeb);
        } else {
          this.isOwnedElsewhere = true;
          this.waitForWebLock(webName);
        }
      }).finally(() => this.ensureStandbyPoll(webName));
    }, delay);
  }

  private clearStandbyTimer(): void {
    if (this.standbyRetryTimer) {
      clearTimeout(this.standbyRetryTimer);
      this.standbyRetryTimer = undefined;
    }
  }

  private attachLifecycleListeners(): void {
    if (typeof window === 'undefined' || this.unloadHandler) return;
    this.unloadHandler = () => {
      void this.release();
    };
    window.addEventListener('pagehide', this.unloadHandler);
    window.addEventListener('unload', this.unloadHandler);
  }

  /** Must be called once the state of the account was read after the lock had been granted. */
  confirmTakeover(): void {
    this.failedTakeovers = 0;
  }

  /** Gives the account back after a failed takeover and keeps trying to get it later. */
  async stepDownToStandby(): Promise<void> {
    if (this.closed || !this.held) return;
    this.held = false;
    this.failedTakeovers++;
    const releaseWeb = this.releaseWebLock;
    this.releaseWebLock = undefined;
    // The process lock goes first, otherwise the next window gets the web lock but is refused by the process lock
    await this.releaseProcessLock();
    releaseWeb?.();
    this.ensureStandbyPoll(`spidergram-v2-core-${this.ownerUid.toString()}`);
    this.onLeadershipChanged?.(false);
  }

  async release(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.clearStandbyTimer();
    if (typeof window !== 'undefined' && this.unloadHandler) {
      window.removeEventListener('pagehide', this.unloadHandler);
      window.removeEventListener('unload', this.unloadHandler);
      this.unloadHandler = undefined;
    }
    const wasLeader = this.held;
    this.held = false;
    try {
      this.releaseWebLock?.();
    } finally {
      this.releaseWebLock = undefined;
    }
    await this.releaseProcessLock();
    if (wasLeader && typeof BroadcastChannel !== 'undefined') {
      try {
        const ch = this.channel ?? new BroadcastChannel(`spidergram-v2-leader-${this.ownerUid.toString()}`);
        ch.postMessage({ type: 'released', instanceId: this.instanceId });
        if (!this.channel) ch.close();
      } catch {
        // Ignore broadcast errors on shutdown
      }
    }
    if (this.channel) {
      this.channel.close();
      this.channel = undefined;
    }
    if (wasLeader) {
      this.onLeadershipChanged?.(false);
    }
  }
}
