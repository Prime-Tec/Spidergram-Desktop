/**
 * SpiderGhost: Ghost Mode engine for Spidergram Desktop.
 * Mirrors Android SpiderGhost.java (commit 808ec7f3).
 *
 * When enabled, suppresses outgoing read receipts, online presence, typing/recording indicators,
 * and story view notifications, while supporting per-chat exceptions and auto-read on reply.
 * Per-account state is persisted via AccountSlotStore (`spider_ghost_v1_<uid>`).
 */
import { AccountSlotStore, parseUid } from '../core/accountSlots';
import type { SecureStoreBackend } from '../core/keys';

export const GHOST_READ = 1;
export const GHOST_ONLINE = 2;
export const GHOST_TYPING = 4;
export const GHOST_STORIES = 8;
export const GHOST_ALL = GHOST_READ | GHOST_ONLINE | GHOST_TYPING | GHOST_STORIES;

const GHOST_SLOT = 'spider_ghost_v1';

export interface GhostConfig {
  enabled: boolean;
  parts: number;
  tellOnAnswer: boolean;
  /** Chat keys "ownerUid:dialogId" where Ghost Mode is bypassed (open chats). */
  openChats: string[];
  /** Held read receipts: "ownerUid:dialogId:threadId" -> maxId read locally but not told to Telegram. */
  heldReads: Record<string, number>;
}

interface AccountGhostState {
  enabled: boolean;
  parts: number;
  tellOnAnswer: boolean;
  openChats: Set<string>;
  heldReads: Map<string, number>;
}

export interface GhostUiState {
  enabled: boolean;
  parts: number;
  tellOnAnswer: boolean;
  isCurrentChatOpen: boolean;
  heldReadCount: number;
}

function defaultAccountGhost(): AccountGhostState {
  return {
    enabled: false,
    parts: GHOST_ALL,
    tellOnAnswer: true,
    openChats: new Set(),
    heldReads: new Map(),
  };
}

export class SpiderGhostEngine extends AccountSlotStore<AccountGhostState> {
  private readonly accounts = new Map<bigint, AccountGhostState>();
  private activeAccountUid = 0n;

  constructor(backend: SecureStoreBackend) {
    super(backend, GHOST_SLOT, true);
  }

  setActiveAccount(ownerUid: bigint): void {
    this.activeAccountUid = ownerUid;
  }

  private resolveUid(ownerUid?: bigint): bigint {
    return ownerUid !== undefined && ownerUid !== 0n ? ownerUid : this.activeAccountUid;
  }

  private stateOf(ownerUid?: bigint): AccountGhostState {
    const uid = this.resolveUid(ownerUid);
    let st = this.accounts.get(uid);
    if (!st) {
      st = defaultAccountGhost();
      this.accounts.set(uid, st);
    }
    return st;
  }

  protected parseAccount(_ownerUid: bigint, data: Record<string, unknown>): AccountGhostState {
    const parsed = data as Partial<GhostConfig>;
    const st = defaultAccountGhost();
    st.enabled = Boolean(parsed.enabled);
    st.parts = typeof parsed.parts === 'number' ? (parsed.parts & GHOST_ALL) : GHOST_ALL;
    st.tellOnAnswer = parsed.tellOnAnswer !== false;
    if (Array.isArray(parsed.openChats)) {
      for (const k of parsed.openChats) {
        if (typeof k === 'string') st.openChats.add(k);
      }
    }
    if (parsed.heldReads && typeof parsed.heldReads === 'object') {
      for (const [k, v] of Object.entries(parsed.heldReads)) {
        if (typeof v === 'number' && v > 0) st.heldReads.set(k, v);
      }
    }
    return st;
  }

  protected applyAccount(ownerUid: bigint, account: AccountGhostState | undefined): void {
    if (account) {
      this.accounts.set(ownerUid, account);
    } else {
      this.accounts.delete(ownerUid);
    }
  }

  protected serializeAccount(ownerUid: bigint): GhostConfig {
    const st = this.stateOf(ownerUid);
    return {
      enabled: st.enabled,
      parts: st.parts,
      tellOnAnswer: st.tellOnAnswer,
      openChats: Array.from(st.openChats),
      heldReads: Object.fromEntries(st.heldReads.entries()),
    };
  }

  protected sharedAccountUids(shared: Record<string, unknown>): bigint[] {
    const uids = new Set<bigint>();
    const parsed = shared as Partial<GhostConfig>;
    for (const k of parsed.openChats ?? []) {
      const uid = parseUid(String(k).split(':')[0]);
      if (uid) uids.add(uid);
    }
    for (const k of Object.keys(parsed.heldReads ?? {})) {
      const uid = parseUid(k.split(':')[0]);
      if (uid) uids.add(uid);
    }
    return Array.from(uids);
  }

  protected pickShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const parsed = shared as Partial<GhostConfig>;
    const prefix = `${ownerUid}:`;
    const openChats = Array.isArray(parsed.openChats)
      ? parsed.openChats.filter((k) => typeof k === 'string' && k.startsWith(prefix))
      : [];
    const heldReads: Record<string, number> = {};
    if (parsed.heldReads && typeof parsed.heldReads === 'object') {
      for (const [k, v] of Object.entries(parsed.heldReads)) {
        if (k.startsWith(prefix) && typeof v === 'number' && v > 0) heldReads[k] = v;
      }
    }
    if (!parsed.enabled && openChats.length === 0 && Object.keys(heldReads).length === 0
      && parsed.parts === undefined && parsed.tellOnAnswer === undefined) {
      return undefined;
    }
    return {
      enabled: Boolean(parsed.enabled),
      parts: typeof parsed.parts === 'number' ? (parsed.parts & GHOST_ALL) : GHOST_ALL,
      tellOnAnswer: parsed.tellOnAnswer !== false,
      openChats,
      heldReads,
    };
  }

  protected omitShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const parsed = shared as Partial<GhostConfig>;
    const prefix = `${ownerUid}:`;
    const openChats = Array.isArray(parsed.openChats)
      ? parsed.openChats.filter((k) => typeof k === 'string' && !k.startsWith(prefix))
      : [];
    const heldReads: Record<string, number> = {};
    if (parsed.heldReads && typeof parsed.heldReads === 'object') {
      for (const [k, v] of Object.entries(parsed.heldReads)) {
        if (!k.startsWith(prefix) && typeof v === 'number' && v > 0) heldReads[k] = v;
      }
    }
    // The mode of 0.1.0 was one for all accounts: it stays for those that have not taken it yet
    if (openChats.length === 0 && Object.keys(heldReads).length === 0
      && !parsed.enabled && parsed.parts === undefined && parsed.tellOnAnswer === undefined) {
      return undefined;
    }
    return {
      enabled: Boolean(parsed.enabled),
      parts: typeof parsed.parts === 'number' ? (parsed.parts & GHOST_ALL) : GHOST_ALL,
      tellOnAnswer: parsed.tellOnAnswer !== false,
      openChats,
      heldReads,
    };
  }

  isEnabled(ownerUid?: bigint): boolean {
    return this.stateOf(ownerUid).enabled;
  }

  getParts(ownerUid?: bigint): number {
    return this.stateOf(ownerUid).parts;
  }

  getTellOnAnswer(ownerUid?: bigint): boolean {
    return this.stateOf(ownerUid).tellOnAnswer;
  }

  private chatKey(ownerUid: bigint, dialogId: bigint): string {
    return `${ownerUid}:${dialogId}`;
  }

  private markKey(ownerUid: bigint, dialogId: bigint, threadId = 0n): string {
    return `${ownerUid}:${dialogId}:${threadId}`;
  }

  isChatOpen(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    return this.stateOf(ownerUid).openChats.has(this.chatKey(ownerUid, dialogId));
  }

  /** Returns true if a specific Ghost Mode flag applies globally (e.g. GHOST_ONLINE, GHOST_STORIES). */
  shouldHideGlobal(flag: number, ownerUid?: bigint): boolean {
    const st = this.stateOf(ownerUid);
    return st.enabled && (st.parts & flag) !== 0;
  }

  /**
   * Returns true if a chat-scoped action (GHOST_READ, GHOST_TYPING) should be suppressed.
   * Channels and bots are never hidden for reads (nobody sees read receipts there), matching Android SpiderGhost.
   */
  shouldHideForChat(
    ownerUid: bigint,
    dialogId: bigint,
    flag: number,
    opts?: { isChannel?: boolean; isBot?: boolean; isSelf?: boolean },
  ): boolean {
    const st = this.stateOf(ownerUid);
    if (!st.enabled || (st.parts & flag) === 0) return false;
    if (ownerUid !== 0n && dialogId !== 0n && st.openChats.has(this.chatKey(ownerUid, dialogId))) {
      return false;
    }
    if (flag === GHOST_READ && (opts?.isChannel || opts?.isBot || opts?.isSelf)) {
      return false;
    }
    return true;
  }

  async setEnabled(next: boolean, ownerUid?: bigint): Promise<void> {
    const uid = this.resolveUid(ownerUid);
    if (uid === 0n) {
      this.stateOf(0n).enabled = next;
      return;
    }
    await this.enqueueWrite(uid, undefined, async () => {
      this.stateOf(uid).enabled = next;
      await this.persistAccountLocked(uid);
    });
  }

  async toggle(ownerUid?: bigint): Promise<boolean> {
    const uid = this.resolveUid(ownerUid);
    const next = !this.isEnabled(uid);
    await this.setEnabled(next, uid);
    return this.isEnabled(uid);
  }

  async setPart(flag: number, on: boolean, ownerUid?: bigint): Promise<void> {
    const uid = this.resolveUid(ownerUid);
    if (uid === 0n) {
      const st = this.stateOf(0n);
      st.parts = on ? ((st.parts | flag) & GHOST_ALL) : ((st.parts & ~flag) & GHOST_ALL);
      return;
    }
    await this.enqueueWrite(uid, undefined, async () => {
      const st = this.stateOf(uid);
      st.parts = on ? ((st.parts | flag) & GHOST_ALL) : ((st.parts & ~flag) & GHOST_ALL);
      await this.persistAccountLocked(uid);
    });
  }

  async setTellOnAnswer(next: boolean, ownerUid?: bigint): Promise<void> {
    const uid = this.resolveUid(ownerUid);
    if (uid === 0n) {
      this.stateOf(0n).tellOnAnswer = next;
      return;
    }
    await this.enqueueWrite(uid, undefined, async () => {
      this.stateOf(uid).tellOnAnswer = next;
      await this.persistAccountLocked(uid);
    });
  }

  async setChatOpen(ownerUid: bigint, dialogId: bigint, open: boolean): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const st = this.stateOf(ownerUid);
      const k = this.chatKey(ownerUid, dialogId);
      if (open) st.openChats.add(k);
      else st.openChats.delete(k);
      await this.persistAccountLocked(ownerUid);
    });
  }

  /** Records a locally read maxId that was withheld from Telegram. */
  async holdRead(ownerUid: bigint, dialogId: bigint, maxId: number, threadId = 0n): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || maxId <= 0) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const st = this.stateOf(ownerUid);
      const k = this.markKey(ownerUid, dialogId, threadId);
      const prev = st.heldReads.get(k) ?? 0;
      if (maxId > prev) {
        st.heldReads.set(k, maxId);
        await this.persistAccountLocked(ownerUid);
      }
    });
  }

  /** Consumes and returns the withheld maxId when the user replies or explicitly reveals read status. */
  async consumeHeldRead(ownerUid: bigint, dialogId: bigint, threadId = 0n): Promise<number | undefined> {
    if (ownerUid === 0n || dialogId === 0n) return undefined;
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const st = this.stateOf(ownerUid);
      const k = this.markKey(ownerUid, dialogId, threadId);
      const val = st.heldReads.get(k);
      if (val === undefined) return undefined;
      st.heldReads.delete(k);
      await this.persistAccountLocked(ownerUid);
      return val;
    });
  }

  getHeldRead(ownerUid: bigint, dialogId: bigint, threadId = 0n): number | undefined {
    return this.stateOf(ownerUid).heldReads.get(this.markKey(ownerUid, dialogId, threadId));
  }

  getUiState(ownerUid: bigint, openDialogId: bigint): GhostUiState {
    const st = this.stateOf(ownerUid);
    return {
      enabled: st.enabled,
      parts: st.parts,
      tellOnAnswer: st.tellOnAnswer,
      isCurrentChatOpen: this.isChatOpen(ownerUid, openDialogId),
      heldReadCount: st.heldReads.size,
    };
  }
}
