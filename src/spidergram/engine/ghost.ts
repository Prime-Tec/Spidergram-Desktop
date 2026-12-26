/**
 * SpiderGhost: Ghost Mode engine for Spidergram Desktop.
 * Mirrors Android SpiderGhost.java (commit 808ec7f3).
 *
 * When enabled, suppresses outgoing read receipts, online presence, typing/recording indicators,
 * and story view notifications, while supporting per-chat exceptions and auto-read on reply.
 * State is persisted via Windows DPAPI SecureStoreBackend.
 */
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

export interface GhostUiState {
  enabled: boolean;
  parts: number;
  tellOnAnswer: boolean;
  isCurrentChatOpen: boolean;
  heldReadCount: number;
}

export class SpiderGhostEngine {
  private readonly backend: SecureStoreBackend;
  private enabled = false;
  private parts = GHOST_ALL;
  private tellOnAnswer = true;
  private readonly openChats = new Set<string>();
  private readonly heldReads = new Map<string, number>();
  private loaded = false;

  constructor(backend: SecureStoreBackend) {
    this.backend = backend;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(GHOST_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Partial<GhostConfig>;
        this.enabled = Boolean(parsed.enabled);
        this.parts = typeof parsed.parts === 'number' ? (parsed.parts & GHOST_ALL) : GHOST_ALL;
        this.tellOnAnswer = parsed.tellOnAnswer !== false;
        this.openChats.clear();
        for (const k of parsed.openChats || []) this.openChats.add(k);
        this.heldReads.clear();
        for (const [k, v] of Object.entries(parsed.heldReads || {})) {
          if (typeof v === 'number' && v > 0) this.heldReads.set(k, v);
        }
      } catch {
        // Ignore corrupted ghost config
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    const data: GhostConfig = {
      enabled: this.enabled,
      parts: this.parts,
      tellOnAnswer: this.tellOnAnswer,
      openChats: Array.from(this.openChats),
      heldReads: Object.fromEntries(this.heldReads.entries()),
    };
    await this.backend.save(GHOST_SLOT, JSON.stringify(data));
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  getParts(): number {
    return this.parts;
  }

  getTellOnAnswer(): boolean {
    return this.tellOnAnswer;
  }

  private chatKey(ownerUid: bigint, dialogId: bigint): string {
    return `${ownerUid}:${dialogId}`;
  }

  private markKey(ownerUid: bigint, dialogId: bigint, threadId = 0n): string {
    return `${ownerUid}:${dialogId}:${threadId}`;
  }

  isChatOpen(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    return this.openChats.has(this.chatKey(ownerUid, dialogId));
  }

  /** Returns true if a specific Ghost Mode flag applies globally (e.g. GHOST_ONLINE, GHOST_STORIES). */
  shouldHideGlobal(flag: number): boolean {
    return this.enabled && (this.parts & flag) !== 0;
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
    if (!this.enabled || (this.parts & flag) === 0) return false;
    if (ownerUid !== 0n && dialogId !== 0n && this.openChats.has(this.chatKey(ownerUid, dialogId))) {
      return false;
    }
    if (flag === GHOST_READ && (opts?.isChannel || opts?.isBot || opts?.isSelf)) {
      return false;
    }
    return true;
  }

  async setEnabled(next: boolean): Promise<void> {
    await this.load();
    this.enabled = next;
    await this.persist();
  }

  async toggle(): Promise<boolean> {
    await this.setEnabled(!this.enabled);
    return this.enabled;
  }

  async setPart(flag: number, on: boolean): Promise<void> {
    await this.load();
    if (on) {
      this.parts = (this.parts | flag) & GHOST_ALL;
    } else {
      this.parts = (this.parts & ~flag) & GHOST_ALL;
    }
    await this.persist();
  }

  async setTellOnAnswer(next: boolean): Promise<void> {
    await this.load();
    this.tellOnAnswer = next;
    await this.persist();
  }

  async setChatOpen(ownerUid: bigint, dialogId: bigint, open: boolean): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    await this.load();
    const k = this.chatKey(ownerUid, dialogId);
    if (open) {
      this.openChats.add(k);
    } else {
      this.openChats.delete(k);
    }
    await this.persist();
  }

  /** Records a locally read maxId that was withheld from Telegram. */
  async holdRead(ownerUid: bigint, dialogId: bigint, maxId: number, threadId = 0n): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || maxId <= 0) return;
    await this.load();
    const k = this.markKey(ownerUid, dialogId, threadId);
    const prev = this.heldReads.get(k) ?? 0;
    if (maxId > prev) {
      this.heldReads.set(k, maxId);
      await this.persist();
    }
  }

  /** Consumes and returns the withheld maxId when the user replies or explicitly reveals read status. */
  async consumeHeldRead(ownerUid: bigint, dialogId: bigint, threadId = 0n): Promise<number | undefined> {
    if (ownerUid === 0n || dialogId === 0n) return undefined;
    await this.load();
    const k = this.markKey(ownerUid, dialogId, threadId);
    const val = this.heldReads.get(k);
    if (val === undefined) return undefined;
    this.heldReads.delete(k);
    await this.persist();
    return val;
  }

  getHeldRead(ownerUid: bigint, dialogId: bigint, threadId = 0n): number | undefined {
    return this.heldReads.get(this.markKey(ownerUid, dialogId, threadId));
  }

  getUiState(ownerUid: bigint, openDialogId: bigint): GhostUiState {
    return {
      enabled: this.enabled,
      parts: this.parts,
      tellOnAnswer: this.tellOnAnswer,
      isCurrentChatOpen: this.isChatOpen(ownerUid, openDialogId),
      heldReadCount: this.heldReads.size,
    };
  }
}
