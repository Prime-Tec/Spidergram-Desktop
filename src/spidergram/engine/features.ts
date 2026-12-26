/**
 * Feature state managers for SpiderNoCopy (enforced in v1) and SpiderParts (multi-part >2GB reassembly in v1).
 * Compatible with Android SpiderNoCopy.java & SpiderParts.java (commit 808ec7f3).
 */
import {
  computePartLocalId, type SpiderNoCopyRule, type SpiderPart,
} from '../core/formats';
import type { SecureStoreBackend } from '../core/keys';

const NOCOPY_SLOT = 'spider_nocopy_v1';

export class SpiderNoCopyManager {
  private readonly backend: SecureStoreBackend;
  private readonly rules = new Map<string, SpiderNoCopyRule>();
  private loaded = false;

  constructor(backend: SecureStoreBackend) {
    this.backend = backend;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(NOCOPY_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, SpiderNoCopyRule>;
        for (const [k, v] of Object.entries(parsed)) {
          if (v && typeof v.changed === 'number') this.rules.set(k, v);
        }
      } catch {
        // Ignore corrupted store
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    await this.backend.save(NOCOPY_SLOT, JSON.stringify(Object.fromEntries(this.rules.entries())));
  }

  private key(ownerUid: bigint, dialogId: bigint, mine: boolean): string {
    return `${ownerUid}_${dialogId}_${mine ? 'me' : 'they'}`;
  }

  /** Applies an incoming SpiderNoCopy rule attached to a decrypted DM message. */
  async onMessageRule(ownerUid: bigint, dialogId: bigint, mine: boolean, rule: SpiderNoCopyRule): Promise<boolean> {
    if (dialogId <= 0n || ownerUid === 0n) return false;
    await this.load();
    const k = this.key(ownerUid, dialogId, mine);
    const prev = this.rules.get(k);
    if (prev && prev.changed >= rule.changed) {
      return false;
    }
    this.rules.set(k, rule);
    await this.persist();
    return Boolean(prev?.on) !== rule.on;
  }

  getRule(ownerUid: bigint, dialogId: bigint, mine: boolean): SpiderNoCopyRule | undefined {
    if (dialogId <= 0n) return undefined;
    return this.rules.get(this.key(ownerUid, dialogId, mine));
  }

  /** Returns true if either side has forbidden copying/forwarding/screenshots in this private chat. */
  isProtected(ownerUid: bigint, dialogId: bigint): boolean {
    if (dialogId <= 0n) return false;
    return Boolean(this.getRule(ownerUid, dialogId, true)?.on || this.getRule(ownerUid, dialogId, false)?.on);
  }

  byMe(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.getRule(ownerUid, dialogId, true)?.on);
  }

  byThem(ownerUid: bigint, dialogId: bigint): boolean {
    return Boolean(this.getRule(ownerUid, dialogId, false)?.on);
  }

  /** Sets our own rule (used in v2 UI toggle) and returns the Rule to attach to outgoing messages. */
  async setMyRule(ownerUid: bigint, dialogId: bigint, on: boolean, nowSec = Math.floor(Date.now() / 1000)): Promise<SpiderNoCopyRule> {
    await this.load();
    const prev = this.getRule(ownerUid, dialogId, true);
    const rule: SpiderNoCopyRule = {
      on,
      changed: prev ? Math.max(nowSec, prev.changed + 1) : nowSec,
    };
    this.rules.set(this.key(ownerUid, dialogId, true), rule);
    await this.persist();
    return rule;
  }

  /** Restores private-chat no-copy rules from an authenticated backup without sending messages. */
  async restoreFromBackup(ownerUid: bigint, dialogId: bigint, byMe: boolean, byThem: boolean): Promise<void> {
    if (ownerUid === 0n || dialogId <= 0n) return;
    await this.load();
    const nowSec = Math.floor(Date.now() / 1000);
    let changed = false;
    if (byMe && !this.byMe(ownerUid, dialogId)) {
      this.rules.set(this.key(ownerUid, dialogId, true), { on: true, changed: nowSec });
      changed = true;
    }
    if (byThem && !this.byThem(ownerUid, dialogId)) {
      this.rules.set(this.key(ownerUid, dialogId, false), { on: true, changed: nowSec });
      changed = true;
    }
    if (changed) await this.persist();
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    const prefix = `${ownerUid}_`;
    let changed = false;
    for (const k of Array.from(this.rules.keys())) {
      if (k.startsWith(prefix)) {
        this.rules.delete(k);
        changed = true;
      }
    }
    if (changed) await this.persist();
  }
}

export interface PartAssemblyEntry {
  localId: string;
  fileName: string;
  totalSize: number;
  count: number;
  parts: Map<number, { offset: number; data: Uint8Array }>;
}

/**
 * Reassembles multi-part encrypted files (SpiderParts, files > 2 GB split into <= 10 parts)
 * as each piece is decrypted.
 */
export class SpiderPartsAssembler {
  private readonly assemblies = new Map<string, PartAssemblyEntry>();

  registerPartMeta(
    ownerUid: bigint,
    dialogId: bigint,
    senderId: bigint,
    part: SpiderPart,
    fileName: string,
  ): string {
    const localId = computePartLocalId(ownerUid, dialogId, senderId, part.id);
    if (!this.assemblies.has(localId)) {
      this.assemblies.set(localId, {
        localId,
        fileName: stripPartSuffix(fileName),
        totalSize: Number(part.total),
        count: part.count,
        parts: new Map(),
      });
    }
    return localId;
  }

  addDecryptedPiece(localId: string, part: SpiderPart, plainBytes: Uint8Array): {
    completed: boolean;
    receivedCount: number;
    totalCount: number;
  } {
    const entry = this.assemblies.get(localId);
    if (!entry) {
      throw new Error(`Unknown part assembly ${localId}`);
    }
    entry.parts.set(part.index, { offset: Number(part.offset), data: plainBytes });
    return {
      completed: entry.parts.size === entry.count,
      receivedCount: entry.parts.size,
      totalCount: entry.count,
    };
  }

  isComplete(localId: string): boolean {
    const entry = this.assemblies.get(localId);
    return Boolean(entry && entry.parts.size === entry.count);
  }

  getProgress(localId: string): { received: number; total: number } | undefined {
    const entry = this.assemblies.get(localId);
    return entry ? { received: entry.parts.size, total: entry.count } : undefined;
  }

  /** Builds a single Blob from all decrypted pieces in offset order. */
  assembleBlob(localId: string, mime = 'application/octet-stream'): { blob: Blob; fileName: string } | undefined {
    const entry = this.assemblies.get(localId);
    if (!entry || entry.parts.size !== entry.count) return undefined;
    const ordered = Array.from(entry.parts.entries())
      .sort((a, b) => a[1].offset - b[1].offset)
      .map(([, piece]) => piece.data.slice().buffer);
    return {
      blob: new Blob(ordered, { type: mime }),
      fileName: entry.fileName,
    };
  }
}

function stripPartSuffix(name: string): string {
  return name.replace(/\.\d{3}$/, '');
}
