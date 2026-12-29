/**
 * SpiderKeys: per-account chat group keys, 90-day retention, key export/import (spidergram1:...),
 * plain-topic toggles, backed by a pluggable SecureStoreBackend (Windows DPAPI in Tauri).
 * Ported from Android SpiderKeys.java (808ec7f3).
 */
import { AccountSlotStore, parseUid } from './accountSlots';
import { fromBase64, fromBase64UrlNoPad, toBase64, toBase64UrlNoPad, toHex } from './bytes';
import { deriveAeadKey, deriveKeyFingerprint, deriveKeyId } from './codec';
import { KEY_BYTES, randomBytes } from './crypto';
import { deriveRelayBox, deriveRelayItemKey, deriveRelayKey } from './relayCodec';

export const SPIDER_EXPORT_PREFIX = 'spidergram1:';
export const SPIDER_KEY_KEEP_SECONDS = 90n * 24n * 3600n;
const MAX_PRUNED_IDS = 2000;

export interface SpiderChatKey {
  readonly ownerUid: bigint;
  readonly dialogId: bigint;
  readonly keyId: number;
  readonly created: bigint;
  readonly secret: Uint8Array;
  readonly aeadKey: Uint8Array;
  readonly relayKey: Uint8Array;
  readonly itemKey: Uint8Array;
  readonly box: Uint8Array;
  readonly boxHex: string;
}

export interface SecureStoreBackend {
  load(slot: string): Promise<string | undefined>;
  save(slot: string, value: string): Promise<void>;
  remove(slot: string): Promise<void>;
  listPrefix?(prefix: string): Promise<string[]>;
}

export function createMemorySecureStore(): SecureStoreBackend {
  const map = new Map<string, string>();
  return {
    async load(slot) {
      return map.get(slot);
    },
    async save(slot, value) {
      map.set(slot, value);
    },
    async remove(slot) {
      map.delete(slot);
    },
    async listPrefix(prefix) {
      const out: string[] = [];
      for (const k of map.keys()) {
        if (k.startsWith(prefix)) out.push(k);
      }
      return out;
    },
  };
}

export function makeSpiderChatKey(
  ownerUid: bigint,
  dialogId: bigint,
  secret: Uint8Array,
  created: bigint,
): SpiderChatKey {
  if (secret.length !== KEY_BYTES) {
    throw new Error('bad key secret length');
  }
  const secretCopy = secret.slice();
  const relayKey = deriveRelayKey(secretCopy);
  const box = deriveRelayBox(relayKey);
  return {
    ownerUid,
    dialogId,
    keyId: deriveKeyId(secretCopy),
    created,
    secret: secretCopy,
    aeadKey: deriveAeadKey(secretCopy),
    relayKey,
    itemKey: deriveRelayItemKey(secretCopy),
    box,
    boxHex: toHex(box),
  };
}

export function exportSpiderKey(key: Pick<SpiderChatKey, 'secret'>): string {
  return SPIDER_EXPORT_PREFIX + toBase64UrlNoPad(key.secret);
}

export function parseExportedSpiderKey(text: string | undefined): Uint8Array | undefined {
  if (!text) return undefined;
  const compact = text.replace(/\s+/g, '');
  const at = compact.indexOf(SPIDER_EXPORT_PREFIX);
  if (at < 0) return undefined;
  const rest = compact.slice(at + SPIDER_EXPORT_PREFIX.length);
  let end = 0;
  while (end < rest.length && /[A-Za-z0-9\-_]/.test(rest[end])) {
    end++;
  }
  const raw = fromBase64UrlNoPad(rest.slice(0, end));
  return raw && raw.length === KEY_BYTES ? raw : undefined;
}

export function spiderKeyFingerprint(key: Pick<SpiderChatKey, 'secret'>): string {
  return deriveKeyFingerprint(key.secret);
}

interface StoredChatEntry {
  send: boolean;
  keys: Array<{ s: string; c: string }>;
}

interface StoredAccountData {
  chats: Record<string, StoredChatEntry>;
  pruned: number[];
  plainTopics: Record<string, string[]>;
  readOnly?: number[];
}

interface ChatRecord {
  send: boolean;
  keys: SpiderChatKey[]; // newest first
}

interface AccountRecord {
  chats: Map<bigint, ChatRecord>;
  byId: Map<number, SpiderChatKey>;
  pruned: Set<number>;
  plainTopics: Map<bigint, Set<bigint>>;
  readOnly: Set<number>;
}

function compareKeysDesc(a: SpiderChatKey, b: SpiderChatKey): number {
  if (a.created !== b.created) {
    return b.created > a.created ? 1 : -1;
  }
  return b.keyId - a.keyId;
}

const KEYS_SLOT = 'spider_keys_v2';

function parseAccountRecord(ownerUid: bigint, acc: StoredAccountData): AccountRecord {
  const rec: AccountRecord = {
    chats: new Map(),
    byId: new Map(),
    pruned: new Set(),
    plainTopics: new Map(),
    readOnly: new Set(),
  };
  if (acc.pruned) {
    for (const id of acc.pruned) rec.pruned.add(id | 0);
  }
  if (acc.readOnly) {
    for (const id of acc.readOnly) rec.readOnly.add(id | 0);
  }
  if (acc.plainTopics) {
    for (const [didStr, topics] of Object.entries(acc.plainTopics)) {
      rec.plainTopics.set(BigInt(didStr), new Set(topics.map((t) => BigInt(t))));
    }
  }
  if (acc.chats) {
    for (const [didStr, entry] of Object.entries(acc.chats)) {
      const dialogId = BigInt(didStr);
      const keys: SpiderChatKey[] = [];
      for (const item of entry.keys) {
        const secret = fromBase64(item.s);
        if (secret.length === KEY_BYTES) {
          const k = makeSpiderChatKey(ownerUid, dialogId, secret, BigInt(item.c));
          keys.push(k);
          rec.byId.set(k.keyId, k);
        }
      }
      keys.sort(compareKeysDesc);
      if (keys.length > 0 || !entry.send) {
        rec.chats.set(dialogId, { send: Boolean(entry.send), keys });
      }
    }
  }
  return rec;
}

function serializeAccountRecord(rec: AccountRecord): StoredAccountData {
  const chats: Record<string, StoredChatEntry> = {};
  for (const [dialogId, chat] of rec.chats.entries()) {
    chats[dialogId.toString()] = {
      send: chat.send,
      keys: chat.keys.map((k) => ({ s: toBase64(k.secret), c: k.created.toString() })),
    };
  }
  const plainTopics: Record<string, string[]> = {};
  for (const [dialogId, topics] of rec.plainTopics.entries()) {
    if (topics.size > 0) {
      plainTopics[dialogId.toString()] = Array.from(topics, (t) => t.toString());
    }
  }
  return {
    chats,
    pruned: Array.from(rec.pruned).slice(-MAX_PRUNED_IDS),
    plainTopics,
    readOnly: rec.readOnly.size > 0 ? Array.from(rec.readOnly) : undefined,
  };
}

export class SpiderKeyStore extends AccountSlotStore<AccountRecord> {
  private readonly accounts = new Map<bigint, AccountRecord>();
  private readonly nowFn: () => bigint;
  private pruneGuard?: (ownerUid: bigint, dialogId: bigint) => boolean;

  constructor(backend: SecureStoreBackend, nowFn: () => bigint = () => BigInt(Math.floor(Date.now() / 1000))) {
    super(backend, KEYS_SLOT);
    this.nowFn = nowFn;
  }

  /** Optional guard: returns true only when old keys for (ownerUid, dialogId) are safe to prune. */
  setPruneGuard(guard: ((ownerUid: bigint, dialogId: bigint) => boolean) | undefined): void {
    this.pruneGuard = guard;
  }

  now(): bigint {
    return this.nowFn();
  }

  protected parseAccount(ownerUid: bigint, data: object): AccountRecord {
    return parseAccountRecord(ownerUid, data as StoredAccountData);
  }

  protected applyAccount(ownerUid: bigint, account: AccountRecord | undefined): void {
    if (account) {
      this.accounts.set(ownerUid, account);
    } else {
      this.accounts.delete(ownerUid);
    }
  }

  protected serializeAccount(ownerUid: bigint): StoredAccountData {
    return serializeAccountRecord(this.getOrCreateAccount(ownerUid));
  }

  protected sharedAccountUids(shared: Record<string, unknown>): bigint[] {
    return Object.keys(shared).map(parseUid).filter((uid) => uid !== undefined);
  }

  protected pickShared(shared: Record<string, unknown>, ownerUid: bigint) {
    return shared[ownerUid.toString()] as Record<string, unknown> | undefined;
  }

  protected omitShared(shared: Record<string, unknown>, ownerUid: bigint) {
    const { [ownerUid.toString()]: _, ...rest } = shared;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }

  private getOrCreateAccount(ownerUid: bigint): AccountRecord {
    let rec = this.accounts.get(ownerUid);
    if (!rec) {
      rec = {
        chats: new Map(),
        byId: new Map(),
        pruned: new Set(),
        plainTopics: new Map(),
        readOnly: new Set(),
      };
      this.accounts.set(ownerUid, rec);
    }
    return rec;
  }

  hasAnyKeys(ownerUid?: bigint): boolean {
    if (ownerUid !== undefined) {
      const rec = this.accounts.get(ownerUid);
      return Boolean(rec && rec.chats.size > 0);
    }
    for (const rec of this.accounts.values()) {
      if (rec.chats.size > 0) return true;
    }
    return false;
  }

  listChats(ownerUid: bigint): bigint[] {
    const rec = this.accounts.get(ownerUid);
    return rec ? Array.from(rec.chats.keys()) : [];
  }

  keysForChat(ownerUid: bigint, dialogId: bigint): readonly SpiderChatKey[] {
    return this.accounts.get(ownerUid)?.chats.get(dialogId)?.keys ?? [];
  }

  byKeyId(ownerUid: bigint, keyId: number): SpiderChatKey | undefined {
    return this.accounts.get(ownerUid)?.byId.get(keyId | 0);
  }

  isPruned(ownerUid: bigint, keyId: number): boolean {
    return Boolean(this.accounts.get(ownerUid)?.pruned.has(keyId | 0));
  }

  currentForSending(
    ownerUid: bigint,
    dialogId: bigint,
    topicId = 0n,
    ignorePlainOverrides = false,
  ): SpiderChatKey | undefined {
    const rec = this.accounts.get(ownerUid);
    if (!rec || !this.isSaved(ownerUid)) return undefined;
    const chat = rec.chats.get(dialogId);
    if (!chat || chat.keys.length === 0) return undefined;
    if (!ignorePlainOverrides) {
      if (!chat.send) return undefined;
      if (topicId !== 0n && rec.plainTopics.get(dialogId)?.has(topicId)) {
        return undefined;
      }
    }
    for (const k of chat.keys) {
      if (!rec.readOnly.has(k.keyId)) {
        return k;
      }
    }
    return undefined;
  }

  isReadOnlyForSending(ownerUid: bigint, keyId: number): boolean {
    return Boolean(this.accounts.get(ownerUid)?.readOnly.has(keyId | 0));
  }

  async markReadOnlyForSending(ownerUid: bigint, keyId: number): Promise<void> {
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const rec = this.getOrCreateAccount(ownerUid);
      const id = keyId | 0;
      if (!rec.readOnly.has(id)) {
        rec.readOnly.add(id);
        await this.persistAccountLocked(ownerUid);
      }
    });
  }

  isTopicPlain(ownerUid: bigint, dialogId: bigint, topicId: bigint): boolean {
    return Boolean(this.accounts.get(ownerUid)?.plainTopics.get(dialogId)?.has(topicId));
  }

  plainTopicsOf(ownerUid: bigint, dialogId: bigint): bigint[] {
    const set = this.accounts.get(ownerUid)?.plainTopics.get(dialogId);
    return set ? Array.from(set) : [];
  }

  async setTopicPlain(ownerUid: bigint, dialogId: bigint, topicId: bigint, plain: boolean): Promise<void> {
    if (topicId === 0n) return;
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const rec = this.getOrCreateAccount(ownerUid);
      let set = rec.plainTopics.get(dialogId);
      if (plain) {
        if (!set) {
          set = new Set();
          rec.plainTopics.set(dialogId, set);
        }
        set.add(topicId);
      } else if (set) {
        set.delete(topicId);
        if (set.size === 0) rec.plainTopics.delete(dialogId);
      }
      await this.persistAccountLocked(ownerUid);
    });
  }

  async setSendEnabled(ownerUid: bigint, dialogId: bigint, send: boolean): Promise<void> {
    if (dialogId === 0n) return;
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const rec = this.getOrCreateAccount(ownerUid);
      const chat = rec.chats.get(dialogId);
      if (!chat) {
        if (!send) {
          // Preserve send-pause on clean devices even before any chat key arrives (B19 / A22)
          rec.chats.set(dialogId, { send: false, keys: [] });
          await this.persistAccountLocked(ownerUid);
        }
        return;
      }
      chat.send = send;
      await this.persistAccountLocked(ownerUid);
    });
  }

  async generate(ownerUid: bigint, dialogId: bigint, createdOverride?: bigint): Promise<SpiderChatKey> {
    return this.enqueueRequiredWrite(ownerUid, async () => {
      const known = this.keysForChat(ownerUid, dialogId);
      const now = createdOverride ?? this.now();
      const created = known.length === 0 ? now : (now > known[0].created ? now : known[0].created + 1n);
      const key = makeSpiderChatKey(ownerUid, dialogId, randomBytes(KEY_BYTES), created);
      await this.addKeyLocked(key, true);
      return key;
    });
  }

  async addKey(key: SpiderChatKey, enableSending: boolean): Promise<boolean> {
    return this.enqueueWrite(key.ownerUid, false, () => this.addKeyLocked(key, enableSending));
  }

  private async addKeyLocked(key: SpiderChatKey, enableSending: boolean): Promise<boolean> {
    const rec = this.getOrCreateAccount(key.ownerUid);
    const existing = rec.byId.get(key.keyId);
    if (existing && existing.dialogId !== key.dialogId) {
      throw new Error('key belongs to another chat');
    }
    if (existing) {
      if (enableSending) {
        const chat = rec.chats.get(key.dialogId);
        if (chat) {
          chat.send = true;
          await this.persistAccountLocked(key.ownerUid);
        }
      }
      return false;
    }
    const chat = rec.chats.get(key.dialogId);
    const nextKeys = chat ? [...chat.keys, key] : [key];
    nextKeys.sort(compareKeysDesc);
    rec.chats.set(key.dialogId, { send: enableSending || Boolean(chat?.send), keys: nextKeys });
    rec.byId.set(key.keyId, key);
    rec.pruned.delete(key.keyId);
    await this.persistAccountLocked(key.ownerUid);
    return true;
  }

  async importKey(ownerUid: bigint, dialogId: bigint, exported: string): Promise<SpiderChatKey> {
    const secret = parseExportedSpiderKey(exported);
    if (!secret || ownerUid === 0n) {
      throw new Error('format');
    }
    return this.enqueueRequiredWrite(ownerUid, async () => {
      const key = makeSpiderChatKey(ownerUid, dialogId, secret, this.now());
      const existing = this.byKeyId(ownerUid, key.keyId);
      if (existing && existing.dialogId !== dialogId) {
        throw new Error('other_chat');
      }
      if (existing) return existing;
      await this.addKeyLocked(key, true);
      return key;
    });
  }

  async removeChat(ownerUid: bigint, dialogId: bigint): Promise<void> {
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const rec = this.accounts.get(ownerUid);
      if (!rec) return;
      const chat = rec.chats.get(dialogId);
      if (chat) {
        for (const k of chat.keys) {
          rec.byId.delete(k.keyId);
          rec.readOnly.delete(k.keyId);
        }
        rec.chats.delete(dialogId);
      }
      rec.plainTopics.delete(dialogId);
      await this.persistAccountLocked(ownerUid);
    });
  }

  /** Removes legacy v1 keys of a chat once it has upgraded to v2 and archive backfill is complete, keeping send/topic prefs. */
  async pruneAllForV2Chat(ownerUid: bigint, dialogId: bigint): Promise<boolean> {
    return this.enqueueWrite(ownerUid, false, async () => {
      const rec = this.accounts.get(ownerUid);
      if (!rec) return false;
      const chat = rec.chats.get(dialogId);
      if (!chat || chat.keys.length === 0) return false;
      for (const k of chat.keys) {
        rec.byId.delete(k.keyId);
        rec.readOnly.delete(k.keyId);
        rec.pruned.add(k.keyId);
      }
      chat.keys = [];
      await this.persistAccountLocked(ownerUid);
      return true;
    });
  }

  /** True if the user explicitly turned off sending in this chat via the lock button. */
  isSendExplicitlyDisabled(ownerUid: bigint, dialogId: bigint): boolean {
    const chat = this.accounts.get(ownerUid)?.chats.get(dialogId);
    return Boolean(chat && !chat.send);
  }

  /** Records the user's send toggle even when all legacy v1 keys were pruned (v2 chats). */
  async setSendEnabledForV2(ownerUid: bigint, dialogId: bigint, send: boolean): Promise<void> {
    if (dialogId === 0n) return;
    return this.enqueueWrite(ownerUid, undefined, async () => {
      const rec = this.getOrCreateAccount(ownerUid);
      const chat = rec.chats.get(dialogId);
      if (chat) {
        chat.send = send;
      } else {
        rec.chats.set(dialogId, { send, keys: [] });
      }
      await this.persistAccountLocked(ownerUid);
    });
  }

  async pruneExpired(targetOwnerUid?: bigint): Promise<boolean> {
    const ownerUids = targetOwnerUid === undefined ? [...this.accounts.keys()] : [targetOwnerUid];
    let anyChanged = false;
    for (const ownerUid of ownerUids) {
      if (await this.enqueueWrite(ownerUid, false, () => this.pruneExpiredLocked(ownerUid))) anyChanged = true;
    }
    return anyChanged;
  }

  private async pruneExpiredLocked(ownerUid: bigint): Promise<boolean> {
    const cutoff = this.now() - SPIDER_KEY_KEEP_SECONDS;
    const rec = this.accounts.get(ownerUid);
    if (!rec) return false;
    let accountChanged = false;
    for (const [dialogId, chat] of rec.chats.entries()) {
      if (chat.keys.length <= 1) continue;
      if (this.pruneGuard && !this.pruneGuard(ownerUid, dialogId)) continue;
      // Always keep newest key (index 0) AND the newest sendable (non-readOnly) key
      const kept: SpiderChatKey[] = [];
      let keptSendable = false;
      for (let i = 0; i < chat.keys.length; i++) {
        const k = chat.keys[i];
        const isSendable = !rec.readOnly.has(k.keyId);
        const keepNewestSendable = isSendable && !keptSendable;
        if (i > 0 && !keepNewestSendable && k.created < cutoff) {
          rec.byId.delete(k.keyId);
          rec.readOnly.delete(k.keyId);
          rec.pruned.add(k.keyId);
          accountChanged = true;
        } else {
          kept.push(k);
          if (isSendable) keptSendable = true;
        }
      }
      chat.keys = kept;
    }
    if (accountChanged) await this.persistAccountLocked(ownerUid);
    return accountChanged;
  }
}
