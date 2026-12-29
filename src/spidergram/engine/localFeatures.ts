/**
 * Local power features matching Android SpiderTags, SpiderFolders, and SpiderGifs (commit 808ec7f3).
 *
 * - SpiderTagsManager: Saved Messages reaction tags (up to 3 per message, custom titles, filtering) without Premium.
 * - SpiderFoldersManager: Up to 50 chat folders (IDs >= 1000 stored locally, merged seamlessly with Telegram folders).
 * - SpiderGifsManager: Unlimited saved GIF history beyond Telegram's 200-GIF server cap.
 *
 * All persisted per account via AccountSlotStore (`<slot>_<uid>`).
 */
import { AccountSlotStore, parseUid } from '../core/accountSlots';
import type { SecureStoreBackend } from '../core/keys';

// ---- SpiderTags (Saved Messages tags without Premium) ----

const TAGS_SLOT = 'spider_tags_v1';
export const SPIDER_TAGS_MAX_PER_MSG = 3;

export interface SavedTagRecord {
  /** Key: "e:<emoticon>" or "c:<documentId>" */
  key: string;
  emoticon?: string;
  documentId?: string;
  title?: string;
}

interface TagsAccountData {
  /** messageId -> array of up to 3 tag keys */
  byMessage: Record<string, string[]>;
  /** tagKey -> custom title */
  titles: Record<string, string>;
}

export function reactionToTagKey(r: { type: string; emoticon?: string; documentId?: string }): string | undefined {
  if (r.type === 'emoji' && r.emoticon) return `e:${r.emoticon}`;
  if (r.type === 'custom' && r.documentId) return `c:${r.documentId}`;
  return undefined;
}

export function tagKeyToReaction(key: string): { type: 'emoji'; emoticon: string } | { type: 'custom'; documentId: string } | undefined {
  if (key.startsWith('e:')) return { type: 'emoji', emoticon: key.slice(2) };
  if (key.startsWith('c:')) return { type: 'custom', documentId: key.slice(2) };
  return undefined;
}

export class SpiderTagsManager extends AccountSlotStore<TagsAccountData> {
  private readonly byAccount = new Map<bigint, TagsAccountData>();

  constructor(backend: SecureStoreBackend) {
    super(backend, TAGS_SLOT, true);
  }

  protected parseAccount(_ownerUid: bigint, data: Record<string, unknown>): TagsAccountData {
    const v = data as Partial<TagsAccountData>;
    return {
      byMessage: (v.byMessage && typeof v.byMessage === 'object' && !Array.isArray(v.byMessage)) ? v.byMessage : {},
      titles: (v.titles && typeof v.titles === 'object' && !Array.isArray(v.titles)) ? v.titles : {},
    };
  }

  protected applyAccount(ownerUid: bigint, account: TagsAccountData | undefined): void {
    if (account) this.byAccount.set(ownerUid, account);
    else this.byAccount.delete(ownerUid);
  }

  protected serializeAccount(ownerUid: bigint): TagsAccountData {
    return this.box(ownerUid);
  }

  protected sharedAccountUids(shared: Record<string, unknown>): bigint[] {
    return Object.keys(shared).map(parseUid).filter((u): u is bigint => u !== undefined);
  }

  protected pickShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const entry = shared[ownerUid.toString()];
    return (entry && typeof entry === 'object' && !Array.isArray(entry)) ? entry as Record<string, unknown> : undefined;
  }

  protected omitShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const { [ownerUid.toString()]: _, ...rest } = shared;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }

  private box(ownerUid: bigint): TagsAccountData {
    let b = this.byAccount.get(ownerUid);
    if (!b) {
      b = { byMessage: {}, titles: {} };
      this.byAccount.set(ownerUid, b);
    }
    return b;
  }

  getTagsForMessage(ownerUid: bigint, msgId: number): string[] {
    if (ownerUid === 0n) return [];
    return this.box(ownerUid).byMessage[String(msgId)] || [];
  }

  async setMessageTags(ownerUid: bigint, msgId: number, tagKeys: string[]): Promise<string[]> {
    if (ownerUid === 0n) return [];
    const current = this.getTagsForMessage(ownerUid, msgId);
    return this.enqueueWrite(ownerUid, current, async () => {
      const unique = Array.from(new Set(tagKeys)).slice(0, SPIDER_TAGS_MAX_PER_MSG);
      const b = this.box(ownerUid);
      if (unique.length === 0) {
        delete b.byMessage[String(msgId)];
      } else {
        b.byMessage[String(msgId)] = unique;
      }
      await this.persistAccountLocked(ownerUid);
      return unique;
    });
  }

  async toggleMessageTag(ownerUid: bigint, msgId: number, tagKey: string): Promise<string[]> {
    if (ownerUid === 0n) return [];
    const current = this.getTagsForMessage(ownerUid, msgId);
    return this.enqueueWrite(ownerUid, current, async () => {
      const cur = this.getTagsForMessage(ownerUid, msgId);
      const exists = cur.includes(tagKey);
      const next = exists
        ? cur.filter((k) => k !== tagKey)
        : [...cur.slice(-(SPIDER_TAGS_MAX_PER_MSG - 1)), tagKey];
      const b = this.box(ownerUid);
      if (next.length === 0) delete b.byMessage[String(msgId)];
      else b.byMessage[String(msgId)] = next;
      await this.persistAccountLocked(ownerUid);
      return next;
    });
  }

  async setTagTitle(ownerUid: bigint, tagKey: string, title: string): Promise<void> {
    if (ownerUid === 0n) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const b = this.box(ownerUid);
      const trimmed = title.trim();
      if (!trimmed) delete b.titles[tagKey];
      else b.titles[tagKey] = trimmed;
      await this.persistAccountLocked(ownerUid);
    });
  }

  listAllTags(ownerUid: bigint): Array<{ key: string; count: number; title?: string }> {
    const b = this.box(ownerUid);
    const counts = new Map<string, number>();
    for (const tags of Object.values(b.byMessage)) {
      for (const t of tags) counts.set(t, (counts.get(t) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .sort((a, bPair) => bPair[1] - a[1])
      .map(([key, count]) => ({ key, count, title: b.titles[key] }));
  }

  findMessageIdsByTag(ownerUid: bigint, tagKey: string): number[] {
    const b = this.box(ownerUid);
    const ids: number[] = [];
    for (const [mid, tags] of Object.entries(b.byMessage)) {
      if (tags.includes(tagKey)) ids.push(Number(mid));
    }
    ids.sort((a, bNum) => bNum - a);
    return ids;
  }
}

// ---- SpiderFolders (>10 chat folders locally, IDs >= 1000, up to 50 total) ----

const FOLDERS_SLOT = 'spider_folders_v1';
export const SPIDER_FOLDER_FIRST_ID = 1000;
export const SPIDER_FOLDER_MAX_TOTAL = 50;

export interface LocalFolderRecord {
  id: number;
  title: { text: string; entities?: unknown[] };
  emoticon?: string;
  color?: number;
  includedChatIds: string[];
  excludedChatIds: string[];
  pinnedChatIds?: string[];
  contacts?: boolean;
  nonContacts?: boolean;
  groups?: boolean;
  channels?: boolean;
  bots?: boolean;
  excludeMuted?: boolean;
  excludeRead?: boolean;
  excludeArchived?: boolean;
}

interface FoldersAccountData {
  byId: Record<string, LocalFolderRecord>;
  orderedIds: number[];
}

export function isSpiderLocalFolderId(id: number): boolean {
  return id >= SPIDER_FOLDER_FIRST_ID;
}

export class SpiderFoldersManager extends AccountSlotStore<FoldersAccountData> {
  private readonly byAccount = new Map<bigint, FoldersAccountData>();

  constructor(backend: SecureStoreBackend) {
    super(backend, FOLDERS_SLOT, true);
  }

  protected parseAccount(_ownerUid: bigint, data: Record<string, unknown>): FoldersAccountData {
    const v = data as Partial<FoldersAccountData>;
    return {
      byId: (v.byId && typeof v.byId === 'object' && !Array.isArray(v.byId)) ? v.byId : {},
      orderedIds: Array.isArray(v.orderedIds) ? v.orderedIds : [],
    };
  }

  protected applyAccount(ownerUid: bigint, account: FoldersAccountData | undefined): void {
    if (account) this.byAccount.set(ownerUid, account);
    else this.byAccount.delete(ownerUid);
  }

  protected serializeAccount(ownerUid: bigint): FoldersAccountData {
    return this.box(ownerUid);
  }

  protected sharedAccountUids(shared: Record<string, unknown>): bigint[] {
    return Object.keys(shared).map(parseUid).filter((u): u is bigint => u !== undefined);
  }

  protected pickShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const entry = shared[ownerUid.toString()];
    return (entry && typeof entry === 'object' && !Array.isArray(entry)) ? entry as Record<string, unknown> : undefined;
  }

  protected omitShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const { [ownerUid.toString()]: _, ...rest } = shared;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }

  private box(ownerUid: bigint): FoldersAccountData {
    let b = this.byAccount.get(ownerUid);
    if (!b) {
      b = { byId: {}, orderedIds: [] };
      this.byAccount.set(ownerUid, b);
    }
    return b;
  }

  allocateLocalId(ownerUid: bigint): number {
    const b = this.box(ownerUid);
    let next = SPIDER_FOLDER_FIRST_ID;
    for (const key of Object.keys(b.byId)) {
      const id = Number(key);
      if (id >= next) next = id + 1;
    }
    return next;
  }

  async saveLocalFolder(ownerUid: bigint, folder: LocalFolderRecord): Promise<LocalFolderRecord> {
    return this.enqueueWrite(ownerUid, folder, async () => {
      const b = this.box(ownerUid);
      const id = isSpiderLocalFolderId(folder.id) ? folder.id : this.allocateLocalId(ownerUid);
      const saved: LocalFolderRecord = { ...folder, id };
      b.byId[String(id)] = saved;
      if (!b.orderedIds.includes(id)) {
        b.orderedIds.push(id);
      }
      await this.persistAccountLocked(ownerUid);
      return saved;
    });
  }

  async deleteLocalFolder(ownerUid: bigint, folderId: number): Promise<boolean> {
    return this.enqueueWrite(ownerUid, false, async () => {
      const b = this.box(ownerUid);
      if (!b.byId[String(folderId)]) return false;
      delete b.byId[String(folderId)];
      b.orderedIds = b.orderedIds.filter((id) => id !== folderId);
      await this.persistAccountLocked(ownerUid);
      return true;
    });
  }

  async setFolderOrder(ownerUid: bigint, orderedIds: number[]): Promise<void> {
    await this.enqueueWrite(ownerUid, undefined, async () => {
      const b = this.box(ownerUid);
      b.orderedIds = orderedIds.filter((id) => isSpiderLocalFolderId(id) && Boolean(b.byId[String(id)]));
      await this.persistAccountLocked(ownerUid);
    });
  }

  listLocalFolders(ownerUid: bigint): LocalFolderRecord[] {
    const b = this.box(ownerUid);
    const out: LocalFolderRecord[] = [];
    const seen = new Set<number>();
    for (const id of b.orderedIds) {
      const rec = b.byId[String(id)];
      if (rec) {
        out.push(rec);
        seen.add(id);
      }
    }
    for (const rec of Object.values(b.byId)) {
      if (!seen.has(rec.id)) out.push(rec);
    }
    return out;
  }
}

// ---- SpiderGifs (Unlimited saved GIF archive beyond Telegram's 200 cap) ----

const GIFS_SLOT = 'spider_gifs_v1';
const MAX_LOCAL_GIFS = 5000;

export interface SavedGifEntry {
  id: string;
  usedAt: number;
  /** Serialized ApiVideo object */
  video: Record<string, unknown>;
}

interface StoredGifsAccount {
  items: SavedGifEntry[];
}

export class SpiderGifsManager extends AccountSlotStore<Map<string, SavedGifEntry>> {
  private readonly byAccount = new Map<bigint, Map<string, SavedGifEntry>>();

  constructor(backend: SecureStoreBackend) {
    super(backend, GIFS_SLOT, true);
  }

  protected parseAccount(_ownerUid: bigint, data: Record<string, unknown>): Map<string, SavedGifEntry> {
    const list = (data as Partial<StoredGifsAccount>).items;
    const map = new Map<string, SavedGifEntry>();
    if (Array.isArray(list)) {
      for (const item of list) {
        if (item?.id) map.set(item.id, item);
      }
    }
    return map;
  }

  protected applyAccount(ownerUid: bigint, account: Map<string, SavedGifEntry> | undefined): void {
    if (account) this.byAccount.set(ownerUid, account);
    else this.byAccount.delete(ownerUid);
  }

  protected serializeAccount(ownerUid: bigint): StoredGifsAccount {
    const map = this.box(ownerUid);
    const sorted = Array.from(map.values())
      .sort((a, b) => b.usedAt - a.usedAt)
      .slice(0, MAX_LOCAL_GIFS);
    return { items: sorted };
  }

  protected sharedAccountUids(shared: Record<string, unknown>): bigint[] {
    return Object.keys(shared).map(parseUid).filter((u): u is bigint => u !== undefined);
  }

  protected pickShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const list = shared[ownerUid.toString()];
    if (Array.isArray(list)) return { items: list };
    if (list && typeof list === 'object' && Array.isArray((list as Partial<StoredGifsAccount>).items)) {
      return list as Record<string, unknown>;
    }
    return undefined;
  }

  protected omitShared(shared: Record<string, unknown>, ownerUid: bigint): Record<string, unknown> | undefined {
    const { [ownerUid.toString()]: _, ...rest } = shared;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }

  private box(ownerUid: bigint): Map<string, SavedGifEntry> {
    let m = this.byAccount.get(ownerUid);
    if (!m) {
      m = new Map();
      this.byAccount.set(ownerUid, m);
    }
    return m;
  }

  /** Synchronously merges Telegram's latest 200 saved GIFs with our loaded local archive (persists in background). */
  mergeFromServerSync(ownerUid: bigint, serverGifs: Array<Record<string, unknown>>): Array<Record<string, unknown>> {
    const map = this.box(ownerUid);
    const now = Math.floor(Date.now() / 1000);
    let dirty = false;

    serverGifs.forEach((gif, idx) => {
      const id = typeof gif.id === 'string' ? gif.id : undefined;
      if (!id) return;
      const existing = map.get(id);
      if (!existing) {
        map.set(id, { id, usedAt: now - idx, video: gif });
        dirty = true;
      } else {
        existing.video = gif;
      }
    });

    if (dirty && this.canWrite(ownerUid)) {
      void this.enqueueWrite(ownerUid, undefined, async () => {
        await this.persistAccountLocked(ownerUid);
      }).catch(() => undefined);
    }

    const serverIds = new Set(serverGifs.map((g) => String(g.id)));
    const extra = Array.from(map.values())
      .filter((e) => !serverIds.has(e.id))
      .sort((a, b) => b.usedAt - a.usedAt)
      .map((e) => e.video);

    return [...serverGifs, ...extra];
  }

  /** Merges Telegram's latest 200 saved GIFs with our local archive so nothing is ever forgotten. */
  async mergeFromServer(ownerUid: bigint, serverGifs: Array<Record<string, unknown>>): Promise<Array<Record<string, unknown>>> {
    await this.load({ ownerUid });
    return this.mergeFromServerSync(ownerUid, serverGifs);
  }

  async saveGif(ownerUid: bigint, gif: Record<string, unknown>): Promise<void> {
    const id = typeof gif.id === 'string' ? gif.id : undefined;
    if (!id || ownerUid === 0n) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      this.box(ownerUid).set(id, { id, usedAt: Math.floor(Date.now() / 1000), video: gif });
      await this.persistAccountLocked(ownerUid);
    });
  }

  async removeGif(ownerUid: bigint, gifId: string): Promise<void> {
    if (!gifId || ownerUid === 0n) return;
    await this.enqueueWrite(ownerUid, undefined, async () => {
      if (this.box(ownerUid).delete(gifId)) {
        await this.persistAccountLocked(ownerUid);
      }
    });
  }

  count(ownerUid: bigint): number {
    return this.box(ownerUid).size;
  }
}
