/**
 * Local power features matching Android SpiderTags, SpiderFolders, and SpiderGifs (commit 808ec7f3).
 *
 * - SpiderTagsManager: Saved Messages reaction tags (up to 3 per message, custom titles, filtering) without Premium.
 * - SpiderFoldersManager: Up to 50 chat folders (IDs >= 1000 stored locally, merged seamlessly with Telegram folders).
 * - SpiderGifsManager: Unlimited saved GIF history beyond Telegram's 200-GIF server cap.
 *
 * All persisted via Windows DPAPI SecureStoreBackend.
 */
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

export class SpiderTagsManager {
  private readonly backend: SecureStoreBackend;
  private readonly byAccount = new Map<string, TagsAccountData>();
  private loaded = false;

  constructor(backend: SecureStoreBackend) {
    this.backend = backend;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(TAGS_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, TagsAccountData>;
        for (const [k, v] of Object.entries(parsed)) {
          if (v && typeof v === 'object') {
            this.byAccount.set(k, {
              byMessage: v.byMessage || {},
              titles: v.titles || {},
            });
          }
        }
      } catch {
        // Ignore corrupted tags
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    await this.backend.save(TAGS_SLOT, JSON.stringify(Object.fromEntries(this.byAccount.entries())));
  }

  private box(ownerUid: bigint): TagsAccountData {
    const k = ownerUid.toString();
    let b = this.byAccount.get(k);
    if (!b) {
      b = { byMessage: {}, titles: {} };
      this.byAccount.set(k, b);
    }
    return b;
  }

  getTagsForMessage(ownerUid: bigint, msgId: number): string[] {
    if (ownerUid === 0n) return [];
    return this.box(ownerUid).byMessage[String(msgId)] || [];
  }

  async setMessageTags(ownerUid: bigint, msgId: number, tagKeys: string[]): Promise<string[]> {
    await this.load();
    const unique = Array.from(new Set(tagKeys)).slice(0, SPIDER_TAGS_MAX_PER_MSG);
    const b = this.box(ownerUid);
    if (unique.length === 0) {
      delete b.byMessage[String(msgId)];
    } else {
      b.byMessage[String(msgId)] = unique;
    }
    await this.persist();
    return unique;
  }

  async toggleMessageTag(ownerUid: bigint, msgId: number, tagKey: string): Promise<string[]> {
    await this.load();
    const current = this.getTagsForMessage(ownerUid, msgId);
    const exists = current.includes(tagKey);
    const next = exists
      ? current.filter((k) => k !== tagKey)
      : [...current.slice(-(SPIDER_TAGS_MAX_PER_MSG - 1)), tagKey];
    return this.setMessageTags(ownerUid, msgId, next);
  }

  async setTagTitle(ownerUid: bigint, tagKey: string, title: string): Promise<void> {
    await this.load();
    const b = this.box(ownerUid);
    const trimmed = title.trim();
    if (!trimmed) {
      delete b.titles[tagKey];
    } else {
      b.titles[tagKey] = trimmed;
    }
    await this.persist();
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

export class SpiderFoldersManager {
  private readonly backend: SecureStoreBackend;
  private readonly byAccount = new Map<string, FoldersAccountData>();
  private loaded = false;

  constructor(backend: SecureStoreBackend) {
    this.backend = backend;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(FOLDERS_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, FoldersAccountData>;
        for (const [k, v] of Object.entries(parsed)) {
          if (v && typeof v === 'object') {
            this.byAccount.set(k, {
              byId: v.byId || {},
              orderedIds: Array.isArray(v.orderedIds) ? v.orderedIds : [],
            });
          }
        }
      } catch {
        // Ignore corrupted folders
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    await this.backend.save(FOLDERS_SLOT, JSON.stringify(Object.fromEntries(this.byAccount.entries())));
  }

  private box(ownerUid: bigint): FoldersAccountData {
    const k = ownerUid.toString();
    let b = this.byAccount.get(k);
    if (!b) {
      b = { byId: {}, orderedIds: [] };
      this.byAccount.set(k, b);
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
    await this.load();
    const b = this.box(ownerUid);
    const id = isSpiderLocalFolderId(folder.id) ? folder.id : this.allocateLocalId(ownerUid);
    const saved: LocalFolderRecord = { ...folder, id };
    b.byId[String(id)] = saved;
    if (!b.orderedIds.includes(id)) {
      b.orderedIds.push(id);
    }
    await this.persist();
    return saved;
  }

  async deleteLocalFolder(ownerUid: bigint, folderId: number): Promise<boolean> {
    await this.load();
    const b = this.box(ownerUid);
    if (!b.byId[String(folderId)]) return false;
    delete b.byId[String(folderId)];
    b.orderedIds = b.orderedIds.filter((id) => id !== folderId);
    await this.persist();
    return true;
  }

  async setFolderOrder(ownerUid: bigint, orderedIds: number[]): Promise<void> {
    await this.load();
    const b = this.box(ownerUid);
    b.orderedIds = orderedIds.filter((id) => isSpiderLocalFolderId(id) && Boolean(b.byId[String(id)]));
    await this.persist();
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

export class SpiderGifsManager {
  private readonly backend: SecureStoreBackend;
  private readonly byAccount = new Map<string, Map<string, SavedGifEntry>>();
  private loaded = false;

  constructor(backend: SecureStoreBackend) {
    this.backend = backend;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(GIFS_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, SavedGifEntry[]>;
        for (const [acc, list] of Object.entries(parsed)) {
          const map = new Map<string, SavedGifEntry>();
          for (const item of list || []) {
            if (item?.id) map.set(item.id, item);
          }
          this.byAccount.set(acc, map);
        }
      } catch {
        // Ignore corrupted GIF store
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    const obj: Record<string, SavedGifEntry[]> = {};
    for (const [acc, map] of this.byAccount.entries()) {
      const sorted = Array.from(map.values())
        .sort((a, b) => b.usedAt - a.usedAt)
        .slice(0, MAX_LOCAL_GIFS);
      obj[acc] = sorted;
    }
    await this.backend.save(GIFS_SLOT, JSON.stringify(obj));
  }

  private box(ownerUid: bigint): Map<string, SavedGifEntry> {
    const k = ownerUid.toString();
    let m = this.byAccount.get(k);
    if (!m) {
      m = new Map();
      this.byAccount.set(k, m);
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

    if (dirty) void this.persist();

    const serverIds = new Set(serverGifs.map((g) => String(g.id)));
    const extra = Array.from(map.values())
      .filter((e) => !serverIds.has(e.id))
      .sort((a, b) => b.usedAt - a.usedAt)
      .map((e) => e.video);

    return [...serverGifs, ...extra];
  }

  /** Merges Telegram's latest 200 saved GIFs with our local archive so nothing is ever forgotten. */
  async mergeFromServer(ownerUid: bigint, serverGifs: Array<Record<string, unknown>>): Promise<Array<Record<string, unknown>>> {
    await this.load();
    return this.mergeFromServerSync(ownerUid, serverGifs);
  }

  async saveGif(ownerUid: bigint, gif: Record<string, unknown>): Promise<void> {
    const id = typeof gif.id === 'string' ? gif.id : undefined;
    if (!id || ownerUid === 0n) return;
    await this.load();
    this.box(ownerUid).set(id, { id, usedAt: Math.floor(Date.now() / 1000), video: gif });
    await this.persist();
  }

  async removeGif(ownerUid: bigint, gifId: string): Promise<void> {
    if (!gifId || ownerUid === 0n) return;
    await this.load();
    if (this.box(ownerUid).delete(gifId)) {
      await this.persist();
    }
  }

  count(ownerUid: bigint): number {
    return this.box(ownerUid).size;
  }
}
