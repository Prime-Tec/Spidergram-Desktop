/**
 * SpiderMusic & SpiderOwnMusic (v2.5): device-local playlists referencing Telegram/encrypted audio messages,
 * service link key extraction (YouTube / Spotify / Yandex Music), playback queue, and optional
 * operator-configured HTTPS resolver (never called automatically).
 * Compatible with Android SpiderMusic.java, SpiderMusicLink.java, SpiderOwnMusic.java (commit 808ec7f3).
 */
import { AccountSlotStore, parseUid } from '../core/accountSlots';
import { openPlaylistMarker, sealPlaylistMarker } from '../core/archiveCodec';
import { fromBase64UrlNoPad, toBase64UrlNoPad } from '../core/bytes';
import type { SecureStoreBackend } from '../core/keys';

const MUSIC_SLOT = 'spider_music_v1';
export const PLAYLIST_MARKER_V1 = 'sppl1:';
export const PLAYLIST_MARKER_V2 = 'sppl2:';

/** Encodes a playlist share/sync marker in v2 format (`sppl2:` encrypted under per-account archive key). */
export function encodePlaylistMarkerV2(archiveKey: Uint8Array, ownerUid: bigint, playlist: SpiderMusicPlaylist): string {
  const plain = new TextEncoder().encode(JSON.stringify(playlist));
  const sealed = sealPlaylistMarker(archiveKey, ownerUid, plain);
  return PLAYLIST_MARKER_V2 + toBase64UrlNoPad(sealed);
}

/** Decodes a playlist marker supporting BOTH v2 (`sppl2:` encrypted) and legacy v1 (`sppl1:`). */
export function decodePlaylistMarker(
  raw: string,
  archiveKey?: Uint8Array,
  ownerUid?: bigint,
): SpiderMusicPlaylist | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (trimmed.startsWith(PLAYLIST_MARKER_V2)) {
    if (!archiveKey || !ownerUid) return undefined;
    const bytes = fromBase64UrlNoPad(trimmed.slice(PLAYLIST_MARKER_V2.length));
    if (!bytes) return undefined;
    const plain = openPlaylistMarker(archiveKey, ownerUid, bytes);
    if (!plain) return undefined;
    try {
      const parsed = JSON.parse(new TextDecoder().decode(plain)) as Partial<SpiderMusicPlaylist>;
      if (parsed && typeof parsed.name === 'string' && Array.isArray(parsed.tracks)) {
        return {
          id: typeof parsed.id === 'string' ? parsed.id : `pl_${Date.now()}`,
          name: parsed.name,
          tracks: parsed.tracks,
        };
      }
    } catch {
      return undefined;
    }
    return undefined;
  }
  if (trimmed.startsWith(PLAYLIST_MARKER_V1)) {
    const bytes = fromBase64UrlNoPad(trimmed.slice(PLAYLIST_MARKER_V1.length));
    if (!bytes) return undefined;
    try {
      const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Partial<SpiderMusicPlaylist>;
      if (parsed && typeof parsed.name === 'string' && Array.isArray(parsed.tracks)) {
        return {
          id: typeof parsed.id === 'string' ? parsed.id : `pl_${Date.now()}`,
          name: parsed.name,
          tracks: parsed.tracks,
        };
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

// ---- SpiderMusicLink (verbatim URL key extraction from Android SpiderMusicLink.java) ----

const URL_RE = /https?:\/\/[^\s<>\u00ab\u00bb"']{1,1000}/gi;
const VIDEO_ID_RE = /^[A-Za-z0-9_-]{11}$/;
const SPOTIFY_ID_RE = /^[A-Za-z0-9]{22}$/;
const YANDEX_ID_RE = /^[0-9]{1,20}$/;

function matchId(prefix: string, re: RegExp, raw: string | null | undefined): string | undefined {
  if (!raw || !re.test(raw)) return undefined;
  return prefix + raw;
}

export function extractMusicLinkKey(rawUrl: string | undefined): string | undefined {
  if (!rawUrl || rawUrl.length > 1008) return undefined;
  let url = rawUrl.trim();
  while (url.length > 0 && '.,;:!?)]}'.includes(url[url.length - 1])) {
    url = url.slice(0, -1);
  }
  try {
    const uri = new URL(url);
    if (uri.protocol !== 'https:' && uri.protocol !== 'http:') return undefined;
    if (uri.username || uri.password || uri.port) return undefined;
    const host = uri.hostname.toLowerCase();
    const parts = uri.pathname.split('/');

    if (host === 'youtu.be') {
      return parts.length === 2 ? matchId('yt:', VIDEO_ID_RE, parts[1]) : undefined;
    }
    if (
      host === 'youtube.com' || host === 'www.youtube.com'
      || host === 'm.youtube.com' || host === 'music.youtube.com'
    ) {
      if (parts.length === 2 && parts[1] === 'watch') {
        return matchId('yt:', VIDEO_ID_RE, uri.searchParams.get('v'));
      }
      if (parts.length === 3 && (parts[1] === 'shorts' || parts[1] === 'live' || parts[1] === 'embed')) {
        return matchId('yt:', VIDEO_ID_RE, parts[2]);
      }
      return undefined;
    }
    if (host === 'open.spotify.com') {
      const i = parts.length > 1 && (/^intl-[a-zA-Z-]{2,12}$/.test(parts[1]) || parts[1] === 'embed') ? 2 : 1;
      if (parts.length === i + 2 && parts[i] === 'track') {
        return matchId('sp:', SPOTIFY_ID_RE, parts[i + 1]);
      }
      return undefined;
    }
    if (
      host === 'music.yandex.ru' || host === 'music.yandex.com'
      || host === 'music.yandex.kz' || host === 'music.yandex.by'
    ) {
      if (parts.length === 3 && parts[1] === 'track') {
        return matchId('ya:', YANDEX_ID_RE, parts[2]);
      }
      if (parts.length === 5 && parts[1] === 'album' && parts[3] === 'track' && YANDEX_ID_RE.test(parts[2])) {
        return matchId('ya:', YANDEX_ID_RE, parts[4]);
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function extractMusicLinksInText(text: string | undefined, limit = 16): string[] {
  if (!text || limit <= 0) return [];
  const keys = new Set<string>();
  URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = URL_RE.exec(text)) !== null && keys.size < limit) {
    const k = extractMusicLinkKey(m[0]);
    if (k) keys.add(k);
  }
  return Array.from(keys);
}

// ---- SpiderOwnMusic origin validation (verbatim from SpiderOwnMusic.validOrigin) ----

export function validateOwnMusicOrigin(input: string | undefined): string | undefined {
  if (input === undefined || input.length > 255) return undefined;
  const trimmed = input.trim();
  if (!trimmed) return '';
  try {
    const u = new URL(trimmed);
    if (u.protocol !== 'https:' || !u.hostname || u.username || u.password || u.search || u.hash || u.port) {
      return undefined;
    }
    if (u.pathname && u.pathname !== '/') return undefined;
    return `https://${u.hostname.toLowerCase()}`;
  } catch {
    return undefined;
  }
}

// ---- Playlists & Queue ----

export interface SpiderMusicTrack {
  webChatId: string;
  messageId: number;
  relayWire?: string;
  title: string;
  performer?: string;
  duration?: number;
  linkKey?: string;
}

export interface SpiderMusicPlaylist {
  id: string;
  name: string;
  tracks: SpiderMusicTrack[];
}

interface AccountMusicData {
  playlists: SpiderMusicPlaylist[];
  ownOrigin: string;
  shuffle: boolean;
  repeatMode: 'none' | 'all' | 'one';
}

export class SpiderMusicManager extends AccountSlotStore<AccountMusicData> {
  private readonly byAccount = new Map<bigint, AccountMusicData>();

  constructor(backend: SecureStoreBackend) {
    super(backend, MUSIC_SLOT, true);
  }

  protected parseAccount(_ownerUid: bigint, data: Record<string, unknown>): AccountMusicData {
    const v = data as Partial<AccountMusicData>;
    return {
      playlists: Array.isArray(v.playlists) ? v.playlists : [],
      ownOrigin: typeof v.ownOrigin === 'string' ? v.ownOrigin : '',
      shuffle: Boolean(v.shuffle),
      repeatMode: v.repeatMode === 'all' || v.repeatMode === 'one' ? v.repeatMode : 'none',
    };
  }

  protected applyAccount(ownerUid: bigint, account: AccountMusicData | undefined): void {
    if (account) this.byAccount.set(ownerUid, account);
    else this.byAccount.delete(ownerUid);
  }

  protected serializeAccount(ownerUid: bigint): AccountMusicData {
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

  private box(ownerUid: bigint): AccountMusicData {
    let b = this.byAccount.get(ownerUid);
    if (!b) {
      b = { playlists: [], ownOrigin: '', shuffle: false, repeatMode: 'none' };
      this.byAccount.set(ownerUid, b);
    }
    return b;
  }

  listPlaylists(ownerUid: bigint): SpiderMusicPlaylist[] {
    return this.box(ownerUid).playlists;
  }

  async createPlaylist(ownerUid: bigint, name: string): Promise<SpiderMusicPlaylist> {
    const fallback: SpiderMusicPlaylist = {
      id: `pl_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      name: name.trim() || 'Плейлист',
      tracks: [],
    };
    return this.enqueueWrite(ownerUid, fallback, async () => {
      const pl: SpiderMusicPlaylist = {
        id: `pl_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
        name: name.trim() || 'Плейлист',
        tracks: [],
      };
      this.box(ownerUid).playlists.push(pl);
      await this.persistAccountLocked(ownerUid);
      return pl;
    });
  }

  async deletePlaylist(ownerUid: bigint, playlistId: string): Promise<boolean> {
    return this.enqueueWrite(ownerUid, false, async () => {
      const b = this.box(ownerUid);
      const before = b.playlists.length;
      b.playlists = b.playlists.filter((p) => p.id !== playlistId);
      if (b.playlists.length === before) return false;
      await this.persistAccountLocked(ownerUid);
      return true;
    });
  }

  async addTrack(ownerUid: bigint, playlistId: string, track: SpiderMusicTrack): Promise<boolean> {
    return this.enqueueWrite(ownerUid, false, async () => {
      const pl = this.box(ownerUid).playlists.find((p) => p.id === playlistId);
      if (!pl) return false;
      const exists = pl.tracks.some((t) => (
        t.webChatId === track.webChatId
        && (track.relayWire ? t.relayWire === track.relayWire : t.messageId === track.messageId)
      ));
      if (exists) return false;
      pl.tracks.push(track);
      await this.persistAccountLocked(ownerUid);
      return true;
    });
  }

  async removeTrack(ownerUid: bigint, playlistId: string, index: number): Promise<boolean> {
    return this.enqueueWrite(ownerUid, false, async () => {
      const pl = this.box(ownerUid).playlists.find((p) => p.id === playlistId);
      if (!pl || index < 0 || index >= pl.tracks.length) return false;
      pl.tracks.splice(index, 1);
      await this.persistAccountLocked(ownerUid);
      return true;
    });
  }

  getOwnOrigin(ownerUid: bigint): string {
    return this.box(ownerUid).ownOrigin;
  }

  async setOwnOrigin(ownerUid: bigint, origin: string): Promise<boolean> {
    const clean = validateOwnMusicOrigin(origin);
    if (clean === undefined) return false;
    return this.enqueueWrite(ownerUid, false, async () => {
      this.box(ownerUid).ownOrigin = clean;
      await this.persistAccountLocked(ownerUid);
      return true;
    });
  }

  findTrackByLinkKey(ownerUid: bigint, linkKey: string): SpiderMusicTrack | undefined {
    for (const pl of this.box(ownerUid).playlists) {
      const hit = pl.tracks.find((t) => t.linkKey === linkKey);
      if (hit) return hit;
    }
    return undefined;
  }
}
