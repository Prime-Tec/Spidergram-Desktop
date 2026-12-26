/**
 * SpiderAvatars: animated video avatars in chat list and next to messages for all users
 * (even without Telegram Premium), rate-limited identically to Android SpiderAvatars.java.
 *
 * Uses structural interfaces (no import from Web A src/api/types) so tsconfig.spidergram.json stays isolated.
 */
export interface SpiderAvatarPhotoLike {
  id: string;
  isVideo?: boolean;
}

export interface SpiderAvatarUserLike {
  id: string;
  accessHash?: string;
  hasVideoAvatar?: boolean;
  avatarPhotoId?: string;
}

export const AVATAR_GAP_MS = 3_000;
export const AVATAR_BURST_AT_ONCE = 30;
export const AVATAR_REFILL_ONE_MS = 180_000;
export const AVATAR_MAX_WAITING = 20;
const MAX_CACHED = 1_000;

interface AvatarEntry<TPhoto extends SpiderAvatarPhotoLike> {
  photoId: string;
  photo?: TPhoto;
  asked: boolean;
}

type FetchFullUserFn<TUser extends SpiderAvatarUserLike, TPhoto extends SpiderAvatarPhotoLike> =
  (user: TUser) => Promise<TPhoto | undefined>;
type AvatarListener = () => void;

export class SpiderAvatarsManager<
  TUser extends SpiderAvatarUserLike = SpiderAvatarUserLike,
  TPhoto extends SpiderAvatarPhotoLike = SpiderAvatarPhotoLike,
> {
  private readonly cache = new Map<string, AvatarEntry<TPhoto>>();
  private readonly waiting = new Map<string, TUser>();
  private readonly listeners = new Set<AvatarListener>();
  private fetcher: FetchFullUserFn<TUser, TPhoto> | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private tokens = AVATAR_BURST_AT_ONCE;
  private lastRefillMs = Date.now();
  private inFlight = false;

  setFetcher(fn: FetchFullUserFn<TUser, TPhoto>): void {
    this.fetcher = fn;
  }

  subscribe(listener: AvatarListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notify(): void {
    for (const cb of this.listeners) {
      try {
        cb();
      } catch {
        // Ignore subscriber error
      }
    }
  }

  /** Records a known video profile photo from any incoming full-user update. */
  noteUserFullPhoto(userId: string, photo?: TPhoto): void {
    if (!photo?.isVideo) return;
    const prev = this.cache.get(userId);
    if (prev && prev.photoId === photo.id && prev.photo?.id === photo.id) return;
    this.putCache(userId, { photoId: photo.id, photo, asked: true });
    this.waiting.delete(userId);
    this.notify();
  }

  /**
   * Returns the resolved video photo if known, or queues a rate-limited background lookup.
   * Mirrors Android SpiderAvatars.photo(account, user, receiver).
   */
  getOrRequest(user: TUser | undefined): TPhoto | undefined {
    if (!user || !user.hasVideoAvatar || !user.avatarPhotoId) return undefined;
    const photoId = user.avatarPhotoId;
    const existing = this.cache.get(user.id);
    if (existing && existing.photoId === photoId) {
      if (existing.photo) return existing.photo;
      if (!existing.asked) this.enqueue(user);
      return undefined;
    }

    this.putCache(user.id, { photoId, asked: false });
    this.enqueue(user);
    return undefined;
  }

  private putCache(userId: string, entry: AvatarEntry<TPhoto>): void {
    this.cache.delete(userId);
    this.cache.set(userId, entry);
    if (this.cache.size > MAX_CACHED) {
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) this.cache.delete(oldest);
    }
  }

  private enqueue(user: TUser): void {
    // Most recently visible user gets priority (matches Android SpiderAvatars waiting queue)
    this.waiting.delete(user.id);
    this.waiting.set(user.id, user);
    while (this.waiting.size > AVATAR_MAX_WAITING) {
      const oldest = this.waiting.keys().next().value;
      if (oldest !== undefined) this.waiting.delete(oldest);
    }
    this.scheduleNext(100);
  }

  private refillTokens(): void {
    const now = Date.now();
    const elapsed = now - this.lastRefillMs;
    if (elapsed >= AVATAR_REFILL_ONE_MS) {
      const add = Math.floor(elapsed / AVATAR_REFILL_ONE_MS);
      this.tokens = Math.min(AVATAR_BURST_AT_ONCE, this.tokens + add);
      this.lastRefillMs += add * AVATAR_REFILL_ONE_MS;
    }
  }

  private scheduleNext(delayMs: number): void {
    if (this.timer || this.inFlight || this.waiting.size === 0 || !this.fetcher) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.pump();
    }, delayMs);
  }

  private async pump(): Promise<void> {
    if (this.inFlight || !this.fetcher || this.waiting.size === 0) return;
    this.refillTokens();
    if (this.tokens <= 0) {
      this.scheduleNext(AVATAR_REFILL_ONE_MS);
      return;
    }

    // Pop the most recently added waiting user
    let lastKey: string | undefined;
    let lastUser: TUser | undefined;
    for (const [k, u] of this.waiting.entries()) {
      lastKey = k;
      lastUser = u;
    }
    if (!lastKey || !lastUser) return;
    this.waiting.delete(lastKey);

    const entry = this.cache.get(lastUser.id);
    if (entry && entry.asked && entry.photoId === lastUser.avatarPhotoId) {
      this.scheduleNext(50);
      return;
    }

    this.inFlight = true;
    this.tokens -= 1;
    try {
      const photo = await this.fetcher(lastUser);
      this.putCache(lastUser.id, {
        photoId: lastUser.avatarPhotoId || '',
        photo: photo?.isVideo ? photo : undefined,
        asked: true,
      });
      if (photo?.isVideo) {
        this.notify();
      }
    } catch {
      this.putCache(lastUser.id, {
        photoId: lastUser.avatarPhotoId || '',
        photo: undefined,
        asked: true,
      });
    } finally {
      this.inFlight = false;
      if (this.waiting.size > 0) {
        this.scheduleNext(AVATAR_GAP_MS);
      }
    }
  }

  clear(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    this.waiting.clear();
    this.cache.clear();
  }
}
