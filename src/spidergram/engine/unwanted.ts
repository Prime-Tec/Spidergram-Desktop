/**
 * Versions of scheduled messages that must not be shown, whichever way and in whatever order they come.
 *
 * `outdated`: their author has replaced or taken them back. Only the author of a message can do that, so the author's
 * verified id is kept beside the wire id and compared when the message comes.
 * `mine`: my own ones that Telegram may still send although I do not want them. They are deleted for everyone.
 */
const MAX_KEPT = 2000;
const NAME = 'later_unwanted';

interface TextStore {
  getSecretText(uid: bigint, name: string): Promise<string | undefined>;
  putSecretText(uid: bigint, name: string, text: string): Promise<void>;
}

export class SpiderUnwantedStore {
  private uid = 0n;
  private gen = 0;
  /** `dialogId:wireId:author` */
  private outdated = new Set<string>();
  private mine = new Set<string>();

  constructor(private readonly store: TextStore, private readonly canWrite: (uid: bigint) => boolean) {}

  async load(uid: bigint): Promise<void> {
    if (this.uid === uid && this.canWrite(uid)) return;
    const g = this.gen;
    const text = await this.store.getSecretText(uid, NAME).catch(() => undefined);
    if (g !== this.gen) return;
    const saved = text ? JSON.parse(text) as { outdated: string[]; mine: string[] } : undefined;
    const isSame = this.uid === uid;
    this.uid = uid;
    // What this window has learnt since then may not be on the disk yet
    this.outdated = new Set([...saved?.outdated ?? [], ...isSame ? this.outdated : []]);
    this.mine = new Set(saved?.mine);
  }

  clear(): void {
    this.gen++;
    this.uid = 0n;
    this.outdated.clear();
    this.mine.clear();
  }

  private save(uid: bigint): void {
    if (this.uid !== uid || !this.canWrite(uid)) return;
    this.outdated = new Set(Array.from(this.outdated).slice(-MAX_KEPT));
    this.mine = new Set(Array.from(this.mine).slice(-MAX_KEPT));
    const text = JSON.stringify({ outdated: Array.from(this.outdated), mine: Array.from(this.mine) });
    void this.store.putSecretText(uid, NAME, text).catch(() => undefined);
  }

  noteOutdated(uid: bigint, dialogId: bigint, wireIds: readonly string[], author: bigint): void {
    let isNew = false;
    for (const id of wireIds) {
      if (this.isOutdated(uid, dialogId, id, author)) continue;
      this.outdated.add(`${dialogId}:${id}:${author}`);
      isNew = true;
    }
    if (isNew) this.save(uid);
  }

  isOutdated(uid: bigint, dialogId: bigint, wireId: string, author: bigint): boolean {
    return this.uid === uid && this.outdated.has(`${dialogId}:${wireId}:${author}`);
  }

  takeBack(uid: bigint, dialogId: bigint, wireIds: readonly string[]): void {
    wireIds.forEach((id) => this.mine.add(`${dialogId}:${id}`));
    this.save(uid);
  }

  keep(uid: bigint, dialogId: bigint, wireIds: readonly string[]): void {
    wireIds.forEach((id) => this.mine.delete(`${dialogId}:${id}`));
    this.save(uid);
  }

  isTakenBack(uid: bigint, dialogId: bigint, wireId: string): boolean {
    return this.uid === uid && this.mine.has(`${dialogId}:${wireId}`);
  }
}
