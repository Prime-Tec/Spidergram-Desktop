/** The names of a scheduled message, and the lists of versions that are not wanted any more. */
import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../core/bytes';
import {
  LATER_MAX_BEFORE, packBody, packLaterTag, unpackBody, unpackLaterTag,
} from '../core/formats';
import { createMemorySecureStore } from '../core/keys';
import { MemoryWalArchiveBackend, SpiderArchiveStore } from './archive';
import { SpiderUnwantedStore } from './unwanted';

const UID = 5001n;
const CHAT = 5002n;
const own = new Uint8Array(32).fill(7);
const wireId = (n: number) => n.toString(16).padStart(32, '0');

describe('what a scheduled message says about itself', () => {
  it('has the same bytes as in the app for Android', () => {
    const packed = packLaterTag({ own, before: [wireId(1), wireId(2)] });
    expect(toHex(packed)).toBe(`00000000${'07'.repeat(32)}${wireId(1)}${wireId(2)}`);
    expect(unpackLaterTag(packed)).toEqual({ own, before: [wireId(1), wireId(2)] });
    expect(unpackBody(packBody('текст', [], undefined, { later: { own, before: [] } })).extras.later)
      .toEqual({ own, before: [] });
  });

  it('names the newest of the older versions if there are too many', () => {
    const before = Array.from({ length: LATER_MAX_BEFORE + 3 }, (_, i) => wireId(i + 1));
    expect(unpackLaterTag(packLaterTag({ own, before }))!.before).toEqual(before.slice(3));
  });

  it('is ignored if it is malformed', () => {
    const packed = packLaterTag({ own, before: [wireId(1)] });
    expect(unpackLaterTag(packed.subarray(0, 20))).toBeUndefined();
    expect(unpackLaterTag(packed.subarray(0, packed.length - 1))).toBeUndefined();
    const tooMany = fromHex(`00000000${'07'.repeat(32)}${wireId(1).repeat(LATER_MAX_BEFORE + 1)}`)!;
    expect(unpackLaterTag(tooMany)).toBeUndefined();
  });
});

describe('versions that are not wanted', () => {
  const open = (store = createMemorySecureStore(), backend = new MemoryWalArchiveBackend()) => {
    const archive = new SpiderArchiveStore(store, backend);
    return { archive, unwanted: new SpiderUnwantedStore(archive, () => true), store, backend };
  };

  it('are kept sealed and are there after a restart', async () => {
    const first = open();
    await first.archive.loadAccount(UID);
    await first.unwanted.load(UID);
    first.unwanted.noteOutdated(UID, CHAT, [wireId(1)], 77n);
    first.unwanted.noteOutdated(UID, CHAT, [wireId(1)], 79n); // whoever else says so changes nothing about that
    first.unwanted.takeBack(UID, CHAT, [wireId(2)]);
    await expect.poll(() => first.backend.getMeta(UID, 'later_unwanted')).toBeTruthy();
    expect(await first.backend.getMeta(UID, 'later_unwanted')).not.toContain(wireId(1));

    const second = open(first.store, first.backend);
    await second.archive.loadAccount(UID);
    await second.unwanted.load(UID);
    expect(second.unwanted.isOutdated(UID, CHAT, wireId(1), 77n)).toBe(true);
    // Only its author can say so about a message
    expect(second.unwanted.isOutdated(UID, CHAT, wireId(1), 78n)).toBe(false);
    expect(second.unwanted.isTakenBack(UID, CHAT, wireId(2))).toBe(true);
    second.unwanted.keep(UID, CHAT, [wireId(2)]);
    expect(second.unwanted.isTakenBack(UID, CHAT, wireId(2))).toBe(false);
  });

  it('are never written in the clear if the archive has no key', async () => {
    const { archive, backend } = open();
    await expect(archive.putSecretText(UID, 'later', 'секрет')).rejects.toThrow();
    expect(await backend.getMeta(UID, 'later')).toBeFalsy();
  });
});
