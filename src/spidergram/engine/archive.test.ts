import 'fake-indexeddb/auto';

import { describe, expect, it } from 'vitest';

import {
  ARCHIVE_FLAG_IS_CHANNEL,
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_OUT,
  ARCHIVE_LOCK_TELEGRAM,
  openArchiveRecord,
  packArchiveRecord,
  sealArchiveRecord,
  type SpiderArchiveRecord,
  unpackArchiveRecord,
} from '../core/archiveCodec';
import { toHex } from '../core/bytes';
import { randomBytes } from '../core/crypto';
import { packBody } from '../core/formats';
import { createMemorySecureStore } from '../core/keys';
import { IndexedDbArchiveBackend, MemoryWalArchiveBackend, SpiderArchiveStore } from './archive';

function makeRecord(overrides: Partial<SpiderArchiveRecord> = {}): SpiderArchiveRecord {
  return {
    wireId: overrides.wireId ?? randomBytes(16),
    dialogId: overrides.dialogId ?? 2002n,
    topicId: overrides.topicId ?? 0n,
    msgId: overrides.msgId ?? 101,
    senderId: overrides.senderId ?? 2002n,
    date: overrides.date ?? 1735000000,
    editDate: overrides.editDate ?? 0,
    replyToMsgId: overrides.replyToMsgId ?? 0,
    groupedId: overrides.groupedId ?? 0n,
    replyWire: overrides.replyWire,
    relayObjectId: overrides.relayObjectId,
    relayObjectSize: overrides.relayObjectSize,
    lockKind: overrides.lockKind ?? ARCHIVE_LOCK_TELEGRAM,
    flags: overrides.flags ?? 0,
    body: overrides.body ?? packBody('Привет из архива', []),
    v2Auth: overrides.v2Auth,
  };
}

describe('A3 SpiderArchiveCodec & SpiderArchiveStore', () => {
  it('round-trips record packing and AES-256-GCM sealing, rejecting tampered bytes or wrong account', () => {
    const key = randomBytes(32);
    const ownerUid = 1001n;
    const rec = makeRecord({
      dialogId: -100500n,
      topicId: 42n,
      msgId: 777,
      senderId: 3003n,
      date: 1735123456,
      editDate: 1735123999,
      replyToMsgId: 770,
      groupedId: 9876543210n,
      replyWire: randomBytes(16),
      relayObjectId: randomBytes(16),
      relayObjectSize: 4096n,
      flags: ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_IS_MEDIA | ARCHIVE_FLAG_IS_CHANNEL,
      v2Auth: new Uint8Array([2, 1, 2, 3, 4]),
    });

    const packed = packArchiveRecord(rec);
    const unpacked = unpackArchiveRecord(packed);
    expect(unpacked).toBeDefined();
    expect(unpacked!.dialogId).toBe(-100500n);
    expect(unpacked!.topicId).toBe(42n);
    expect(unpacked!.msgId).toBe(777);
    expect(unpacked!.groupedId).toBe(9876543210n);
    expect(unpacked!.relayObjectSize).toBe(4096n);
    expect(unpacked!.v2Auth).toEqual(new Uint8Array([2, 1, 2, 3, 4]));

    const sealed = sealArchiveRecord(key, ownerUid, rec);
    expect(openArchiveRecord(key, ownerUid, rec.wireId, sealed)?.msgId).toBe(777);
    // Wrong account AAD rejected
    expect(openArchiveRecord(key, 9999n, rec.wireId, sealed)).toBeUndefined();
    // Wrong wireId AAD rejected
    expect(openArchiveRecord(key, ownerUid, randomBytes(16), sealed)).toBeUndefined();
    // Single-bit tamper rejected
    const bad = sealed.slice();
    bad[bad.length - 1] ^= 1;
    expect(openArchiveRecord(key, ownerUid, rec.wireId, bad)).toBeUndefined();
  });

  it('persists encrypted records in IndexedDB, handles edits, deletes, multi-account isolation, and logout wipe', async () => {
    const secure = createMemorySecureStore();
    const backend = new IndexedDbArchiveBackend();
    const store = new SpiderArchiveStore(secure, backend);
    const uid1 = 11101n;
    const uid2 = 22202n;

    await store.loadAccount(uid1);
    await store.loadAccount(uid2);

    const r1 = makeRecord({ dialogId: 500n, msgId: 10, body: packBody('v1 text', []) });
    const r2 = makeRecord({ dialogId: -900n, msgId: 10, flags: ARCHIVE_FLAG_IS_CHANNEL, body: packBody('channel msg', []) });
    const r3 = makeRecord({ dialogId: 500n, msgId: 11, body: packBody('second dm', []) });
    await store.put(uid1, r1);
    await store.put(uid1, r2);
    await store.put(uid1, r3);
    await store.put(uid2, makeRecord({ dialogId: 500n, msgId: 10, body: packBody('other account', []) }));

    // Edit of (dialogId=500, msgId=10) with new wireId replaces r1
    const r1Edited = makeRecord({ dialogId: 500n, msgId: 10, editDate: 1735000999, body: packBody('v2 edited', []) });
    await store.put(uid1, r1Edited);
    expect(await store.get(uid1, toHex(r1.wireId))).toBeUndefined();
    expect(await store.get(uid1, toHex(r1Edited.wireId))).toBeDefined();

    // Verify database contains ciphertext only (no plaintext leak)
    const rawRows = await backend.getAllRows(uid1);
    const asciiDump = rawRows.map((row) => new TextDecoder('latin1').decode(row.blob)).join('\n');
    expect(asciiDump).not.toContain('v2 edited');
    expect(asciiDump).not.toContain('channel msg');

    // Non-channel delete (dialogId=undefined, like TL_updateDeleteMessages) deletes msgId=10 in DM but NOT in channel!
    await store.deleteByMsgIds(uid1, undefined, [10]);
    expect(await store.get(uid1, toHex(r1Edited.wireId))).toBeUndefined();
    expect(await store.get(uid1, toHex(r2.wireId))).toBeDefined();
    expect(await store.get(uid1, toHex(r3.wireId))).toBeDefined();

    // Multi-account isolation: account 2 untouched
    expect(store.countSync(uid2)).toBe(1);

    // Clear dialog removes all remaining records of chat 500
    await store.deleteDialog(uid1, 500n);
    expect(await store.get(uid1, toHex(r3.wireId))).toBeUndefined();
    expect(await store.get(uid1, toHex(r2.wireId))).toBeDefined();

    // Logout wipe erases DB and key for uid1 while preserving uid2
    await store.forgetAccount(uid1);
    expect(await secure.load(`archive_key_${uid1}`)).toBeUndefined();
    expect(await backend.getAllRows(uid1)).toHaveLength(0);
    expect(store.countSync(uid2)).toBe(1);
    await store.forgetAccount(uid2);
  });

  it('survives simulated SIGKILL at every write and atomic-import stage without data loss', async () => {
    const secure = createMemorySecureStore();
    const backend = new MemoryWalArchiveBackend();
    const store = new SpiderArchiveStore(secure, backend);
    const uid = 33303n;
    await store.loadAccount(uid);

    const committed = makeRecord({ dialogId: 777n, msgId: 1, body: packBody('already committed', []) });
    await store.put(uid, committed);

    const writeStages = ['before_wal_write', 'mid_wal_write', 'before_commit'];
    for (const stage of writeStages) {
      backend.setCrashHook((s) => {
        if (s === stage) throw new Error(`SIGKILL@${stage}`);
      });
      const candidate = makeRecord({ dialogId: 777n, msgId: 2, body: packBody(`crash-${stage}`, []) });
      await expect(store.put(uid, candidate)).rejects.toThrow(`SIGKILL@${stage}`);

      // Reload fresh SpiderArchiveStore against the same durable backend to simulate restart
      backend.setCrashHook(undefined);
      const restarted = new SpiderArchiveStore(secure, backend);
      await restarted.loadAccount(uid);
      expect(restarted.countSync(uid)).toBe(1);
      expect(restarted.getSync(uid, toHex(committed.wireId))).toBeDefined();
    }

    // Crash during atomic import transaction: either 0 added or all added, never partial or losing committed
    const batch = [
      makeRecord({ dialogId: 777n, msgId: 10, body: packBody('batch-1', []) }),
      makeRecord({ dialogId: 777n, msgId: 11, body: packBody('batch-2', []) }),
    ];
    for (const stage of ['before_import_tx', 'mid_import_tx', 'before_import_commit']) {
      backend.setCrashHook((s) => {
        if (s === stage) throw new Error(`SIGKILL@${stage}`);
      });
      await expect(store.importRecordsAtomic(uid, batch)).rejects.toThrow(`SIGKILL@${stage}`);
      backend.setCrashHook(undefined);
      const restarted = new SpiderArchiveStore(secure, backend);
      await restarted.loadAccount(uid);
      expect(restarted.countSync(uid)).toBe(1);
      expect(restarted.getSync(uid, toHex(committed.wireId))).toBeDefined();
    }

    // Clean import commits all and idempotently skips duplicates on re-run
    const addedFirst = await store.importRecordsAtomic(uid, [committed, ...batch]);
    expect(addedFirst).toBe(2);
    const addedSecond = await store.importRecordsAtomic(uid, [committed, ...batch]);
    expect(addedSecond).toBe(0);
    expect(store.countSync(uid)).toBe(3);
  });
});
