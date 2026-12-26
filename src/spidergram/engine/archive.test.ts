import 'fake-indexeddb/auto';

import { describe, expect, it } from 'vitest';

import {
  ARCHIVE_FLAG_CHANNEL_KNOWN,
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
import {
  createMemorySecureStore,
  makeSpiderChatKey,
  SPIDER_KEY_KEEP_SECONDS,
  SpiderKeyStore,
} from '../core/keys';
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

    const r1 = makeRecord({ dialogId: 500n, msgId: 10, flags: ARCHIVE_FLAG_CHANNEL_KNOWN, body: packBody('v1 text', []) });
    const r2 = makeRecord({
      dialogId: -900n,
      msgId: 10,
      flags: ARCHIVE_FLAG_CHANNEL_KNOWN | ARCHIVE_FLAG_IS_CHANNEL,
      body: packBody('channel msg', []),
    });
    const rUnknown = makeRecord({ dialogId: -901n, msgId: 10, flags: 0, body: packBody('unknown peer kind', []) });
    const r3 = makeRecord({ dialogId: 500n, msgId: 11, flags: ARCHIVE_FLAG_CHANNEL_KNOWN, body: packBody('second dm', []) });
    await store.put(uid1, r1);
    await store.put(uid1, r2);
    await store.put(uid1, rUnknown);
    await store.put(uid1, r3);
    await store.put(uid2, makeRecord({ dialogId: 500n, msgId: 10, flags: ARCHIVE_FLAG_CHANNEL_KNOWN, body: packBody('other account', []) }));

    // Edit of (dialogId=500, msgId=10) with new wireId replaces r1
    const r1Edited = makeRecord({
      dialogId: 500n,
      msgId: 10,
      editDate: 1735000999,
      flags: ARCHIVE_FLAG_CHANNEL_KNOWN,
      body: packBody('v2 edited', []),
    });
    await store.put(uid1, r1Edited);
    expect(await store.get(uid1, toHex(r1.wireId))).toBeUndefined();
    expect(await store.get(uid1, toHex(r1Edited.wireId))).toBeDefined();

    // Verify database contains ciphertext only (no plaintext leak)
    const rawRows = await backend.getAllRows(uid1);
    const asciiDump = rawRows.map((row) => new TextDecoder('latin1').decode(row.blob)).join('\n');
    expect(asciiDump).not.toContain('v2 edited');
    expect(asciiDump).not.toContain('channel msg');

    // Non-channel delete (dialogId=undefined, like TL_updateDeleteMessages) deletes msgId=10 in confirmed DM,
    // but must NOT delete either channel record (r2) or unknown-peer-kind record (rUnknown)!
    await store.deleteByMsgIds(uid1, undefined, [10]);
    expect(await store.get(uid1, toHex(r1Edited.wireId))).toBeUndefined();
    expect(await store.get(uid1, toHex(r2.wireId))).toBeDefined();
    expect(await store.get(uid1, toHex(rUnknown.wireId))).toBeDefined();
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

  it('persists encrypted media files across restarts, tracks placed relays, and wipes on delete/logout', async () => {
    const secure = createMemorySecureStore();
    const backend = new IndexedDbArchiveBackend();
    const store = new SpiderArchiveStore(secure, backend);
    const uid = 44404n;
    await store.loadAccount(uid);

    const rec = makeRecord({ dialogId: 800n, msgId: 55, flags: ARCHIVE_FLAG_CHANNEL_KNOWN | ARCHIVE_FLAG_IS_MEDIA });
    const wireHex = toHex(rec.wireId);
    await store.put(uid, rec);

    const secretPayload = new TextEncoder().encode('TOP-SECRET-PHOTO-PAYLOAD-BYTES');
    await store.putMediaFile(uid, wireHex, 'photo.jpg', 'image/jpeg', secretPayload);
    await store.markRelayPlaced(uid, wireHex);

    // Reload fresh store against the same backend to prove persistence across app restart
    const restarted = new SpiderArchiveStore(secure, backend);
    await restarted.loadAccount(uid);
    const loadedFile = await restarted.getMediaFile(uid, wireHex);
    expect(loadedFile).toBeDefined();
    expect(loadedFile!.name).toBe('photo.jpg');
    expect(loadedFile!.mimeType).toBe('image/jpeg');
    expect(loadedFile!.data).toEqual(secretPayload);
    expect(await restarted.isRelayPlaced(uid, wireHex)).toBe(true);

    // Logout must wipe encrypted media files and placed markers too
    await restarted.forgetAccount(uid);
    const afterLogout = new SpiderArchiveStore(secure, backend);
    await afterLogout.loadAccount(uid);
    expect(await afterLogout.getMediaFile(uid, wireHex)).toBeUndefined();
    expect(await afterLogout.isRelayPlaced(uid, wireHex)).toBe(false);
  });

  it('guards old key pruning per chat until archive backfill is complete and blocks when archive key fails', async () => {
    const secure = createMemorySecureStore();
    const backend = new MemoryWalArchiveBackend();
    const archive = new SpiderArchiveStore(secure, backend);
    const uid = 55505n;
    await archive.loadAccount(uid);

    let nowSec = 1_800_000_000n;
    const keyStore = new SpiderKeyStore(secure, () => nowSec);
    keyStore.setPruneGuard((u, d) => archive.isDialogBackfillCompleteSync(u, d));

    const chatA = 7001n;
    const chatB = 7002n;
    const oldTime = nowSec - SPIDER_KEY_KEEP_SECONDS - 1000n;
    const oldA = makeSpiderChatKey(uid, chatA, randomBytes(32), oldTime);
    const newA = makeSpiderChatKey(uid, chatA, randomBytes(32), nowSec);
    const oldB = makeSpiderChatKey(uid, chatB, randomBytes(32), oldTime);
    const newB = makeSpiderChatKey(uid, chatB, randomBytes(32), nowSec);
    await keyStore.addKey(oldA, true);
    await keyStore.addKey(newA, true);
    await keyStore.addKey(oldB, true);
    await keyStore.addKey(newB, true);

    // Neither chat has completed backfill -> prune must keep both old keys
    expect(await keyStore.pruneExpired()).toBe(false);
    expect(keyStore.keysForChat(uid, chatA)).toHaveLength(2);
    expect(keyStore.keysForChat(uid, chatB)).toHaveLength(2);

    // Partial backfill (done: false) for chatA -> still must not prune
    await archive.setBackfillState(uid, { dialogId: chatA.toString(), minMid: 50, done: false, updatedAt: 100 });
    expect(await keyStore.pruneExpired()).toBe(false);
    expect(keyStore.keysForChat(uid, chatA)).toHaveLength(2);

    // Mark chatA done while chatB stays incomplete -> ONLY chatA old key is pruned
    await archive.setBackfillState(uid, { dialogId: chatA.toString(), minMid: 1, done: true, updatedAt: 200 });
    expect(await keyStore.pruneExpired()).toBe(true);
    expect(keyStore.keysForChat(uid, chatA)).toHaveLength(1);
    expect(keyStore.keysForChat(uid, chatB)).toHaveLength(2);

    // Simulate broken archive keystore: error is recorded, import throws, and pruning is blocked even if chatB marked done
    const brokenSecure = {
      load: async () => { throw new Error('DPAPI locked'); },
      save: async () => { throw new Error('DPAPI locked'); },
      remove: async () => {},
    };
    const brokenArchive = new SpiderArchiveStore(brokenSecure, backend);
    await brokenArchive.loadAccount(uid);
    expect(brokenArchive.hasKeyError(uid)).toBe(true);
    expect(brokenArchive.keyErrorMessage(uid)).toBeTruthy();
    expect(brokenArchive.isDialogBackfillCompleteSync(uid, chatA)).toBe(false);
    await expect(brokenArchive.importRecordsAtomic(uid, [makeRecord()])).rejects.toThrow();

    keyStore.setPruneGuard((u, d) => brokenArchive.isDialogBackfillCompleteSync(u, d));
    expect(await keyStore.pruneExpired()).toBe(false);
    expect(keyStore.keysForChat(uid, chatB)).toHaveLength(2);
  });

  it('serialises concurrent put + updateMsgId without losing msgId and isolates write failures cleanly', async () => {
    const secure = createMemorySecureStore();
    const baseBackend = new MemoryWalArchiveBackend();
    let failNextPut = false;
    let delayFirstPut = true;
    const wrappedBackend: typeof baseBackend = Object.create(baseBackend);
    wrappedBackend.putRow = async (ownerUid, row, replaceSameDialogMsg, replacesWireHex) => {
      if (failNextPut) {
        failNextPut = false;
        throw new Error('QuotaExceededError: disk full');
      }
      if (delayFirstPut) {
        delayFirstPut = false;
        await new Promise((r) => setTimeout(r, 35));
      }
      return baseBackend.putRow(ownerUid, row, replaceSameDialogMsg, replacesWireHex);
    };

    const store = new SpiderArchiveStore(secure, wrappedBackend);
    const uid = 66606n;
    await store.loadAccount(uid);

    // Fire put(msgId=0, RELAY_ONLY) and immediately updateMsgId(55) without awaiting put
    const rec = makeRecord({
      dialogId: -100777n,
      topicId: 88n,
      msgId: 0,
      replyToMsgId: 19,
      flags: ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_CHANNEL_KNOWN | ARCHIVE_FLAG_IS_CHANNEL | 1,
      lockKind: 2,
    });
    const hex = toHex(rec.wireId);
    const p1 = store.put(uid, rec);
    const p2 = store.updateMsgId(uid, hex, -100777n, 55);
    await Promise.all([p1, p2]);

    const got = await store.get(uid, hex);
    expect(got).toBeDefined();
    expect(got!.msgId).toBe(55);
    expect(got!.topicId).toBe(88n);
    expect(got!.replyToMsgId).toBe(19);
    expect(got!.flags & 1).toBe(0); // RELAY_ONLY cleared
    expect(got!.lockKind).toBe(ARCHIVE_LOCK_TELEGRAM);

    // Failed write must reject, set writeError, NOT pollute memCache, and NOT break subsequent writes
    failNextPut = true;
    const failedRec = makeRecord({ dialogId: -100777n, msgId: 56 });
    await expect(store.put(uid, failedRec)).rejects.toThrow('disk full');
    expect(store.hasSync(uid, toHex(failedRec.wireId))).toBe(false);
    expect(store.hasWriteError(uid)).toBe(true);
    expect(await store.flush(uid)).toBe(false);

    // Next write succeeds and clears writeError
    const recoveredRec = makeRecord({ dialogId: -100777n, msgId: 57 });
    await store.put(uid, recoveredRec);
    expect(store.hasSync(uid, toHex(recoveredRec.wireId))).toBe(true);
    expect(store.hasWriteError(uid)).toBe(false);
    expect(await store.flush(uid)).toBe(true);
  });
});
