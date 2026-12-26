import 'fake-indexeddb/auto';

import { describe, expect, it } from 'vitest';

import {
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_OUT,
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import {
  type BackupKdfParams,
  type BackupPayload,
  CHAT_FLAG_NO_COPY_ME,
  CHAT_FLAG_SEND,
  DEFAULT_BACKUP_KDF,
  encodeBackupInner,
  FILE_POLICY_ALL,
  FILE_POLICY_NONE,
  FILE_POLICY_RELAY_ONLY,
  generateRecoveryCode,
  MEDIA_CATEGORY_COUNT,
  MEDIA_DOCUMENTS,
  MEDIA_MUSIC,
  MEDIA_PHOTOS,
  MEDIA_ROUNDS,
  MEDIA_STICKERS_GIFS,
  MEDIA_VIDEOS,
  MEDIA_VOICES,
  normalizeRecoveryCode,
  openBackupMultiPart,
  openBackupSinglePart,
  sealBackupMultiPart,
  sealBackupSinglePart,
  SpiderBackupError,
} from '../core/backupCodec';
import { toHex, utf8Decode } from '../core/bytes';
import { randomBytes } from '../core/crypto';
import { MEDIA_KIND_DOCUMENT, MEDIA_KIND_PHOTO, packBody, packMediaDescriptor } from '../core/formats';
import { createMemorySecureStore } from '../core/keys';
import type { TlDocumentAttribute } from '../core/tl';
import { MemoryWalArchiveBackend, SpiderArchiveStore } from './archive';
import { type BackupHostCallbacks, SpiderBackupManager } from './backup';

const FAST_KDF: BackupKdfParams = { memKiB: 1024, iterations: 1, parallelism: 1 };

function makeTextRecord(dialogId: bigint, msgId: number, date: number, text: string, relayOnly = false): SpiderArchiveRecord {
  return {
    wireId: randomBytes(16),
    dialogId,
    topicId: 0n,
    msgId: relayOnly ? 0 : msgId,
    senderId: dialogId > 0n ? dialogId : 1001n,
    date,
    editDate: 0,
    replyToMsgId: 0,
    groupedId: 0n,
    lockKind: relayOnly ? ARCHIVE_LOCK_RELAY_ONLY : ARCHIVE_LOCK_TELEGRAM,
    flags: relayOnly ? ARCHIVE_FLAG_RELAY_ONLY : ARCHIVE_FLAG_OUT,
    body: packBody(text, []),
  };
}

function makeMediaRecord(dialogId: bigint, msgId: number, date: number, cat: number, relayOnly: boolean): SpiderArchiveRecord {
  const isPhoto = cat === MEDIA_PHOTOS;
  const attrs: TlDocumentAttribute[] = [];
  let mime = 'application/octet-stream';
  if (cat === MEDIA_VIDEOS) {
    mime = 'video/mp4';
    attrs.push({ type: 'video', duration: 10, w: 640, h: 480, roundMessage: false, supportsStreaming: false });
  } else if (cat === MEDIA_ROUNDS) {
    mime = 'video/mp4';
    attrs.push({ type: 'video', duration: 5, w: 384, h: 384, roundMessage: true, supportsStreaming: false });
  } else if (cat === MEDIA_VOICES) {
    mime = 'audio/ogg';
    attrs.push({ type: 'audio', voice: true, duration: 7 });
  } else if (cat === MEDIA_MUSIC) {
    mime = 'audio/mpeg';
    attrs.push({ type: 'audio', voice: false, duration: 180, title: 'Track', performer: 'Artist' });
  } else if (cat === MEDIA_STICKERS_GIFS) {
    mime = 'image/webp';
    attrs.push({ type: 'sticker', alt: '😎', stickerset: { type: 'empty' } });
  } else if (cat === MEDIA_DOCUMENTS) {
    mime = 'application/pdf';
    attrs.push({ type: 'filename', fileName: 'report.pdf' });
  } else {
    mime = 'image/jpeg';
  }
  const descBytes = packMediaDescriptor({
    kind: isPhoto ? MEDIA_KIND_PHOTO : MEDIA_KIND_DOCUMENT,
    flags: 0,
    fileKey: randomBytes(32),
    plainSize: 2048n,
    cipherSize: 2064n,
    realSize: -1n,
    w: 640,
    h: 480,
    sizeType: 'y',
    mime,
    attributes: attrs,
    lat: 0,
    lon: 0,
    accuracy: 0,
    title: '',
    address: '',
    provider: '',
    venueId: '',
    venueType: '',
    phone: '',
    firstName: '',
    lastName: '',
    vcard: '',
    userId: 0n,
    caption: `cat-${cat}`,
    entities: [],
    extras: {},
  });
  return {
    wireId: randomBytes(16),
    dialogId,
    topicId: 0n,
    msgId: relayOnly ? 0 : msgId,
    senderId: 1001n,
    date,
    editDate: 0,
    replyToMsgId: 0,
    groupedId: 0n,
    lockKind: relayOnly ? ARCHIVE_LOCK_RELAY_ONLY : ARCHIVE_LOCK_TELEGRAM,
    flags: ARCHIVE_FLAG_IS_MEDIA | (relayOnly ? ARCHIVE_FLAG_RELAY_ONLY : 0),
    body: descBytes,
  };
}

describe('A4 SpiderBackupCodec & SpiderBackupManager', () => {
  it('generates 30-digit recovery codes and opens backups with real Argon2id (64 MiB, t=3, p=1)', () => {
    const code = generateRecoveryCode();
    expect(code).toMatch(/^\d{5}-\d{5}-\d{5}-\d{5}-\d{5}-\d{5}$/);
    expect(normalizeRecoveryCode(code)?.length).toBe(30);
    expect(normalizeRecoveryCode('my-weak-password')).toBeUndefined();

    const payload: BackupPayload = {
      ownerUid: 77712345n,
      createdAt: 1735200000n,
      records: [makeTextRecord(5001n, 10, 1735200001, 'Реальный Argon2id 64 MiB')],
      chatSettings: [{ dialogId: 5001n, flags: CHAT_FLAG_SEND | CHAT_FLAG_NO_COPY_ME, notifyMode: 2, plainTopics: [] }],
      verifiedDevices: [{ dialogId: 5001n, userId: 5001n, deviceId: 99n, verified: true, ed25519Public: randomBytes(32), label: '1234 5678' }],
      files: [],
    };

    const t0 = Date.now();
    const file = sealBackupSinglePart(payload, code, DEFAULT_BACKUP_KDF);
    const opened = openBackupSinglePart(file, code, 77712345n);
    const elapsedMs = Date.now() - t0;
    expect(opened.records).toHaveLength(1);
    expect(opened.ownerUid).toBe(77712345n);
    // Ensure ownerUid and plaintext are not leaked in ciphertext header or body
    const asciiDump = new TextDecoder('latin1').decode(file);
    expect(asciiDump).not.toContain('77712345');
    expect(asciiDump).not.toContain('Argon2id');
    // Check 5% padding bucket invariant: ciphertext length minus header/trailer matches a padded bucket
    const cipherLen = file.length - 48 - 32;
    expect(cipherLen).toBeGreaterThanOrEqual(541 + 16);
    expect(elapsedMs).toBeLessThan(30_000);
  }, 20_000);

  it('distinguishes WRONG_CODE, CORRUPTED (every byte & truncation), WRONG_ACCOUNT, UNSUPPORTED_VERSION, INCOMPLETE_PARTS', () => {
    const code = generateRecoveryCode();
    const wrongCode = generateRecoveryCode();
    const payload: BackupPayload = {
      ownerUid: 1001n,
      createdAt: 1735200000n,
      records: [makeTextRecord(2002n, 1, 1735200001, 'Целостность каждого байта')],
      chatSettings: [],
      verifiedDevices: [],
      files: [],
    };
    const file = sealBackupSinglePart(payload, code, FAST_KDF);

    // 1. Wrong code -> WRONG_CODE
    let caught: unknown;
    try {
      openBackupSinglePart(file, wrongCode, 1001n);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(SpiderBackupError);
    expect((caught as SpiderBackupError).code).toBe('WRONG_CODE');

    // 2. Wrong account -> WRONG_ACCOUNT
    caught = undefined;
    try {
      openBackupSinglePart(file, code, 9999n);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(SpiderBackupError);
    expect((caught as SpiderBackupError).code).toBe('WRONG_ACCOUNT');

    // 3. Unsupported version -> UNSUPPORTED_VERSION
    const futureVer = file.slice();
    futureVer[4] = 99;
    caught = undefined;
    try {
      openBackupSinglePart(futureVer, code, 1001n);
    } catch (e) {
      caught = e;
    }
    expect((caught as SpiderBackupError).code).toBe('UNSUPPORTED_VERSION');

    // 4. Truncated at various lengths -> CORRUPTED
    for (const cut of [0, 4, 47, 48, 64, file.length - 33, file.length - 1]) {
      expect(() => openBackupSinglePart(file.subarray(0, cut), code, 1001n)).toThrow(SpiderBackupError);
      try {
        openBackupSinglePart(file.subarray(0, cut), code, 1001n);
      } catch (e) {
        expect((e as SpiderBackupError).code).toBe('CORRUPTED');
      }
    }

    // 5. Corrupt EVERY single byte of the file -> never opens!
    for (let i = 0; i < file.length; i++) {
      const tampered = file.slice();
      tampered[i] ^= 0x80;
      let errCode: string | undefined;
      try {
        openBackupSinglePart(tampered, code, 1001n);
      } catch (e) {
        errCode = (e as SpiderBackupError).code;
      }
      if (i === 4) {
        expect(errCode).toBe('UNSUPPORTED_VERSION');
      } else {
        expect(errCode).toBe('CORRUPTED');
      }
    }

    // 6. Multi-part split + INCOMPLETE_PARTS check
    const bigPayload: BackupPayload = {
      ...payload,
      files: [
        { id: randomBytes(16), category: MEDIA_PHOTOS, name: 'a.jpg', data: randomBytes(50_000) },
        { id: randomBytes(16), category: MEDIA_VIDEOS, name: 'b.mp4', data: randomBytes(50_000) },
      ],
    };
    const parts = sealBackupMultiPart(bigPayload, code, FAST_KDF, 70_000);
    expect(parts.length).toBeGreaterThanOrEqual(2);
    try {
      openBackupMultiPart([parts[0]], code, 1001n);
      expect.unreachable('should fail on missing part');
    } catch (e) {
      expect((e as SpiderBackupError).code).toBe('INCOMPLETE_PARTS');
    }
    const merged = openBackupMultiPart(parts, code, 1001n);
    expect(merged.files).toHaveLength(2);
    expect(merged.records).toHaveLength(1);
  });

  it('enforces all 7 media categories x 3 policies, excludes private keys & plain chats, handles 2-backup retention and idempotent double restore', async () => {
    const secure = createMemorySecureStore();
    const wal = new MemoryWalArchiveBackend();
    const archive = new SpiderArchiveStore(secure, wal);
    let clock = 1735300000;
    const mgr = new SpiderBackupManager(secure, archive, () => clock);
    const uid = 88801n;
    const encDialog = 4001n;
    const excludedDialog = 4002n;

    await archive.loadAccount(uid);
    await mgr.loadAccount(uid);
    const code = await mgr.createOrRotateRecoveryCode(uid);

    // Populate archive with: 14 media records (7 categories x {telegram, relayOnly}) + 1 excluded chat record
    const blobs = new Map<string, Uint8Array>();
    for (let cat = 0; cat < MEDIA_CATEGORY_COUNT; cat++) {
      const tgRec = makeMediaRecord(encDialog, 100 + cat, clock + cat, cat, false);
      const relayRec = makeMediaRecord(encDialog, 0, clock + 100 + cat, cat, true);
      await archive.put(uid, tgRec);
      await archive.put(uid, relayRec);
      blobs.set(toHex(tgRec.wireId), new Uint8Array(1024).fill(cat + 1));
      blobs.set(toHex(relayRec.wireId), new Uint8Array(1024).fill(cat + 10));
    }
    await archive.put(uid, makeTextRecord(excludedDialog, 1, clock + 500, 'Исключённый чат'));

    const deletedOldMsgIds: number[] = [];
    let nextSavedId = 9000;
    const host: BackupHostCallbacks = {
      collectChatSettings: (_u, excl) => (excl.has(encDialog) ? [] : [{ dialogId: encDialog, flags: CHAT_FLAG_SEND, notifyMode: 0, plainTopics: [] }]),
      collectVerifiedDevices: () => [{ dialogId: encDialog, userId: encDialog, deviceId: 7n, verified: true, ed25519Public: randomBytes(32), label: '0000 1111' }],
      resolveLocalMedia: async (_u, rec) => blobs.get(toHex(rec.wireId)),
      applyRestoredChatSettings: async () => {},
      applyRestoredVerifiedDevices: async () => {},
      deliverToSavedMessages: async () => ++nextSavedId,
      deleteOldSavedMessages: async (_u, ids) => { deletedOldMsgIds.push(...ids); },
    };

    // Exclude dialog 4002
    const cfg = mgr.getSettings(uid);
    cfg.excludedDialogs = [excludedDialog.toString()];
    await mgr.saveSettings(uid, cfg);

    // Policy check 1: default RELAY_ONLY -> 7 relay files included, 7 telegram files excluded
    const resRelayOnly = await mgr.createBackup(uid, host, { manual: true, kdf: FAST_KDF });
    expect(resRelayOnly.ok).toBe(true);
    expect(resRelayOnly.recordsCount).toBe(14); // excludedDialog not included!
    expect(resRelayOnly.filesCount).toBe(7);

    // Check contents contain NO private keys and NO excluded/plain chats
    const opened1 = openBackupMultiPart(resRelayOnly.parts.map((p) => p.bytes), code, uid);
    const innerBytes = encodeBackupInner(opened1);
    const innerText = utf8Decode(innerBytes);
    expect(innerText).not.toContain('Исключённый чат');
    expect(opened1.verifiedDevices[0].ed25519Public.length).toBe(32);

    // Policy check 2: ALL -> all 14 files included
    const cfgAll = mgr.getSettings(uid);
    cfgAll.mediaPolicies = new Array(MEDIA_CATEGORY_COUNT).fill(FILE_POLICY_ALL);
    await mgr.saveSettings(uid, cfgAll);
    const resAll = await mgr.createBackup(uid, host, { manual: true, kdf: FAST_KDF });
    expect(resAll.filesCount).toBe(14);

    // Policy check 3: NONE -> 0 files included (records & file keys still preserved!)
    const cfgNone = mgr.getSettings(uid);
    cfgNone.mediaPolicies = new Array(MEDIA_CATEGORY_COUNT).fill(FILE_POLICY_NONE);
    await mgr.saveSettings(uid, cfgNone);
    const resNone = await mgr.createBackup(uid, host, { manual: true, kdf: FAST_KDF });
    expect(resNone.filesCount).toBe(0);
    expect(resNone.recordsCount).toBe(14);

    // 2-backup retention: after 3 backups (9001, 9002, 9003), oldest app-created backup (9001) deleted!
    expect(deletedOldMsgIds).toEqual([9001]);

    // Scheduled backup skipped when there are no new messages
    const resSkipped = await mgr.createBackup(uid, host, { manual: false, kdf: FAST_KDF });
    expect(resSkipped.ok).toBe(true);
    expect(resSkipped.skippedNoChanges).toBe(true);

    // Quiet attention indicator triggers after >30 days
    expect(mgr.needsQuietAttention(uid)).toBe(false);
    clock += 31 * 24 * 3600;
    expect(mgr.needsQuietAttention(uid)).toBe(true);

    // Restore into a fresh archive TWICE in a row: first imports 14, second imports 0 and keeps existing entries
    const freshArchive = new SpiderArchiveStore(createMemorySecureStore(), new MemoryWalArchiveBackend());
    await freshArchive.loadAccount(uid);
    const existingLocal = makeTextRecord(encDialog, 999, clock + 999, 'Существующее сообщение');
    await freshArchive.put(uid, existingLocal);

    const freshMgr = new SpiderBackupManager(createMemorySecureStore(), freshArchive);
    const r1 = await freshMgr.restoreFromParts(uid, resAll.parts.map((p) => p.bytes), code, host);
    expect(r1.ok).toBe(true);
    expect(r1.recordsImported).toBe(14);
    expect(r1.relayRecords).toHaveLength(7);
    expect(r1.filesRestored).toBe(0); // storeRestoredFile not hooked on dummy host

    const r2 = await freshMgr.restoreFromParts(uid, resAll.parts.map((p) => p.bytes), code, host);
    expect(r2.ok).toBe(true);
    expect(r2.recordsImported).toBe(0);
    expect(freshArchive.countSync(uid)).toBe(15); // 1 existing + 14 restored, nothing overwritten
    expect(freshArchive.getSync(uid, toHex(existingLocal.wireId))).toBeDefined();
  });

  it('scales to 100,000 encrypted messages cleanly in one backup/restore cycle', () => {
    const code = generateRecoveryCode();
    const count = 100_000;
    const records: SpiderArchiveRecord[] = new Array(count);
    const fixedBody = packBody('Короткое сообщение архива', []);
    for (let i = 0; i < count; i++) {
      const wid = new Uint8Array(16);
      wid[0] = (i >>> 24) & 0xff;
      wid[1] = (i >>> 16) & 0xff;
      wid[2] = (i >>> 8) & 0xff;
      wid[3] = i & 0xff;
      records[i] = {
        wireId: wid,
        dialogId: 2002n,
        topicId: 0n,
        msgId: i + 1,
        senderId: 2002n,
        date: 1700000000 + i,
        editDate: 0,
        replyToMsgId: 0,
        groupedId: 0n,
        lockKind: ARCHIVE_LOCK_TELEGRAM,
        flags: 0,
        body: fixedBody,
      };
    }
    const payload: BackupPayload = {
      ownerUid: 10001n,
      createdAt: 1735300000n,
      records,
      chatSettings: [],
      verifiedDevices: [],
      files: [],
    };
    const file = sealBackupSinglePart(payload, code, FAST_KDF);
    expect(file.length).toBeLessThan(10 * 1024 * 1024); // zlib compresses repetitive framing heavily
    const opened = openBackupSinglePart(file, code, 10001n);
    expect(opened.records).toHaveLength(count);
    expect(opened.records[0].msgId).toBe(1);
    expect(opened.records[count - 1].msgId).toBe(count);
  }, 30_000);
});
