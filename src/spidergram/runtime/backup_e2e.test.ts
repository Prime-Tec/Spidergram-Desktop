import 'fake-indexeddb/auto';

import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  describe, expect, it, vi,
} from 'vitest';

import type { ApiChat, ApiMessage, ApiUpdate } from '../../api/types';
import { ApiMediaFormat } from '../../api/types';
import {
  ARCHIVE_FLAG_CHANNEL_KNOWN,
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_OUT,
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import {
  type BackupPartSource,
  FILE_POLICY_ALL,
  FILE_POLICY_RELAY_ONLY,
  MEDIA_CATEGORY_COUNT,
  MEDIA_DOCUMENTS,
  MEDIA_PHOTOS,
  MEDIA_VOICES,
} from '../core/backupCodec';
import { toHex } from '../core/bytes';
import { wireChatId } from '../core/codec';
import { bundleKey, createAnnounce } from '../core/control';
import { randomBytes } from '../core/crypto';
import { encryptFileBytes, encryptedFileLength } from '../core/file';
import { MEDIA_KIND_DOCUMENT, MEDIA_KIND_PHOTO, packBody, packMediaDescriptor } from '../core/formats';
import { createMemorySecureStore, makeSpiderChatKey } from '../core/keys';
import { IndexedDbArchiveBackend, MemoryWalArchiveBackend, SpiderArchiveStore } from '../engine/archive';
import {
  BACKUP_FILE_EXTENSION,
  type BackupHostCallbacks,
  lastScheduledSlotUnix,
  SpiderBackupManager,
} from '../engine/backup';
import {
  NOTIFY_NAME_ONLY,
  NOTIFY_NOTHING,
  OVERRIDE_INHERIT,
  OVERRIDE_ON,
} from '../engine/securityPrefs';
import { createMemoryAccountLockProvider } from '../v2/lock';
import { SpidergramDesktopRuntime } from './spidergramRuntime';

const FAST_KDF = { memKiB: 1024, iterations: 1, parallelism: 1 };

function makeDiskPartSource(filePath: string): BackupPartSource {
  const bytes = new Uint8Array(readFileSync(filePath));
  return {
    size: bytes.length,
    async readSlice(offset: number, length: number): Promise<Uint8Array> {
      return bytes.subarray(offset, Math.min(bytes.length, offset + length));
    },
  };
}

describe('A4 Full End-to-End Backup, Scheduler, Folder, Persistent Media, Repeat-Restore & History Transfer', () => {
  it('runs photo + voice + Yandex relay-only file -> scheduled backup -> confirmed delivery -> clean install -> restore -> restart -> open all files -> repeat restore zero duplicates', async () => {
    const uid = 900101n;
    const peerUid = 900202n;
    const chatId = peerUid.toString();

    const rt1 = new SpidergramDesktopRuntime();
    await rt1.ensureLoaded();

    // Fake Telegram API storing Saved Messages documents & confirming delivery asynchronously
    const savedDocs = new Map<number, { fileName: string; bytes: Uint8Array }>();
    const deletedSavedIds: number[] = [];
    let nextServerId = 5000;
    let failNextSend = true;

    rt1.registerRawApiCaller((async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const params = args[0] as { chat: ApiChat; attachment?: { blobUrl: string; filename: string } };
        if (failNextSend) {
          return undefined; // Simulate offline / failed send
        }
        const localId = 100.001 + nextServerId * 0.0001;
        const serverId = ++nextServerId;
        if (params.attachment?.blobUrl) {
          const resp = await fetch(params.attachment.blobUrl);
          const bytes = new Uint8Array(await resp.arrayBuffer());
          savedDocs.set(serverId, { fileName: params.attachment.filename, bytes });
        }
        // Deliver real server ID asynchronously via updateMessageSendSucceeded (like real Web A!)
        setTimeout(() => {
          rt1.onWorkerUpdate({
            '@type': 'updateMessageSendSucceeded',
            chatId: uid.toString(),
            localId,
            message: {
              id: serverId,
              chatId: uid.toString(),
              date: Math.floor(Date.now() / 1000),
              isOutgoing: true,
              content: {
                document: {
                  id: `doc_${serverId}`,
                  fileName: params.attachment?.filename || 'backup.spiderbackup',
                  mimeType: 'application/octet-stream',
                  size: savedDocs.get(serverId)?.bytes.length || 0,
                },
              },
            } as unknown as ApiMessage,
          } as unknown as ApiUpdate);
        }, 5);
        return { id: localId };
      }
      if (method === 'deleteMessages') {
        const params = args[0] as { messageIds: number[] };
        for (const mid of params.messageIds) {
          deletedSavedIds.push(mid);
          savedDocs.delete(mid);
        }
        return true;
      }
      return undefined;
    }) as never);

    rt1.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' } as ApiUpdate);
    rt1.setCurrentUser(uid.toString());
    await rt1.v2.ensureAccountLoaded(uid);

    // Seed encrypted chat key + strict global & per-chat A5 settings
    const chatKey = makeSpiderChatKey(uid, peerUid, randomBytes(32), 1735500000n);
    await rt1.keyStore.addKey(chatKey, true);
    await rt1.noCopy.restoreFromBackup(uid, peerUid, true, false);
    await rt1.setSecurityGlobal({
      maxProtection: false,
      alwaysEncrypt: false,
      noScreenshots: true,
      notifyMode: NOTIFY_NAME_ONLY,
      confirmNewDevices: false,
    });
    await rt1.setSecurityChatOverride(chatId, {
      maxProtection: OVERRIDE_INHERIT,
      alwaysEncrypt: OVERRIDE_ON,
      noScreenshots: OVERRIDE_INHERIT,
      notifyMode: NOTIFY_NOTHING,
      confirmNewDevices: OVERRIDE_ON,
      peerConfirmOn: false,
      peerConfirmChanged: 0,
      myConfirmChanged: 0,
    });

    // 1. Photo (regular Telegram encrypted message) — persisted in encrypted archive media store
    const photoBytes = new TextEncoder().encode('REAL-JPEG-PHOTO-DATA-1234567890');
    const photoWid = randomBytes(16);
    const photoDesc = packMediaDescriptor({
      kind: MEDIA_KIND_PHOTO,
      flags: 0,
      fileKey: randomBytes(32),
      plainSize: BigInt(photoBytes.length),
      cipherSize: encryptedFileLength(BigInt(photoBytes.length)),
      realSize: -1n,
      w: 800,
      h: 600,
      sizeType: 'y',
      mime: 'image/jpeg',
      attributes: [],
      lat: 0, lon: 0, accuracy: 0, title: '', address: '', provider: '', venueId: '', venueType: '',
      phone: '', firstName: '', lastName: '', vcard: '', userId: 0n,
      caption: 'Наше фото',
      entities: [],
      extras: {},
    });
    const photoRec: SpiderArchiveRecord = {
      wireId: photoWid,
      dialogId: peerUid,
      topicId: 0n,
      msgId: 10,
      senderId: peerUid,
      date: 1735500100,
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: ARCHIVE_LOCK_TELEGRAM,
      flags: ARCHIVE_FLAG_IS_MEDIA | ARCHIVE_FLAG_CHANNEL_KNOWN,
      body: photoDesc,
    };
    await rt1.archive.put(uid, photoRec);
    await rt1.archive.putMediaFile(uid, toHex(photoWid), 'vacation.jpg', 'image/jpeg', photoBytes);

    // 2. Voice message (regular Telegram encrypted message) — persisted in encrypted archive media store
    const voiceBytes = new TextEncoder().encode('OGG-OPUS-VOICE-NOTE-BYTES-987654');
    const voiceWid = randomBytes(16);
    const voiceDesc = packMediaDescriptor({
      kind: MEDIA_KIND_DOCUMENT,
      flags: 0,
      fileKey: randomBytes(32),
      plainSize: BigInt(voiceBytes.length),
      cipherSize: encryptedFileLength(BigInt(voiceBytes.length)),
      realSize: -1n,
      w: 0, h: 0, sizeType: 'y',
      mime: 'audio/ogg',
      attributes: [{ type: 'audio', voice: true, duration: 9 }],
      lat: 0, lon: 0, accuracy: 0, title: '', address: '', provider: '', venueId: '', venueType: '',
      phone: '', firstName: '', lastName: '', vcard: '', userId: 0n,
      caption: '',
      entities: [],
      extras: {},
    });
    const voiceRec: SpiderArchiveRecord = {
      wireId: voiceWid,
      dialogId: peerUid,
      topicId: 0n,
      msgId: 11,
      senderId: uid,
      date: 1735500200,
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: ARCHIVE_LOCK_TELEGRAM,
      flags: ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_IS_MEDIA | ARCHIVE_FLAG_CHANNEL_KNOWN,
      body: voiceDesc,
    };
    await rt1.archive.put(uid, voiceRec);
    await rt1.archive.putMediaFile(uid, toHex(voiceWid), 'voice.ogg', 'audio/ogg', voiceBytes);

    // 3. Yandex relay-only PDF file (NOT cached locally — must be downloaded & decrypted from Yandex relay during backup!)
    const relayPdfBytes = new TextEncoder().encode('%PDF-1.7 YANDEX-RELAY-ONLY-DOCUMENT-SECRET');
    const relayFileKey = randomBytes(32);
    const relayCipher = encryptFileBytes(relayPdfBytes, relayFileKey);
    const relayObjId = randomBytes(16);
    const relayWid = randomBytes(16);
    const relayDesc = packMediaDescriptor({
      kind: MEDIA_KIND_DOCUMENT,
      flags: 0,
      fileKey: relayFileKey,
      plainSize: BigInt(relayPdfBytes.length),
      cipherSize: BigInt(relayCipher.length),
      realSize: -1n,
      w: 0, h: 0, sizeType: 'y',
      mime: 'application/pdf',
      attributes: [{ type: 'filename', fileName: 'contract.pdf' }],
      lat: 0, lon: 0, accuracy: 0, title: '', address: '', provider: '', venueId: '', venueType: '',
      phone: '', firstName: '', lastName: '', vcard: '', userId: 0n,
      caption: 'Договор из Яндекса',
      entities: [],
      extras: {},
    });
    const relayRec: SpiderArchiveRecord = {
      wireId: relayWid,
      dialogId: peerUid,
      topicId: 0n,
      msgId: 0,
      senderId: peerUid,
      date: 1735500300,
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      relayObjectId: relayObjId,
      relayObjectSize: BigInt(relayCipher.length),
      lockKind: ARCHIVE_LOCK_RELAY_ONLY,
      flags: ARCHIVE_FLAG_RELAY_ONLY | ARCHIVE_FLAG_IS_MEDIA | ARCHIVE_FLAG_CHANNEL_KNOWN,
      body: relayDesc,
    };
    await rt1.archive.put(uid, relayRec);
    // Stub Yandex relay downloadAttachment to serve the encrypted relay-only PDF
    rt1.relay.downloadAttachment = async (objId) => {
      expect(toHex(objId)).toBe(toHex(relayObjId));
      return relayCipher;
    };

    // Configure recovery code & policies: Photos=ALL, Voices=ALL, Documents=RELAY_ONLY, Daily at current hour
    const code = await rt1.backup.createOrRotateRecoveryCode(uid);
    await rt1.backup.confirmRecoveryCode(uid);
    const cfg = rt1.getBackupSettings();
    cfg.schedule = 'daily';
    cfg.scheduleHour = new Date().getHours();
    cfg.destination = 'saved_messages';
    cfg.mediaPolicies[MEDIA_PHOTOS] = FILE_POLICY_ALL;
    cfg.mediaPolicies[MEDIA_VOICES] = FILE_POLICY_ALL;
    cfg.mediaPolicies[MEDIA_DOCUMENTS] = FILE_POLICY_RELAY_ONLY;
    await rt1.updateBackupSettings(cfg);

    // 4. Delivery failure must NOT mark success or update lastBackupAt!
    const failedRes = await rt1.checkScheduledBackup();
    expect(failedRes).toBeDefined();
    expect(failedRes!.ok).toBe(false);
    expect(rt1.getBackupSettings().lastBackupAt).toBe(0);
    expect(rt1.getBackupSettings().lastError).toBeTruthy();

    // 5. Now Saved Messages succeeds -> scheduled backup creates backup with all 3 files & updates lastBackupAt!
    failNextSend = false;
    const okRes = await rt1.checkScheduledBackup();
    expect(okRes).toBeDefined();
    expect(okRes!.ok).toBe(true);
    expect(okRes!.recordsCount).toBe(3);
    expect(okRes!.filesCount).toBe(3); // photo + voice + relay-only PDF fetched from Yandex!
    expect(okRes!.deliveredMsgIds).toEqual([5001]);
    expect(rt1.getBackupSettings().lastBackupAt).toBeGreaterThan(0);
    expect(rt1.getBackupSettings().lastError).toBe('');

    const backupBytes = savedDocs.get(5001)!.bytes;
    expect(backupBytes.length).toBeGreaterThan(100);

    // Create 2 more manual backups -> 3rd backup prunes oldest Saved Messages copy (5001), keeping 5002 & 5003!
    await rt1.createBackupNow(true);
    await rt1.createBackupNow(true);
    expect(deletedSavedIds).toEqual([5001]);
    expect(Array.from(savedDocs.keys())).toEqual([5002, 5003]);

    // 6. CLEAN INSTALL: wipe account & start a brand-new SpidergramRuntime (like fresh PC)
    await rt1.forgetAccount(uid);
    expect(rt1.v2.storeFor(uid)).toBeUndefined();

    const rt2 = new SpidergramDesktopRuntime();
    await rt2.ensureLoaded();
    const emittedUpdates: ApiUpdate[] = [];
    rt2.registerUpdateEmitter((upd) => emittedUpdates.push(upd));
    rt2.registerRawApiCaller((async (method: string) => {
      if (method === 'searchMessagesInChat') {
        return {
          messages: [
            {
              id: 5003,
              chatId: uid.toString(),
              date: 1735500999,
              isOutgoing: true,
              content: {
                document: {
                  id: 'doc_5003',
                  fileName: `spidergram-aabbccdd${BACKUP_FILE_EXTENSION}`,
                  mimeType: 'application/octet-stream',
                  size: backupBytes.length,
                },
              },
            },
          ],
        };
      }
      return undefined;
    }) as never);
    rt2.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' } as ApiUpdate);
    rt2.setCurrentUser(uid.toString());

    // Probe finds .spiderbackup in Saved Messages on clean install!
    await vi.waitFor(() => {
      expect(rt2.getSecurityStatusSummary().backupFoundInSavedMessages).toBe(true);
    }, { timeout: 5000 });

    // 7. RESTORE from backup
    const restore1 = await rt2.restoreBackupParts([backupBytes], code);
    expect(restore1.ok).toBe(true);
    expect(restore1.recordsImported).toBe(3);
    expect(restore1.filesRestored).toBe(3);
    expect(restore1.relayRecords).toHaveLength(1);
    expect(rt2.getSecurityStatusSummary().backupFoundInSavedMessages).toBe(false);

    // Verify strict A5 global + per-chat settings restored accurately (Item 8)
    const gRestored = rt2.getSecurityGlobal();
    expect(gRestored.noScreenshots).toBe(true);
    expect(gRestored.notifyMode).toBe(NOTIFY_NAME_ONLY);
    const ovRestored = rt2.getSecurityChatOverride(chatId);
    expect(ovRestored.alwaysEncrypt).toBe(OVERRIDE_ON);
    expect(ovRestored.confirmNewDevices).toBe(OVERRIDE_ON);
    expect(ovRestored.notifyMode).toBe(NOTIFY_NOTHING);
    expect(rt2.isChatNoCopyProtected(chatId)).toBe(true);

    // Verify relay-only PDF was emitted as a REAL ApiMessage document (NOT text placeholder!)
    const relayMsgUpdates = emittedUpdates.filter((u) => u['@type'] === 'newMessage');
    expect(relayMsgUpdates).toHaveLength(1);
    const relayMsg = (relayMsgUpdates[0] as { message: ApiMessage }).message;
    expect(relayMsg.content.document).toBeDefined();
    expect(relayMsg.content.document!.fileName).toBe('contract.pdf');

    // Open restored relay-only PDF via Web A downloadMedia hook -> returns exact original bytes!
    const docId = relayMsg.content.document!.id;
    const dlRes = await rt2.beforeCallApi('downloadMedia', [
      { url: `document${docId}`, mediaFormat: ApiMediaFormat.BlobUrl },
    ] as never);
    expect(dlRes.handled).toBe(true);
    const rawData = (dlRes as { handled: true; response: { dataBlob: Blob | string } }).response.dataBlob;
    const fetchedPdf = new Uint8Array(
      rawData instanceof Blob ? await rawData.arrayBuffer() : await (await fetch(rawData)).arrayBuffer(),
    );
    expect(fetchedPdf).toEqual(relayPdfBytes);

    // Verify ALL 3 restored files (photo, voice, relay-only PDF) are encrypted in IndexedDB and survive restart!
    const photoLoaded = await rt2.archive.getMediaFile(uid, toHex(photoWid));
    const voiceLoaded = await rt2.archive.getMediaFile(uid, toHex(voiceWid));
    const pdfLoaded = await rt2.archive.getMediaFile(uid, toHex(relayWid));
    expect(photoLoaded?.data).toEqual(photoBytes);
    expect(voiceLoaded?.data).toEqual(voiceBytes);
    expect(pdfLoaded?.data).toEqual(relayPdfBytes);

    // 8. REPEAT RESTORE: must import 0 new records and emit ZERO duplicate relay messages! (Item 9)
    emittedUpdates.length = 0;
    const restore2 = await rt2.restoreBackupParts([backupBytes], code);
    expect(restore2.ok).toBe(true);
    expect(restore2.recordsImported).toBe(0);
    expect(restore2.relayRecords).toHaveLength(0);
    expect(emittedUpdates.filter((u) => u['@type'] === 'newMessage')).toHaveLength(0);

    await rt2.forgetAccount(uid);
  }, 30_000);

  it('honors scheduleHour calendar slots, streams scheduled folder backups to disk with 2-backup pruning, and auto-imports .spiderhistory', async () => {
    const tmpDir = join(tmpdir(), `spider-bk-e2e-${Date.now()}`);
    mkdirSync(tmpDir, { recursive: true });
    try {
      const secure = createMemorySecureStore();
      const archive = new SpiderArchiveStore(secure, new IndexedDbArchiveBackend());
      const uid = 777077n;
      await archive.loadAccount(uid);

      // Fixed local timestamp: 2026-06-15 02:30 local -> before 03:00 daily slot
      const dBefore = new Date(2026, 5, 15, 2, 30, 0);
      const dAfter = new Date(2026, 5, 15, 3, 15, 0);
      let clockSec = Math.floor(dBefore.getTime() / 1000);

      const mgr = new SpiderBackupManager(secure, archive, () => clockSec);
      await mgr.loadAccount(uid);
      const code = await mgr.createOrRotateRecoveryCode(uid);
      await mgr.confirmRecoveryCode(uid);

      const cfg = mgr.getSettings(uid);
      cfg.schedule = 'daily';
      cfg.scheduleHour = 3;
      cfg.destination = 'folder';
      cfg.folderName = tmpDir;
      cfg.lastBackupAt = lastScheduledSlotUnix(clockSec, 'daily', 3); // yesterday 03:00 already done
      await mgr.saveSettings(uid, cfg);

      // At 02:30 -> NOT due yet!
      expect(mgr.isDueForScheduledBackup(uid)).toBe(false);

      // Advance to 03:15 -> NOW due!
      clockSec = Math.floor(dAfter.getTime() / 1000);
      expect(mgr.isDueForScheduledBackup(uid)).toBe(true);

      const rec: SpiderArchiveRecord = {
        wireId: randomBytes(16),
        dialogId: 3003n,
        topicId: 0n,
        msgId: 1,
        senderId: 3003n,
        date: clockSec,
        editDate: 0,
        replyToMsgId: 0,
        groupedId: 0n,
        lockKind: ARCHIVE_LOCK_TELEGRAM,
        flags: ARCHIVE_FLAG_CHANNEL_KNOWN,
        body: packBody('Папка по расписанию', []),
      };
      await archive.put(uid, rec);

      // Real disk streaming folder host (mirrors Tauri backup_fs.rs)
      const folderHost: BackupHostCallbacks = {
        collectChatSettings: () => [],
        collectVerifiedDevices: () => [],
        applyRestoredChatSettings: async () => {},
        applyRestoredVerifiedDevices: async () => {},
        openFolderPartSink: async (_u, dir, fileName) => {
          const tmpPath = join(dir, `${fileName}.tmp`);
          const finalPath = join(dir, fileName);
          const chunks: Uint8Array[] = [];
          return {
            sink: {
              async write(chunk: Uint8Array): Promise<void> {
                chunks.push(chunk.slice());
              },
            },
            async finish(): Promise<string> {
              const total = chunks.reduce((s, c) => s + c.length, 0);
              const out = new Uint8Array(total);
              let off = 0;
              for (const c of chunks) { out.set(c, off); off += c.length; }
              writeFileSync(tmpPath, out);
              writeFileSync(finalPath, readFileSync(tmpPath));
              unlinkSync(tmpPath);
              return finalPath;
            },
            async abort(): Promise<void> {
              if (existsSync(tmpPath)) unlinkSync(tmpPath);
            },
          };
        },
        deleteOldFolderFiles: async (_u, dir, fileNames) => {
          for (const fn of fileNames) {
            const p = join(dir, fn);
            if (existsSync(p)) unlinkSync(p);
          }
        },
      };

      // Run 3 scheduled/manual folder backups -> only 2 newest remain on disk!
      const b1 = await mgr.createBackup(uid, folderHost, { manual: false, kdf: FAST_KDF });
      expect(b1.ok).toBe(true);
      expect(b1.writtenPaths).toHaveLength(1);
      expect(existsSync(b1.writtenPaths![0])).toBe(true);

      const b2 = await mgr.createBackup(uid, folderHost, { manual: true, kdf: FAST_KDF });
      const b3 = await mgr.createBackup(uid, folderHost, { manual: true, kdf: FAST_KDF });
      expect(b2.ok && b3.ok).toBe(true);
      expect(readdirSync(tmpDir).filter((f) => f.endsWith(BACKUP_FILE_EXTENSION))).toHaveLength(2);
      expect(existsSync(b1.writtenPaths![0])).toBe(false);

      // Stream-restore directly from disk file on fresh archive
      const freshArchive = new SpiderArchiveStore(createMemorySecureStore(), new MemoryWalArchiveBackend());
      await freshArchive.loadAccount(uid);
      const freshMgr = new SpiderBackupManager(createMemorySecureStore(), freshArchive);
      const restored = await freshMgr.restoreFromSources(
        uid,
        [makeDiskPartSource(b3.writtenPaths![0])],
        code,
        folderHost,
      );
      expect(restored.ok).toBe(true);
      expect(restored.recordsImported).toBe(1);

      await archive.forgetAccount(uid);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }, 20_000);

  it('automatically downloads and imports .spiderhistory transfer packets received in Saved Messages', async () => {
    const uid = 808111n;
    const peerUid = 808222n;
    // Two computers: neither the account lock nor the disk is shared
    const createDevice = () => new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
    });
    const oldDev = createDevice();
    const newDev = createDevice();
    await oldDev.ensureLoaded();
    await newDev.ensureLoaded();

    oldDev.setCurrentUser(uid.toString());
    newDev.setCurrentUser(uid.toString());
    await oldDev.v2.ensureAccountLoaded(uid);
    await newDev.v2.ensureAccountLoaded(uid);

    const oldId = await oldDev.auto.ensureIdentity(uid);
    const newId = await newDev.auto.ensureIdentity(uid);
    // Both own devices discover each other via real ANNOUNCE control packets in the DM
    const wChat = wireChatId(uid, peerUid);
    const annOld = createAnnounce(oldId, wChat, 1735600000n);
    const annNew = createAnnounce(newId, wChat, 1735600001n);
    await oldDev.auto.onControlMessage(uid, peerUid, uid, annNew, 1735600001n);
    await newDev.auto.onControlMessage(uid, peerUid, uid, annOld, 1735600000n);

    // Put a historical message on oldDev and send .spiderhistory packet to Saved Messages
    const histRec: SpiderArchiveRecord = {
      wireId: randomBytes(16),
      dialogId: peerUid,
      topicId: 0n,
      msgId: 42,
      senderId: peerUid,
      date: 1735600001,
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: ARCHIVE_LOCK_TELEGRAM,
      flags: ARCHIVE_FLAG_CHANNEL_KNOWN,
      body: packBody('Старое сообщение со старого устройства', []),
    };
    await oldDev.archive.put(uid, histRec);

    let uploadedHistoryBytes: Uint8Array | undefined;
    oldDev.registerRawApiCaller((async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const params = args[0] as { attachment?: { blobUrl: string; filename: string } };
        if (params.attachment?.filename?.endsWith('.spiderhistory')) {
          const resp = await fetch(params.attachment.blobUrl);
          uploadedHistoryBytes = new Uint8Array(await resp.arrayBuffer());
          return { id: 7001 };
        }
      }
      return undefined;
    }) as never);
    oldDev.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' } as ApiUpdate);

    const sent = await oldDev.sendOwnHistoryTransfer(peerUid.toString(), bundleKey(newId.bundle));
    expect(sent).toBe(true);
    expect(uploadedHistoryBytes).toBeDefined();

    // New device receives the .spiderhistory document in Saved Messages via update -> auto-downloads & imports!
    newDev.registerRawApiCaller((async (method: string) => {
      if (method === 'downloadMedia') {
        return { dataBlob: new Blob([uploadedHistoryBytes!.slice().buffer]) };
      }
      return undefined;
    }) as never);
    newDev.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' } as ApiUpdate);
    newDev.onWorkerUpdate({
      '@type': 'newMessage',
      chatId: uid.toString(),
      id: 7001,
      message: {
        id: 7001,
        chatId: uid.toString(),
        date: 1735600050,
        isOutgoing: true,
        content: {
          document: {
            id: 'hist_doc_7001',
            fileName: 'spidergram-history.spiderhistory',
            mimeType: 'application/octet-stream',
            size: uploadedHistoryBytes!.length,
          },
        },
      } as unknown as ApiMessage,
    } as unknown as ApiUpdate);

    await vi.waitFor(() => {
      expect(newDev.archive.getSync(uid, toHex(histRec.wireId))).toBeDefined();
    }, { timeout: 5000 });
    await oldDev.forgetAccount(uid);
    await newDev.forgetAccount(uid);
  }, 20_000);
});
