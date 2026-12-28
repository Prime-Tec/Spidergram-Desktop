import 'fake-indexeddb/auto';

import { describe, expect, it, vi } from 'vitest';

import type { ApiMessage, ApiUpdate } from '../../api/types';
import { CONTEXT_MESSAGE, sealEnvelope, wireChatId } from '../core/codec';
import { packBody } from '../core/formats';
import { wireIdBytes, wireIdHex } from '../core/relayCodec';
import { SpidergramDesktopRuntime, spidergramRuntime } from './spidergramRuntime';

describe('A3 Runtime Archive Integration', () => {
  it('restores message from archive after chat key is deleted, skips view-once media, and deletes on server update', async () => {
    const uid = 44404n;
    const peerUid = 55505n;
    const chatId = peerUid.toString();

    await spidergramRuntime.ensureLoaded();
    spidergramRuntime.setCurrentUser(uid.toString());
    await spidergramRuntime.v2.ensureAccountLoaded(uid);
    await spidergramRuntime.archive.loadAccount(uid);

    const key = await spidergramRuntime.keyStore.generate(uid, peerUid);
    const wChat = wireChatId(uid, peerUid);
    const wire = sealEnvelope(
      key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, peerUid,
      packBody('Секретный текст переживёт удаление ключа', []),
      false, false,
    );

    const msg1: ApiMessage = {
      id: 501,
      chatId,
      date: 1735200000,
      isOutgoing: false,
      senderId: chatId,
      content: { text: { text: wire } },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(msg1)).toBe(true);
    expect(msg1.content.text?.text).toBe('Секретный текст переживёт удаление ключа');
    await spidergramRuntime.archive.flush(uid);
    expect(spidergramRuntime.archive.hasSync(uid, wireIdHex(wire))).toBe(true);

    // Delete chat key (simulates 90-day key expiry / v2 ephemeral key wipe)
    await spidergramRuntime.keyStore.removeChat(uid, peerUid);
    expect(spidergramRuntime.keyStore.byKeyId(uid, key.keyId)).toBeUndefined();

    // Reload from server (cache cleared / resetMessages / jump to message)
    const msgReloaded: ApiMessage = {
      id: 501,
      chatId,
      date: 1735200000,
      isOutgoing: false,
      senderId: chatId,
      content: { text: { text: wire } },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(msgReloaded)).toBe(true);
    expect(msgReloaded.content.text?.text).toBe('Секретный текст переживёт удаление ключа');

    // View-once media (ttlSeconds > 0) must NEVER be archived
    const key2 = await spidergramRuntime.keyStore.generate(uid, peerUid);
    const wireOnce = sealEnvelope(
      key2.aeadKey, key2.keyId, CONTEXT_MESSAGE, wChat, peerUid,
      packBody('Одноразовое фото', []),
      false, false,
    );
    const msgOnce: ApiMessage = {
      id: 502,
      chatId,
      date: 1735200010,
      isOutgoing: false,
      senderId: chatId,
      content: { text: { text: wireOnce }, ttlSeconds: 2147483647 },
    };
    expect(spidergramRuntime.decryptApiMessageInPlace(msgOnce)).toBe(true);
    await spidergramRuntime.archive.flush(uid);
    expect(spidergramRuntime.archive.hasSync(uid, wireIdHex(wireOnce))).toBe(false);

    // Server deleteMessages update removes msg 501 from archive
    spidergramRuntime.onWorkerUpdate({
      '@type': 'deleteMessages',
      chatId,
      ids: [501],
    });
    await spidergramRuntime.archive.flush(uid);
    expect(spidergramRuntime.archive.hasSync(uid, wireIdHex(wire))).toBe(false);
    expect(wireIdBytes(wire).length).toBe(16);

    await spidergramRuntime.forgetAccount(uid);
  });

  it('preserves topicId, replyToMsgId, date and non-RELAY_ONLY status on offline edit of Telegram message and replaces relay-only edit without duplicates', async () => {
    const uid = 44405n;
    const forumWebChatId = '-1001234567890';
    const forumDialogId = -1234567890n;
    const topicId = 777n;
    const replyToId = 15;
    const origDate = 1735210000;

    const rt = new SpidergramDesktopRuntime();
    await rt.ensureLoaded();
    rt.setCurrentUser(uid.toString());
    await rt.v2.ensureAccountLoaded(uid);
    await rt.archive.loadAccount(uid);
    vi.spyOn(rt.relay, 'sendItem').mockResolvedValue(true);
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });

    const key = await rt.keyStore.generate(uid, forumDialogId);
    const wChat = wireChatId(uid, forumDialogId);
    const origWire = sealEnvelope(
      key.aeadKey, key.keyId, CONTEXT_MESSAGE, wChat, uid,
      packBody('Оригинал в теме форума', []),
      false, false,
    );

    const incoming: ApiMessage = {
      id: 42,
      chatId: forumWebChatId,
      date: origDate,
      isOutgoing: true,
      senderId: uid.toString(),
      replyInfo: { type: 'message', isForumTopic: true, replyToTopId: Number(topicId), replyToMsgId: replyToId },
      content: { text: { text: origWire } },
    };
    expect(rt.decryptApiMessageInPlace(incoming)).toBe(true);
    await rt.archive.flush(uid);

    // 1. Go offline and edit the Telegram message #42
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
    const chatObj = { id: forumWebChatId, type: 'chatTypeSuperGroup', title: 'Forum' };
    await rt.beforeCallApi('editMessage', [{
      chat: chatObj as never,
      message: incoming,
      text: 'Исправленный текст офлайн',
    }]);
    await rt.archive.flush(uid);

    const editedRec = await rt.archive.findByDialogMsg(uid, forumDialogId, 42);
    expect(editedRec).toBeDefined();
    expect(editedRec!.topicId).toBe(topicId);
    expect(editedRec!.replyToMsgId).toBe(replyToId);
    expect(editedRec!.date).toBe(origDate);
    expect(editedRec!.msgId).toBe(42);
    expect(editedRec!.flags & 1).toBe(0); // MUST NOT be marked RELAY_ONLY

    // 2. Also send a genuine relay-only message in topic 777 replying to #15 while offline, then edit it
    const emitted: ApiUpdate[] = [];
    rt.registerUpdateEmitter((u) => emitted.push(u));
    await rt.beforeCallApi('sendMessage', [{
      chat: chatObj as never,
      text: 'Офлайн сообщение в теме',
      threadId: Number(topicId),
      replyInfo: { type: 'message', isForumTopic: true, replyToTopId: Number(topicId), replyToMsgId: replyToId },
    }]);
    await rt.archive.flush(uid);
    const relayNewUpdate = emitted.find((u) => u['@type'] === 'newMessage') as { message?: ApiMessage } | undefined;
    expect(relayNewUpdate?.message).toBeDefined();
    const relayMsg = relayNewUpdate!.message!;
    expect(Number.isInteger(relayMsg.id)).toBe(false); // fractional relay UI id

    await rt.beforeCallApi('editMessage', [{
      chat: chatObj as never,
      message: relayMsg,
      text: 'Офлайн сообщение после правки',
    }]);
    await rt.archive.flush(uid);

    // Archive must contain exactly 2 records for this chat: TG msg 42 + single edited relay-only msg (no orphan old wire!)
    const allRecs = (await rt.archive.exportRecords(uid)).filter((r) => r.dialogId === forumDialogId);
    expect(allRecs).toHaveLength(2);
    const relayArchiveRec = allRecs.find((r) => r.msgId === 0);
    expect(relayArchiveRec).toBeDefined();
    expect(relayArchiveRec!.topicId).toBe(topicId);
    expect(relayArchiveRec!.replyToMsgId).toBe(replyToId);
    expect(relayArchiveRec!.flags & 1).toBe(1);

    // 3. Backup & restore on fresh instance: TG msg 42 MUST NOT duplicate as relay; relay-only msg restores ONCE into topic 777 with reply #15
    const code = await rt.backup.createOrRotateRecoveryCode(uid);
    const { SpiderBackupManager } = await import('../engine/backup');
    const { createMemorySecureStore } = await import('../core/keys');
    const { MemoryWalArchiveBackend, SpiderArchiveStore } = await import('../engine/archive');
    const freshStore = createMemorySecureStore();
    const freshArchive = new SpiderArchiveStore(freshStore, new MemoryWalArchiveBackend());
    const freshBackup = new SpiderBackupManager(freshStore, freshArchive);
    const hostCallbacks = {
      collectChatSettings: () => [],
      collectVerifiedDevices: () => [],
      applyRestoredChatSettings: async () => {},
      applyRestoredVerifiedDevices: async () => {},
      deliverToSavedMessages: async () => 9999,
    };
    const created = await rt.backup.createBackup(uid, hostCallbacks, { manual: true });
    expect(created.ok).toBe(true);
    expect(created.parts.length).toBeGreaterThan(0);

    const restored = await freshBackup.restoreFromParts(
      uid,
      created.parts.map((p) => p.bytes),
      code,
      hostCallbacks,
    );
    expect(restored.errorMessage).toBeUndefined();
    expect(restored.ok).toBe(true);
    expect(restored.recordsImported).toBe(2);
    // ONLY the genuine relay-only message appears in relayRecords; TG msg #42 is NOT duplicated!
    expect(restored.relayRecords).toHaveLength(1);
    expect(restored.relayRecords[0].topicId).toBe(topicId);
    expect(restored.relayRecords[0].replyToMsgId).toBe(replyToId);
    expect(restored.relayRecords[0].msgId).toBe(0);

    await rt.forgetAccount(uid);
  }, 15000);
});
