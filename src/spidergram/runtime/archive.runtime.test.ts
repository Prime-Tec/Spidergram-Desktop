import 'fake-indexeddb/auto';

import { describe, expect, it } from 'vitest';

import type { ApiMessage } from '../../api/types';
import { CONTEXT_MESSAGE, sealEnvelope, wireChatId } from '../core/codec';
import { packBody } from '../core/formats';
import { wireIdBytes, wireIdHex } from '../core/relayCodec';
import { spidergramRuntime } from './spidergramRuntime';

describe('A3 Runtime Archive Integration', () => {
  it('restores message from archive after chat key is deleted, skips view-once media, and deletes on server update', async () => {
    const uid = 44404n;
    const peerUid = 55505n;
    const chatId = peerUid.toString();

    await spidergramRuntime.ensureLoaded();
    spidergramRuntime.setCurrentUser(uid.toString());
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
    await new Promise((r) => setTimeout(r, 20));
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
    await new Promise((r) => setTimeout(r, 20));
    expect(spidergramRuntime.archive.hasSync(uid, wireIdHex(wireOnce))).toBe(false);

    // Server deleteMessages update removes msg 501 from archive
    spidergramRuntime.onWorkerUpdate({
      '@type': 'deleteMessages',
      chatId,
      ids: [501],
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(spidergramRuntime.archive.hasSync(uid, wireIdHex(wire))).toBe(false);
    expect(wireIdBytes(wire).length).toBe(16);

    await spidergramRuntime.forgetAccount(uid);
  });
});
