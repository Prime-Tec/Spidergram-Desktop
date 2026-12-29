import { beforeEach, describe, expect, it, vi } from 'vitest';

const screenProtectionCalls: boolean[] = [];

vi.mock('../desktop/bridge', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../desktop/bridge')>();
  return {
    ...actual,
    setWindowScreenProtection: vi.fn(async (enabled: boolean) => {
      screenProtectionCalls.push(enabled);
    }),
  };
});

import type { ApiMessage } from '../../api/types';
import { CONTEXT_MESSAGE, sealEnvelope, wireChatId } from '../core/codec';
import {
  defaultSecurityGlobal,
  NOTIFY_NAME_AND_TEXT,
  NOTIFY_NAME_ONLY,
  NOTIFY_NOTHING,
} from '../engine/securityPrefs';
import { spidergramRuntime } from './spidergramRuntime';

describe('A5 Runtime Enforcement (alwaysEncrypt, noScreenshots lifecycle, 3 notification modes)', () => {
  beforeEach(async () => {
    screenProtectionCalls.length = 0;
    spidergramRuntime.setCurrentUser('1001');
    await spidergramRuntime.ensureLoaded();
    await spidergramRuntime.forgetAccount(1001n);
    spidergramRuntime.setCurrentUser('1001');
    await spidergramRuntime.ensureLoaded();
    await spidergramRuntime.v2.ensureAccountLoaded(1001n);
  });

  it('alwaysEncrypt blocks unlocking the lock and blocks plaintext when key is absent', async () => {
    const chatId = '2002';
    // Enable encryption with a key first
    await spidergramRuntime.auto.enableChat(1001n, 2002n, true);
    await spidergramRuntime.setSecurityGlobal({
      ...defaultSecurityGlobal(),
      alwaysEncrypt: true,
    });

    // Attempting to toggle off the lock MUST be refused
    const res = await spidergramRuntime.toggleChatEncryption(chatId);
    expect(res.ok).toBe(false);
    expect(res.blockedByAlwaysEncrypt).toBe(true);
    expect(spidergramRuntime.shouldBlockPlaintext(chatId)).toBe(true);

    // Even if key is removed while auto is enabled -> fail-closed blocks plaintext!
    await spidergramRuntime.keyStore.removeChat(1001n, 2002n);
    expect(spidergramRuntime.shouldBlockPlaintext(chatId)).toBe(true);
    expect(spidergramRuntime.getEffectiveSendingKey(1001n, 2002n)).toBeUndefined();
  });

  it('noScreenshots enables SetWindowDisplayAffinity in encrypted chat and ALWAYS clears it on leaving', async () => {
    const encChatId = '2002';
    const plainChatId = '3003';
    await spidergramRuntime.auto.enableChat(1001n, 2002n, true);
    await spidergramRuntime.setSecurityGlobal({
      ...defaultSecurityGlobal(),
      noScreenshots: true,
    });

    screenProtectionCalls.length = 0;
    spidergramRuntime.setOpenChat(encChatId);
    expect(screenProtectionCalls[screenProtectionCalls.length - 1]).toBe(true);

    // Switching to an ordinary chat MUST clear screen protection back to false!
    spidergramRuntime.setOpenChat(plainChatId);
    expect(screenProtectionCalls[screenProtectionCalls.length - 1]).toBe(false);

    // Switching back to encrypted chat re-enables, and closing chat (undefined) clears!
    spidergramRuntime.setOpenChat(encChatId);
    expect(screenProtectionCalls[screenProtectionCalls.length - 1]).toBe(true);
    spidergramRuntime.setOpenChat(undefined);
    expect(screenProtectionCalls[screenProtectionCalls.length - 1]).toBe(false);
  });

  it('enforces all 3 notification modes (Name+Text default, Name only, Nothing)', async () => {
    const chatId = '2002';
    await spidergramRuntime.auto.enableChat(1001n, 2002n, true);
    const key = spidergramRuntime.keyStore.keysForChat(1001n, 2002n)[0]!;
    const realWire = sealEnvelope(
      key.aeadKey,
      key.keyId,
      CONTEXT_MESSAGE,
      wireChatId(1001n, 2002n),
      2002n,
      new TextEncoder().encode('Секретный текст'),
    );
    const ordinaryMsg: Partial<ApiMessage> = {
      id: 50,
      chatId,
      date: 1_700_000_000,
      content: { text: { text: 'Обычное сообщение без шифрования' } },
    };
    const encryptedWireMsg: Partial<ApiMessage> = {
      id: 51,
      chatId,
      content: { text: { text: realWire } },
    };

    // 1. Default = NOTIFY_NAME_AND_TEXT (shows text for decrypted messages, still hides raw ciphertext via sanitize)
    const priv1 = spidergramRuntime.getNotificationPrivacy(chatId, encryptedWireMsg);
    expect(priv1.mode).toBe(NOTIFY_NAME_AND_TEXT);
    expect(priv1.hideIdentity).toBe(false);
    expect(priv1.hideBody).toBe(false);

    // 2. NOTIFY_NAME_ONLY -> hides body ("🔒 Шифрованное сообщение"), keeps sender/chat identity
    await spidergramRuntime.setSecurityGlobal({
      ...defaultSecurityGlobal(),
      notifyMode: NOTIFY_NAME_ONLY,
    });
    const priv2 = spidergramRuntime.getNotificationPrivacy(chatId, encryptedWireMsg);
    expect(priv2.mode).toBe(NOTIFY_NAME_ONLY);
    expect(priv2.hideIdentity).toBe(false);
    expect(priv2.hideBody).toBe(true);
    expect(priv2.replacementBody).toContain('Шифрованное сообщение');

    // 3. NOTIFY_NOTHING -> hides BOTH identity AND body ("Новое сообщение", no name/avatar)
    await spidergramRuntime.setSecurityGlobal({
      ...defaultSecurityGlobal(),
      notifyMode: NOTIFY_NOTHING,
    });
    const priv3 = spidergramRuntime.getNotificationPrivacy(chatId, encryptedWireMsg);
    expect(priv3.mode).toBe(NOTIFY_NOTHING);
    expect(priv3.hideIdentity).toBe(true);
    expect(priv3.hideBody).toBe(true);
    expect(priv3.replacementBody).toBe('Новое сообщение');

    // Ordinary non-encrypted message in an ordinary chat is untouched
    const ordinaryOtherChatMsg: Partial<ApiMessage> = {
      id: 50,
      chatId: '3003',
      content: { text: { text: 'Обычное сообщение без шифрования' } },
    };
    const plainChatPriv = spidergramRuntime.getNotificationPrivacy('3003', ordinaryOtherChatMsg);
    expect(plainChatPriv.isEncrypted).toBe(false);
    expect(plainChatPriv.hideIdentity).toBe(false);

    // Unknown-metadata message in an encrypted chat fails closed under NOTIFY_NOTHING
    const unknownPriv = spidergramRuntime.getNotificationPrivacy(chatId, ordinaryMsg);
    expect(unknownPriv.isEncrypted).toBe(true);
    expect(unknownPriv.hideIdentity).toBe(true);

    // Genuine plaintext message inspected by runtime in an encrypted chat remains untouched
    spidergramRuntime.decryptApiMessageInPlace(ordinaryMsg as ApiMessage);
    const plainPriv = spidergramRuntime.getNotificationPrivacy(chatId, ordinaryMsg);
    expect(plainPriv.isEncrypted).toBe(false);
    expect(plainPriv.hideIdentity).toBe(false);
  });
});
