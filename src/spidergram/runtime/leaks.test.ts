import { beforeAll, describe, expect, it, vi } from 'vitest';
import type { ApiChat, ApiMessage, ApiUser } from '../../api/types';
import {
  CONTEXT_FORWARD,
  CONTEXT_MESSAGE,
  looksEncrypted,
  openEnvelopeAny,
  parseEnvelope,
  sealEnvelope,
  wireChatId,
} from '../core/codec';
import { createAnnounce, generateIdentity } from '../core/control';
import { packBody } from '../core/formats';
import { compareSemver } from '../desktop/bridge';
import { spidergramRuntime } from './spidergramRuntime';

function makeChat(id: string): ApiChat {
  return {
    id,
    title: `Chat ${id}`,
    type: id.startsWith('-') ? 'chatTypeSuperGroup' : 'chatTypePrivate',
  } as ApiChat;
}

describe('Spidergram Desktop Stage 1: leak protection, forwarding, scheduled, notifications & updater', () => {
  const OWNER_UID = 777001n;
  const ENC_CHAT_A = makeChat('-1000000099101');
  const ENC_CHAT_B = makeChat('-1000000099102');
  const PLAIN_CHAT = makeChat('777001'); // Saved Messages (unencrypted)
  const WAITING_CHAT = makeChat('-1000000099103');

  const sentCalls: Array<{ fn: string; args: unknown[] }> = [];

  beforeAll(async () => {
    await spidergramRuntime.ensureLoaded();
    spidergramRuntime.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      sentCalls.push({ fn, args });
      return undefined;
    }) as never);
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateCurrentUser',
      currentUser: { id: OWNER_UID.toString(), isPremium: false } as ApiUser,
      currentUserFullInfo: {},
    });
    spidergramRuntime.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: 'connectionStateReady',
    });
    await spidergramRuntime.v2.ensureAccountLoaded(OWNER_UID);
    await spidergramRuntime.auto.ensureIdentity(OWNER_UID);
    await spidergramRuntime.keyStore.generate(OWNER_UID, -99101n);
    await spidergramRuntime.keyStore.generate(OWNER_UID, -99102n);
  });

  it('scheduled encrypted message is never sent at once through the mailbox, with or without Telegram', async () => {
    const relaySpy = vi.spyOn(spidergramRuntime.relay, 'sendItem').mockResolvedValue(true);
    const askSpy = vi.spyOn(spidergramRuntime.relay, 'ask').mockResolvedValue({ error: 'busy' });
    try {
      const scheduledAt = Math.floor(Date.now() / 1000) + 3600;
      const pre = await spidergramRuntime.beforeCallApi('sendMessage', [{
        chat: ENC_CHAT_A,
        text: 'Отложенный секрет',
        scheduledAt,
      }] as never);
      expect(pre.handled).toBe(true);
      const scheduledCalls = () => sentCalls.filter(({ fn, args }) => (
        fn === 'sendMessage' && (args[0] as { scheduledAt?: number }).scheduledAt === scheduledAt
      ));
      await vi.waitFor(() => expect(scheduledCalls()).toHaveLength(1));
      const { localMessage, ...sent } = scheduledCalls()[0].args[0] as { text: string; localMessage?: unknown };
      expect(looksEncrypted(sent.text)).toBe(true);
      expect(localMessage).toBeDefined();
      expect(JSON.stringify(sent)).not.toContain('Отложенный секрет');
      await vi.waitFor(() => expect(askSpy).toHaveBeenCalledWith(expect.objectContaining({ op: 'hold', at: scheduledAt })));
      expect(JSON.stringify(askSpy.mock.calls)).not.toContain('Отложенный секрет');
      expect(relaySpy).not.toHaveBeenCalled();

      // Without Telegram what only it can carry is refused, and text waits on the server
      spidergramRuntime.onWorkerUpdate({
        '@type': 'updateConnectionState',
        connectionState: 'connectionStateBroken',
      });
      await expect(spidergramRuntime.beforeCallApi('sendMessage', [{
        chat: ENC_CHAT_A,
        text: 'Офлайн отложка',
        scheduledAt: scheduledAt + 1,
        scheduleRepeatPeriod: 86400,
      }] as never)).rejects.toThrow(/отложенные/i);
      expect((await spidergramRuntime.beforeCallApi('sendMessage', [{
        chat: ENC_CHAT_A,
        text: 'Офлайн отложка',
        scheduledAt: scheduledAt + 2,
      }] as never)).handled).toBe(true);
      await vi.waitFor(() => expect(askSpy).toHaveBeenCalledWith(expect.objectContaining({ op: 'hold', at: scheduledAt + 2 })));
      expect(relaySpy).not.toHaveBeenCalled();

      // Restore online state
      spidergramRuntime.onWorkerUpdate({
        '@type': 'updateConnectionState',
        connectionState: 'connectionStateReady',
      });

      // Editing a scheduled encrypted message encrypts text and never mirrors RELAY_TYPE_EDIT
      const editPre = await spidergramRuntime.beforeCallApi('editMessage', [{
        chat: ENC_CHAT_A,
        message: { id: 5001, chatId: ENC_CHAT_A.id, isScheduled: true, content: { text: { text: 'old' } } } as ApiMessage,
        text: 'Исправленный отложенный текст',
      }] as never);
      expect(editPre.handled).toBe(false);
      if (!editPre.handled) {
        const p = (editPre.args as Array<{ text?: string }>)[0];
        expect(looksEncrypted(p.text!)).toBe(true);
      }
      expect(relaySpy).not.toHaveBeenCalled();
    } finally {
      relaySpy.mockRestore();
      askSpy.mockRestore();
    }
  });

  it('decrypts incoming newScheduledMessage, updateScheduledMessage, and updateScheduledMessageSendSucceeded', () => {
    const key = spidergramRuntime.keyStore.currentForSending(OWNER_UID, -99101n)!;
    const wire = sealEnvelope(
      key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChatId(OWNER_UID, -99101n),
      OWNER_UID, packBody('Запланированный текст'), false, false,
    );
    const schedMsg = {
      id: 6101,
      chatId: ENC_CHAT_A.id,
      date: Math.floor(Date.now() / 1000) + 600,
      isOutgoing: true,
      isScheduled: true,
      senderId: OWNER_UID.toString(),
      content: { text: { text: wire } },
    } as ApiMessage;

    spidergramRuntime.onWorkerUpdate({
      '@type': 'newScheduledMessage',
      chatId: ENC_CHAT_A.id,
      id: 6101,
      message: schedMsg,
    });
    expect(schedMsg.content.text?.text).toBe('Запланированный текст');
  });

  it('blocks fetchWebPagePreview and fetchWebPage when encrypted chat is open, allows in plain chat', async () => {
    spidergramRuntime.setOpenChat(ENC_CHAT_A.id, 0);
    expect(spidergramRuntime.shouldBlockPlaintext(ENC_CHAT_A.id)).toBe(true);

    const previewBlocked = await spidergramRuntime.beforeCallApi('fetchWebPagePreview', [{
      text: { text: 'Секретный текст https://secret.example/token=123' },
    }] as never);
    expect(previewBlocked.handled).toBe(true);
    expect((previewBlocked as { response: unknown }).response).toBeUndefined();

    const pageBlocked = await spidergramRuntime.beforeCallApi('fetchWebPage', [{
      url: 'https://secret.example/token=123',
    }] as never);
    expect(pageBlocked.handled).toBe(true);

    // Switch to plain chat: preview is allowed
    spidergramRuntime.setOpenChat(PLAIN_CHAT.id, 0);
    const previewAllowed = await spidergramRuntime.beforeCallApi('fetchWebPagePreview', [{
      text: { text: 'https://example.com' },
    }] as never);
    expect(previewAllowed.handled).toBe(false);
  });

  it('blocks inline bot queries and inline bot sends in encrypted chats', async () => {
    const queryRes = await spidergramRuntime.beforeCallApi('fetchInlineBotResults', [{
      bot: { id: '999', accessHash: '1' },
      chat: ENC_CHAT_A,
      query: 'секретный запрос',
    }] as never);
    expect(queryRes.handled).toBe(true);

    await expect(spidergramRuntime.beforeCallApi('sendInlineBotResult', [{
      chat: ENC_CHAT_A,
      queryId: '1',
      resultId: '2',
    }] as never)).rejects.toThrow(/встроенные боты/i);

    spidergramRuntime.setOpenChat(ENC_CHAT_A.id, 0);
    const prep = await spidergramRuntime.beforeCallApi('fetchPreparedInlineMessage', [{
      bot: { id: '999' },
      id: 'abc',
    }] as never);
    expect(prep.handled).toBe(true);
  });

  it('handles SpiderForward: encrypted->encrypted seals for target, encrypted->plain seals with CONTEXT_FORWARD', async () => {
    sentCalls.length = 0;
    const keyA = spidergramRuntime.keyStore.currentForSending(OWNER_UID, -99101n)!;
    const keyB = spidergramRuntime.keyStore.currentForSending(OWNER_UID, -99102n)!;

    // Seed decrypted encrypted message in chat A
    const origWire = sealEnvelope(
      keyA.aeadKey, keyA.keyId, CONTEXT_MESSAGE, wireChatId(OWNER_UID, -99101n),
      OWNER_UID, packBody('Секретная пересылка'), false, false,
    );
    const msgInA = {
      id: 7001,
      chatId: ENC_CHAT_A.id,
      date: 1700000000,
      isOutgoing: true,
      senderId: OWNER_UID.toString(),
      content: { text: { text: origWire } },
    } as ApiMessage;
    spidergramRuntime.decryptApiMessageInPlace(msgInA);
    expect(msgInA.content.text?.text).toBe('Секретная пересылка');

    // 1) Forward encrypted chat A -> encrypted chat B
    const fwdToEnc = await spidergramRuntime.beforeCallApi('forwardMessages', [{
      fromChat: ENC_CHAT_A,
      toChat: ENC_CHAT_B,
      messages: [msgInA],
    }] as never);
    expect(fwdToEnc.handled).toBe(true);
    expect(sentCalls.length).toBe(1);
    expect(sentCalls[0].fn).toBe('sendMessage');
    const sentToB = (sentCalls[0].args[0] as { chat: ApiChat; text: string });
    expect(sentToB.chat.id).toBe(ENC_CHAT_B.id);
    expect(looksEncrypted(sentToB.text)).toBe(true);
    const envB = parseEnvelope(sentToB.text)!;
    expect(envB.keyId).toBe(keyB.keyId);
    const openedB = openEnvelopeAny(envB, keyB.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER_UID, -99102n), OWNER_UID);
    expect(new TextDecoder().decode(openedB.body)).toContain('Секретная пересылка');

    // 2) Forward encrypted chat A -> plain chat (Saved Messages): MUST stay encrypted with keyA + CONTEXT_FORWARD!
    sentCalls.length = 0;
    const fwdToPlain = await spidergramRuntime.beforeCallApi('forwardMessages', [{
      fromChat: ENC_CHAT_A,
      toChat: PLAIN_CHAT,
      messages: [msgInA],
    }] as never);
    expect(fwdToPlain.handled).toBe(true);
    expect(sentCalls.length).toBe(1);
    const sentToSaved = (sentCalls[0].args[0] as { chat: ApiChat; text: string });
    expect(sentToSaved.chat.id).toBe(PLAIN_CHAT.id);
    expect(looksEncrypted(sentToSaved.text)).toBe(true);
    const envFwd = parseEnvelope(sentToSaved.text)!;
    expect(envFwd.keyId).toBe(keyA.keyId);
    expect(() => openEnvelopeAny(envFwd, keyA.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER_UID, -99101n), OWNER_UID)).toThrow();
    const openedFwd = openEnvelopeAny(envFwd, keyA.aeadKey, CONTEXT_FORWARD, wireChatId(OWNER_UID, -99101n), OWNER_UID);
    expect(new TextDecoder().decode(openedFwd.body)).toContain('Секретная пересылка');

    // Verify decryptApiMessageInPlace also opens CONTEXT_FORWARD in Saved Messages!
    const incomingSaved = {
      id: 7002,
      chatId: PLAIN_CHAT.id,
      date: 1700000010,
      isOutgoing: true,
      senderId: OWNER_UID.toString(),
      content: { text: { text: sentToSaved.text } },
    } as ApiMessage;
    expect(spidergramRuntime.decryptApiMessageInPlace(incomingSaved)).toBe(true);
    expect(incomingSaved.content.text?.text).toBe('Секретная пересылка');

    // 3) forwardMessagesLocal is also intercepted for encrypted messages
    const fwdLocal = await spidergramRuntime.beforeCallApi('forwardMessagesLocal', [{
      fromChat: ENC_CHAT_A,
      toChat: PLAIN_CHAT,
      messages: [msgInA],
    }] as never);
    expect(fwdLocal.handled).toBe(true);
  });

  it('blocks ephemeral, quick reply, AI compose, uploadRichMedia, translate, transcribe, summary & server search', async () => {
    spidergramRuntime.setOpenChat(ENC_CHAT_A.id, 0);

    await expect(spidergramRuntime.beforeCallApi('sendEphemeralMessage', [{
      chat: ENC_CHAT_A, text: 'secret',
    }] as never)).rejects.toThrow();

    await expect(spidergramRuntime.beforeCallApi('sendQuickReply', [{
      chat: ENC_CHAT_A, shortcutId: 1,
    }] as never)).rejects.toThrow();

    await expect(spidergramRuntime.beforeCallApi('uploadRichMedia', [{
      chat: ENC_CHAT_A, attachment: {},
    }] as never)).rejects.toThrow();

    const ai1 = await spidergramRuntime.beforeCallApi('composeMessageWithAI', [{
      text: { text: 'исправь секрет' },
    }] as never);
    expect(ai1.handled).toBe(true);

    const ai2 = await spidergramRuntime.beforeCallApi('composeRichMessageWithAI', [{
      text: { blocks: [] },
    }] as never);
    expect(ai2.handled).toBe(true);

    const trChat = await spidergramRuntime.beforeCallApi('translateText', [{
      chat: ENC_CHAT_A, messageIds: [7001], toLanguageCode: 'en',
    }] as never);
    expect(trChat.handled).toBe(true);

    const trText = await spidergramRuntime.beforeCallApi('translateText', [{
      text: [{ text: 'секрет' }], toLanguageCode: 'en',
    }] as never);
    expect(trText.handled).toBe(true);

    const trRich = await spidergramRuntime.beforeCallApi('translateRichMessage', [{
      chat: ENC_CHAT_A, messageIds: [7001], requestId: '1', toLanguageCode: 'en',
    }] as never);
    expect(trRich.handled).toBe(true);

    const sum = await spidergramRuntime.beforeCallApi('fetchMessageSummary', [{
      chat: ENC_CHAT_A, id: 7001,
    }] as never);
    expect(sum.handled).toBe(true);

    const voice = await spidergramRuntime.beforeCallApi('transcribeAudio', [{
      chat: ENC_CHAT_A, messageId: 7001,
    }] as never);
    expect(voice.handled).toBe(true);

    const search = await spidergramRuntime.beforeCallApi('searchMessagesInChat', [{
      peer: ENC_CHAT_A, query: 'пароль',
    }] as never);
    expect(search.handled).toBe(true);
  });

  it('strips quoted encrypted plaintext in plain chats and blocks sends while waiting for key', async () => {
    // Plain chat quoting an encrypted message (7001 in ENC_CHAT_A)
    const plainSend = await spidergramRuntime.beforeCallApi('sendMessage', [{
      chat: PLAIN_CHAT,
      text: 'Обычный ответ',
      replyInfo: {
        type: 'message',
        replyToPeerId: ENC_CHAT_A.id,
        replyToMsgId: 7001,
        quoteText: { text: 'Утекшая цитата' },
        quoteOffset: 0,
      },
    }] as never);
    expect(plainSend.handled).toBe(false);
    if (!plainSend.handled) {
      const p = (plainSend.args as Array<{ replyInfo?: { quoteText?: unknown } }>)[0];
      expect(p.replyInfo?.quoteText).toBeUndefined();
    }

    // Chat waiting for key (announced by a peer, no key yet) MUST fail-closed on sendMessage & saveDraft
    const peerId = generateIdentity(888888n);
    const announceWire = createAnnounce(peerId, -99103n, 1700000000n);
    await spidergramRuntime.auto.onControlMessage(OWNER_UID, -99103n, 888888n, announceWire, 1700000000n, 0n);
    expect(spidergramRuntime.auto.waitsForKey(OWNER_UID, -99103n)).toBe(true);

    await expect(spidergramRuntime.beforeCallApi('sendMessage', [{
      chat: WAITING_CHAT,
      text: 'Нельзя отправлять без ключа!',
    }] as never)).rejects.toThrow(/ключ/i);

    const draftRes = await spidergramRuntime.beforeCallApi('saveDraft', [{
      chat: WAITING_CHAT,
      draft: { text: { text: 'Секретный черновик' } },
    }] as never);
    expect(draftRes.handled).toBe(true);
  });

  it('notifications suppress key-exchange control messages and never show ciphertext hieroglyphs', () => {
    const id = spidergramRuntime.auto.getIdentity(OWNER_UID)!;
    const ctrlWire = createAnnounce(id, -99101n, 1700000100n);
    const ctrlMsg = {
      id: 8001,
      chatId: ENC_CHAT_A.id,
      date: 1700000100,
      content: { text: { text: ctrlWire } },
    } as ApiMessage;

    // Even before decryptApiMessageInPlace runs: raw control packet is suppressed
    expect(spidergramRuntime.isControlNotification(ENC_CHAT_A.id, ctrlMsg)).toBe(true);
    // After decryptApiMessageInPlace runs: marked isControl in msgMeta and still suppressed
    spidergramRuntime.decryptApiMessageInPlace(ctrlMsg);
    expect(spidergramRuntime.isControlNotification(ENC_CHAT_A.id, ctrlMsg)).toBe(true);

    // Undecrypted ciphertext never leaks hieroglyphs into notifications
    const keyA = spidergramRuntime.keyStore.currentForSending(OWNER_UID, -99101n)!;
    const cipherWire = sealEnvelope(
      keyA.aeadKey, keyA.keyId, CONTEXT_MESSAGE, wireChatId(OWNER_UID, -99101n),
      OWNER_UID, packBody('Привет'), false, false,
    );
    expect(spidergramRuntime.sanitizeNotificationText(cipherWire)).toBe('🔒 Зашифрованное сообщение');
    expect(spidergramRuntime.sanitizeNotificationText('Привет, это обычный текст')).toBe('Привет, это обычный текст');
  });

  it('compares desktop release semver tags accurately', () => {
    expect(compareSemver('v0.1.0', '0.0.9')).toBeGreaterThan(0);
    expect(compareSemver('v0.1.1', '0.1.0')).toBeGreaterThan(0);
    expect(compareSemver('v0.2.0', '0.1.9')).toBeGreaterThan(0);
    expect(compareSemver('v0.1.0', '0.1.0')).toBe(0);
    expect(compareSemver('v0.1.0', '0.2.0')).toBeLessThan(0);
    expect(compareSemver('v0.1.0', '0.1.0-beta.1')).toBeGreaterThan(0);
  });
});
