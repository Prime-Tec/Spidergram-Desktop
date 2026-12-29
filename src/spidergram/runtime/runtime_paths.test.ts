/**
 * End-to-end runtime path checks for message editing, drafts, sends,
 * forwards, polls, media attributes, group roles, and backup-channel routing.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiAttachment, ApiChat, ApiMessage } from '../../api/types';
import { ApiMediaFormat } from '../../api/types';
import { FILE_POLICY_ALL, MEDIA_CATEGORY_COUNT, MEDIA_PHOTOS } from '../core/backupCodec';
import {
  CONTEXT_MESSAGE, looksEncrypted, openEnvelopeAny, parseEnvelope, wireChatId,
} from '../core/codec';
import { unpackBody, unpackMediaDescriptor } from '../core/formats';
import { wireIdHex } from '../core/relayCodec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { defaultSecurityGlobal } from '../engine/securityPrefs';
import { spiderDialogIdToWebChatId } from '../engine/peerId';
import {
  createMemoryAccountLockProvider,
  InMemoryV2Storage,
  SpiderV2Engine,
  VERDICT_APPROVE,
} from '../v2';
import { Mailbox, now } from './laterTestWorld';
import { SpiderBlockedSendError, SpidergramDesktopRuntime } from './spidergramRuntime';

function makePrivateChat(uid: bigint): ApiChat {
  return { id: uid.toString(), title: `Peer ${uid}`, type: 'chatTypePrivate' } as ApiChat;
}

function makeMemoryStore(files: Map<string, string>) {
  return {
    load: (slot: string) => Promise.resolve(files.get(slot)),
    save: (slot: string, value: string) => {
      files.set(slot, value);
      return Promise.resolve();
    },
    remove: (slot: string) => {
      files.delete(slot);
      return Promise.resolve();
    },
    listPrefix: (prefix: string) => Promise.resolve(Array.from(files.keys()).filter((k) => k.startsWith(prefix))),
  };
}

describe('Encrypted runtime path checks', () => {
  const OWNER = 930_001n;
  const PEER = 930_002n;
  const OTHER = 930_003n;
  const peerChat = makePrivateChat(PEER);
  const plainChat = makePrivateChat(OTHER);
  let mailbox: Mailbox;
  let rt: SpidergramDesktopRuntime;
  let storeFiles: Map<string, string>;
  let archiveBackend: MemoryWalArchiveBackend;
  let rawCalls: Array<{ fn: string; args: unknown[] }>;

  async function bootRuntime(
    connectionState: 'connectionStateReady' | 'connectionStateBroken' = 'connectionStateReady',
  ): Promise<SpidergramDesktopRuntime> {
    const next = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: makeMemoryStore(storeFiles),
      archiveBackend,
      relayHttpClient: mailbox.http,
    });
    next.registerUpdateEmitter(() => undefined);
    next.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      rawCalls.push({ fn, args });
      return undefined;
    }) as never);
    next.setCurrentUser(OWNER.toString());
    next.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState });
    await next.ensureLoaded();
    await next.v2.ensureAccountLoaded(OWNER);
    next.v2.noteServerTime(now());
    next.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
    next.onWorkerUpdate({ '@type': 'updateChat', id: plainChat.id, chat: plainChat });
    return next;
  }

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    storeFiles = new Map();
    archiveBackend = new MemoryWalArchiveBackend();
    rawCalls = [];
    rt = await bootRuntime('connectionStateReady');
    await rt.auto.enableChat(OWNER, PEER, true);
  });

  afterEach(async () => {
    rt.relay.stop();
    await rt.v2.shutdownAll();
  });

  it('seals formatted text and attachment edits and rejects unsupported attachment edits', async () => {
    const sendPre = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'Исходный текст' }] as never);
    expect(sendPre.handled).toBe(false);
    const wire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
    const msg: ApiMessage = {
      id: 401,
      chatId: peerChat.id,
      senderId: OWNER.toString(),
      isOutgoing: true,
      date: now(),
      content: { text: { text: wire } },
    };
    rt.decryptApiMessageInPlace(msg);

    // Editing with formatted richMessage must seal rich payload and strip richMessage from outgoing args
    const editRich = await rt.beforeCallApi('editMessage', [{
      chat: peerChat,
      message: msg,
      text: 'Новый текст',
      richMessage: { blocks: [{ type: 'paragraph', text: { type: 'plain', text: 'Содержимое блока' } }] },
    }] as never);
    expect(editRich.handled).toBe(false);
    const outRich = (editRich as { handled: false; args: Array<{ text?: string; richMessage?: unknown }> }).args[0];
    expect(outRich.richMessage).toBeUndefined();
    expect(looksEncrypted(outRich.text || '')).toBe(true);
    expect(JSON.stringify(outRich)).not.toContain('Содержимое блока');
    const key = rt.keyStore.currentForSending(OWNER, PEER)!;
    const openedRich = openEnvelopeAny(parseEnvelope(outRich.text!)!, key.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER, PEER), OWNER);
    expect(unpackBody(openedRich.body).extras.richRaw).toBeDefined();

    // Editing with a replacement attachment must seal the file bytes and descriptor
    const blobUrl = URL.createObjectURL(new Blob([new Uint8Array([1, 2, 3, 4])], { type: 'image/png' }));
    try {
      const editAtt = await rt.beforeCallApi('editMessage', [{
        chat: peerChat,
        message: msg,
        text: 'Замена фото',
        attachment: {
          blobUrl,
          filename: 'photo.png',
          mimeType: 'image/png',
          size: 4,
          previewBlobUrl: 'blob:preview-should-drop',
        } as ApiAttachment,
      }] as never);
      expect(editAtt.handled).toBe(false);
      const outAtt = (editAtt as {
        handled: false;
        args: Array<{ text?: string; attachment?: ApiAttachment; richMessage?: unknown }>;
      }).args[0];
      expect(outAtt.richMessage).toBeUndefined();
      expect(outAtt.attachment?.filename).toBe('spidergram');
      expect(outAtt.attachment?.mimeType).toBe('application/octet-stream');
      expect(outAtt.attachment?.previewBlobUrl).toBeUndefined();
      expect(looksEncrypted(outAtt.text || '')).toBe(true);
      const openedAtt = openEnvelopeAny(parseEnvelope(outAtt.text!)!, key.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER, PEER), OWNER);
      expect(openedAtt.media).toBe(true);
      const desc = unpackMediaDescriptor(openedAtt.body);
      expect(desc?.caption).toBe('Замена фото');
      expect(desc?.fileKey?.length).toBe(32);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }

    // Unsupported attachment edit (cover-only or missing blob) must be refused with a clear message
    await expect(rt.beforeCallApi('editMessage', [{
      chat: peerChat,
      message: msg,
      text: 'Обложка',
      attachment: {
        blobUrl: '',
        filename: 'video.mp4',
        mimeType: 'video/mp4',
        size: 10,
        isFromMessageMedia: true,
        editState: {},
      } as unknown as ApiAttachment,
    }] as never)).rejects.toThrow(/Spidergram/);
  });

  it('decides edit sealing from chat settings and disk archive rather than window memory', async () => {
    // 1. Fresh message without RAM entry in an encrypted chat with alwaysEncrypt enabled
    await rt.setSecurityGlobal({ ...defaultSecurityGlobal(), alwaysEncrypt: true });
    const cachedMsg: ApiMessage = {
      id: 407,
      chatId: peerChat.id,
      senderId: OWNER.toString(),
      isOutgoing: true,
      date: now(),
      content: { text: { text: 'Текст из кэша' } },
    };
    const editAlways = await rt.beforeCallApi('editMessage', [{
      chat: peerChat,
      message: cachedMsg,
      text: 'Правка при обязательном шифровании',
    }] as never);
    expect(editAlways.handled).toBe(false);
    const outAlways = (editAlways as { handled: false; args: Array<{ text?: string }> }).args[0];
    expect(looksEncrypted(outAlways.text || '')).toBe(true);
    expect(outAlways.text).not.toContain('Правка при обязательном шифровании');

    // 2. Message encrypted earlier, persisted in archive, then reopened in a fresh runtime with open lock
    await rt.setSecurityGlobal({ ...defaultSecurityGlobal(), alwaysEncrypt: false });
    const sendPre = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'Архивный текст' }] as never);
    const wire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
    await rt.archive.updateMsgId(OWNER, wireIdHex(wire), PEER, 408);

    rt.relay.stop();
    await rt.v2.shutdownAll();
    rt = await bootRuntime('connectionStateReady');
    // Open lock so chat send mode is plain, while msg 408 exists in disk archive as encrypted
    await rt.toggleChatEncryption(peerChat.id, undefined, peerChat);

    const editArchivedWithOpenLock = await rt.beforeCallApi('editMessage', [{
      chat: peerChat,
      message: {
        id: 408,
        chatId: peerChat.id,
        senderId: OWNER.toString(),
        isOutgoing: true,
        date: now(),
        content: { text: { text: 'Архивный текст' } },
      } as ApiMessage,
      text: 'Обновлённый архивный текст',
    }] as never);
    expect(editArchivedWithOpenLock.handled).toBe(false);
    const outArchived = (editArchivedWithOpenLock as { handled: false; args: Array<{ text?: string }> }).args[0];
    expect(looksEncrypted(outArchived.text || '')).toBe(true);
    expect(outArchived.text).not.toContain('Обновлённый архивный текст');
  });

  it('seals or refuses all adjacent send, draft, forward, and poll content fields', async () => {
    // 1. Draft with richMessage and quoteRich must seal richMessage and clear raw fields
    const draftRich = await rt.beforeCallApi('saveDraft', [{
      chat: peerChat,
      draft: {
        richMessage: { blocks: [{ type: 'paragraph', text: { type: 'plain', text: 'Черновик блока' } }] },
        replyInfo: {
          type: 'message',
          replyToMsgId: 10,
          quoteRich: [{ type: 'plain', text: 'Цитата черновика' }],
          quoteOffset: 0,
          todoItemId: 3,
          pollOption: 'AQ==',
        },
        suggestedPostInfo: { scheduleDate: now() + 3600 },
      },
    }] as never);
    expect(draftRich.handled).toBe(false);
    const outDraft = (draftRich as { handled: false; args: Array<{ draft?: Record<string, any> }> }).args[0].draft!;
    expect(outDraft.richMessage).toBeUndefined();
    expect(outDraft.suggestedPostInfo).toBeUndefined();
    expect(outDraft.replyInfo?.quoteRich).toBeUndefined();
    expect(outDraft.replyInfo?.todoItemId).toBeUndefined();
    expect(outDraft.replyInfo?.pollOption).toBeUndefined();
    expect(looksEncrypted(outDraft.text?.text || '')).toBe(true);
    expect(JSON.stringify(outDraft)).not.toContain('Черновик блока');
    expect(JSON.stringify(outDraft)).not.toContain('Цитата черновика');

    // 2. Send with webPageUrl/webPageMediaSize and reply quoteRich strips unencrypted fields
    const sendWeb = await rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: 'Текст со ссылкой',
      webPageUrl: 'https://private.example/secret',
      webPageMediaSize: 'large',
      replyInfo: {
        type: 'message',
        replyToMsgId: 11,
        quoteRich: [{ type: 'plain', text: 'Богатая цитата' }],
        quoteOffset: 0,
        pollOption: 'AQ==',
        todoItemId: 2,
      },
    }] as never);
    expect(sendWeb.handled).toBe(false);
    const outSend = (sendWeb as { handled: false; args: Array<Record<string, any>> }).args[0];
    expect(outSend.webPageUrl).toBeUndefined();
    expect(outSend.webPageMediaSize).toBeUndefined();
    expect(outSend.replyInfo?.quoteRich).toBeUndefined();
    expect(outSend.replyInfo?.pollOption).toBeUndefined();
    expect(outSend.replyInfo?.todoItemId).toBeUndefined();
    expect(looksEncrypted(outSend.text || '')).toBe(true);
    expect(JSON.stringify(outSend)).not.toContain('private.example');
    expect(JSON.stringify(outSend)).not.toContain('Богатая цитата');

    // 3. Unsupported send fields in encrypted chats are refused with a clear error
    await expect(rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: 'Предложка',
      suggestedPostInfo: { scheduleDate: now() + 3600 },
    }] as never)).rejects.toThrow(/Spidergram/);

    await expect(rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: '',
      poll: {
        summary: {
          id: '1',
          question: { text: 'Вопрос' },
          answers: [{ text: { text: 'Да' }, option: '0' }, { text: { text: 'Нет' }, option: '1' }],
        },
        attachedMedia: { blobUrl: 'blob:poll-media', filename: 'x.jpg', mimeType: 'image/jpeg', size: 4 },
      },
    }] as never)).rejects.toThrow(/Spidergram/);

    await expect(rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: 'Ответ на историю',
      replyInfo: { type: 'story', peerId: PEER.toString(), storyId: 12 },
    }] as never)).rejects.toThrow(/Spidergram/);

    // 4. Forwarding an archived encrypted message after restart into a plain chat keeps it sealed
    const origSend = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'Сообщение для пересылки' }] as never);
    const origWire = ((origSend as { handled: false; args: [{ text: string }] }).args[0]).text;
    await rt.archive.updateMsgId(OWNER, wireIdHex(origWire), PEER, 409);

    rt.relay.stop();
    await rt.v2.shutdownAll();
    rt = await bootRuntime('connectionStateReady');
    rawCalls = [];

    const fwdRes = await rt.beforeCallApi('forwardMessages', [{
      fromChat: peerChat,
      toChat: plainChat,
      messages: [{
        id: 409,
        chatId: peerChat.id,
        senderId: OWNER.toString(),
        isOutgoing: true,
        date: now(),
        content: { text: { text: 'Сообщение для пересылки' } },
      } as ApiMessage],
    }] as never);
    expect(fwdRes.handled).toBe(true);
    const fwdCalls = rawCalls.filter((c) => c.fn === 'sendMessage' && (c.args[0] as { chat?: ApiChat })?.chat?.id === plainChat.id);
    expect(fwdCalls.length).toBe(1);
    const fwdSent = fwdCalls[0].args[0] as { text?: string };
    expect(looksEncrypted(fwdSent.text || '')).toBe(true);
    expect(JSON.stringify(rawCalls)).not.toContain('Сообщение для пересылки');

    // 5. Forwarding unsupported content (e.g. location/poll/view-once) into encrypted chat is refused
    await expect(rt.beforeCallApi('forwardMessages', [{
      fromChat: plainChat,
      toChat: peerChat,
      messages: [{
        id: 410,
        chatId: plainChat.id,
        date: now(),
        content: { location: { type: 'geo', geo: { lat: 56.5, long: 84.9 } } },
      } as unknown as ApiMessage],
    }] as never)).rejects.toThrow(/Spidergram/);

    // 6. Poll results lookup in an encrypted chat is intercepted
    const pollRes = await rt.beforeCallApi('loadPollOptionResults', [{
      chat: peerChat,
      messageId: 401,
      option: 'AQ==',
    }] as never);
    expect(pollRes.handled).toBe(true);
    expect(SpiderBlockedSendError).toBeDefined();
  });

  it('preserves file key and media descriptor when editing an encrypted media caption', async () => {
    const blobUrl = URL.createObjectURL(new Blob([new Uint8Array([10, 20, 30, 40])], { type: 'image/jpeg' }));
    try {
      const sendPre = await rt.beforeCallApi('sendMessage', [{
        chat: peerChat,
        text: 'Старая подпись',
        attachment: {
          blobUrl,
          filename: 'pic.jpg',
          mimeType: 'image/jpeg',
          size: 4,
        } as ApiAttachment,
      }] as never);
      expect(sendPre.handled).toBe(false);
      const wire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
      const key = rt.keyStore.currentForSending(OWNER, PEER)!;
      const origDesc = unpackMediaDescriptor(
        openEnvelopeAny(parseEnvelope(wire)!, key.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER, PEER), OWNER).body,
      )!;
      expect(origDesc.fileKey?.length).toBe(32);

      const msg: ApiMessage = {
        id: 402,
        chatId: peerChat.id,
        senderId: OWNER.toString(),
        isOutgoing: true,
        date: now(),
        content: { text: { text: wire } },
      };
      rt.decryptApiMessageInPlace(msg);
      await rt.archive.updateMsgId(OWNER, wireIdHex(wire), PEER, 402);

      // 1. Caption edit in the same session keeps fileKey and media flag
      const editPre = await rt.beforeCallApi('editMessage', [{
        chat: peerChat,
        message: msg,
        text: 'Новая подпись',
      }] as never);
      expect(editPre.handled).toBe(false);
      const editedWire = ((editPre as { handled: false; args: [{ text: string }] }).args[0]).text;
      const opened = openEnvelopeAny(parseEnvelope(editedWire)!, key.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER, PEER), OWNER);
      expect(opened.media).toBe(true);
      const desc = unpackMediaDescriptor(opened.body);
      expect(desc?.caption).toBe('Новая подпись');
      expect(desc?.fileKey).toEqual(origDesc.fileKey);
      expect(desc?.kind).toBe(origDesc.kind);
      expect(desc?.plainSize).toBe(origDesc.plainSize);
      expect(desc?.cipherSize).toBe(origDesc.cipherSize);

      // 2. Formatted richMessage is refused as a media caption
      await expect(rt.beforeCallApi('editMessage', [{
        chat: peerChat,
        message: msg,
        text: 'Подпись с блоком',
        richMessage: { blocks: [{ type: 'paragraph', text: { type: 'plain', text: 'Блок' } }] },
      }] as never)).rejects.toThrow(/Spidergram/);

      // 3. Caption edit after restart (empty RAM, restored from archive on disk) still keeps fileKey
      rt.relay.stop();
      await rt.v2.shutdownAll();
      rt = await bootRuntime('connectionStateReady');
      const editAfterRestart = await rt.beforeCallApi('editMessage', [{
        chat: peerChat,
        message: {
          id: 402,
          chatId: peerChat.id,
          senderId: OWNER.toString(),
          isOutgoing: true,
          date: now(),
          content: { photo: { id: '402' }, text: { text: 'Новая подпись' } },
        } as unknown as ApiMessage,
        text: 'Подпись после перезапуска',
      }] as never);
      expect(editAfterRestart.handled).toBe(false);
      const restartedWire = ((editAfterRestart as { handled: false; args: [{ text: string }] }).args[0]).text;
      const openedRestart = openEnvelopeAny(
        parseEnvelope(restartedWire)!,
        key.aeadKey,
        CONTEXT_MESSAGE,
        wireChatId(OWNER, PEER),
        OWNER,
      );
      expect(openedRestart.media).toBe(true);
      const descRestart = unpackMediaDescriptor(openedRestart.body);
      expect(descRestart?.caption).toBe('Подпись после перезапуска');
      expect(descRestart?.fileKey).toEqual(origDesc.fileKey);

      // 4. Media message without descriptor in RAM or archive refuses caption edit instead of dropping file key
      await expect(rt.beforeCallApi('editMessage', [{
        chat: peerChat,
        message: {
          id: 499,
          chatId: peerChat.id,
          senderId: OWNER.toString(),
          isOutgoing: true,
          date: now(),
          content: { photo: { id: '499' }, text: { text: 'Без дескриптора' } },
        } as unknown as ApiMessage,
        text: 'Опасная правка',
      }] as never)).rejects.toThrow(/Spidergram/);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  });

  it('keeps view-once media ephemeral on send/decrypt and excludes it from archive and backup', async () => {
    const blobUrl = URL.createObjectURL(new Blob([new Uint8Array([5, 6, 7, 8])], { type: 'image/jpeg' }));
    try {
      const sendPre = await rt.beforeCallApi('sendMessage', [{
        chat: peerChat,
        text: '',
        attachment: {
          blobUrl,
          filename: 'once.jpg',
          mimeType: 'image/jpeg',
          size: 4,
          ttlSeconds: 2147483647,
        } as ApiAttachment,
      }] as never);
      expect(sendPre.handled).toBe(false);
      const out = (sendPre as { handled: false; args: [{ text: string; attachment?: ApiAttachment }] }).args[0];
      expect(out.attachment?.ttlSeconds).toBe(2147483647);

      const cipherBytes = new Uint8Array(await (await fetch(out.attachment!.blobUrl)).arrayBuffer());
      const wid = wireIdHex(out.text);

      // Deliver through real incoming decryption path using the outgoing container's ttlSeconds
      const incoming: ApiMessage = {
        id: 413,
        chatId: peerChat.id,
        senderId: OWNER.toString(),
        isOutgoing: true,
        date: now(),
        content: {
          document: {
            id: '41301',
            fileName: 'spidergram',
            mimeType: 'application/octet-stream',
            size: cipherBytes.length,
          } as ApiMessage['content']['document'],
          text: { text: out.text },
          ttlSeconds: out.attachment?.ttlSeconds,
        },
      };
      expect(rt.decryptApiMessageInPlace(incoming)).toBe(true);
      expect(incoming.content.ttlSeconds).toBe(2147483647);
      expect(rt.getMessageMeta(peerChat.id, 413)?.viewOnce).toBe(true);

      // Download and decrypt via real downloadMedia path
      rt.registerRawApiCaller((async (fn: string) => {
        if (fn === 'downloadMedia') {
          return { dataBlob: new Blob([cipherBytes.slice().buffer], { type: 'application/octet-stream' }) };
        }
        return undefined;
      }) as never);
      const dl = await rt.beforeCallApi('downloadMedia', [{
        url: `photo${incoming.content.photo!.id}`,
        mediaFormat: ApiMediaFormat.BlobUrl,
      }] as never);
      expect(dl.handled).toBe(true);

      // Must NEVER enter archive or archive media store
      expect(await rt.archive.get(OWNER, wid)).toBeUndefined();
      expect(await rt.archive.getMediaFile(OWNER, wid)).toBeUndefined();

      // Add one ordinary message and run a real backup with FILE_POLICY_ALL for photos
      const normalSend = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'Обычное для копии' }] as never);
      const normalWire = ((normalSend as { handled: false; args: [{ text: string }] }).args[0]).text;
      await rt.archive.updateMsgId(OWNER, wireIdHex(normalWire), PEER, 414);

      const code = await rt.backup.createOrRotateRecoveryCode(OWNER);
      expect(code.length).toBeGreaterThan(10);
      const policies = new Array<number>(MEDIA_CATEGORY_COUNT).fill(0);
      policies[MEDIA_PHOTOS] = FILE_POLICY_ALL;
      await rt.backup.saveSettings(OWNER, {
        ...rt.backup.getSettings(OWNER),
        enabled: true,
        mediaPolicies: policies,
      });
      const backupRes = await rt.backup.createBackup(OWNER, {
        collectChatSettings: () => [],
        collectVerifiedDevices: () => [],
        applyRestoredChatSettings: async () => undefined,
        applyRestoredVerifiedDevices: async () => undefined,
        deliverToSavedMessages: async () => 9001,
      }, { manual: true, kdf: { memKiB: 1024, iterations: 1, parallelism: 1 } });
      expect(backupRes.ok).toBe(true);
      expect(backupRes.recordsCount).toBe(1);
      expect(backupRes.filesCount).toBe(0);

      // Sending view-once media offline (without Telegram) must fail closed and never upload to backup channel
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
      mailbox.asked.length = 0;
      await expect(rt.beforeCallApi('sendMessage', [{
        chat: peerChat,
        text: '',
        attachment: {
          blobUrl,
          filename: 'once_offline.jpg',
          mimeType: 'image/jpeg',
          size: 4,
          ttlSeconds: 2147483647,
        } as ApiAttachment,
      }] as never)).rejects.toThrow(/Spidergram/);
      expect(mailbox.asked.some((r) => r.op === 'send' || r.op === 'put')).toBe(false);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  });

  it('resolves group admin roles strictly from fresh Telegram group data and rechecks held control packets', async () => {
    const GROUP_ID = -550_113n;
    const ALICE = 931_001n; // Group admin
    const CAROL = 931_003n; // Ordinary member (non-admin)
    const DAVE = 931_004n; // New joining member vouched by admin
    const groupChat: ApiChat = {
      id: spiderDialogIdToWebChatId(GROUP_ID, true),
      title: 'Admin Role Group',
      type: 'chatTypeSuperGroup',
    } as ApiChat;

    // 1. Fresh Desktop runtime (OWNER) joins group without any trusted devices or cached admins
    let adminApiResponse: { members: Array<{ userId: string; isAdmin?: true }> } | undefined;
    let fetchMembersCalls = 0;
    rt.registerRawApiCaller((async (fn: string, params: Record<string, unknown>) => {
      if (fn === 'fetchMembers' && params?.memberFilter === 'admin') {
        fetchMembersCalls++;
        return adminApiResponse;
      }
      return undefined;
    }) as never);
    rt.onWorkerUpdate({ '@type': 'updateChat', id: groupChat.id, chat: groupChat });
    await rt.auto.enableChat(OWNER, GROUP_ID, false);
    await rt.v2.initFreshV2Chat(OWNER, GROUP_ID, false);
    const ownerDev = rt.v2.deviceStateSync(OWNER)!;
    const ownerPreKey = ownerDev.preKeys.get(ownerDev.currentPreKeyId)!;

    // Build peer engines for Alice (admin), Carol (non-admin), and Dave (target of vouch)
    const aliceEngine = new SpiderV2Engine(ALICE, new InMemoryV2Storage(), () => BigInt(now()));
    aliceEngine.initFreshV2Chat(GROUP_ID, false);
    const carolEngine = new SpiderV2Engine(CAROL, new InMemoryV2Storage(), () => BigInt(now()));
    carolEngine.initFreshV2Chat(GROUP_ID, false);
    const daveEngine = new SpiderV2Engine(DAVE, new InMemoryV2Storage(), () => BigInt(now()));
    daveEngine.initFreshV2Chat(GROUP_ID, false);

    // Give both Alice and Carol OWNER's announce so they can seal KEYS_V2 to OWNER
    const myAnnounceFromRaw: string[] = [];
    rt.registerRawApiCaller((async (fn: string, params: Record<string, unknown>) => {
      if (fn === 'sendMessage' && typeof params?.text === 'string') {
        myAnnounceFromRaw.push(params.text);
      }
      if (fn === 'fetchMembers' && params?.memberFilter === 'admin') {
        fetchMembersCalls++;
        return adminApiResponse;
      }
      return undefined;
    }) as never);
    await rt.v2.sendAnnounceV2(OWNER, GROUP_ID, false);
    expect(myAnnounceFromRaw.length).toBeGreaterThan(0);
    const ownerAnnWire = myAnnounceFromRaw[myAnnounceFromRaw.length - 1];

    aliceEngine.onAnnounceV2(GROUP_ID, ownerAnnWire, true);
    aliceEngine.approveDevice(GROUP_ID, OWNER, ownerDev.deviceId, ownerDev.ed25519Pub);
    const aliceRot = aliceEngine.rotateEpoch(GROUP_ID, true);
    expect(aliceRot.ok).toBe(true);

    carolEngine.onAnnounceV2(GROUP_ID, ownerAnnWire, true);
    carolEngine.approveDevice(GROUP_ID, OWNER, ownerDev.deviceId, ownerDev.ed25519Pub);
    const carolRot = carolEngine.rotateEpoch(GROUP_ID, true);
    expect(carolRot.ok).toBe(true);

    // 2. While Telegram has NOT returned admins yet (adminApiResponse === undefined),
    // BOTH Carol's and Alice's KEYS_V2 must be treated as non-admin and held (not trusted yet)
    adminApiResponse = undefined;
    for (const pkt of carolRot.packets) {
      await rt.v2.onControlV2(OWNER, GROUP_ID, CAROL, pkt, now(), false);
    }
    for (const pkt of aliceRot.packets) {
      await rt.v2.onControlV2(OWNER, GROUP_ID, ALICE, pkt, now(), false);
    }
    expect(rt.v2.hasSendableV2EpochSync(OWNER, GROUP_ID)).toBe(false);
    expect(fetchMembersCalls).toBeGreaterThan(0);
    expect(ownerPreKey).toBeDefined();

    // 3. Telegram delivers authoritative group admin list via updateChatFullInfo: only ALICE is admin
    rt.onWorkerUpdate({
      '@type': 'updateChatFullInfo',
      id: groupChat.id,
      fullInfo: {
        adminMembersById: {
          [ALICE.toString()]: { userId: ALICE.toString(), isAdmin: true },
        },
      },
    } as never);
    await vi.waitFor(() => {
      expect(rt.v2.hasSendableV2EpochSync(OWNER, GROUP_ID)).toBe(true);
    });
    // Carol (non-admin) must NOT be trusted, while Alice (Telegram-confirmed admin) IS trusted
    const aliceDev = aliceEngine.deviceState();
    const carolDev = carolEngine.deviceState();
    const knownAfter = rt.v2.listDevicesSync(OWNER, GROUP_ID);
    expect(knownAfter.find((d) => d.userId === ALICE && d.deviceId === aliceDev.deviceId)?.trusted).toBe(true);
    expect(knownAfter.find((d) => d.userId === CAROL && d.deviceId === carolDev.deviceId)?.trusted).not.toBe(true);

    // 4. VOUCH_V2 from Carol (non-admin) is rejected, while VOUCH_V2 from another Telegram-confirmed admin is accepted
    const daveAnn = daveEngine.buildAnnounce(GROUP_ID, true);
    await rt.v2.onControlV2(OWNER, GROUP_ID, DAVE, daveAnn, now(), false);
    const daveDev = daveEngine.deviceState();
    const carolVouchDave = carolEngine.buildVouch(GROUP_ID, VERDICT_APPROVE, DAVE, daveDev.deviceId, daveDev.ed25519Pub);
    await rt.v2.onControlV2(OWNER, GROUP_ID, CAROL, carolVouchDave, now(), false);
    expect(rt.v2.listDevicesSync(OWNER, GROUP_ID).find((d) => d.userId === DAVE)?.trusted).toBe(false);

    const SECOND_ADMIN = 931_005n;
    const secondAdminEngine = new SpiderV2Engine(SECOND_ADMIN, new InMemoryV2Storage(), () => BigInt(now()));
    secondAdminEngine.initFreshV2Chat(GROUP_ID, false);
    rt.onWorkerUpdate({
      '@type': 'updateChatFullInfo',
      id: groupChat.id,
      fullInfo: {
        adminMembersById: {
          [ALICE.toString()]: { userId: ALICE.toString(), isAdmin: true },
          [SECOND_ADMIN.toString()]: { userId: SECOND_ADMIN.toString(), isAdmin: true },
        },
      },
    } as never);
    const adminVouchDave = secondAdminEngine.buildVouch(GROUP_ID, VERDICT_APPROVE, DAVE, daveDev.deviceId, daveDev.ed25519Pub);
    // Unknown (untrusted) device of SECOND_ADMIN must NOT be able to vouch until it is known and trusted
    await rt.v2.onControlV2(OWNER, GROUP_ID, SECOND_ADMIN, adminVouchDave, now(), false);
    expect(rt.v2.listDevicesSync(OWNER, GROUP_ID).find((d) => d.userId === DAVE)?.trusted).toBe(false);

    // Once SECOND_ADMIN announces and is approved by trusted admin ALICE, its VOUCH_V2 is accepted
    await rt.v2.onControlV2(OWNER, GROUP_ID, SECOND_ADMIN, secondAdminEngine.buildAnnounce(GROUP_ID, false), now(), false);
    const secondAdminDev = secondAdminEngine.deviceState();
    const aliceVouchesSecond = aliceEngine.buildVouch(
      GROUP_ID, VERDICT_APPROVE, SECOND_ADMIN, secondAdminDev.deviceId, secondAdminDev.ed25519Pub,
    );
    await rt.v2.onControlV2(OWNER, GROUP_ID, ALICE, aliceVouchesSecond, now(), false);
    expect(rt.v2.listDevicesSync(OWNER, GROUP_ID).find((d) => d.userId === SECOND_ADMIN)?.trusted).toBe(true);

    await rt.v2.onControlV2(OWNER, GROUP_ID, SECOND_ADMIN, adminVouchDave, now(), false);
    expect(rt.v2.listDevicesSync(OWNER, GROUP_ID).find((d) => d.userId === DAVE)?.trusted).toBe(true);

    // 5. Stale admin cache (>5 min): demoted admin must NOT be trusted from stale cache; fresh Telegram response decides
    const GROUP_STALE = -550_114n;
    const staleChat: ApiChat = {
      id: spiderDialogIdToWebChatId(GROUP_STALE, false),
      title: 'Basic Group Stale Check',
      type: 'chatTypeBasicGroup',
    } as ApiChat;
    let basicGroupAdmins: Array<{ userId: string; isAdmin?: true }> = [{ userId: ALICE.toString(), isAdmin: true }];
    rt.registerRawApiCaller((async (fn: string, params: Record<string, unknown>) => {
      if (fn === 'fetchFullChat') {
        return { fullInfo: { members: basicGroupAdmins } };
      }
      if (fn === 'sendMessage' && typeof params?.text === 'string') {
        myAnnounceFromRaw.push(params.text);
      }
      return undefined;
    }) as never);
    rt.onWorkerUpdate({ '@type': 'updateChat', id: staleChat.id, chat: staleChat });
    await rt.auto.enableChat(OWNER, GROUP_STALE, false);
    await rt.v2.initFreshV2Chat(OWNER, GROUP_STALE, false);
    // Prime fresh admin cache with ALICE as admin at t0
    const baseMs = Date.now();
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(baseMs);
    try {
      rt.onWorkerUpdate({
        '@type': 'updateChatFullInfo',
        id: staleChat.id,
        fullInfo: { members: [{ userId: ALICE.toString(), isAdmin: true }] },
      } as never);

      // Advance time by 10 minutes -> cached admin list is now STALE, and ALICE was demoted in Telegram
      nowSpy.mockReturnValue(baseMs + 10 * 60 * 1000);
      basicGroupAdmins = [{ userId: SECOND_ADMIN.toString(), isAdmin: true }];

      await rt.v2.sendAnnounceV2(OWNER, GROUP_STALE, false);
      const staleAnn = myAnnounceFromRaw[myAnnounceFromRaw.length - 1];
      aliceEngine.initFreshV2Chat(GROUP_STALE, false);
      aliceEngine.onAnnounceV2(GROUP_STALE, staleAnn, true);
      aliceEngine.approveDevice(GROUP_STALE, OWNER, ownerDev.deviceId, ownerDev.ed25519Pub);
      const demotedRot = aliceEngine.rotateEpoch(GROUP_STALE, true);
      expect(demotedRot.ok).toBe(true);

      for (const pkt of demotedRot.packets) {
        await rt.v2.onControlV2(OWNER, GROUP_STALE, ALICE, pkt, now(), false);
      }
      // Give recheck microtasks time to complete
      await new Promise((r) => setTimeout(r, 50));
      // Demoted ALICE must NOT be accepted via stale cache!
      expect(rt.v2.hasSendableV2EpochSync(OWNER, GROUP_STALE)).toBe(false);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it('routes offline edit through backup channel using archived wireId after restart', async () => {
    const sendPre = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'До перезапуска' }] as never);
    expect(sendPre.handled).toBe(false);
    const wire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
    const msg: ApiMessage = {
      id: 405,
      chatId: peerChat.id,
      senderId: OWNER.toString(),
      isOutgoing: true,
      date: now(),
      content: { text: { text: wire } },
    };
    rt.decryptApiMessageInPlace(msg);
    await rt.archive.updateMsgId(OWNER, wireIdHex(wire), PEER, 405);

    // Restart into offline mode so RAM msgToWireId is empty while disk archive holds msgId=405
    rt.relay.stop();
    await rt.v2.shutdownAll();
    rt = await bootRuntime('connectionStateBroken');

    mailbox.asked.length = 0;
    const editOffline = await rt.beforeCallApi('editMessage', [{
      chat: peerChat,
      message: {
        id: 405,
        chatId: peerChat.id,
        senderId: OWNER.toString(),
        isOutgoing: true,
        date: now(),
        content: { text: { text: 'До перезапуска' } },
      } as ApiMessage,
      text: 'Правка без Telegram после перезапуска',
    }] as never);
    expect(editOffline.handled).toBe(true);
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);
  });

  it('mirrors and routes deleteMessages and sendReaction for encrypted messages over backup channel', async () => {
    const sendPre = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'Для реакции и удаления' }] as never);
    expect(sendPre.handled).toBe(false);
    const wire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
    const msg: ApiMessage = {
      id: 406,
      chatId: peerChat.id,
      senderId: OWNER.toString(),
      isOutgoing: true,
      date: now(),
      content: { text: { text: wire } },
    };
    rt.decryptApiMessageInPlace(msg);
    await rt.archive.updateMsgId(OWNER, wireIdHex(wire), PEER, 406);

    // Online: reaction & delete mirror to backup channel while still passing to Telegram
    mailbox.asked.length = 0;
    const rxOnline = await rt.beforeCallApi('sendReaction', [{
      chat: peerChat,
      messageId: 406,
      reactions: [{ type: 'emoji', emoticon: '🔥' }],
    }] as never);
    expect(rxOnline.handled).toBe(false);
    await mailbox.settle();
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);

    mailbox.asked.length = 0;
    const delOnline = await rt.beforeCallApi('deleteMessages', [{
      chat: peerChat,
      messageIds: [406],
      shouldDeleteForAll: true,
    }] as never);
    expect(delOnline.handled).toBe(false);
    await mailbox.settle();
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);

    // Offline after restart: reaction & delete on archived message are handled via backup channel
    const send2 = await rt.beforeCallApi('sendMessage', [{ chat: peerChat, text: 'Офлайн цель' }] as never);
    const wire2 = ((send2 as { handled: false; args: [{ text: string }] }).args[0]).text;
    await rt.archive.updateMsgId(OWNER, wireIdHex(wire2), PEER, 416);

    rt.relay.stop();
    await rt.v2.shutdownAll();
    rt = await bootRuntime('connectionStateBroken');

    mailbox.asked.length = 0;
    const rxOffline = await rt.beforeCallApi('sendReaction', [{
      chat: peerChat,
      messageId: 416,
      reactions: [{ type: 'emoji', emoticon: '👍' }],
    }] as never);
    expect(rxOffline.handled).toBe(true);
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);

    mailbox.asked.length = 0;
    const delOffline = await rt.beforeCallApi('deleteMessages', [{
      chat: peerChat,
      messageIds: [416],
      shouldDeleteForAll: true,
    }] as never);
    expect(delOffline.handled).toBe(true);
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);
  });

  it('intercepts pinMessage for backup-channel messages instead of passing fractional ids to Telegram', async () => {
    const pinRelay = await rt.beforeCallApi('pinMessage', [{
      chat: peerChat,
      messageId: 100.000001,
      isUnpin: false,
    }] as never);
    expect(pinRelay.handled).toBe(true);

    const pinNegative = await rt.beforeCallApi('pinMessage', [{
      chat: peerChat,
      messageId: -5,
      isUnpin: false,
    }] as never);
    expect(pinNegative.handled).toBe(true);

    const pinTelegram = await rt.beforeCallApi('pinMessage', [{
      chat: peerChat,
      messageId: 405,
      isUnpin: false,
    }] as never);
    expect(pinTelegram.handled).toBe(false);
  });

  it('marks encrypted round videos with roundMessage=true from isRoundVideo', async () => {
    const blobUrl = URL.createObjectURL(new Blob([new Uint8Array([9, 8, 7, 6])], { type: 'video/mp4' }));
    try {
      const sendPre = await rt.beforeCallApi('sendMessage', [{
        chat: peerChat,
        text: '',
        attachment: {
          blobUrl,
          filename: 'circle.mp4',
          mimeType: 'video/mp4',
          size: 4,
          isRoundVideo: true,
          quick: { width: 240, height: 240, duration: 5 },
        } as ApiAttachment,
      }] as never);
      expect(sendPre.handled).toBe(false);
      const wire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
      const key = rt.keyStore.currentForSending(OWNER, PEER)!;
      const opened = openEnvelopeAny(parseEnvelope(wire)!, key.aeadKey, CONTEXT_MESSAGE, wireChatId(OWNER, PEER), OWNER);
      const desc = unpackMediaDescriptor(opened.body);
      const videoAttr = desc?.attributes.find((a) => a.type === 'video');
      expect(videoAttr && videoAttr.type === 'video' ? videoAttr.roundMessage : false).toBe(true);
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  });

  it('routes encrypted contacts through backup channel offline and mirrors them online', async () => {
    // Online: seals contact and returns afterSend that mirrors to backup channel
    mailbox.asked.length = 0;
    const onlinePre = await rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: '',
      contact: { phoneNumber: '+79001234567', firstName: 'Иван', lastName: 'Петров', userId: '12345' },
    }] as never);
    expect(onlinePre.handled).toBe(false);
    const outOnline = (onlinePre as { handled: false; args: [{ text: string; contact?: unknown }]; afterSend?: () => void });
    expect(outOnline.args[0].contact).toBeUndefined();
    expect(looksEncrypted(outOnline.args[0].text)).toBe(true);
    expect(outOnline.afterSend).toBeDefined();
    outOnline.afterSend?.();
    await mailbox.settle();
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);

    // Offline: sends encrypted contact directly via backup channel
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
    mailbox.asked.length = 0;
    const offlinePre = await rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: '',
      contact: { phoneNumber: '+79009876543', firstName: 'Анна', lastName: '', userId: '54321' },
    }] as never);
    expect(offlinePre.handled).toBe(true);
    expect(mailbox.asked.some((r) => r.op === 'send')).toBe(true);
  });
});
