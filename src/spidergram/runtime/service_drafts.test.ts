/**
 * Verifies that service and background sends (v1/v2 control, scheduled sync,
 * backup channel, history/backup transfers, and notices) keep the chat draft
 * intact while regular user sends still clear it.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';
import { Api as GramJs } from '../../lib/gramjs';
import type { ApiChat, ApiMessage } from '../../api/types';

const invokeRequestMock = vi.fn();
const sendApiUpdateMock = vi.fn();

vi.mock('../../api/gramjs/methods/client', () => ({
  invokeRequest: (...args: unknown[]) => invokeRequestMock(...args),
  dispatchErrorUpdate: vi.fn(),
  handleGramJsUpdate: vi.fn(),
  uploadAvatar: vi.fn(),
  getClient: vi.fn(),
}));
vi.mock('../../api/gramjs/updates/apiUpdateEmitter', () => ({
  sendApiUpdate: (...args: unknown[]) => sendApiUpdateMock(...args),
}));
vi.mock('../../api/gramjs/updates/updateManager', () => ({
  updateChannelState: vi.fn(),
  checkCommonBoxPts: vi.fn(),
}));
vi.mock('../../api/gramjs/helpers/uploadMedia', () => ({
  uploadAttachment: vi.fn(async () => new GramJs.InputMediaUploadedDocument({
    file: new GramJs.InputFile({
      id: BigInt(1) as never,
      parts: 1,
      name: 'spidergram',
      md5Checksum: '',
    }),
    mimeType: 'application/octet-stream',
    attributes: [],
  })),
  uploadVideoCover: vi.fn(),
  buildInputPhotoFromPhoto: vi.fn(),
}));

import { sendMessage, sendMessageLocal } from '../../api/gramjs/methods/messages';
import { wireChatId } from '../core/codec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { createMemoryAccountLockProvider, InMemoryV2Storage, SpiderV2Engine } from '../v2';
import { Mailbox, now } from './laterTestWorld';
import { SpidergramDesktopRuntime } from './spidergramRuntime';

function makeDmChat(uid: bigint): ApiChat {
  return {
    id: uid.toString(),
    accessHash: '123456789',
    title: `User ${uid}`,
    type: 'chatTypePrivate',
  } as ApiChat;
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

describe('Service sends preserve unfinished chat drafts', () => {
  const OWNER = 940_001n;
  const PEER = 940_002n;
  const peerChat = makeDmChat(PEER);
  const selfChat = makeDmChat(OWNER);
  let mailbox: Mailbox;
  let storeFiles: Map<string, string>;
  let archiveBackend: MemoryWalArchiveBackend;
  let rt: SpidergramDesktopRuntime;
  let emittedUpdates: Array<Record<string, unknown>>;
  let sentRequests: Array<GramJs.messages.SendMessage | GramJs.messages.SendMedia>;

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    invokeRequestMock.mockReset();
    sendApiUpdateMock.mockReset();
    sentRequests = [];
    emittedUpdates = [];

    sendApiUpdateMock.mockImplementation((update: Record<string, unknown>) => {
      emittedUpdates.push(update);
    });
    invokeRequestMock.mockImplementation(async (req: unknown) => {
      if (req instanceof GramJs.messages.SendMessage || req instanceof GramJs.messages.SendMedia) {
        sentRequests.push(req);
        return new GramJs.UpdateShortSentMessage({
          out: true,
          id: sentRequests.length + 100,
          pts: sentRequests.length,
          ptsCount: 1,
          date: now(),
        });
      }
      return undefined;
    });

    mailbox = new Mailbox();
    storeFiles = new Map();
    archiveBackend = new MemoryWalArchiveBackend();

    rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: makeMemoryStore(storeFiles),
      archiveBackend,
      relayHttpClient: mailbox.http,
    });
    rt.registerUpdateEmitter((u) => {
      emittedUpdates.push(u as unknown as Record<string, unknown>);
    });
    rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      if (fn === 'sendMessage') {
        await sendMessage(args[0] as Parameters<typeof sendMessage>[0]);
        return { id: sentRequests.length + 100 };
      }
      return undefined;
    }) as never);
    rt.setCurrentUser(OWNER.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(OWNER);
    rt.v2.noteServerTime(now());
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
    rt.onWorkerUpdate({ '@type': 'updateChat', id: selfChat.id, chat: selfChat });
  });

  afterEach(async () => {
    rt.relay.stop();
    await rt.v2.shutdownAll();
  });

  it('keeps drafts across v1 control, v2 control, scheduled background sync, backup channel, notices, and forwards', async () => {
    // 1. v1 control (ANNOUNCE + KEYS) must not set clearDraft
    sentRequests.length = 0;
    emittedUpdates.length = 0;
    await rt.auto.enableChat(OWNER, PEER, true);
    expect(sentRequests.length).toBeGreaterThan(0);
    for (const req of sentRequests) {
      expect(req.clearDraft).toBeFalsy();
    }
    expect(emittedUpdates.some((u) => u['@type'] === 'draftMessage')).toBe(false);
    expect(emittedUpdates.some((u) => u.wasDrafted === true)).toBe(false);

    // 2. v2 control (ANNOUNCE_V2 + KEYS_V2) must not set clearDraft
    sentRequests.length = 0;
    emittedUpdates.length = 0;
    await rt.v2.initFreshV2Chat(OWNER, PEER, false);
    const peerV2 = new SpiderV2Engine(PEER, new InMemoryV2Storage(), () => BigInt(now()));
    const peerAnn = peerV2.buildAnnounce(wireChatId(OWNER, PEER), true);
    rt.onWorkerUpdate({
      '@type': 'newMessage',
      chatId: peerChat.id,
      id: 201,
      message: {
        id: 201,
        chatId: peerChat.id,
        senderId: PEER.toString(),
        isOutgoing: false,
        date: now(),
        content: { text: { text: peerAnn } },
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    await rt.v2.sendAnnounceV2(OWNER, PEER, true);
    await rt.v2.rotateEpoch(OWNER, PEER, true);
    expect(sentRequests.length).toBeGreaterThanOrEqual(2);
    for (const req of sentRequests) {
      expect(req.clearDraft).toBeFalsy();
    }
    expect(emittedUpdates.some((u) => u['@type'] === 'draftMessage')).toBe(false);

    // 3. Scheduled message placed while offline and delivered later when Telegram reconnects
    // must not clear a newly composed draft (text + reply + local attachment).
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
    const scheduledAt = now() + 3600;
    const schedPre = await rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: 'Отложенное письмо',
      scheduledAt,
      lastMessageId: 10,
    }] as never);
    expect(schedPre.handled).toBe(true);

    // User drafts new text + reply in the chat while scheduled item waits
    const draftPre = await rt.beforeCallApi('saveDraft', [{
      chat: peerChat,
      draft: {
        text: { text: 'Недописанный текст' },
        replyInfo: { type: 'message', replyToMsgId: 55 },
      },
    }] as never);
    expect(draftPre.handled).toBe(false);

    sentRequests.length = 0;
    emittedUpdates.length = 0;
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(sentRequests.length).toBeGreaterThan(0);
    for (const req of sentRequests) {
      expect(req.clearDraft).toBeFalsy();
    }
    expect(emittedUpdates.some((u) => u['@type'] === 'draftMessage')).toBe(false);

    // 4. Backup channel (relay) control post and poll must not touch Telegram drafts
    sentRequests.length = 0;
    emittedUpdates.length = 0;
    await rt.relay.postV2Control(OWNER, PEER, peerAnn);
    await rt.relay.pollDialogForKeys(OWNER, PEER);
    expect(sentRequests.length).toBe(0);
    expect(emittedUpdates.some((u) => u['@type'] === 'draftMessage')).toBe(false);

    // 5. Automatic NoCopy toggle notice must not clear the chat draft
    sentRequests.length = 0;
    emittedUpdates.length = 0;
    const toggleRes = await rt.toggleNoCopy(peerChat.id, peerChat);
    expect(toggleRes.ok).toBe(true);
    expect(sentRequests.length).toBeGreaterThan(0);
    for (const req of sentRequests) {
      expect(req.clearDraft).toBeFalsy();
    }

    // 6. Forwarding a message into an encrypted chat must not clear the target chat draft
    sentRequests.length = 0;
    const fwdMsg: ApiMessage = {
      id: 77,
      chatId: selfChat.id,
      date: now(),
      isOutgoing: true,
      content: { text: { text: 'Пересланное' } },
    };
    const fwdPre = await rt.beforeCallApi('forwardMessages', [{
      fromChat: selfChat,
      toChat: peerChat,
      messages: [fwdMsg],
    }] as never);
    expect(fwdPre.handled).toBe(true);
    expect(sentRequests.length).toBeGreaterThan(0);
    for (const req of sentRequests) {
      expect(req.clearDraft).toBeFalsy();
    }

    // 7. Automatic Saved Messages history transfer (SendMedia) must not clear Saved Messages draft
    sentRequests.length = 0;
    const secondOwnV2 = new SpiderV2Engine(OWNER, new InMemoryV2Storage(), () => BigInt(now()));
    const secondOwnAnn = secondOwnV2.buildAnnounce(wireChatId(OWNER, PEER), false);
    rt.onWorkerUpdate({
      '@type': 'newMessage',
      chatId: peerChat.id,
      id: 202,
      message: {
        id: 202,
        chatId: peerChat.id,
        senderId: OWNER.toString(),
        isOutgoing: true,
        date: now(),
        content: { text: { text: secondOwnAnn } },
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 40));
    const secondOwnKey = `${OWNER}:${secondOwnV2.ensureInitialized().deviceId}`;
    await rt.approveDevice(peerChat.id, secondOwnKey);
    sentRequests.length = 0;
    const histSent = await rt.sendOwnHistoryTransfer(peerChat.id, secondOwnKey);
    expect(histSent).toBe(true);
    expect(sentRequests.length).toBeGreaterThan(0);
    for (const req of sentRequests) {
      expect(req.clearDraft).toBeFalsy();
    }

    // 8. Normal user send still sets clearDraft: true
    sentRequests.length = 0;
    const userPre = await rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: 'Обычное сообщение пользователя',
      wasDrafted: true,
    }] as never);
    expect(userPre.handled).toBe(false);
    await sendMessage((userPre as { handled: false; args: [Parameters<typeof sendMessage>[0]] }).args[0]);
    expect(sentRequests.length).toBe(1);
    expect(sentRequests[0].clearDraft).toBe(true);
  });

  it('never clears draft for control envelopes even without an explicit keep flag', async () => {
    await rt.v2.initFreshV2Chat(OWNER, PEER, false);
    const peerV2 = new SpiderV2Engine(PEER, new InMemoryV2Storage(), () => BigInt(now()));
    const controlWire = peerV2.buildAnnounce(wireChatId(OWNER, PEER), false);
    sentRequests.length = 0;
    emittedUpdates.length = 0;

    await sendMessage({
      chat: peerChat,
      text: controlWire,
      wasDrafted: true,
    });
    expect(sentRequests.length).toBe(1);
    expect(sentRequests[0].clearDraft).toBeFalsy();
    expect(emittedUpdates.some((u) => u.wasDrafted === true)).toBe(false);
  });

  it('a message that is not to be sent stays in the chat as a failed one', async () => {
    sentRequests.length = 0;
    emittedUpdates.length = 0;
    const local = await sendMessageLocal({ chat: peerChat, text: 'Текст', lastMessageId: 7, failReason: 'Причина' });
    await sendMessageLocal({ chat: peerChat, text: 'Текст', localMessage: local, failReason: 'Причина' });
    const failed = { '@type': 'updateMessageSendFailed', localId: local!.id, error: 'Причина' };
    expect(emittedUpdates).toMatchObject([{ '@type': 'newMessage', message: { id: local!.id } }, failed, failed]);
    expect(sentRequests).toEqual([]);
  });
});
