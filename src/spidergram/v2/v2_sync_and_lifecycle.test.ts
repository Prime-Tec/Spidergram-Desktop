/**
 * Integration tests covering Telegram history paging, peer discovery, multi-window
 * state synchronization, two-phase catch-up cursor continuation, account lock lifecycle,
 * pre-key file lifecycle, and sent-cache commit visibility on the real runtime layers.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Api as GramJs } from '../../lib/gramjs';
import type { ApiChat } from '../../api/types';

// Mock ONLY the lowest GramJS network boundary (invokeRequest), exercising real fetchMessages & fetchChats.
const invokeRequestMock = vi.fn();
vi.mock('../../api/gramjs/methods/client', () => ({
  invokeRequest: (...args: unknown[]) => invokeRequestMock(...args),
  dispatchErrorUpdate: vi.fn(),
  handleGramJsUpdate: vi.fn(),
  uploadAvatar: vi.fn(),
  getClient: vi.fn(),
}));
vi.mock('../../api/gramjs/updates/apiUpdateEmitter', () => ({
  sendApiUpdate: vi.fn(),
}));
vi.mock('../../api/gramjs/updates/updateManager', () => ({
  updateChannelState: vi.fn(),
  checkCommonBoxPts: vi.fn(),
}));

import { checkMembership, fetchChats } from '../../api/gramjs/methods/chats';
import { fetchMessages } from '../../api/gramjs/methods/messages';
import { utf8Decode, utf8Encode } from '../core/bytes';
import { CONTEXT_MESSAGE, sealEnvelope, SPIDER_CONTROL, unwrapBytes, wireChatId, wrapBytes } from '../core/codec';
import { createAnnounce, createKeysMessages, generateIdentity, TYPE_ANNOUNCE } from '../core/control';
import { randomBytes } from '../core/crypto';
import { packBody } from '../core/formats';
import { createMemorySecureStore, type SecureStoreBackend } from '../core/keys';
import { ANNOUNCE_FLAG_NEED_EPOCH, parseAnnounceV2, TYPE_ANNOUNCE_V2 } from './codec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import type { RelayHttpClient } from '../engine/relay';
import { SpiderBlockedSendError, SpidergramDesktopRuntime } from '../runtime/spidergramRuntime';
import {
  AccountCoreLock,
  createMemoryAccountLockProvider,
  defaultAccountLockProvider,
  type V2HistoryMessage,
} from './index';

const BASE_TIME = 1_800_000_000;
const DAY = 86_400;

const OFFLINE_RELAY_HTTP: RelayHttpClient = {
  post: async () => ({ status: 503, body: '{}' }),
  putBytes: async () => 503,
  getBytes: async () => new Uint8Array(0),
};

function makeDmChat(id: bigint, accessHash = '123456789'): ApiChat {
  return { id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate', accessHash } as ApiChat;
}

function makeMtpUser(id: number, accessHash = 123456789): GramJs.User {
  return new GramJs.User({
    id: BigInt(id),
    accessHash: BigInt(accessHash),
    firstName: `User${id}`,
  });
}

function makeMtpMsg(id: number, peerUserId: number, fromUserId: number, date: number, text: string): GramJs.Message {
  return new GramJs.Message({
    id,
    peerId: new GramJs.PeerUser({ userId: BigInt(peerUserId) }),
    fromId: new GramJs.PeerUser({ userId: BigInt(fromUserId) }),
    date,
    message: text,
  });
}

function makeDialogsSlice(startIdx: number, count: number, totalCount: number, folderId?: number): GramJs.messages.DialogsSlice {
  const dialogs: GramJs.Dialog[] = [];
  const messages: GramJs.Message[] = [];
  const users: GramJs.User[] = [];
  for (let i = 0; i < count; i++) {
    const uNum = 702_001 + startIdx + i;
    const msgId = 10_000 - (startIdx + i);
    users.push(makeMtpUser(uNum));
    messages.push(makeMtpMsg(msgId, uNum, uNum, BASE_TIME - (startIdx + i) * 10, `msg-${uNum}`));
    dialogs.push(new GramJs.Dialog({
      peer: new GramJs.PeerUser({ userId: BigInt(uNum) }),
      topMessage: msgId,
      readInboxMaxId: msgId,
      readOutboxMaxId: msgId,
      unreadCount: 0,
      unreadMentionsCount: 0,
      unreadReactionsCount: 0,
      notifySettings: new GramJs.PeerNotifySettings({}),
      ...(folderId !== undefined ? { folderId } : {}),
    }));
  }
  return new GramJs.messages.DialogsSlice({
    count: totalCount,
    dialogs,
    messages,
    chats: [],
    users,
  });
}

/** Wires SpidergramDesktopRuntime.rawCallApi directly to real GramJS fetchMessages & fetchChats. */
function bindRealGramJsHistory(rt: SpidergramDesktopRuntime, onSendMessage?: (params: any) => Promise<any>) {
  rt.registerUpdateEmitter(() => undefined);
  rt.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
    if (method === 'fetchMessages') {
      return fetchMessages(args[0] as Parameters<typeof fetchMessages>[0]);
    }
    if (method === 'fetchChats') {
      return fetchChats(args[0] as Parameters<typeof fetchChats>[0]);
    }
    if (method === 'checkMembership') {
      return checkMembership(args[0] as Parameters<typeof checkMembership>[0]);
    }
    if (method === 'sendMessage' && onSendMessage) {
      return onSendMessage(args[0]);
    }
    return undefined;
  });
}

beforeEach(() => {
  invokeRequestMock.mockReset();
});

describe('Telegram history paging & archive backfill over real GramJS fetchMessages', () => {
  it('sends GetHistory with offsetDate, separates errors/FLOOD_WAIT/disconnect from empty, and resets old backfill marker once', async () => {
    const uid = 701_001n;
    const peerUid = 701_002n;
    const store = createMemorySecureStore();
    const archive = new MemoryWalArchiveBackend();
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store,
      archiveBackend: archive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt);
    rt.setCurrentUser(uid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    const peerChat = makeDmChat(peerUid);
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });

    // Normal page: GetHistory with offsetDate & addOffset forwarded
    const seenRequests: any[] = [];
    invokeRequestMock.mockImplementation(async (req: any) => {
      seenRequests.push(req);
      return new GramJs.messages.Messages({
        messages: [makeMtpMsg(42, Number(peerUid), Number(peerUid), BASE_TIME - 60, 'hello-from-server')],
        topics: [],
        chats: [],
        users: [makeMtpUser(Number(peerUid))],
      });
    });

    const pageOk = await (rt as any).fetchDialogHistoryPageForV2(uid, peerUid, {
      offsetId: 100,
      offsetDate: BASE_TIME - 30,
      addOffset: -10,
      limit: 50,
    });
    expect(seenRequests.length).toBe(1);
    expect(seenRequests[0]).toBeInstanceOf(GramJs.messages.GetHistory);
    expect(seenRequests[0].offsetDate).toBe(BASE_TIME - 30);
    expect(seenRequests[0].addOffset).toBe(-10);
    expect(pageOk.ok).toBe(true);
    expect(pageOk.messages).toHaveLength(1);
    expect(pageOk.messages[0].text).toBe('hello-from-server');

    // FLOOD_WAIT -> ok: false
    invokeRequestMock.mockRejectedValueOnce(Object.assign(new Error('FLOOD_WAIT_5'), { code: 420, errorMessage: 'FLOOD_WAIT_5' }));
    const pageFlood = await (rt as any).fetchDialogHistoryPageForV2(uid, peerUid, { offsetId: 0, limit: 50 });
    expect(pageFlood.ok).toBe(false);
    expect(String(pageFlood.errorText)).toContain('FLOOD_WAIT');

    // Disconnect (invokeRequest returns undefined) -> ok: false
    invokeRequestMock.mockResolvedValueOnce(undefined);
    const pageDrop = await (rt as any).fetchDialogHistoryPageForV2(uid, peerUid, { offsetId: 0, limit: 50 });
    expect(pageDrop.ok).toBe(false);

    // Permanent CHANNEL_PRIVATE -> ok: false with CHANNEL_PRIVATE
    invokeRequestMock.mockRejectedValueOnce(Object.assign(new Error('CHANNEL_PRIVATE'), { code: 400, errorMessage: 'CHANNEL_PRIVATE' }));
    const pagePerm = await (rt as any).fetchDialogHistoryPageForV2(uid, peerUid, { offsetId: 0, limit: 50 });
    expect(pagePerm.ok).toBe(false);
    expect(String(pagePerm.errorText)).toContain('CHANNEL_PRIVATE');

    // Genuine empty server response -> ok: true, messages: []
    invokeRequestMock.mockResolvedValueOnce(new GramJs.messages.Messages({ messages: [], topics: [], chats: [], users: [] }));
    const pageEmpty = await (rt as any).fetchDialogHistoryPageForV2(uid, peerUid, { offsetId: 0, limit: 50 });
    expect(pageEmpty.ok).toBe(true);
    expect(pageEmpty.messages).toEqual([]);

    // One-time backfill migration reset + error resilience in runArchiveBackfillLoop
    await rt.keyStore.generate(uid, peerUid);
    await rt.archive.setBackfillState(uid, { dialogId: peerUid.toString(), minMid: 0, done: true, updatedAt: BASE_TIME - 500 });
    await rt.archive.setBackfillComplete(uid, true);
    // Simulate older build without backfill_v2_fixed marker
    await archive.setMeta(uid, 'backfill_v2_fixed', '');
    await rt.v2.shutdownAll();

    const rt2 = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store,
      archiveBackend: archive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt2);
    rt2.setCurrentUser(uid.toString());
    (rt2 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt2.ensureLoaded();
    await rt2.archive.loadAccount(uid);
    rt2.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });

    expect(rt2.archive.isDialogBackfillCompleteSync(uid, peerUid)).toBe(false);

    // Disconnect during backfill does not mark dialog done
    invokeRequestMock.mockResolvedValueOnce(undefined);
    await (rt2 as any).runArchiveBackfillLoop(uid);
    expect(rt2.archive.isDialogBackfillCompleteSync(uid, peerUid)).toBe(false);
    const stAfterDrop = await rt2.archive.getBackfillState(uid, peerUid);
    expect(Boolean(stAfterDrop?.done)).toBe(false);

    // FLOOD_WAIT during backfill does not mark dialog done
    invokeRequestMock.mockRejectedValueOnce(Object.assign(new Error('FLOOD_WAIT_2'), { code: 420, errorMessage: 'FLOOD_WAIT_2' }));
    await (rt2 as any).runArchiveBackfillLoop(uid);
    expect(rt2.archive.isDialogBackfillCompleteSync(uid, peerUid)).toBe(false);

    // Genuine empty GetHistory completes backfill
    seenRequests.length = 0;
    invokeRequestMock.mockImplementationOnce(async (req: any) => {
      seenRequests.push(req);
      return new GramJs.messages.Messages({ messages: [], topics: [], chats: [], users: [] });
    });
    await (rt2 as any).runArchiveBackfillLoop(uid);
    expect(seenRequests[0]).toBeInstanceOf(GramJs.messages.GetHistory);
    expect(rt2.archive.isDialogBackfillCompleteSync(uid, peerUid)).toBe(true);

    // Second restart does NOT reset again once backfill_v2_fixed=1 is stored
    await rt2.v2.shutdownAll();
    const rt3 = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store,
      archiveBackend: archive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt3);
    rt3.setCurrentUser(uid.toString());
    await rt3.ensureLoaded();
    await rt3.archive.loadAccount(uid);
    expect(rt3.archive.isDialogBackfillCompleteSync(uid, peerUid)).toBe(true);
    await rt3.v2.shutdownAll();
  });
});

describe('Peer discovery over real GramJS fetchChats', () => {
  it('distinguishes TRANSIENT from PERMANENT and paginates beyond 100 chats including archived folder', async () => {
    const uid = 702_001n;
    const targetPeerId = 702_150;
    const targetUid = BigInt(targetPeerId);
    const archivedPeerId = 702_320;
    const archivedUid = BigInt(archivedPeerId);

    const store = createMemorySecureStore();
    const archive = new MemoryWalArchiveBackend();
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store,
      archiveBackend: archive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt);
    rt.setCurrentUser(uid.toString());
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    // Offline -> TRANSIENT
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = false;
    expect(await (rt as any).ensureDialogPeerResolvedForV2(uid, targetUid)).toBe('TRANSIENT');

    // Online + FLOOD_WAIT -> TRANSIENT
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    invokeRequestMock.mockRejectedValueOnce(Object.assign(new Error('FLOOD_WAIT_3'), { code: 420, errorMessage: 'FLOOD_WAIT_3' }));
    expect(await (rt as any).ensureDialogPeerResolvedForV2(uid, targetUid)).toBe('TRANSIENT');

    // Online + disconnect (undefined) -> TRANSIENT
    invokeRequestMock.mockResolvedValueOnce(undefined);
    expect(await (rt as any).ensureDialogPeerResolvedForV2(uid, targetUid)).toBe('TRANSIENT');

    // Online + chat #150 on page 2 of main dialogs -> OK
    let dialogPagesCalled = 0;
    invokeRequestMock.mockImplementation(async (req: any) => {
      if (req instanceof GramJs.messages.GetDialogs) {
        dialogPagesCalled++;
        if (dialogPagesCalled === 1) return makeDialogsSlice(1, 100, 160);
        return makeDialogsSlice(101, 60, 160);
      }
      return undefined;
    });
    expect(await (rt as any).ensureDialogPeerResolvedForV2(uid, targetUid)).toBe('OK');
    expect(dialogPagesCalled).toBe(2);

    // Online + chat in archived folder -> OK
    invokeRequestMock.mockImplementation(async (req: any) => {
      if (req instanceof GramJs.messages.GetDialogs) {
        if (req.folderId === 1) {
          return makeDialogsSlice(310, 20, 20, 1);
        }
        return new GramJs.messages.Dialogs({ dialogs: [], messages: [], chats: [], users: [] });
      }
      return undefined;
    });
    expect(await (rt as any).ensureDialogPeerResolvedForV2(uid, archivedUid)).toBe('OK');

    // Missing chat after both main and archived cleanly reach end -> PERMANENT
    invokeRequestMock.mockImplementation(async (req: any) => {
      if (req instanceof GramJs.messages.GetDialogs) {
        return new GramJs.messages.Dialogs({ dialogs: [], messages: [], chats: [], users: [] });
      }
      return undefined;
    });
    expect(await (rt as any).ensureDialogPeerResolvedForV2(uid, 702_999n)).toBe('PERMANENT');

    // Catch-up preserves cursor on TRANSIENT peer resolution failure (never sets telegramSynced)
    const missingButOfflineUid = 702_888n;
    await rt.v2.storeFor(uid)!.putMeta(`catchup_cur:${missingButOfflineUid}`, `${BASE_TIME - 5000}:500:5500:0:0:${BASE_TIME}:10`);
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    invokeRequestMock.mockRejectedValue(Object.assign(new Error('NETWORK_RESET'), { code: 500, errorMessage: 'NETWORK_RESET' }));
    // Override transient retry wait? We only need to check via offline check first so test finishes fast:
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = false;
    await rt.v2.onTelegramSynced(uid);
    expect(rt.v2.storeFor(uid)!.getMeta(`catchup_cur:${missingButOfflineUid}`)).toBeDefined();

    await rt.v2.shutdownAll();
  });
});

describe('Multi-window state synchronization and pre-load send gating', () => {
  it('blocks sends and drafts before v2 finishes loading and keeps standby windows synchronized with leader changes', async () => {
    const aliceUid = 703_001n;
    const bobUid = 703_002n;
    const bobChat = makeDmChat(bobUid);

    const sharedStore = createMemorySecureStore();
    const sharedArchive = new MemoryWalArchiveBackend();
    const sharedLock = createMemoryAccountLockProvider();

    const win1 = new SpidergramDesktopRuntime(sharedLock, {
      store: sharedStore,
      archiveBackend: sharedArchive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    const bob = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });

    win1.registerUpdateEmitter(() => undefined);
    bob.registerUpdateEmitter(() => undefined);
    win1.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const p = args[0] as { text?: string };
        if (p?.text) await bob.v2.onControlV2(bobUid, aliceUid, aliceUid, p.text, BASE_TIME, false);
        return { id: 100 };
      }
      return undefined;
    });
    bob.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const p = args[0] as { text?: string };
        if (p?.text) await win1.v2.onControlV2(aliceUid, bobUid, bobUid, p.text, BASE_TIME, false);
        return { id: 101 };
      }
      return undefined;
    });

    win1.setCurrentUser(aliceUid.toString());
    bob.setCurrentUser(bobUid.toString());
    (win1 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    (bob as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await win1.ensureLoaded();
    await bob.ensureLoaded();
    await win1.v2.ensureAccountLoaded(aliceUid);
    await bob.v2.ensureAccountLoaded(bobUid);
    win1.v2.noteServerTime(BASE_TIME);
    bob.v2.noteServerTime(BASE_TIME);
    win1.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });
    bob.onWorkerUpdate({ '@type': 'updateChat', id: aliceUid.toString(), chat: makeDmChat(aliceUid) });

    // Enable chat + record temporary plain consent BEFORE v2 epoch exists
    await win1.auto.enableChat(aliceUid, bobUid, false);
    await win1.auto.agreePlain(aliceUid, bobUid, 0);
    await bob.auto.enableChat(bobUid, aliceUid, false);

    // Open Window 2 with its own independent autoEngine/keyStore/securityPrefs while plainOk=true
    const win2 = new SpidergramDesktopRuntime(sharedLock, {
      store: sharedStore,
      archiveBackend: sharedArchive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    win2.registerUpdateEmitter(() => undefined);
    win2.registerRawApiCaller(async () => ({ id: 200 }));
    win2.setCurrentUser(aliceUid.toString());
    (win2 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await win2.ensureLoaded();
    await win2.v2.ensureAccountLoaded(aliceUid);
    win2.v2.noteServerTime(BASE_TIME);
    win2.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });

    expect(win1.v2.isLeader(aliceUid)).toBe(true);
    expect(win2.v2.isLeader(aliceUid)).toBe(false);

    // Window 1 installs a sendable v2 epoch -> plainOk is cleared in Window 1 and on disk
    await win1.v2.initFreshV2Chat(aliceUid, bobUid, false);
    await bob.v2.initFreshV2Chat(bobUid, aliceUid, false);
    await win1.v2.sendAnnounceV2(aliceUid, bobUid, false);
    await bob.v2.sendAnnounceV2(bobUid, aliceUid, false);
    if (!win1.v2.hasSendableV2EpochSync(aliceUid, bobUid)) {
      await win1.v2.rotateEpoch(aliceUid, bobUid, true);
    }
    expect(win1.v2.hasSendableV2EpochSync(aliceUid, bobUid)).toBe(true);
    expect(win1.auto.hasAgreedPlain(aliceUid, bobUid)).toBe(false);

    // Cross-window BroadcastChannel propagates v2 epoch & consent clearance to Window 2 even before handover
    for (let i = 0; i < 30 && !win2.v2.hasSendableV2EpochSync(aliceUid, bobUid); i++) {
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(win2.v2.hasSendableV2EpochSync(aliceUid, bobUid)).toBe(true);
    expect(win2.auto.hasAgreedPlain(aliceUid, bobUid)).toBe(false);

    // Standby Window 2 blocks all outgoing paths (send, edit, forward, draft, inline, quick reply, ephemeral, media)
    expect(win2.shouldBlockPlaintext(bobChat.id)).toBe(true);
    await expect(
      win2.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'standby-send' }]),
    ).rejects.toThrow(SpiderBlockedSendError);
    await expect(
      win2.beforeCallApi('editMessage', [{ chat: bobChat, message: { id: 5 } as any, text: 'standby-edit' }]),
    ).rejects.toThrow(SpiderBlockedSendError);
    await expect(
      win2.beforeCallApi('forwardMessages', [{ fromChat: bobChat, toChat: bobChat, messages: [{ id: 5, content: { text: { text: 'fwd' } } } as any] }]),
    ).rejects.toThrow(SpiderBlockedSendError);
    await expect(
      win2.beforeCallApi('sendInlineBotResult', [{ chat: bobChat, queryId: '1', resultId: '1' } as any]),
    ).rejects.toThrow(SpiderBlockedSendError);
    await expect(
      win2.beforeCallApi('sendQuickReply', [{ chat: bobChat, shortcutId: 1 } as any]),
    ).rejects.toThrow(SpiderBlockedSendError);
    await expect(
      win2.beforeCallApi('sendEphemeralMessage', [{ chat: bobChat, text: 'ephemeral' } as any]),
    ).rejects.toThrow(SpiderBlockedSendError);
    await expect(
      win2.beforeCallApi('uploadRichMedia', [{ chat: bobChat, attachment: {} } as any]),
    ).rejects.toThrow(SpiderBlockedSendError);
    const draftRes = await win2.beforeCallApi('saveDraft', [{
      chat: bobChat,
      draft: { text: { text: 'standby-draft' } },
    } as any]);
    expect(draftRes.handled).toBe(true);

    // Startup BEFORE v2 finishes loading: all gating & send/helper paths default to blocked
    const preLoadStore = createMemorySecureStore();
    const preLoadArchive = new MemoryWalArchiveBackend();
    const seed = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: preLoadStore,
      archiveBackend: preLoadArchive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    await seed.v2.ensureAccountLoaded(aliceUid);
    await seed.auto.enableChat(aliceUid, bobUid, false);
    await seed.auto.agreePlain(aliceUid, bobUid, 0);
    await seed.v2.shutdownAll();
    const win3 = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: preLoadStore,
      archiveBackend: preLoadArchive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    win3.registerUpdateEmitter(() => undefined);
    win3.registerRawApiCaller(async () => undefined);
    await win3.ensureLoaded();
    expect(win3.auto.isAutoEnabled(aliceUid, bobUid)).toBe(true);
    expect(win3.auto.hasAgreedPlain(aliceUid, bobUid)).toBe(true);
    (win3 as unknown as { currentUserId: bigint }).currentUserId = aliceUid;

    expect(win3.v2.isAccountLoadedSync(aliceUid)).toBe(false);
    expect(win3.shouldBlockPlaintext(bobChat.id)).toBe(true);
    expect(win3.isExplicitlyPlain(aliceUid, bobUid)).toBe(false);
    expect((await win3.beforeCallApi('saveDraft', [{ chat: bobChat, draft: { text: { text: 'pre-load-draft' } } } as any])).handled).toBe(true);
    expect((await win3.beforeCallApi('fetchWebPagePreview', [{ chat: bobChat, text: 'https://example.com' } as any])).handled).toBe(true);
    expect((await win3.beforeCallApi('fetchInlineBotResults', [{ chat: bobChat } as any])).handled).toBe(true);
    expect((await win3.beforeCallApi('translateText', [{ chat: bobChat, messageIds: [1] } as any])).handled).toBe(true);
    await expect(win3.beforeCallApi('sendInlineBotResult', [{ chat: bobChat } as any])).rejects.toThrow(SpiderBlockedSendError);
    await expect(win3.beforeCallApi('sendQuickReply', [{ chat: bobChat } as any])).rejects.toThrow(SpiderBlockedSendError);
    await expect(win3.beforeCallApi('sendEphemeralMessage', [{ chat: bobChat } as any])).rejects.toThrow(SpiderBlockedSendError);
    await expect(win3.beforeCallApi('uploadRichMedia', [{ chat: bobChat } as any])).rejects.toThrow(SpiderBlockedSendError);

    // Handover from Window 1 to Window 2 reloads autoEngine, keyStore, securityPrefs, v2 AND calls onTelegramConnected
    let win2ConnectedTriggered = false;
    const origOnConn = win2.v2.onTelegramConnected.bind(win2.v2);
    win2.v2.onTelegramConnected = async (owner) => {
      win2ConnectedTriggered = true;
      return origOnConn(owner);
    };
    await win1.securityPrefs.setChatOverride(aliceUid, bobUid, { alwaysEncrypt: 1 });
    await win1.v2.shutdownAll();
    for (let i = 0; i < 40 && !win2.v2.isLeader(aliceUid); i++) {
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(win2.v2.isLeader(aliceUid)).toBe(true);
    await new Promise((r) => setTimeout(r, 100));
    expect(win2.auto.hasAgreedPlain(aliceUid, bobUid)).toBe(false);
    expect(win2.securityPrefs.effective(aliceUid, bobUid).alwaysEncrypt).toBe(true);
    expect(win2ConnectedTriggered).toBe(true);

    await win2.v2.shutdownAll();
    await win3.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });
});

describe('Two-phase catch-up cursor continuation across offline shutdowns', () => {
  async function runOfflineCatchupScenario(offlineDaysAfterPause: number) {
    const aliceUid = BigInt(704_001 + offlineDaysAfterPause * 10);
    const bobUid = BigInt(704_002 + offlineDaysAfterPause * 10);

    const bobStore = createMemorySecureStore();
    const bobArchive = new MemoryWalArchiveBackend();
    const alice = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    const bob = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: bobStore,
      archiveBackend: bobArchive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });

    const sentControls: string[] = [];
    let liveDeliver = true;
    alice.registerUpdateEmitter(() => undefined);
    bob.registerUpdateEmitter(() => undefined);
    alice.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const text = (args[0] as { text?: string })?.text ?? '';
        sentControls.push(text);
        if (liveDeliver) await bob.v2.onControlV2(bobUid, aliceUid, aliceUid, text, alice.v2.serverNowSeconds(), false);
        return { id: sentControls.length + 10 };
      }
      return undefined;
    });
    bob.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const text = (args[0] as { text?: string })?.text ?? '';
        if (liveDeliver) await alice.v2.onControlV2(aliceUid, bobUid, bobUid, text, bob.v2.serverNowSeconds(), false);
        return { id: 99 };
      }
      return undefined;
    });

    alice.setCurrentUser(aliceUid.toString());
    bob.setCurrentUser(bobUid.toString());
    (alice as unknown as { telegramConnected: boolean }).telegramConnected = true;
    (bob as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await alice.ensureLoaded();
    await bob.ensureLoaded();
    await alice.v2.ensureAccountLoaded(aliceUid);
    await bob.v2.ensureAccountLoaded(bobUid);
    alice.v2.noteServerTime(BASE_TIME);
    bob.v2.noteServerTime(BASE_TIME);
    alice.onWorkerUpdate({ '@type': 'updateChat', id: bobUid.toString(), chat: makeDmChat(bobUid) });
    bob.onWorkerUpdate({ '@type': 'updateChat', id: aliceUid.toString(), chat: makeDmChat(aliceUid) });
    await alice.auto.enableChat(aliceUid, bobUid, false);
    await bob.auto.enableChat(bobUid, aliceUid, false);
    await alice.v2.initFreshV2Chat(aliceUid, bobUid, false);
    await bob.v2.initFreshV2Chat(bobUid, aliceUid, false);
    await alice.v2.sendAnnounceV2(aliceUid, bobUid, false);
    await bob.v2.sendAnnounceV2(bobUid, aliceUid, false);
    if (!alice.v2.hasSendableV2EpochSync(aliceUid, bobUid)) {
      await alice.v2.rotateEpoch(aliceUid, bobUid, true);
    }

    // Day 1: Alice rotates epoch -> oldKeysPkt sits at msgId 1 beneath 5500 messages
    liveDeliver = false;
    alice.v2.setTestClockOffsetSeconds(1 * DAY);
    await alice.v2.rotateEpoch(aliceUid, bobUid, true);
    const oldKeysPkt = sentControls[sentControls.length - 1];
    const msgOldEpoch = await alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('from-old-epoch'), false, false);

    const serverHistory: V2HistoryMessage[] = [];
    for (let id = 5500; id >= 1; id--) {
      serverHistory.push({
        id,
        date: BASE_TIME + 1 * DAY + id,
        senderId: aliceUid,
        text: id === 1 ? oldKeysPkt : `chatter-${id}`,
      });
    }

    let pagesPass1 = 0;
    bob.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'fetchMessages') {
        const p = args[0] as { offsetId?: number; limit?: number };
        pagesPass1++;
        const off = p.offsetId ?? 0;
        const lim = p.limit ?? 50;
        const slice = (off > 0 ? serverHistory.filter((m) => m.id < off) : serverHistory).slice(0, lim);
        return {
          messages: slice.map((m) => ({
            id: m.id,
            date: m.date,
            senderId: m.senderId.toString(),
            content: { text: { text: m.text } },
          })),
        };
      }
      return undefined;
    });

    // Day 2: Bob runs pass 1 (100 pages: ids 5500..501), then shuts down before pass 2
    bob.v2.setTestClockOffsetSeconds(2 * DAY);
    bob.v2.onTelegramDisconnected(bobUid);
    await bob.v2.onTelegramConnected(bobUid);
    expect(pagesPass1).toBe(100);
    await bob.v2.shutdownAll();

    // While Bob is closed for offlineDaysAfterPause days, Alice rotates a NEW epoch above highWaterId (id=5505)
    const wakeDay = 2 + offlineDaysAfterPause;
    alice.v2.setTestClockOffsetSeconds(wakeDay * DAY);
    await alice.v2.rotateEpoch(aliceUid, bobUid, true);
    const newKeysPkt = sentControls[sentControls.length - 1];
    const msgDuringShutdown = await alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode(`during-${offlineDaysAfterPause}d-shutdown`), false, false);
    serverHistory.unshift(
      { id: 5510, date: BASE_TIME + wakeDay * DAY + 10, senderId: aliceUid, text: 'newest-chatter' },
      { id: 5505, date: BASE_TIME + wakeDay * DAY + 5, senderId: aliceUid, text: newKeysPkt },
    );

    // Bob reopens at wakeDay: must sweep top (5510..5501) AND continue downward (500..1)
    const bob2 = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: bobStore,
      archiveBackend: bobArchive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bob2.registerUpdateEmitter(() => undefined);
    let pagesAfterWake = 0;
    bob2.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'fetchMessages') {
        const p = args[0] as { offsetId?: number; limit?: number };
        pagesAfterWake++;
        const off = p.offsetId ?? 0;
        const lim = p.limit ?? 50;
        const slice = (off > 0 ? serverHistory.filter((m) => m.id < off) : serverHistory).slice(0, lim);
        return {
          messages: slice.map((m) => ({
            id: m.id,
            date: m.date,
            senderId: m.senderId.toString(),
            content: { text: { text: m.text } },
          })),
        };
      }
      return undefined;
    });
    bob2.setCurrentUser(bobUid.toString());
    (bob2 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await bob2.ensureLoaded();
    await bob2.v2.ensureAccountLoaded(bobUid);
    bob2.v2.noteServerTime(BASE_TIME);
    bob2.v2.setTestClockOffsetSeconds(wakeDay * DAY);
    bob2.onWorkerUpdate({ '@type': 'updateChat', id: aliceUid.toString(), chat: makeDmChat(aliceUid) });

    await bob2.v2.onTelegramConnected(bobUid);
    expect(pagesAfterWake).toBeGreaterThan(0);

    const decNew = await bob2.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, msgDuringShutdown!.wire!, aliceUid, false, BASE_TIME + wakeDay * DAY);
    expect(decNew?.status).toBe('OK');
    expect(utf8Decode(decNew!.body!)).toBe(`during-${offlineDaysAfterPause}d-shutdown`);

    const decOld = await bob2.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, msgOldEpoch!.wire!, aliceUid, false, BASE_TIME + 1 * DAY);
    expect(decOld?.status).toBe('OK');
    expect(utf8Decode(decOld!.body!)).toBe('from-old-epoch');

    await alice.v2.shutdownAll();
    await bob2.v2.shutdownAll();
  }

  it('sweeps new top messages and finishes downward scan after a 2-day shutdown', async () => {
    await runOfflineCatchupScenario(2);
  });

  it('performs full top sweep and downward attempt after an 8-day shutdown past initial 7-day hold', async () => {
    await runOfflineCatchupScenario(8);
  });
});

describe('AccountCoreLock lifecycle & recovery', () => {
  it('returns undefined on Web Lock rejection, keeps lock across beforeunload, and recovers after reload without release', async () => {
    // defaultWebLockProvider rejects -> returns undefined (not acquired)
    const origNav = (globalThis as any).navigator;
    try {
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: {
          locks: {
            request: () => Promise.reject(new Error('SecurityError: locks denied')),
          },
        },
      });
      const res = await defaultAccountLockProvider.acquireWebLock('test-lock', true);
      expect(res).toBeUndefined();
    } finally {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: origNav });
    }

    // beforeunload does not permanently close lock
    const listeners = new Map<string, Set<() => void>>();
    const origWindow = (globalThis as any).window;
    try {
      (globalThis as any).window = {
        addEventListener: (ev: string, fn: () => void) => {
          if (!listeners.has(ev)) listeners.set(ev, new Set());
          listeners.get(ev)!.add(fn);
        },
        removeEventListener: (ev: string, fn: () => void) => {
          listeners.get(ev)?.delete(fn);
        },
      };
      const provider = createMemoryAccountLockProvider();
      const lock = new AccountCoreLock(705_001n, provider);
      expect(await lock.acquireOrStandby()).toBe(true);
      for (const fn of listeners.get('beforeunload') ?? []) fn();
      expect(lock.isLeader()).toBe(true);
      await lock.release();
    } finally {
      (globalThis as any).window = origWindow;
    }

    // WebView reload without calling release: Chromium drops Web Lock, new WebView reclaims same-process lock
    let webLockHeld = false;
    const sameProcessLock = new Map<string, string>();
    const reloadSimProvider = {
      async acquireWebLock(_name: string, ifAvailable: boolean) {
        if (webLockHeld && ifAvailable) return undefined;
        webLockHeld = true;
        return () => { webLockHeld = false; };
      },
      async acquireProcessLock(ownerUid: bigint, instanceId: string) {
        sameProcessLock.set(ownerUid.toString(), instanceId);
        return true;
      },
      async releaseProcessLock(ownerUid: bigint, instanceId: string) {
        if (sameProcessLock.get(ownerUid.toString()) === instanceId) sameProcessLock.delete(ownerUid.toString());
      },
    };
    const l1 = new AccountCoreLock(705_002n, reloadSimProvider, undefined, 'win_old');
    expect(await l1.acquireOrStandby()).toBe(true);
    webLockHeld = false;
    const l2 = new AccountCoreLock(705_002n, reloadSimProvider, undefined, 'win_new');
    expect(await l2.acquireOrStandby()).toBe(true);
    expect(sameProcessLock.get('705002')).toBe('win_new');
    await l2.release();
  });
});

describe('Pre-key file cleanup & rollback safety', () => {
  it('sweeps unreferenced DPAPI pre-key slots on startup, preserves buffer on rollback, and survives post-commit delete failure', async () => {
    const uid = 706_001n;
    const baseStore = createMemorySecureStore();
    let failRemoveSlot: string | undefined;
    const faultStore: SecureStoreBackend = {
      load: (s) => baseStore.load(s),
      save: (s, v) => baseStore.save(s, v),
      listPrefix: (p) => baseStore.listPrefix!(p),
      remove: async (s) => {
        if (failRemoveSlot && s === failRemoveSlot) {
          throw new Error('EBUSY: file locked by scanner');
        }
        return baseStore.remove(s);
      },
    };

    const archive = new MemoryWalArchiveBackend();
    await baseStore.save(`v2_pk_${uid}_999`, 'b3JwaGFuX3NlY3JldA==');

    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: faultStore,
      archiveBackend: archive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    rt.registerUpdateEmitter(() => undefined);
    rt.registerRawApiCaller(async () => undefined);
    rt.setCurrentUser(uid.toString());
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    // Startup sweeps unreferenced pre-key slot 999
    expect(await baseStore.load(`v2_pk_${uid}_999`)).toBeUndefined();

    // deletePreKey rollback preserves non-zero pre-key buffer in RAM
    const pkId1 = rt.v2.deviceStateSync(uid)!.currentPreKeyId;
    const pkBytesBefore = rt.v2.storeFor(uid)!.loadPreKey(pkId1)!;
    expect(pkBytesBefore.some((b) => b !== 0)).toBe(true);

    rt.v2.storeFor(uid)!.setCrashHook((stage, after) => {
      if (stage === 'test_del_pk_rollback' && !after) throw new Error('CRASH_BEFORE_DEL');
    });
    rt.v2.storeFor(uid)!.commitBatch('test_del_pk_rollback', 'NORMAL', [
      { type: 'deletePreKey', preKeyId: pkId1 },
    ]);
    await expect(rt.v2.storeFor(uid)!.flushPendingCommits()).rejects.toThrow(/CRASH_BEFORE_DEL/);
    rt.v2.storeFor(uid)!.setCrashHook(undefined);
    const pkBytesAfterRollback = rt.v2.storeFor(uid)!.loadPreKey(pkId1)!;
    expect(pkBytesAfterRollback).toEqual(pkBytesBefore);
    expect(pkBytesAfterRollback.some((b) => b !== 0)).toBe(true);

    // Post-commit DPAPI remove failure does not roll back RAM or reject flush
    await baseStore.save(`v2_pk_${uid}_555`, 'dGVtcF9wcmVrZXk=');
    failRemoveSlot = `v2_pk_${uid}_555`;
    rt.v2.storeFor(uid)!.commitBatch('test_del_pk_ebusy', 'NORMAL', [
      { type: 'deletePreKey', preKeyId: 555 },
    ]);
    await expect(rt.v2.storeFor(uid)!.flushPendingCommits()).resolves.toBeUndefined();
    failRemoveSlot = undefined;

    await rt.v2.shutdownAll();
  });
});

describe('Sent-wire cache commit visibility', () => {
  it('exposes cached wire only after IndexedDB transaction completes', async () => {
    const uid = 707_001n;
    const peerUid = 707_002n;
    const archive = new MemoryWalArchiveBackend();
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: archive,
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    const bob = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    rt.registerUpdateEmitter(() => undefined);
    bob.registerUpdateEmitter(() => undefined);
    bob.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const text = (args[0] as { text?: string })?.text ?? '';
        await rt.v2.onControlV2(uid, peerUid, peerUid, text, BASE_TIME, false);
        return { id: 10 };
      }
      return undefined;
    });
    rt.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const text = (args[0] as { text?: string })?.text ?? '';
        await bob.v2.onControlV2(peerUid, uid, uid, text, BASE_TIME, false);
        return { id: 11 };
      }
      return undefined;
    });
    rt.setCurrentUser(uid.toString());
    bob.setCurrentUser(peerUid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    (bob as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await bob.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    await bob.v2.ensureAccountLoaded(peerUid);
    rt.v2.noteServerTime(BASE_TIME);
    bob.v2.noteServerTime(BASE_TIME);
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerUid.toString(), chat: makeDmChat(peerUid) });
    bob.onWorkerUpdate({ '@type': 'updateChat', id: uid.toString(), chat: makeDmChat(uid) });
    await rt.auto.enableChat(uid, peerUid, false);
    await bob.auto.enableChat(peerUid, uid, false);
    await rt.v2.initFreshV2Chat(uid, peerUid, false);
    await bob.v2.initFreshV2Chat(peerUid, uid, false);
    await rt.v2.sendAnnounceV2(uid, peerUid, false);
    await bob.v2.sendAnnounceV2(peerUid, uid, false);
    if (!rt.v2.hasSendableV2EpochSync(uid, peerUid)) {
      await rt.v2.rotateEpoch(uid, peerUid, true);
    }

    const origCommit = archive.commitV2Atomic.bind(archive);
    let releaseTx!: () => void;
    let txStartedResolve!: () => void;
    const txStarted = new Promise<void>((r) => { txStartedResolve = r; });
    archive.commitV2Atomic = async (owner, plan) => {
      if (plan.stage === 'pre_send_commit') {
        txStartedResolve();
        await new Promise<void>((r) => { releaseTx = r; });
      }
      return origCommit(owner, plan);
    };

    const sendPromise = rt.v2.sendMessage(uid, peerUid, CONTEXT_MESSAGE, utf8Encode('wait-for-commit'), false, false, 'ck_uncommitted_7');
    await txStarted;
    expect(rt.v2.lookupCachedSentWireSync(uid, 'ck_uncommitted_7')).toBeUndefined();
    releaseTx();
    const sent = await sendPromise;
    expect(sent?.ok).toBe(true);
    expect(rt.v2.lookupCachedSentWireSync(uid, 'ck_uncommitted_7')).toBe(sent!.wire);

    await rt.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });
});

describe('channels.getParticipant min-user peer resolution', () => {
  it('uses InputPeerUserFromMessage instead of a min accessHash, avoids broken requests without msgId, and preserves full accessHash', async () => {
    const uid = 708_001n;
    const minUserId = 708_002n;
    const minNoMsgUserId = 708_003n;
    const fullUserId = 708_004n;
    const channelWebId = '-1000222333444';
    const dialogId = -222333444n;
    const supergroupChat = {
      id: channelWebId,
      title: 'Supergroup',
      type: 'chatTypeSuperGroup',
      accessHash: '555666777',
    } as ApiChat;

    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt);
    rt.setCurrentUser(uid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    rt.onWorkerUpdate({ '@type': 'updateChat', id: channelWebId, chat: supergroupChat });
    // Store min user in BOTH knownPeers (private chat preview) and knownUsers with non-zero min accessHash
    rt.onWorkerUpdate({
      '@type': 'updateChat',
      id: minUserId.toString(),
      chat: { id: minUserId.toString(), title: 'MinPeer', type: 'chatTypePrivate', isMin: true, accessHash: '999111222' } as ApiChat,
    });
    rt.onWorkerUpdate({
      '@type': 'updateUser',
      id: minUserId.toString(),
      user: { id: minUserId.toString(), firstName: 'MinPeer', isMin: true, accessHash: '999111222' },
    });
    rt.onWorkerUpdate({
      '@type': 'updateChat',
      id: minNoMsgUserId.toString(),
      chat: { id: minNoMsgUserId.toString(), title: 'MinNoMsg', type: 'chatTypePrivate', isMin: true, accessHash: '888111222' } as ApiChat,
    });
    // Full user followed by a min user update must keep the full non-min accessHash
    rt.onWorkerUpdate({
      '@type': 'updateUser',
      id: fullUserId.toString(),
      user: { id: fullUserId.toString(), firstName: 'FullPeer', isMin: false, accessHash: '777111222' },
    });
    rt.onWorkerUpdate({
      '@type': 'updateUser',
      id: fullUserId.toString(),
      user: { id: fullUserId.toString(), firstName: 'FullPeer', isMin: true, accessHash: '111000111' },
    });

    const sentReqs: GramJs.channels.GetParticipant[] = [];
    invokeRequestMock.mockImplementation(async (req: unknown) => {
      if (req instanceof GramJs.channels.GetParticipant) {
        sentReqs.push(req);
        return new GramJs.channels.ChannelParticipant({
          participant: new GramJs.ChannelParticipant({ userId: (req.participant as any).userId, date: BASE_TIME }),
          chats: [],
          users: [],
        });
      }
      return undefined;
    });

    const res = await (rt as any).askMembers(uid, dialogId, new Map<bigint, number>([
      [minUserId, 42],
      [minNoMsgUserId, 0],
      [fullUserId, 99],
    ]));

    // 1. min user with msgId=42 MUST use InputPeerUserFromMessage (never InputPeerUser with min hash)
    const reqMin = sentReqs.find((r) => (r.participant as any).userId?.toString() === minUserId.toString());
    expect(reqMin).toBeDefined();
    expect(reqMin!.participant).toBeInstanceOf(GramJs.InputPeerUserFromMessage);
    expect((reqMin!.participant as GramJs.InputPeerUserFromMessage).msgId).toBe(42);
    expect(res.answers.get(minUserId)).toBe('present');

    // 2. min user with NO msgId MUST NOT send an invalid InputPeerUser with min hash; must ask again later (fail-closed)
    const reqMinNoMsg = sentReqs.find((r) => (r.participant as any).userId?.toString() === minNoMsgUserId.toString());
    expect(reqMinNoMsg).toBeUndefined();
    expect(res.againInMs).toBeGreaterThan(0);

    // 3. full user preserved its real accessHash even after a subsequent min update -> InputPeerUser with real hash
    const reqFull = sentReqs.find((r) => (r.participant as any).userId?.toString() === fullUserId.toString());
    expect(reqFull).toBeDefined();
    expect(reqFull!.participant).toBeInstanceOf(GramJs.InputPeerUser);
    expect((reqFull!.participant as GramJs.InputPeerUser).accessHash.toString()).toBe('777111222');
    expect(res.answers.get(fullUserId)).toBe('present');

    // 4. Direct checkMembership defense-in-depth when caller passes isMin=true with a min accessHash + messageId
    sentReqs.length = 0;
    const directRes = await checkMembership({
      chat: supergroupChat,
      isBasicGroup: false,
      people: [{ id: minUserId.toString(), accessHash: '999111222', isMin: true, messageId: 55 } as any],
    });
    expect(sentReqs).toHaveLength(1);
    expect(sentReqs[0].participant).toBeInstanceOf(GramJs.InputPeerUserFromMessage);
    expect((sentReqs[0].participant as GramJs.InputPeerUserFromMessage).msgId).toBe(55);
    expect(directRes[minUserId.toString()]).toBe('present');

    await rt.v2.shutdownAll();
  });

  it('tracks group lastMsgId for min users, avoids background loop in closed chats, falls back to admins after retries, and preserves full peer accessHash', async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date(BASE_TIME * 1000));
      const uid = 708_201n;
      const channelNum = 222_444_555n;
      const dialogId = -channelNum;
      const supergroupWebId = `-1000${channelNum.toString()}`;
      const minWithHistoryUid = 708_202n;
      const minNeverSpokeUid = 708_203n;
      const minAdminNoMsgUid = 708_204n;

      const supergroupChat: ApiChat = {
        id: supergroupWebId,
        title: 'Supergroup Test',
        type: 'chatTypeSuperGroup',
        accessHash: '555666777',
        isMin: false,
      } as ApiChat;

      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: createMemorySecureStore(),
        archiveBackend: new MemoryWalArchiveBackend(),
        relayHttpClient: OFFLINE_RELAY_HTTP,
      });
      bindRealGramJsHistory(rt, async () => ({ id: 1 }));
      rt.setCurrentUser(uid.toString());
      (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      rt.v2.noteServerTime(BASE_TIME);

      rt.onWorkerUpdate({ '@type': 'updateChat', id: supergroupWebId, chat: supergroupChat });
      // Passing a min peer object to toggleChatEncryption MUST NOT overwrite the full accessHash in knownPeers
      await rt.toggleChatEncryption(supergroupWebId, undefined, {
        ...supergroupChat,
        isMin: true,
        accessHash: '111000111',
      } as ApiChat);
      const storedChat = (rt as any).knownPeers.get(supergroupWebId) as ApiChat;
      expect(storedChat.isMin).toBe(false);
      expect(storedChat.accessHash).toBe('555666777');

      rt.onWorkerUpdate({
        '@type': 'updateEntities',
        users: {
          [minWithHistoryUid.toString()]: { id: minWithHistoryUid.toString(), isMin: true, accessHash: '111', firstName: 'Hist', phoneNumber: '', type: 'userTypeRegular' },
          [minNeverSpokeUid.toString()]: { id: minNeverSpokeUid.toString(), isMin: true, accessHash: '222', firstName: 'Silent', phoneNumber: '', type: 'userTypeRegular' },
          [minAdminNoMsgUid.toString()]: { id: minAdminNoMsgUid.toString(), isMin: true, accessHash: '333', firstName: 'Admin', phoneNumber: '', type: 'userTypeRegular' },
        },
        chats: {},
      });

      // 1. Incoming ordinary message from minWithHistoryUid in supergroup -> runtime remembers lastMsgId=321
      const incoming = {
        id: 321,
        chatId: supergroupWebId,
        senderId: minWithHistoryUid.toString(),
        isOutgoing: false,
        date: BASE_TIME,
        content: { text: { text: 'Привет из супергруппы' } },
      } as any;
      rt.decryptApiMessageInPlace(incoming);

      const getParticipantReqs: GramJs.channels.GetParticipant[] = [];
      let adminQueryCount = 0;
      invokeRequestMock.mockImplementation(async (req: unknown) => {
        if (req instanceof GramJs.channels.GetParticipant) {
          getParticipantReqs.push(req);
          return new GramJs.channels.ChannelParticipant({
            participant: new GramJs.ChannelParticipant({ userId: (req.participant as any).userId, date: BASE_TIME }),
            chats: [],
            users: [],
          });
        }
        if (req instanceof GramJs.channels.GetParticipants) {
          adminQueryCount++;
          return new GramJs.channels.ChannelParticipants({
            count: 1,
            participants: [new GramJs.ChannelParticipantAdmin({
              userId: minAdminNoMsgUid as any,
              inviterId: uid as any,
              promotedBy: uid as any,
              date: BASE_TIME,
              adminRights: new GramJs.ChatAdminRights({}),
            })],
            chats: [],
            users: [],
          });
        }
        return undefined;
      });

      // askMembers with msgId=0 (as sent by updateChatMembers deletedMemberId) MUST use remembered lastMsgId=321!
      const resHist = await (rt as any).askMembers(uid, dialogId, new Map<bigint, number>([[minWithHistoryUid, 0]]));
      expect(getParticipantReqs).toHaveLength(1);
      expect(getParticipantReqs[0].participant).toBeInstanceOf(GramJs.InputPeerUserFromMessage);
      expect((getParticipantReqs[0].participant as GramJs.InputPeerUserFromMessage).msgId).toBe(321);
      expect(resHist.answers.get(minWithHistoryUid)).toBe('present');

      // 2. Closed chat with NO waiting send + min user with no msgId MUST NOT spin a 20s background timer loop!
      await rt.v2.initFreshV2Chat(uid, dialogId, false);
      const silentPeerId = generateIdentity(minNeverSpokeUid);
      const adminPeerId = generateIdentity(minAdminNoMsgUid);
      await rt.v2.notePeerCapsLevel(uid, dialogId, minNeverSpokeUid, silentPeerId.bundle.deviceId, 3, silentPeerId.bundle.ed25519, true);
      await rt.v2.notePeerCapsLevel(uid, dialogId, minAdminNoMsgUid, adminPeerId.bundle.deviceId, 3, adminPeerId.bundle.ed25519, true);

      let askMembersCalls = 0;
      const origAsk = (rt as any).askMembers.bind(rt);
      (rt as any).askMembers = async (...args: unknown[]) => {
        askMembersCalls++;
        return origAsk(...args);
      };

      // Chat is CLOSED (openWebChatId is undefined, no pending send)
      rt.v2.noteServerTime(BASE_TIME + 10);
      await rt.v2.onUserLeft(uid, dialogId, minNeverSpokeUid, BASE_TIME + 5, 0);
      await vi.advanceTimersByTimeAsync(1_000);
      const callsAfterFirst = askMembersCalls;
      expect(callsAfterFirst).toBe(1);
      // Advance 120 seconds while chat stays closed: must NOT keep firing every 20s!
      await vi.advanceTimersByTimeAsync(120_000);
      expect(askMembersCalls).toBe(callsAfterFirst);

      // 3. Open chat (or pending send) -> second attempt after 20s falls back to ChannelParticipantsAdmins -> resolves fail-closed ('nothing' for non-admin, 'present' for admin)
      (rt as any).openWebChatId = supergroupWebId;
      rt.v2.noteServerTime(BASE_TIME + 150);
      await rt.v2.onUserLeft(uid, dialogId, minAdminNoMsgUid, BASE_TIME + 140, 0);
      // Also trigger askWhoIsHere for open chat with minNeverSpokeUid still in doubt
      expect(rt.v2.isMemberCheck(uid, dialogId)).toBe(true);
      await vi.advanceTimersByTimeAsync(45_000);

      expect(adminQueryCount).toBeGreaterThanOrEqual(1);
      // Neither user remains stuck in MEMBER_CHECK!
      expect(rt.v2.isMemberCheck(uid, dialogId)).toBe(false);
      // Admin was confirmed present; non-admin resolved to 'nothing' (trust dropped, no permanent deadlock)
      expect(rt.v2.isUserExcludedSync(uid, dialogId, minAdminNoMsgUid)).toBeUndefined();
      expect(rt.v2.getDeviceTrustStateSync(uid, dialogId, minNeverSpokeUid, silentPeerId.bundle.deviceId)).toBe('pending');
      expect(getParticipantReqs.find((r) => (r.participant as any).userId?.toString() === minNeverSpokeUid.toString())).toBeUndefined();

      await rt.v2.shutdownAll();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('Legacy v1 static KEM retention and post-prune new chat lifecycle', () => {
  it('retains legacy v1 static KEM while any enabled v1 chat remains, then enforces v2-only + update prompt after pruning', async () => {
    const uid = 709_001n;
    const peer1 = 709_002n; // upgraded v2 chat
    const peer2 = 709_003n; // enabled v1 chat with no v2_chats entry and no keys
    const peer3 = 709_004n; // new chat opened after legacy v1 KEM is pruned

    const sentWires: Array<{ chatId: string; text: string }> = [];
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt, async (params: { chat?: ApiChat; text?: string }) => {
      if (params?.text) {
        sentWires.push({ chatId: params.chat?.id ?? '', text: params.text });
      }
      return { id: 500 + sentWires.length };
    });
    rt.setCurrentUser(uid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    for (const p of [peer1, peer2, peer3]) {
      rt.onWorkerUpdate({ '@type': 'updateChat', id: p.toString(), chat: makeDmChat(p) });
    }

    // Chat 1 is already upgraded to v2 at BASE_TIME (no legacy v1 keys left).
    await rt.v2.initFreshV2Chat(uid, peer1, false);
    await rt.auto.enableChat(uid, peer1, false);
    // Chat 2 is an enabled v1 chat with NO keys and NO v2_chats entry.
    await rt.auto.enableChat(uid, peer2, false);
    expect(rt.auto.getIdentity(uid)!.x25519Private.some((b) => b !== 0)).toBe(true);
    expect(rt.auto.getIdentity(uid)!.mlkemPrivate.some((b) => b !== 0)).toBe(true);

    // Mock empty history for telegram catchup
    invokeRequestMock.mockResolvedValue(new GramJs.messages.Messages({ messages: [], topics: [], chats: [], users: [] }));

    // Advance +15 days (> 14-day grace) and complete a full sync
    rt.v2.noteServerTime(BASE_TIME + 15 * DAY);
    (rt.v2 as unknown as { runtimes: Map<bigint, { lastMarkSyncedMs: number }> }).runtimes.get(uid)!.lastMarkSyncedMs = 0;
    await rt.v2.onTelegramSynced(uid);
    await rt.v2.onRelayPollFinished(uid, true);

    // Verify sync actually completed and ran executeMarkSynced!
    expect(Number(rt.v2.deviceStateSync(uid)!.lastSyncedAt)).toBe(BASE_TIME + 15 * DAY);
    // Test 1: Enabled v1 chat peer2 MUST prevent erasing legacy v1 static KEM pair!
    expect(rt.auto.getIdentity(uid)!.x25519Private.some((b) => b !== 0)).toBe(true);
    expect(rt.auto.getIdentity(uid)!.mlkemPrivate.some((b) => b !== 0)).toBe(true);

    // Now disable peer2 so NO enabled v1 chats remain, advance +1 day and sync again
    await rt.auto.disableChat(uid, peer2, true);
    rt.v2.noteServerTime(BASE_TIME + 16 * DAY);
    // Reset min sync interval for immediate second sync pass
    (rt.v2 as unknown as { runtimes: Map<bigint, { lastMarkSyncedMs: number }> }).runtimes.get(uid)!.lastMarkSyncedMs = 0;
    await rt.v2.onTelegramSynced(uid);
    await rt.v2.onRelayPollFinished(uid, true);

    // Legacy v1 static KEM pair MUST now be erased (permanent Ed25519 stays intact)
    const idAfterPrune = rt.auto.getIdentity(uid)!;
    expect(idAfterPrune.x25519Private.some((b) => b !== 0)).toBe(false);
    expect(idAfterPrune.mlkemPrivate.some((b) => b !== 0)).toBe(false);
    expect(idAfterPrune.ed25519Private.some((b) => b !== 0)).toBe(true);

    // Test 2: Enable encryption in NEW chat peer3 after v1 static KEM was erased
    sentWires.length = 0;
    const toggleRes = await rt.toggleChatEncryption(peer3.toString(), undefined, makeDmChat(peer3));
    expect(toggleRes.ok).toBe(true);

    // Must be v2-only: NO v1 key generated, NO v1 ANNOUNCE sent, ONLY ANNOUNCE_V2 sent
    expect(rt.v2.isV2ChatSync(uid, peer3)).toBe(true);
    expect(rt.keyStore.keysForChat(uid, peer3)).toHaveLength(0);
    const peer3ControlTypes = sentWires
      .filter((w) => w.chatId === peer3.toString())
      .map((w) => unwrapBytes(w.text))
      .filter((raw): raw is Uint8Array => Boolean(raw && raw.length >= 2 && raw[0] === SPIDER_CONTROL))
      .map((raw) => raw[1]);
    expect(peer3ControlTypes).not.toContain(TYPE_ANNOUNCE);
    expect(peer3ControlTypes).toContain(TYPE_ANNOUNCE_V2);

    // Fail-closed: sending a message before peer updates MUST be blocked (no plaintext leak)
    await expect(rt.beforeCallApi('sendMessage', [{ chat: makeDmChat(peer3), text: 'Секрет' }]))
      .rejects.toBeInstanceOf(SpiderBlockedSendError);

    // Old-version peer3 (v0.1.0 / spider.35) sends v1 ANNOUNCE and v1 KEYS wrapped to our old dead bundle
    const oldPeerId = generateIdentity(peer3);
    const wCid3 = wireChatId(uid, peer3);
    const oldAnn = createAnnounce(oldPeerId, wCid3, BigInt(BASE_TIME + 16 * DAY));
    const oldKeys = createKeysMessages(
      oldPeerId, wCid3, BigInt(BASE_TIME + 16 * DAY), randomBytes(32), 77, [idAfterPrune.bundle],
    )[0];

    sentWires.length = 0;
    const annMsg = {
      id: 901, chatId: peer3.toString(), senderId: peer3.toString(), isOutgoing: false,
      date: BASE_TIME + 16 * DAY, content: { text: { text: oldAnn } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: peer3.toString(), id: annMsg.id, message: annMsg });
    const keysMsg = {
      id: 902, chatId: peer3.toString(), senderId: peer3.toString(), isOutgoing: false,
      date: BASE_TIME + 16 * DAY + 1, content: { text: { text: oldKeys } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: peer3.toString(), id: keysMsg.id, message: keysMsg });
    await new Promise((r) => setTimeout(r, 30));

    // Must show honest update-required message (not silent hang), expose UI flag, send NO v1 control, keep fail-closed
    expect(annMsg.content.text?.text).toContain('обновить');
    expect(keysMsg.content.text?.text).toContain('обновить');
    expect((rt.getChatUiState(peer3.toString()) as any).peerLegacyV1NeedsUpdate).toBe(true);
    expect(rt.keyStore.keysForChat(uid, peer3)).toHaveLength(0);
    expect(sentWires.filter((w) => {
      const r = unwrapBytes(w.text);
      return Boolean(r && r.length >= 2 && r[0] === SPIDER_CONTROL && r[1] === TYPE_ANNOUNCE);
    })).toHaveLength(0);
    await expect(rt.beforeCallApi('sendMessage', [{ chat: makeDmChat(peer3), text: 'Всё ещё секрет' }]))
      .rejects.toBeInstanceOf(SpiderBlockedSendError);

    // Once peer3 updates to v2 and sends ANNOUNCE_V2, the update prompt clears and v2 session succeeds
    const upgradedPeer = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    upgradedPeer.registerUpdateEmitter(() => undefined);
    upgradedPeer.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const text = (args[0] as { text?: string })?.text ?? '';
        await rt.v2.onControlV2(uid, peer3, peer3, text, BASE_TIME + 16 * DAY + 5, false);
        return { id: 910 };
      }
      return undefined;
    });
    upgradedPeer.setCurrentUser(peer3.toString());
    (upgradedPeer as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await upgradedPeer.ensureLoaded();
    await upgradedPeer.v2.ensureAccountLoaded(peer3);
    upgradedPeer.v2.noteServerTime(BASE_TIME + 16 * DAY + 5);
    upgradedPeer.onWorkerUpdate({ '@type': 'updateChat', id: uid.toString(), chat: makeDmChat(uid) });
    await upgradedPeer.v2.initFreshV2Chat(peer3, uid, false);
    await upgradedPeer.v2.sendAnnounceV2(peer3, uid, false);

    expect((rt.getChatUiState(peer3.toString()) as any).peerLegacyV1NeedsUpdate).toBe(false);
    expect(rt.v2.hasSendableV2EpochSync(uid, peer3)).toBe(true);

    await upgradedPeer.v2.shutdownAll();
    await rt.v2.shutdownAll();
  });

  it('ignores unverified 2-byte control payloads, foreign controls, opted-out chats, and non-admin group announces after v1 KEM prune', async () => {
    const uid = 710_001n;
    const v2Peer = 710_002n;
    const plainPeer = 710_003n;
    const otherPeer = 710_004n;
    const optedOutPeer = 710_005n;
    const nonAdminUid = 710_006n;
    const adminUid = 710_007n;
    const plainGroupId = -710_100n;
    const plainGroupWebId = `-1000${(-plainGroupId).toString()}`;

    const sentWires: Array<{ chatId: string; text: string }> = [];
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt, async (params: { chat?: ApiChat; text?: string }) => {
      if (params?.text) sentWires.push({ chatId: params.chat?.id ?? '', text: params.text });
      return { id: 600 + sentWires.length };
    });
    rt.setCurrentUser(uid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    const plainGroupChat: ApiChat = {
      id: plainGroupWebId,
      title: 'Public Group',
      type: 'chatTypeSuperGroup',
      accessHash: '999999',
    } as ApiChat;
    for (const p of [v2Peer, plainPeer, otherPeer, optedOutPeer]) {
      rt.onWorkerUpdate({ '@type': 'updateChat', id: p.toString(), chat: makeDmChat(p) });
    }
    rt.onWorkerUpdate({ '@type': 'updateChat', id: plainGroupWebId, chat: plainGroupChat });
    rt.auto.setCachedGroupAdmins(uid, plainGroupId, new Set([adminUid]));

    // Prune static v1 KEM pair cleanly
    await rt.v2.initFreshV2Chat(uid, v2Peer, false);
    await rt.auto.enableChat(uid, v2Peer, false);
    await rt.auto.disableChat(uid, optedOutPeer, true);
    invokeRequestMock.mockResolvedValue(new GramJs.messages.Messages({ messages: [], topics: [], chats: [], users: [] }));
    rt.v2.noteServerTime(BASE_TIME + 15 * DAY);
    (rt.v2 as unknown as { runtimes: Map<bigint, { lastMarkSyncedMs: number }> }).runtimes.get(uid)!.lastMarkSyncedMs = 0;
    await rt.v2.onTelegramSynced(uid);
    await rt.v2.onRelayPollFinished(uid, true);
    expect(rt.auto.isLegacyV1StaticKemErased(uid)).toBe(true);

    sentWires.length = 0;

    // 1. Forged 2-byte and 16-byte malformed control payloads in an ordinary unencrypted DM
    const garbage2Bytes = wrapBytes(new Uint8Array([SPIDER_CONTROL, TYPE_ANNOUNCE]));
    const garbage16Bytes = wrapBytes(new Uint8Array([SPIDER_CONTROL, TYPE_ANNOUNCE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    for (const [idx, badWire] of [garbage2Bytes, garbage16Bytes].entries()) {
      const garbageMsg = {
        id: 1000 + idx, chatId: plainPeer.toString(), senderId: plainPeer.toString(), isOutgoing: false,
        date: BASE_TIME + 15 * DAY, content: { text: { text: badWire } },
      } as any;
      rt.onWorkerUpdate({ '@type': 'newMessage', chatId: plainPeer.toString(), id: garbageMsg.id, message: garbageMsg });
    }
    await new Promise((r) => setTimeout(r, 30));

    expect(rt.v2.isV2ChatSync(uid, plainPeer)).toBe(false);
    expect(sentWires).toHaveLength(0);
    expect((rt.getChatUiState(plainPeer.toString()) as any).peerLegacyV1NeedsUpdate).toBe(false);
    const sendPlainAfterGarbage = await rt.beforeCallApi('sendMessage', [{ chat: makeDmChat(plainPeer), text: 'Обычный привет' }]);
    expect(sendPlainAfterGarbage.handled).toBe(false);

    // 2. Valid v1 ANNOUNCE forwarded from a different chat (chatId mismatch)
    const foreignId = generateIdentity(plainPeer);
    const foreignAnn = createAnnounce(foreignId, wireChatId(uid, otherPeer), BigInt(BASE_TIME + 15 * DAY));
    const foreignMsg = {
      id: 1002, chatId: plainPeer.toString(), senderId: plainPeer.toString(), isOutgoing: false,
      date: BASE_TIME + 15 * DAY + 1, content: { text: { text: foreignAnn } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: plainPeer.toString(), id: foreignMsg.id, message: foreignMsg });
    await new Promise((r) => setTimeout(r, 30));

    expect(rt.v2.isV2ChatSync(uid, plainPeer)).toBe(false);
    expect(sentWires).toHaveLength(0);
    const sendPlainAfterForeign = await rt.beforeCallApi('sendMessage', [{ chat: makeDmChat(plainPeer), text: 'Всё ещё открытый чат' }]);
    expect(sendPlainAfterForeign.handled).toBe(false);

    // 3. Valid v1 ANNOUNCE from a non-admin member in an unencrypted supergroup
    const nonAdminId = generateIdentity(nonAdminUid);
    const nonAdminAnn = createAnnounce(nonAdminId, wireChatId(uid, plainGroupId), BigInt(BASE_TIME + 15 * DAY + 2));
    const groupMsg = {
      id: 1003, chatId: plainGroupWebId, senderId: nonAdminUid.toString(), isOutgoing: false,
      date: BASE_TIME + 15 * DAY + 2, content: { text: { text: nonAdminAnn } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: plainGroupWebId, id: groupMsg.id, message: groupMsg });
    await new Promise((r) => setTimeout(r, 30));

    expect(rt.v2.isV2ChatSync(uid, plainGroupId)).toBe(false);
    expect(sentWires).toHaveLength(0);
    const sendGroupPlain = await rt.beforeCallApi('sendMessage', [{ chat: plainGroupChat, text: 'Обычный чат группы' }]);
    expect(sendGroupPlain.handled).toBe(false);

    // 4. Valid v1 ANNOUNCE in an opted-out DM must not enable v2 or replace bubble text with update prompt
    const optedId = generateIdentity(optedOutPeer);
    const optedAnn = createAnnounce(optedId, wireChatId(uid, optedOutPeer), BigInt(BASE_TIME + 15 * DAY + 3));
    const optedMsg = {
      id: 1004, chatId: optedOutPeer.toString(), senderId: optedOutPeer.toString(), isOutgoing: false,
      date: BASE_TIME + 15 * DAY + 3, content: { text: { text: optedAnn } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: optedOutPeer.toString(), id: optedMsg.id, message: optedMsg });
    await new Promise((r) => setTimeout(r, 30));

    expect(rt.v2.isV2ChatSync(uid, optedOutPeer)).toBe(false);
    expect(sentWires).toHaveLength(0);
    expect(optedMsg.content.text?.text).not.toContain('обновить');

    await rt.v2.shutdownAll();
  });

  it('prunes v1 KEM despite a disabled old v1 chat retaining history keys, and re-enables it as v2-only without losing history', async () => {
    const uid = 711_001n;
    const v2Peer = 711_002n;
    const disabledV1Peer = 711_003n;

    const sentWires: Array<{ chatId: string; text: string }> = [];
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt, async (params: { chat?: ApiChat; text?: string }) => {
      if (params?.text) sentWires.push({ chatId: params.chat?.id ?? '', text: params.text });
      return { id: 700 + sentWires.length };
    });
    rt.setCurrentUser(uid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    for (const p of [v2Peer, disabledV1Peer]) {
      rt.onWorkerUpdate({ '@type': 'updateChat', id: p.toString(), chat: makeDmChat(p) });
    }

    // Active v2 chat
    await rt.v2.initFreshV2Chat(uid, v2Peer, false);
    await rt.auto.enableChat(uid, v2Peer, false);

    // Old v1 chat that generated a v1 key, registered in v2_chats (protocolVersion=1), encrypted an old msg, then got disabled (keys kept for history)
    await rt.auto.enableChat(uid, disabledV1Peer, true);
    const oldV1Key = rt.keyStore.keysForChat(uid, disabledV1Peer)[0]!;
    expect(oldV1Key).toBeDefined();
    await rt.v2.noteV1ChatKey(uid, disabledV1Peer, oldV1Key.keyId, oldV1Key.aeadKey);
    const oldWire = sealEnvelope(
      oldV1Key.aeadKey,
      oldV1Key.keyId,
      CONTEXT_MESSAGE,
      wireChatId(uid, disabledV1Peer),
      disabledV1Peer,
      packBody('Старая история v1'),
      false,
      false,
    );
    await rt.auto.disableChat(uid, disabledV1Peer, false);
    await rt.keyStore.setSendEnabled(uid, disabledV1Peer, false);
    expect(rt.keyStore.keysForChat(uid, disabledV1Peer)).toHaveLength(1);

    // After +15 days, static v1 KEM pair MUST be erased despite disabledV1Peer retaining history keys
    invokeRequestMock.mockResolvedValue(new GramJs.messages.Messages({ messages: [], topics: [], chats: [], users: [] }));
    rt.v2.noteServerTime(BASE_TIME + 15 * DAY);
    (rt.v2 as unknown as { runtimes: Map<bigint, { lastMarkSyncedMs: number }> }).runtimes.get(uid)!.lastMarkSyncedMs = 0;
    await rt.v2.onTelegramSynced(uid);
    await rt.v2.onRelayPollFinished(uid, true);

    expect(rt.auto.isLegacyV1StaticKemErased(uid)).toBe(true);

    // Re-enabling disabledV1Peer MUST switch it to v2-only with ANNOUNCE_V2(needEpoch=true), fail-closed on send, while old history still decrypts
    sentWires.length = 0;
    const toggleRes = await rt.toggleChatEncryption(disabledV1Peer.toString(), undefined, makeDmChat(disabledV1Peer));
    expect(toggleRes.ok).toBe(true);
    expect(rt.v2.isV2ChatSync(uid, disabledV1Peer)).toBe(true);

    const annV2Wire = sentWires
      .filter((w) => w.chatId === disabledV1Peer.toString())
      .map((w) => w.text)
      .find((t) => {
        const raw = unwrapBytes(t);
        return Boolean(raw && raw.length >= 2 && raw[0] === SPIDER_CONTROL && raw[1] === TYPE_ANNOUNCE_V2);
      });
    expect(annV2Wire).toBeDefined();
    const parsedAnnV2 = parseAnnounceV2(annV2Wire!);
    expect(parsedAnnV2).toBeDefined();
    expect((parsedAnnV2!.flags & ANNOUNCE_FLAG_NEED_EPOCH) !== 0).toBe(true);

    // Must not send using old v1 key
    await expect(rt.beforeCallApi('sendMessage', [{ chat: makeDmChat(disabledV1Peer), text: 'Не должно уйти по v1' }]))
      .rejects.toBeInstanceOf(SpiderBlockedSendError);

    // Old v1 history message must still decrypt cleanly!
    const histMsg = {
      id: 1101, chatId: disabledV1Peer.toString(), senderId: disabledV1Peer.toString(), isOutgoing: false,
      date: BASE_TIME + 10, content: { text: { text: oldWire } },
    } as any;
    await rt.decryptApiMessageAsync(histMsg);
    expect(histMsg.content.text?.text).toBe('Старая история v1');

    await rt.v2.shutdownAll();
  });

  it('does not re-raise peerLegacyV1NeedsUpdate after ANNOUNCE_V2 with 0 epochs (confirmNewDevices) or before v2 loads', async () => {
    const uid = 712_001n;
    const v2Peer = 712_002n;
    const peer3 = 712_003n;
    const sharedStore = createMemorySecureStore();

    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: sharedStore,
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    bindRealGramJsHistory(rt, async () => ({ id: 800 }));
    rt.setCurrentUser(uid.toString());
    (rt as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(BASE_TIME);

    for (const p of [v2Peer, peer3]) {
      rt.onWorkerUpdate({ '@type': 'updateChat', id: p.toString(), chat: makeDmChat(p) });
    }
    await rt.v2.initFreshV2Chat(uid, v2Peer, false);
    await rt.auto.enableChat(uid, v2Peer, false);
    invokeRequestMock.mockResolvedValue(new GramJs.messages.Messages({ messages: [], topics: [], chats: [], users: [] }));
    rt.v2.noteServerTime(BASE_TIME + 15 * DAY);
    (rt.v2 as unknown as { runtimes: Map<bigint, { lastMarkSyncedMs: number }> }).runtimes.get(uid)!.lastMarkSyncedMs = 0;
    await rt.v2.onTelegramSynced(uid);
    await rt.v2.onRelayPollFinished(uid, true);
    expect(rt.auto.isLegacyV1StaticKemErased(uid)).toBe(true);

    // Enable confirmNewDevices on peer3 so ANNOUNCE_V2 leaves device pending with 0 live epochs
    await rt.toggleChatEncryption(peer3.toString(), undefined, makeDmChat(peer3));
    await rt.v2.setConfirmNewDevices(uid, peer3, true);

    const oldPeerId = generateIdentity(peer3);
    const oldAnn = createAnnounce(oldPeerId, wireChatId(uid, peer3), BigInt(BASE_TIME + 15 * DAY));
    const annMsg1 = {
      id: 1201, chatId: peer3.toString(), senderId: peer3.toString(), isOutgoing: false,
      date: BASE_TIME + 15 * DAY, content: { text: { text: oldAnn } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: peer3.toString(), id: annMsg1.id, message: annMsg1 });
    await new Promise((r) => setTimeout(r, 30));
    expect((rt.getChatUiState(peer3.toString()) as any).peerLegacyV1NeedsUpdate).toBe(true);

    // Peer3 upgrades and sends ANNOUNCE_V2 -> device is pending (confirmNewDevices=true, 0 epochs!), flag clears
    const upgradedPeer = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    upgradedPeer.registerUpdateEmitter(() => undefined);
    upgradedPeer.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const text = (args[0] as { text?: string })?.text ?? '';
        await rt.v2.onControlV2(uid, peer3, peer3, text, BASE_TIME + 15 * DAY + 5, false);
        return { id: 1202 };
      }
      return undefined;
    });
    upgradedPeer.setCurrentUser(peer3.toString());
    (upgradedPeer as unknown as { telegramConnected: boolean }).telegramConnected = true;
    await upgradedPeer.ensureLoaded();
    await upgradedPeer.v2.ensureAccountLoaded(peer3);
    upgradedPeer.v2.noteServerTime(BASE_TIME + 15 * DAY + 5);
    upgradedPeer.onWorkerUpdate({ '@type': 'updateChat', id: uid.toString(), chat: makeDmChat(uid) });
    await upgradedPeer.v2.initFreshV2Chat(peer3, uid, false);
    await upgradedPeer.v2.sendAnnounceV2(peer3, uid, false);

    expect(rt.v2.hasLiveV2EpochsSync(uid, peer3)).toBe(false);
    expect((rt.getChatUiState(peer3.toString()) as any).peerLegacyV1NeedsUpdate).toBe(false);

    // Re-processing / scrolling back to the old v1 ANNOUNCE MUST NOT re-raise peerLegacyV1NeedsUpdate
    const annMsgReRead = {
      id: 1201, chatId: peer3.toString(), senderId: peer3.toString(), isOutgoing: false,
      date: BASE_TIME + 15 * DAY, content: { text: { text: oldAnn } },
    } as any;
    rt.onWorkerUpdate({ '@type': 'newMessage', chatId: peer3.toString(), id: annMsgReRead.id, message: annMsgReRead });
    await new Promise((r) => setTimeout(r, 30));
    expect((rt.getChatUiState(peer3.toString()) as any).peerLegacyV1NeedsUpdate).toBe(false);
    expect(rt.auto.hasPeerLegacyV1Incompatible(uid, peer3)).toBe(false);
    expect(annMsgReRead.content.text?.text).not.toContain('обновить');

    await upgradedPeer.v2.shutdownAll();
    await rt.v2.shutdownAll();

    // Cold-start test: auto loaded with pruned v1 KEM, while v2 runtime is NOT loaded yet -> must not warn!
    const sharedLocks = createMemoryAccountLockProvider();
    const holdLock = new AccountCoreLock(uid, sharedLocks);
    expect(await holdLock.acquireOrStandby()).toBe(true);
    const coldRt = new SpidergramDesktopRuntime(sharedLocks, {
      store: sharedStore,
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: OFFLINE_RELAY_HTTP,
    });
    coldRt.registerUpdateEmitter(() => undefined);
    coldRt.registerRawApiCaller(async () => undefined);
    await coldRt.auto.load({ ownerUid: uid });
    (coldRt as unknown as { currentUserId: bigint }).currentUserId = uid;
    expect(coldRt.auto.isLegacyV1StaticKemErased(uid)).toBe(true);
    expect(coldRt.v2.isAccountLoadedSync(uid)).toBe(false);
    expect(coldRt.auto.hasPeerLegacyV1Incompatible(uid, peer3)).toBe(false);

    // Direct check while v2 is not loaded
    expect(coldRt.v2.shouldWarnLegacyV1PeerSync(uid, peer3, peer3, BASE_TIME + 15 * DAY)).toBe(false);
    const directRes = await coldRt.auto.onControlMessageDetailed(
      uid, peer3, peer3, oldAnn, BigInt(BASE_TIME + 15 * DAY),
    );
    expect(directRes.legacyV1NeedsUpdate).toBe(false);
    expect(coldRt.auto.hasPeerLegacyV1Incompatible(uid, peer3)).toBe(false);

    // Incoming message while v2 is unloaded/standby
    const coldMsg = {
      id: 1299, chatId: peer3.toString(), senderId: peer3.toString(), isOutgoing: false,
      date: BASE_TIME + 15 * DAY, content: { text: { text: oldAnn } },
    } as any;
    coldRt.decryptApiMessageInPlace(coldMsg);
    await new Promise((r) => setTimeout(r, 30));
    expect(coldMsg.content.text?.text).not.toContain('обновить');
    expect(coldRt.auto.hasPeerLegacyV1Incompatible(uid, peer3)).toBe(false);

    await coldRt.v2.shutdownAll();
    await holdLock.release();
  });
});
