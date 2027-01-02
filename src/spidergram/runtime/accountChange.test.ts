/** Several windows of the app while the user signs out and signs in, and what the app does with the text meanwhile. */
import {
  afterEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiChat, ApiMessage, ApiUpdate } from '../../api/types';

import { looksEncrypted } from '../core/codec';
import { createMemorySecureStore } from '../core/keys';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { createMemoryAccountLockProvider } from '../v2';
import { SpidergramDesktopRuntime } from './spidergramRuntime';

vi.hoisted(() => {
  Object.assign(globalThis, { APP_VERSION: '0.0.1', APP_REVISION: 'test' });
});

const FIRST = 740_001n;
const SECOND = 740_002n;
const PEER = 740_003n;
const NOW = 1_800_000_000;
const WORDS = 'Слова пользователя';

const chatWith = (id: bigint): ApiChat => ({
  id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate', accessHash: '1',
});
const peerChat = chatWith(PEER);
const words = { text: WORDS };
const ownMessage: ApiMessage = {
  id: 5, chatId: peerChat.id, date: NOW, isOutgoing: true, content: { text: { text: 'Было' } },
};
const noteToSelf: ApiMessage = { ...ownMessage, id: 6, chatId: '740009', content: { text: words } };

const CALLS: Record<string, object> = {
  sendMessage: { chat: peerChat, text: WORDS },
  'sendMessage with a contact': { chat: peerChat, contact: { firstName: WORDS, phoneNumber: '1' } },
  'sendMessage with a poll': {
    chat: peerChat, poll: { summary: { question: words, answers: [{ text: words, option: '0' }] } },
  },
  'sendMessage with a file': {
    chat: peerChat,
    text: WORDS,
    groupedId: '7',
    attachment: {
      blobUrl: URL.createObjectURL(new Blob([WORDS])), filename: WORDS, mimeType: 'text/plain', size: 35,
    },
  },
  'sendMessage for later': { chat: peerChat, text: WORDS, scheduledAt: NOW + 5000 },
  editMessage: { chat: peerChat, message: ownMessage, text: WORDS },
  forwardMessages: { fromChat: chatWith(740_009n), toChat: peerChat, messages: [noteToSelf] },
  sendQuickReply: { chat: peerChat, shortcutId: WORDS },
  sendEphemeralMessage: { chat: peerChat, receiver: { id: '5' }, text: WORDS },
  uploadRichMedia: { chat: peerChat, attachment: { filename: WORDS } },
  appendTodoList: { chat: peerChat, message: ownMessage, items: [{ id: 2, title: words }] },
  saveDraft: { chat: peerChat, draft: { text: words } },
  fetchWebPagePreview: { chat: peerChat, text: WORDS },
  createTopic: { chat: peerChat, title: WORDS, isTitleMissing: true },
};

const pause = (ms: number) => new Promise<void>((resolve) => {
  setTimeout(resolve, ms);
});

const openWindows: SpidergramDesktopRuntime[] = [];
afterEach(async () => {
  for (const runtime of openWindows.splice(0)) {
    runtime.relay.stop();
    await runtime.v2.shutdownAll();
  }
});

/** The app on one computer: its windows share the disk and the state of the web client. */
function createApp() {
  const store = createMemorySecureStore();
  const archiveBackend = new MemoryWalArchiveBackend();
  const lock = createMemoryAccountLockProvider();
  const state = { userId: undefined as string | undefined };

  const windows: SpidergramDesktopRuntime[] = [];
  const nameUser = (userId: string | undefined) => {
    state.userId = userId;
    windows.forEach((runtime) => runtime.adoptAccount());
  };

  const openWindow = () => {
    const runtime = new SpidergramDesktopRuntime(lock, {
      store,
      archiveBackend,
      relayHttpClient: {
        post: () => Promise.resolve({ status: 503, body: '{}' }),
        putBytes: () => Promise.resolve(503),
        getBytes: () => Promise.resolve(new Uint8Array(0)),
      },
    });
    openWindows.push(runtime);
    windows.push(runtime);
    const win = {
      runtime,
      raw: [] as [method: string, params: Record<string, unknown>][],
      shown: [] as ApiUpdate[],
      onRaw: undefined as ((method: string) => Promise<unknown>) | undefined,
      /** What gets to Telegram when the app calls a method. */
      async sentBy(call: string) {
        const from = win.raw.length;
        const method = call.split(' ')[0];
        const pre = await runtime.beforeCallApi(method as 'sendMessage', [CALLS[call]] as never).catch((err) => {
          expect(String(err.message)).toMatch(/Spidergram|account logged out/);
        });
        const sent = win.raw.slice(from).filter(([name]) => name !== 'sendMessageLocal').map(([, params]) => params);
        if (pre && !pre.handled) sent.push(pre.args[0]);
        // The app keeps these for itself
        return JSON.stringify(sent.map(({ localMessage, message, ...params }) => params));
      },
      async signIn(uid: bigint) {
        runtime.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
        runtime.onWorkerUpdate({
          '@type': 'updateCurrentUser', currentUser: { id: uid.toString() } as never, currentUserFullInfo: {},
        });
        nameUser(uid.toString());
        await runtime.ensureLoaded();
        runtime.v2.noteServerTime(NOW);
        runtime.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
      },
    };
    runtime.registerPeerLookup({
      getCurrentUserId: () => state.userId,
      getIsConnected: () => true,
      getUser: () => undefined,
      getUserFullInfo: () => undefined,
      getChat: (id) => (id === peerChat.id ? peerChat : undefined),
    });
    runtime.registerUpdateEmitter((update) => win.shown.push(update));
    runtime.registerRawApiCaller(((method: string, params: Record<string, unknown>) => {
      win.raw.push([method, params]);
      return win.onRaw?.(method) ?? Promise.resolve({ id: 1 });
    }) as never);
    return win;
  };
  return { store, nameUser, openWindow };
}

type Window = ReturnType<ReturnType<typeof createApp>['openWindow']>;

async function encryptChat({ runtime }: Window, uid: bigint) {
  await runtime.auto.enableChat(uid, PEER, true);
  if (!runtime.keyStore.keysForChat(uid, PEER).length) await runtime.keyStore.generate(uid, PEER);
}

const sentByAll = async (win: Window) => {
  win.runtime.setOpenChat(peerChat.id);
  const leaks: string[] = [];
  for (const call of Object.keys(CALLS)) {
    if ((await win.sentBy(call)).includes(WORDS.slice(0, 8))) leaks.push(call);
  }
  return leaks;
};

describe('Signing out and in with several windows', () => {
  it.each(['first', 'second'])('the %s window signs out, the other one follows the new account', async (which) => {
    const app = createApp();
    const first = app.openWindow();
    await first.signIn(FIRST);
    await encryptChat(first, FIRST);
    const second = app.openWindow();
    expect(await sentByAll(second)).toEqual([]);

    await (which === 'first' ? first : second).runtime.forgetAccount();
    await pause(50);
    expect(await sentByAll(first)).toEqual([]);
    expect(await sentByAll(second)).toEqual([]);
    expect((await app.store.listPrefix!('')).filter((slot) => slot.includes(FIRST.toString()))).toEqual([]);

    app.nameUser(undefined);
    await first.signIn(SECOND);
    await encryptChat(first, SECOND);
    await pause(100);
    expect(await sentByAll(first)).toEqual([]);
    expect(await sentByAll(second)).toEqual([]);
    expect(second.runtime.getCurrentUserId()).toBe(SECOND);
    expect(looksEncrypted(JSON.parse(await first.sentBy('sendMessage'))[0].text)).toBe(true);
  });

  it('a window that stayed open works again when the same user signs in', async () => {
    const app = createApp();
    const first = app.openWindow();
    await first.signIn(FIRST);
    const second = app.openWindow();
    expect(JSON.parse(await second.sentBy('sendMessage'))).toMatchObject([{ text: WORDS }]);
    await first.runtime.forgetAccount();
    await pause(50);
    app.nameUser(undefined);
    await first.signIn(FIRST);
    await encryptChat(first, FIRST);
    await pause(100);
    expect(second.runtime.getCurrentUserId()).toBe(FIRST);
    expect(await sentByAll(second)).toEqual([]);
  });

  it.each(Object.keys(CALLS))('%s keeps the rules of the chat when the user signs out meanwhile', async (call) => {
    for (let step = 0; step < 60; step += step < 20 ? 1 : 5) {
      const app = createApp();
      const win = app.openWindow();
      await win.signIn(FIRST);
      await encryptChat(win, FIRST);
      win.runtime.setOpenChat(peerChat.id);
      const sending = win.sentBy(call);
      for (let i = 0; i < step; i++) await Promise.resolve();
      const leaving = win.runtime.forgetAccount();
      const sent = await sending;
      await leaving;
      expect(sent, `step ${step}`).not.toContain(WORDS.slice(0, 8));
    }
  });
});

describe('A topic that is made for a message', () => {
  it('gets a general name in an encrypted chat', async () => {
    const win = createApp().openWindow();
    await win.signIn(FIRST);
    expect(JSON.parse(await win.sentBy('createTopic'))).toEqual([CALLS.createTopic]);
    await encryptChat(win, FIRST);
    const sent = JSON.parse(await win.sentBy('createTopic'));
    expect(sent).toMatchObject([{ chat: peerChat, isTitleMissing: true }]);
    expect(sent[0].title).not.toContain(WORDS.slice(0, 8));
  });
});

describe('While the key of a chat is being renewed', () => {
  async function openRenewing() {
    const win = createApp().openWindow();
    await win.signIn(FIRST);
    await win.runtime.auto.enableChat(FIRST, PEER, false);
    vi.spyOn(win.runtime.v2, 'isV2ChatSync').mockReturnValue(true);
    vi.spyOn(win.runtime.v2, 'ensureEpochForSend').mockResolvedValue('KEYS_PENDING');
    const kept = () => win.raw.filter(([name]) => name === 'sendMessageLocal').map(([, params]) => params);
    return { win, kept };
  }

  it('an edit that cannot be sent stays in the chat', async () => {
    const { win, kept } = await openRenewing();
    expect(await win.sentBy('editMessage')).toBe('[]');
    expect(kept()).toMatchObject([{ chat: peerChat, text: WORDS, failReason: expect.stringContaining('ключ') }]);
    expect(win.shown.filter((update) => update['@type'] === 'error')).toHaveLength(1);
  });

  it('a message waits for the key and stays in the chat if the key does not come', async () => {
    const { win, kept } = await openRenewing();
    expect(await win.sentBy('sendMessage')).toBe('[]');
    for (let i = 0; i < 5; i++) {
      if (i < 3) expect(kept()).toEqual([]);
      await win.runtime['retryPendingV2Sends'](FIRST, PEER);
    }
    expect(kept()).toMatchObject([{ chat: peerChat, text: WORDS }]);
  });

  it('a message that waited for the key stays in the chat if sending it fails', async () => {
    const { win, kept } = await openRenewing();
    await win.sentBy('sendMessage');
    await win.sentBy('sendMessage');
    vi.spyOn(win.runtime.v2, 'ensureEpochForSend').mockRejectedValueOnce(new Error('disk'));
    await win.runtime['retryPendingV2Sends'](FIRST, PEER);
    expect(kept()).toMatchObject([{ chat: peerChat, text: WORDS }]);
    expect(win.runtime['pendingV2SendsByDialog'].get(PEER)).toHaveLength(1);
  });

  it.each([SECOND, FIRST])('waiting messages are not sent after a sign-out, next account %s', async (next) => {
    const app = createApp();
    const win = app.openWindow();
    await win.signIn(FIRST);
    await win.runtime.auto.enableChat(FIRST, PEER, false);
    const isV2 = vi.spyOn(win.runtime.v2, 'isV2ChatSync').mockReturnValue(true);
    const ready = vi.spyOn(win.runtime.v2, 'ensureEpochForSend').mockResolvedValue('KEYS_PENDING');
    await win.sentBy('sendMessage');
    await win.sentBy('sendMessage');

    let askedFirst!: () => void;
    const isAsked = new Promise<void>((resolve) => {
      askedFirst = resolve;
    });
    let refuse!: (err: Error) => void;
    ready.mockImplementationOnce(() => new Promise((_, reject) => {
      refuse = reject;
      askedFirst();
    }));
    const retrying = win.runtime['retryPendingV2Sends'](FIRST, PEER);
    await isAsked;
    await win.runtime.forgetAccount();
    app.nameUser(undefined);
    isV2.mockRestore();
    ready.mockRestore();
    await win.signIn(next);
    win.raw.length = 0;
    refuse(new Error('signed out'));
    await retrying;
    expect(JSON.stringify(win.raw)).not.toContain(WORDS);
  });

  it('a slow sign-out does not take the waiting messages of the next account', async () => {
    const app = createApp();
    const win = app.openWindow();
    await win.signIn(FIRST);
    let finishWipe!: () => void;
    vi.spyOn(win.runtime.music, 'forgetAccount').mockReturnValueOnce(new Promise((resolve) => {
      finishWipe = resolve;
    }));
    const leaving = win.runtime.forgetAccount();
    app.nameUser(undefined);
    await win.signIn(SECOND);
    await win.runtime.auto.enableChat(SECOND, PEER, false);
    vi.spyOn(win.runtime.v2, 'isV2ChatSync').mockReturnValue(true);
    vi.spyOn(win.runtime.v2, 'ensureEpochForSend').mockResolvedValue('KEYS_PENDING');
    await win.sentBy('sendMessage');
    finishWipe();
    await leaving;
    expect(win.runtime['pendingV2SendsByDialog'].get(PEER)).toHaveLength(1);
  });
});
