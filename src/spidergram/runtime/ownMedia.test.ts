// @vitest-environment jsdom
/**
 * What the app shows after a restart: a new runtime over the same disk, the real message store of the web client
 * and the order in which Telegram answers.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiAttachment, ApiChat, ApiMessage, ApiUpdate } from '../../api/types';
import type { GlobalState } from '../../global/types';

import {
  addChatMessagesById, addMessages, replaceMessages, updateChatMessage,
} from '../../global/reducers/messages';
import { looksEncrypted } from '../core/codec';
import { createMemorySecureStore } from '../core/keys';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { createMemoryAccountLockProvider } from '../v2';
import { SpidergramDesktopRuntime } from './spidergramRuntime';

vi.hoisted(() => {
  Object.assign(globalThis, { APP_VERSION: '0.0.1', APP_REVISION: 'test' });
});

const ME = 730_001n;
const PEER = 730_002n;
const NOW = 1_800_000_000;
const CAPTION = 'Подпись';
const BYTES = new Uint8Array(5000).map((_, i) => (i * 31) % 251);

const chatWith = (id: bigint): ApiChat => ({
  id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate', accessHash: '1',
});
const peerChat = chatWith(PEER);

type Format = 'v1' | 'v2';
type Media = { send: Record<string, unknown>; shows: (content: ApiMessage['content']) => unknown };

const file = (rest: Partial<ApiAttachment>) => ({
  attachment: {
    blobUrl: 'blob:original', filename: 'file.bin', mimeType: 'application/octet-stream', size: BYTES.length, ...rest,
  },
});
const quick = { width: 640, height: 480 };

const MEDIA: Record<string, Media> = {
  text: { send: { text: 'Текст' }, shows: ({ text }) => text?.text === 'Текст' },
  photo: { send: file({ mimeType: 'image/jpeg', filename: 'a.jpg', quick }), shows: ({ photo }) => photo },
  'photo with a caption': {
    send: { ...file({ mimeType: 'image/jpeg', filename: 'a.jpg', quick }), text: CAPTION },
    shows: ({ photo, text }) => photo && text?.text === CAPTION,
  },
  'photo of an album': {
    send: { ...file({ mimeType: 'image/jpeg', filename: 'a.jpg', quick }), groupedId: '77' },
    shows: ({ photo }) => photo,
  },
  video: {
    send: file({ mimeType: 'video/mp4', filename: 'a.mp4', quick: { ...quick, duration: 3 } }),
    shows: ({ video }) => video,
  },
  file: {
    send: file({ shouldSendAsFile: true }),
    shows: ({ document }) => document?.fileName === 'file.bin',
  },
  voice: {
    send: file({ mimeType: 'audio/ogg', filename: 'a.ogg', voice: { duration: 2, waveform: [1, 2, 3] } }),
    shows: ({ voice }) => voice,
  },
  sticker: {
    send: {
      sticker: {
        mediaType: 'sticker',
        id: '555',
        stickerSetInfo: { isMissing: true },
        emoji: '🙂',
        isLottie: false,
        isVideo: false,
      },
    },
    shows: ({ sticker }) => sticker,
  },
};
const KINDS = (['v1', 'v2'] as const).flatMap((format) => Object.keys(MEDIA).map((kind) => [format, kind] as const));

const blobs = new Map<string, Blob>();
const apps: SpidergramDesktopRuntime[] = [];

beforeEach(() => {
  blobs.clear();
  blobs.set('blob:original', new Blob([BYTES]));
  vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
    const url = `blob:${blobs.size}`;
    blobs.set(url, blob as Blob);
    return url;
  });
  vi.stubGlobal('fetch', (url: string) => Promise.resolve(new Response(blobs.get(url))));
});

afterEach(async () => {
  for (const app of apps.splice(0)) {
    app.relay.stop();
    await app.v2.shutdownAll();
  }
});

URL.createObjectURL ??= () => '';

const pause = (ms: number) => new Promise<void>((resolve) => {
  setTimeout(resolve, ms);
});

/** A disk, and the windows of the app that are opened over it. */
function createComputer(uid: bigint) {
  const store = createMemorySecureStore();
  const archiveBackend = new MemoryWalArchiveBackend();
  const lock = createMemoryAccountLockProvider();

  return (savedUserId?: string, isSecond?: true) => {
    const runtime = new SpidergramDesktopRuntime(lock, {
      store,
      archiveBackend,
      relayHttpClient: {
        post: () => Promise.resolve({ status: 503, body: '{}' }),
        putBytes: () => Promise.resolve(503),
        getBytes: () => Promise.resolve(new Uint8Array(0)),
      },
    });
    apps.push(runtime);
    const app = {
      runtime,
      global: {
        currentUserId: savedUserId, messages: { byChatId: {} }, byTabId: {},
      } as unknown as GlobalState,
      onSend: undefined as ((text: string) => Promise<unknown>) | undefined,
      message: (id: number) => app.global.messages.byChatId[peerChat.id]?.byId[id],
      update(original: ApiUpdate) {
        const update = structuredClone(original);
        runtime.onWorkerUpdate(update);
        app.show(update);
      },
      show(update: ApiUpdate) {
        if (update['@type'] !== 'updateMessage' || !app.message(update.id)) return;
        app.global = updateChatMessage(app.global, update.chatId, update.id, {
          ...app.message(update.id), ...update.message,
        });
      },
      /** As `callApi` of the connector. */
      async call<T>(method: string, params: object, response: T) {
        const pre = await runtime.beforeCallApi(method as 'sendMessage', [params] as never);
        if (pre.handled) throw new Error(`${method} was not sent`);
        const result = structuredClone(response);
        await runtime.afterCallApi(method, pre.args, result);
        return result;
      },
      /** What Telegram gets. */
      async send(params: object) {
        const pre = await runtime.beforeCallApi('sendMessage', [{ chat: peerChat, ...params }] as never);
        if (pre.handled) throw new Error('The message was not sent');
        return pre.args[0] as { text: string; entities?: []; attachment?: ApiAttachment };
      },
      async signIn() {
        app.global = { ...app.global, currentUserId: uid.toString() };
        app.update({
          '@type': 'updateCurrentUser', currentUser: { id: uid.toString() } as never, currentUserFullInfo: {},
        });
        await runtime.ensureLoaded();
        runtime.v2.noteServerTime(NOW);
        app.update({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
      },
    };
    runtime.registerPeerLookup({
      getCurrentUserId: () => app.global.currentUserId,
      getIsConnected: () => true,
      getMessage: (chatId, id) => app.global.messages.byChatId[chatId]?.byId[id],
      getUser: () => undefined,
      getUserFullInfo: () => undefined,
      getChat: (id) => (id === peerChat.id ? peerChat : undefined),
    });
    runtime.registerUpdateEmitter((update) => app.show(structuredClone(update)));
    runtime.registerRawApiCaller(((method: string, params: { text?: string }) => {
      if (method === 'sendMessage') return Promise.resolve(app.onSend?.(params.text!)).then(() => ({ id: 1 }));
      return Promise.resolve(method === 'downloadMedia' ? { dataBlob: new Blob([BYTES]) } : undefined);
    }) as never);
    if (!isSecond) app.update({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    return app;
  };
}

type App = ReturnType<ReturnType<typeof createComputer>>;

async function agreeOnKey(app: App, format: Format) {
  const { runtime } = app;
  await runtime.auto.enableChat(ME, PEER, format === 'v1');
  if (format === 'v1') {
    if (!runtime.keyStore.keysForChat(ME, PEER).length) await runtime.keyStore.generate(ME, PEER);
    return;
  }
  const other = createComputer(PEER)();
  await other.signIn();
  other.runtime.onWorkerUpdate({ '@type': 'updateChat', id: ME.toString(), chat: chatWith(ME) });
  app.onSend = (text) => other.runtime.v2.onControlV2(PEER, ME, ME, text, NOW, false);
  other.onSend = (text) => runtime.v2.onControlV2(ME, PEER, PEER, text, NOW, false);
  await other.runtime.auto.enableChat(PEER, ME, false);
  await runtime.v2.initFreshV2Chat(ME, PEER, false);
  await other.runtime.v2.initFreshV2Chat(PEER, ME, false);
  await runtime.v2.sendAnnounceV2(ME, PEER, false);
  await other.runtime.v2.sendAnnounceV2(PEER, ME, false);
  if (!runtime.v2.hasSendableV2EpochSync(ME, PEER)) await runtime.v2.rotateEpoch(ME, PEER, true);
  expect(runtime.v2.hasSendableV2EpochSync(ME, PEER)).toBe(true);
}

/** As the worker builds it: in a private chat nobody is named as the sender. */
function onTelegram(id: number, sent: { text: string; entities?: []; attachment?: ApiAttachment }): ApiMessage {
  expect(looksEncrypted(sent.text)).toBe(true);
  return {
    id,
    chatId: peerChat.id,
    date: NOW + id,
    isOutgoing: true,
    content: {
      text: { text: sent.text, entities: sent.entities },
      ...(sent.attachment && {
        document: {
          mediaType: 'document',
          id: `900${id}`,
          fileName: sent.attachment.filename,
          size: sent.attachment.size,
          mimeType: sent.attachment.mimeType,
        },
      }),
    },
  };
}

async function sendAndClose(format: Format, kind: string) {
  const open = createComputer(ME);
  const app = open();
  await app.signIn();
  await agreeOnKey(app, format);
  const messages = [onTelegram(10, await app.send(MEDIA.text.send)), onTelegram(11, await app.send(MEDIA[kind].send))];
  app.global = addMessages(app.global, [messages[1]]);
  for (const message of messages) {
    app.update({
      '@type': 'updateMessageSendSucceeded', chatId: peerChat.id, localId: message.id + 0.1, message,
    });
  }
  await app.runtime.ensureLoaded();
  await pause(20);
  app.runtime.relay.stop();
  await app.runtime.v2.shutdownAll();
  return { open, messages };
}

function expectShown(app: App, kind: string) {
  const { content } = app.message(11);
  expect(looksEncrypted(content.text?.text ?? '')).toBe(false);
  expect(content.document?.fileName).not.toBe('spidergram');
  expect(MEDIA[kind].shows(content)).toBeTruthy();
  expect(app.runtime.getMessageMeta(peerChat.id, 11)).toMatchObject({ encrypted: true, trustedLock: true });
}

const loadHistory = async (app: App, messages: ApiMessage[]) => {
  const result = await app.call('fetchMessages', { chat: peerChat }, { messages });
  app.global = addChatMessagesById(
    app.global, peerChat.id, Object.fromEntries(result.messages.map((message) => [message.id, message])),
  );
};

describe('What was sent from this computer after a restart', () => {
  it.each(KINDS)('%s: %s is read from the history', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open();
    await app.signIn();
    await loadHistory(app, messages);
    expectShown(app, kind);
  });

  it.each(KINDS)('%s: %s is read if the chat list comes before the account', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open(ME.toString());
    const list = await app.call('fetchChats', {}, { messages: [messages[1]] });
    await app.signIn();
    app.global = replaceMessages(app.global, list.messages);
    await loadHistory(app, messages);
    expectShown(app, kind);
  });

  it.each(KINDS)('%s: %s is read if the chat list comes first after a login', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open();
    const loading = app.call('fetchChats', {}, { messages: [messages[1]] });
    await pause(20);
    await app.signIn();
    app.global = replaceMessages(app.global, (await loading).messages);
    expectShown(app, kind);
  });

  it.each(KINDS)('%s: %s that is in the message list already is read from the history', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open();
    app.global = addMessages(app.global, [messages[1]]);
    await app.signIn();
    await loadHistory(app, messages);
    expectShown(app, kind);
  });

  it.each(KINDS)('%s: %s is read when Telegram gives messages by their numbers', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open();
    await app.signIn();
    app.global = addMessages(app.global, await app.call('fetchMessagesById', {}, messages));
    expectShown(app, kind);
  });

  it.each(KINDS)('%s: %s is read when it is changed on another device', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open();
    await app.signIn();
    await loadHistory(app, messages);
    const { isOutgoing, ...edited } = messages[1];
    app.update({
      '@type': 'updateMessage', chatId: peerChat.id, id: 11, message: edited, isFull: true,
    } as ApiUpdate);
    await pause(20);
    expectShown(app, kind);
  });

  it.each(KINDS)('%s: %s is read if its update comes before the keys are loaded', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open();
    app.global = addMessages(app.global, [messages[1]]);
    const signingIn = app.signIn();
    app.update({
      '@type': 'updateMessage', chatId: peerChat.id, id: 11, message: messages[1], isFull: true,
    });
    await signingIn;
    await pause(20);
    expectShown(app, kind);
  });
});

describe('A second window', () => {
  it.each(KINDS)('%s: %s is read from the history', async (format, kind) => {
    const { open, messages } = await sendAndClose(format, kind);
    const app = open(ME.toString(), true);
    await loadHistory(app, messages);
    await pause(20);
    expectShown(app, kind);
  });

  it.each(['v1', 'v2'] as const)('%s: uses the same encryption rules', async (format) => {
    const computer = createComputer(ME);
    const main = computer();
    await main.signIn();
    await agreeOnKey(main, format);
    const second = computer(ME.toString(), true);
    await expect(second.send({ text: 'Текст' })).rejects.toThrow('Spidergram');
  });
});
