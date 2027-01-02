/**
 * Integration tests of several app windows and accounts over one disk, on the real runtime layers.
 */
import {
  afterEach, describe, expect, it, vi,
} from 'vitest';
import { Api as GramJs } from '../../lib/gramjs';

import type { ApiChat, ApiMessage, ApiUpdate } from '../../api/types';
import type { SecureStoreBackend } from '../core/keys';
import type { RelayHttpClient } from '../engine/relay';
import { ApiMediaFormat } from '../../api/types';

import { buildMessageContent } from '../../api/gramjs/apiBuilders/messageContent';
import { ARCHIVE_FLAG_CHANNEL_KNOWN, ARCHIVE_LOCK_TELEGRAM } from '../core/archiveCodec';
import { toHex } from '../core/bytes';
import { SpiderCapsStore } from '../core/caps';
import {
  CONTEXT_MESSAGE, parseEnvelope, sealEnvelope, wireChatId,
} from '../core/codec';
import { bundleKey, createAnnounce, generateIdentity } from '../core/control';
import { randomBytes } from '../core/crypto';
import { packBody } from '../core/formats';
import { makeSpiderChatKey, SpiderKeyStore } from '../core/keys';
import { wireIdHex } from '../core/relayCodec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { SpiderAutoEngine } from '../engine/auto';
import { defaultSecurityGlobal } from '../engine/securityPrefs';
import {
  SpiderBlockedSendError, SpidergramDesktopRuntime, V2_TEXT_ACCOUNT_UNREADABLE, V2_TEXT_STANDBY_BLOCKED,
} from '../runtime/spidergramRuntime';
import { type AccountLockProvider, createMemoryAccountLockProvider } from './index';

const BASE_TIME = 1_800_000_000;
const DAY = 86_400;
const SECRET = 'PLAINTEXT-MARKER';
const SHARED_SLOTS = ['spider_auto_v1', 'spider_keys_v2', 'security_prefs_v1', 'spider_caps_v1', 'spider_nocopy_v1'];

const OFFLINE_RELAY_HTTP: RelayHttpClient = {
  post: () => Promise.resolve({ status: 503, body: '{}' }),
  putBytes: () => Promise.resolve(503),
  getBytes: () => Promise.resolve(new Uint8Array(0)),
};

// Shared helpers of the web client read `self`, also from timers that outlive a test
vi.stubGlobal('self', globalThis);

const openWindows: SpidergramDesktopRuntime[] = [];

afterEach(async () => {
  for (const win of openWindows.splice(0)) await win.v2.shutdownAll();
});

function pause(ms: number) {
  return new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });
}

function makeDmChat(id: bigint): ApiChat {
  return {
    id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate', accessHash: '1',
  };
}

/** Disk of one computer. Every window gets its own view, so its writes, delays and failures can be told apart. */
function createDisk() {
  const files = new Map<string, string>();
  const openView = () => {
    const waiting: Array<() => void> = [];
    const view = {
      writes: [] as string[],
      loads: [] as string[],
      isSlow: false,
      failLoad: undefined as ((slot: string) => boolean) | undefined,
      failSave: undefined as ((slot: string) => boolean) | undefined,
      /** Lets the oldest delayed operation finish; false when none is waiting. */
      releaseOne() {
        const next = waiting.shift();
        next?.();
        return Boolean(next);
      },
      releaseAll() {
        view.isSlow = false;
        while (view.releaseOne());
      },
      backend: undefined as unknown as SecureStoreBackend,
    };
    const delay = async () => {
      if (!view.isSlow) return;
      await new Promise<void>((resolve) => {
        waiting.push(resolve);
      });
    };
    view.backend = {
      async load(slot) {
        view.loads.push(slot);
        await delay();
        if (view.failLoad?.(slot)) throw new Error('read failed');
        return files.get(slot);
      },
      async save(slot, value) {
        await delay();
        if (view.failSave?.(slot)) throw new Error('write failed');
        view.writes.push(slot);
        files.set(slot, value);
      },
      async remove(slot) {
        await delay();
        view.writes.push(slot);
        files.delete(slot);
      },
      listPrefix: (prefix) => Promise.resolve(Array.from(files.keys()).filter((k) => k.startsWith(prefix))),
    };
    return view;
  };
  return { files, openView, archive: new MemoryWalArchiveBackend() };
}

type Disk = ReturnType<typeof createDisk>;

async function openWindow(
  disk: Disk,
  lock: AccountLockProvider,
  uid: bigint,
  chats: ApiChat[] = [],
  view = disk.openView(),
) {
  const win = new SpidergramDesktopRuntime(lock, {
    store: view.backend, archiveBackend: disk.archive, relayHttpClient: OFFLINE_RELAY_HTTP,
  });
  openWindows.push(win);
  const sent: unknown[][] = [];
  const updates: ApiUpdate[] = [];
  win.registerUpdateEmitter((update) => updates.push(update));
  win.registerRawApiCaller((...call: unknown[]) => {
    // Only shows a message in the chat, nothing goes to Telegram
    if (call[0] !== 'sendMessageLocal') sent.push(call);
    return Promise.resolve({ id: 1000 + sent.length });
  });
  win.setCurrentUser(uid.toString());
  win.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
  await win.ensureLoaded();
  await win.v2.ensureAccountLoaded(uid);
  win.v2.noteServerTime(BASE_TIME);
  for (const chat of chats) win.onWorkerUpdate({ '@type': 'updateChat', id: chat.id, chat });
  return {
    win, view, sent, updates,
  };
}

/** Tries every method that can carry the content of a chat to the server and returns the ones that let it through. */
function sendEverywhere(win: SpidergramDesktopRuntime, chat: ApiChat, fromChat: ApiChat) {
  const plain = { id: 7, chatId: fromChat.id, content: { text: { text: SECRET } } };
  const formatted = { text: SECRET };
  const calls: [string, unknown][] = [
    ['sendMessage', { chat, text: SECRET }],
    ['sendMessage', {
      chat,
      text: SECRET,
      attachment: {
        filename: 'a.jpg', blobUrl: 'blob:1', mimeType: 'image/jpeg', size: 10,
      },
    }],
    ['editMessage', { chat, message: { id: 5, chatId: chat.id, content: {} }, text: SECRET }],
    ['saveDraft', { chat, draft: { text: formatted } }],
    ['forwardMessages', { fromChat, toChat: chat, messages: [plain] }],
    ['forwardApiMessages', { fromChat, toChat: chat, messages: [plain] }],
    ['uploadRichMedia', { chat, attachment: {} }],
    ['sendInlineBotResult', { chat, queryId: '1', resultId: '1' }],
    ['sendQuickReply', { chat, shortcutId: 1 }],
    ['sendEphemeralMessage', { chat, text: SECRET }],
    ['sendEphemeralMessageLocal', { chat, text: SECRET }],
    ['fetchWebPagePreview', { chat, text: SECRET }],
    ['fetchInlineBotResults', { chat, query: SECRET }],
    ['composeMessageWithAI', { chat, text: formatted }],
    ['translateText', { chat, messageIds: [5] }],
    ['searchMessagesInChat', { peer: chat, query: SECRET }],
    ['sendPollVote', { chat, messageId: 5, options: [SECRET] }],
    ['appendPollAnswer', { chat, messageId: 5, text: SECRET }],
    ['closePoll', { chat, messageId: 5 }],
    ['toggleTodoCompleted', {
      chat, messageId: 5, completedIds: [1], incompletedIds: [],
    }],
    ['appendTodoList', { chat, message: { id: 5 }, items: [{ id: 1, title: formatted }] }],
    ['editTodo', { chat, message: { id: 5 }, todo: { todo: { title: formatted, items: [] } } }],
  ];
  win.setOpenChat(chat.id);
  return Promise.all(calls.map(async ([method, params]) => {
    try {
      const res = await win.beforeCallApi(method as 'sendMessage', [params] as never);
      return res.handled ? undefined : method;
    } catch (err) {
      return err instanceof SpiderBlockedSendError ? undefined : `${method}: ${String(err)}`;
    }
  })).then((leaks) => leaks.filter(Boolean));
}

type AppWindow = Awaited<ReturnType<typeof openWindow>>;

/** Upgrades a chat of two people to v2 and delivers their service messages; `held` collects them while it is set. */
async function connectV2(own: AppWindow, uid: bigint, other: AppWindow, peer: bigint) {
  const link: { held?: string[] } = {};
  const deliver = async (text: string) => {
    if (link.held) link.held.push(text);
    else await own.win.v2.onControlV2(uid, peer, peer, text, BASE_TIME, false);
  };
  own.win.registerRawApiCaller(async (method, ...args) => {
    const { text } = args[0] as { text?: string };
    if (method === 'sendMessage' && text) await other.win.v2.onControlV2(peer, uid, uid, text, BASE_TIME, false);
    return { id: 1 };
  });
  other.win.registerRawApiCaller(async (method, ...args) => {
    const { text } = args[0] as { text?: string };
    if (method === 'sendMessage' && text) await deliver(text);
    return { id: 1 };
  });
  await own.win.v2.initFreshV2Chat(uid, peer, false);
  await other.win.v2.initFreshV2Chat(peer, uid, false);
  await own.win.v2.sendAnnounceV2(uid, peer, false);
  await other.win.v2.sendAnnounceV2(peer, uid, false);
  if (!own.win.v2.hasSendableV2EpochSync(uid, peer)) await own.win.v2.rotateEpoch(uid, peer, true);
  return {
    hold: () => {
      link.held = [];
    },
    release: async () => {
      const held = link.held ?? [];
      link.held = undefined;
      for (const text of held) await deliver(text);
    },
  };
}

function readAuto(disk: Disk, uid: bigint) {
  return JSON.parse(disk.files.get(`spider_auto_v1_${uid}`)!) as {
    ids: Record<string, unknown>;
    chats: Record<string, { en: boolean; pOk?: boolean }>;
  };
}

describe('Reading the disk again while messages are being sent', () => {
  it('sends nothing as plain text at any step of overlapping rereads in both windows', async () => {
    const uid = 721_001n;
    const chat = makeDmChat(721_002n);
    const otherChat = makeDmChat(721_003n);
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const leader = await openWindow(disk, lock, uid, [chat, otherChat]);
    await leader.win.auto.enableChat(uid, 721_002n, false);
    const standby = await openWindow(disk, lock, uid, [chat, otherChat]);
    expect(standby.win.v2.isLeader(uid)).toBe(false);

    for (const { win, view, sent } of [leader, standby]) {
      sent.length = 0;
      const reloadStores = () => [win.auto.reload({ ownerUid: uid }), win.securityPrefs.reload({ ownerUid: uid })];
      view.isSlow = true;
      const reloads = [...reloadStores(), win.reloadSharedStoresFromDisk(uid), ...reloadStores()];
      const attempts: Promise<unknown[]>[] = [];
      let steps = 0;
      do {
        expect(win.shouldBlockPlaintext(chat.id)).toBe(true);
        expect(win.isExplicitlyPlain(uid, 721_002n)).toBe(false);
        if (steps < 40) attempts.push(sendEverywhere(win, chat, otherChat));
        await pause(1);
        steps++;
      } while (view.releaseOne() && steps < 400);
      view.releaseAll();
      await Promise.all(reloads);

      expect(steps).toBeGreaterThan(5);
      expect((await Promise.all(attempts)).flat()).toEqual([]);
      expect(JSON.stringify(sent)).not.toContain(SECRET);
      expect(win.auto.isAutoEnabled(uid, 721_002n)).toBe(true);
    }
  }, 30_000);

  it('keeps the previous state when a file is damaged or cannot be read', async () => {
    const uid = 722_001n;
    const peer = 722_002n;
    const chat = makeDmChat(peer);
    const disk = createDisk();
    const { win, view } = await openWindow(disk, createMemoryAccountLockProvider(), uid, [chat]);
    await win.auto.enableChat(uid, peer, true);
    await win.securityPrefs.setGlobal(uid, { ...defaultSecurityGlobal(), alwaysEncrypt: true });
    const [key] = win.keyStore.keysForChat(uid, peer);
    const saved = new Map(disk.files);

    const expectUnchanged = async () => {
      await expect(win.auto.reload({ ownerUid: uid })).rejects.toThrow();
      await expect(win.securityPrefs.reload({ ownerUid: uid })).rejects.toThrow();
      expect(win.auto.isAutoEnabled(uid, peer)).toBe(true);
      expect(win.auto.getIdentity(uid)).toBeDefined();
      expect(win.keyStore.keysForChat(uid, peer)[0].keyId).toBe(key.keyId);
      expect(win.securityPrefs.getGlobal(uid).alwaysEncrypt).toBe(true);
      expect(win.shouldBlockPlaintext(chat.id)).toBe(true);
      // A write must not replace the unread file with what this window remembers
      await expect(win.keyStore.generate(uid, 722_003n)).rejects.toThrow();
    };

    for (const slot of SHARED_SLOTS) disk.files.set(`${slot}_${uid}`, '{damaged');
    await expectUnchanged();
    expect(disk.files.get(`spider_keys_v2_${uid}`)).toBe('{damaged');

    for (const [slot, value] of saved) disk.files.set(slot, value);
    view.failLoad = () => true;
    await expectUnchanged();
    expect(disk.files.get(`spider_keys_v2_${uid}`)).toBe(saved.get(`spider_keys_v2_${uid}`));

    view.failLoad = undefined;
    await win.keyStore.generate(uid, 722_003n);
    expect(win.keyStore.keysForChat(uid, peer)[0].keyId).toBe(key.keyId);
  });

  it('keeps identities and chats on the disk when an announcement ends at any step of a reread', async () => {
    const uid = 723_001n;
    const peer = 723_002n;
    const disk = createDisk();
    const { win, view } = await openWindow(disk, createMemoryAccountLockProvider(), uid, [makeDmChat(peer)]);
    await win.auto.enableChat(uid, peer, false);
    const before = readAuto(disk, uid);
    const expectIntact = () => {
      const now = readAuto(disk, uid);
      expect(now.ids).toEqual(before.ids);
      expect(now.chats[`${uid}:${peer}`]?.en).toBe(true);
    };

    let isWholeRereadCovered = false;
    for (let step = 0; !isWholeRereadCovered; step++) {
      const calls: string[] = [];
      let answerAll!: () => void;
      const answered = new Promise<void>((resolve) => {
        answerAll = resolve;
      });
      win.registerRawApiCaller((...call: unknown[]) => {
        calls.push(call[0] as string);
        return answered.then(() => ({ id: 1 }));
      });
      const announce = win.auto.announceIfNeeded(uid, peer, true);
      await vi.waitFor(() => expect(calls).toContain('sendMessage'));

      view.isSlow = true;
      const reload = win.auto.reload({ ownerUid: uid });
      await pause(1);
      for (let i = 0; i < step; i++) {
        isWholeRereadCovered = !view.releaseOne();
        await pause(1);
      }
      answerAll();
      do {
        await pause(1);
        expectIntact();
      } while (view.releaseOne());
      view.releaseAll();
      await Promise.all([announce, reload]);
      expectIntact();
    }
    await win.v2.shutdownAll();

    const restarted = await openWindow(disk, createMemoryAccountLockProvider(), uid);
    expect(readAuto(disk, uid).ids).toEqual(before.ids);
    expect(restarted.win.auto.isAutoEnabled(uid, peer)).toBe(true);
  }, 20_000);
});

describe('Handing the account over to another window', () => {
  it('becomes the main window only after the disk is read and the outdated consent is erased from it', async () => {
    const uid = 731_001n;
    const peer = 731_002n;
    const chat = makeDmChat(peer);
    const otherChat = makeDmChat(731_003n);
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid, [chat, otherChat]);
    await first.win.auto.enableChat(uid, peer, false);
    await first.win.auto.agreePlain(uid, peer, 0);
    const autoWithConsent = disk.files.get(`spider_auto_v1_${uid}`)!;
    expect(readAuto(disk, uid).chats[`${uid}:${peer}`].pOk).toBe(true);

    const second = await openWindow(disk, lock, uid, [chat, otherChat]);
    expect(second.win.v2.isLeader(uid)).toBe(false);

    const other = await openWindow(createDisk(), createMemoryAccountLockProvider(), peer, [makeDmChat(uid)]);
    await connectV2(first, uid, other, peer);
    await vi.waitFor(() => {
      expect(first.win.v2.hasSendableV2EpochSync(uid, peer)).toBe(true);
      expect(readAuto(disk, uid).chats[`${uid}:${peer}`].pOk).toBeUndefined();
    });

    // The first window stops after saving the epoch but before erasing the consent
    second.view.isSlow = true;
    await first.win.v2.shutdownAll();
    disk.files.set(`spider_auto_v1_${uid}`, autoWithConsent);

    const consentWhenLeader: unknown[] = [];
    second.win.subscribeUi(() => {
      if (second.win.v2.isLeader(uid)) consentWhenLeader.push(readAuto(disk, uid).chats[`${uid}:${peer}`].pOk);
    });
    const attempts: Promise<unknown>[] = [];
    for (let i = 0; i < 400 && !second.win.v2.isLeader(uid); i++) {
      expect(second.win.shouldBlockPlaintext(chat.id)).toBe(true);
      if (i < 20) {
        attempts.push(second.win.beforeCallApi('sendMessage', [{ chat, text: SECRET }]).then(
          (res) => JSON.stringify(res.handled ? undefined : res.args), (err: Error) => err.name,
        ));
      }
      await pause(1);
      second.view.releaseOne();
    }
    expect(second.win.v2.isLeader(uid)).toBe(true);
    expect(readAuto(disk, uid).chats[`${uid}:${peer}`].pOk).toBeUndefined();
    const sending = second.win.beforeCallApi('sendMessage', [{ chat, text: SECRET }]);
    second.view.releaseAll();
    const afterHandover = await sending;

    expect(JSON.stringify(afterHandover.handled ? undefined : afterHandover.args)).not.toContain(SECRET);
    expect(consentWhenLeader.length).toBeGreaterThan(0);
    expect(consentWhenLeader.every((consent) => consent === undefined)).toBe(true);
    expect(JSON.stringify(await Promise.all(attempts))).not.toContain(SECRET);
    expect(JSON.stringify(second.sent)).not.toContain(SECRET);
  }, 30_000);

  it('gives the account back when the disk cannot be read and takes it when the disk works again', async () => {
    const uid = 732_001n;
    const peer = 732_002n;
    const chat = makeDmChat(peer);
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid, [chat]);
    await first.win.auto.enableChat(uid, peer, false);
    const second = await openWindow(disk, lock, uid, [chat]);

    second.view.failLoad = () => true;
    second.view.writes.length = 0;
    await first.win.v2.shutdownAll();
    await pause(100);
    expect(second.win.v2.isLeader(uid)).toBe(false);
    expect(second.win.v2.canWriteStores(uid)).toBe(false);
    expect(await sendEverywhere(second.win, chat, makeDmChat(732_003n))).toEqual([]);
    expect(second.view.writes).toEqual([]);

    second.view.failLoad = undefined;
    await vi.waitFor(() => expect(second.win.v2.isLeader(uid)).toBe(true), { timeout: 8000 });
    expect(second.win.auto.isAutoEnabled(uid, peer)).toBe(true);
  }, 20_000);

  it('notices the account lock granted while the window is still loading', async () => {
    const uid = 733_001n;
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid);
    const view = disk.openView();
    view.isSlow = true;
    const opening = openWindow(disk, lock, uid, [], view);
    await pause(5);
    // The stores were loaded, the account is being read in standby
    while (!view.loads.includes(`spider_auto_v1_${uid}`) || view.loads.length < 25) {
      view.releaseOne();
      await pause(1);
    }
    await first.win.v2.shutdownAll();
    await pause(5);
    view.releaseAll();
    const second = await opening;
    await vi.waitFor(() => expect(second.win.v2.isLeader(uid)).toBe(true), { timeout: 1500 });
  }, 20_000);
});

describe('A window that does not own the account', () => {
  it('writes no files itself and passes incoming messages to the main window', async () => {
    const uid = 741_001n;
    const peer = 741_002n;
    const oldPeer = 741_003n;
    const chat = makeDmChat(peer);
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid, [chat]);
    await first.win.auto.enableChat(uid, peer, false);
    await first.win.auto.agreePlain(uid, peer, 0);
    await first.win.keyStore.generate(uid, oldPeer, BigInt(BASE_TIME - 100 * DAY));
    const key = await first.win.keyStore.generate(uid, oldPeer, BigInt(BASE_TIME));
    const settled = new Map(disk.files);

    const { win, view } = await openWindow(disk, lock, uid, [chat, makeDmChat(oldPeer)]);
    win.setOpenChat(chat.id);
    expect(win.getChatUiState(chat.id).isStandbyWindow).toBe(true);
    expect(win.getSecurityStatusSummary().isStandbyWindow).toBe(true);
    win.auto.canPackChat(uid, peer);
    win.securityPrefs.outgoingConfirmRule(uid, peer);
    await win.setSecurityGlobal({ ...defaultSecurityGlobal(), alwaysEncrypt: true });
    await win.agreePlainWait(chat.id);
    await win.forgetChatKeys(oldPeer.toString());
    expect((await win.toggleChatEncryption(chat.id)).message).toBeTruthy();
    expect((await win.toggleNoCopy(chat.id)).ok).toBe(false);
    expect((await win.createBackupNow(true)).error).toBeTruthy();
    await pause(30);
    for (const slot of SHARED_SLOTS) {
      expect(disk.files.get(`${slot}_${uid}`)).toBe(settled.get(`${slot}_${uid}`));
      expect(disk.files.get(slot)).toBe(settled.get(slot));
    }

    const peerIdentity = generateIdentity(peer);
    const announce = createAnnounce(peerIdentity, wireChatId(uid, peer), BigInt(BASE_TIME));
    const wire = sealEnvelope(
      key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChatId(uid, oldPeer), oldPeer,
      packBody('Привет', [], undefined, { noCopy: { on: true, changed: BASE_TIME } }), false, false,
    );
    const incoming = [[901, peer, announce], [902, oldPeer, wire]] as const;
    for (const [id, from, text] of incoming) {
      win.onWorkerUpdate({
        '@type': 'newMessage',
        chatId: from.toString(),
        id,
        message: {
          id,
          chatId: from.toString(),
          date: BASE_TIME,
          isOutgoing: false,
          senderId: from.toString(),
          content: { text: { text } },
        },
      });
    }

    // The main window learns the device, the rule and the message; the sibling writes nothing itself
    await vi.waitFor(() => {
      expect(first.win.auto.listDevices(uid, peer).map((d) => d.deviceKey)).toContain(bundleKey(peerIdentity.bundle));
      expect(first.win.noCopy.byThem(uid, oldPeer)).toBe(true);
      expect(first.win.archive.countSync(uid)).toBe(1);
    });
    expect(view.writes).toEqual([]);
    expect(first.win.isPlainWaitConsented(uid, peer)).toBe(true);
    expect(readAuto(disk, uid).chats[`${uid}:${peer}`].pOk).toBe(true);
  });

  it('refuses to import a history packet and leaves it for the main window', async () => {
    const uid = 742_001n;
    const peer = 742_002n;
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid, [makeDmChat(peer)]);
    const second = await openWindow(disk, lock, uid, [makeDmChat(peer)]);
    const sender = await openWindow(createDisk(), createMemoryAccountLockProvider(), uid, [makeDmChat(peer)]);

    const chatOnWire = wireChatId(uid, peer);
    const senderId = sender.win.auto.getIdentity(uid)!;
    const ownId = first.win.auto.getIdentity(uid)!;
    const at = BigInt(BASE_TIME);
    await sender.win.auto.onControlMessage(uid, peer, uid, createAnnounce(ownId, chatOnWire, at), at);
    await first.win.auto.onControlMessage(uid, peer, uid, createAnnounce(senderId, chatOnWire, at), at);
    const wireId = randomBytes(16);
    await sender.win.archive.put(uid, {
      wireId,
      dialogId: peer,
      topicId: 0n,
      msgId: 42,
      senderId: peer,
      date: BASE_TIME,
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: ARCHIVE_LOCK_TELEGRAM,
      flags: ARCHIVE_FLAG_CHANNEL_KNOWN,
      body: packBody('Старое сообщение', []),
    });
    const packet = await sender.win.buildOwnHistoryTransfer(peer.toString(), bundleKey(ownId.bundle));

    const senderDevice = bundleKey(senderId.bundle);
    await vi.waitFor(() => {
      expect(second.win.auto.listDevices(uid, peer).map((d) => d.deviceKey)).toContain(senderDevice);
    });

    expect(await second.win.importOwnHistoryTransfer(packet)).toBe(-1);
    expect(await first.win.importOwnHistoryTransfer(packet)).toBe(1);
    await vi.waitFor(() => expect(second.win.archive.getSync(uid, toHex(wireId))).toBeDefined());
  });

  it('joins frequent changes into few rereads and leaves the archive alone', async () => {
    const uid = 743_001n;
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid);
    const { win, view } = await openWindow(disk, lock, uid);
    await pause(30);
    const archiveReload = vi.spyOn(win.archive, 'reloadAccount');
    view.loads.length = 0;

    for (let i = 0; i < 20; i++) void first.win.auto.enableChat(uid, 743_100n + BigInt(i), false);
    await vi.waitFor(() => expect(win.auto.isAutoEnabled(uid, 743_119n)).toBe(true));
    await pause(50);

    expect(view.loads.filter((slot) => slot === `spider_auto_v1_${uid}`).length).toBeLessThan(12);
    expect(archiveReload).not.toHaveBeenCalled();
  });
});

describe('Files received live', () => {
  const FILE = new TextEncoder().encode('content of the file');

  /** Encrypts a photo on the device of `from` and returns the message as Telegram delivers it to `to`. */
  async function sendPhoto(from: AppWindow, to: bigint, sender: bigint, id: number, ttlSeconds?: number) {
    const blobUrl = URL.createObjectURL(new Blob([FILE], { type: 'image/jpeg' }));
    const res = await from.win.beforeCallApi('sendMessage', [{
      chat: makeDmChat(to),
      attachment: {
        blobUrl, filename: 'a.jpg', mimeType: 'image/jpeg', size: FILE.length, uniqueId: `u${id}`, ttlSeconds,
      },
    }]);
    if (res.handled) throw new Error('not sent');
    const { text, attachment } = res.args[0] as { text: string; attachment: { blobUrl: string } };
    const message = {
      id,
      chatId: sender.toString(),
      date: BASE_TIME,
      isOutgoing: false,
      senderId: sender.toString(),
      content: {
        text: { text },
        document: {
          mediaType: 'document', id: `tg${id}`, fileName: 'spidergram', mimeType: 'application/octet-stream', size: 1,
        },
        ttlSeconds,
      },
    } as ApiMessage;
    const cipher = await (await fetch(attachment.blobUrl)).blob();
    return { message, cipher, wireHex: wireIdHex(text) };
  }

  function receive(to: AppWindow, message: ApiMessage) {
    to.win.onWorkerUpdate({
      '@type': 'newMessage', chatId: message.chatId, id: message.id, message: structuredClone(message),
    });
  }

  function shownPhoto(to: AppWindow, id: number) {
    const update = to.updates.findLast((u) => u['@type'] === 'updateMessage' && u.id === id) as
      { message: Partial<ApiMessage> } | undefined;
    return update?.message.content?.photo?.id;
  }

  async function download(to: AppWindow, id: number, cipher: Blob) {
    const urls: string[] = [];
    to.win.registerRawApiCaller((_method: string, ...args: unknown[]) => {
      urls.push((args[0] as { url: string }).url);
      return Promise.resolve({ dataBlob: cipher });
    });
    const res = await to.win.beforeCallApi('downloadMedia', [
      { url: `photospdr_tg${id}`, mediaFormat: ApiMediaFormat.BlobUrl },
    ] as never);
    expect(res.handled && res.response).toBeTruthy();
    expect(urls).toEqual([`documenttg${id}`]);
    await pause(30);
  }

  async function openPair(base: bigint) {
    const [uid, peer] = [base, base + 1n];
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const main = await openWindow(disk, lock, uid, [makeDmChat(peer)]);
    await main.win.auto.enableChat(uid, peer, false);
    const other = await openWindow(createDisk(), createMemoryAccountLockProvider(), peer, [makeDmChat(uid)]);
    await other.win.auto.enableChat(peer, uid, false);
    const link = await connectV2(main, uid, other, peer);
    await vi.waitFor(() => expect(other.win.v2.hasSendableV2EpochSync(peer, uid)).toBe(true));
    const openSibling = () => openWindow(disk, lock, uid, [makeDmChat(peer)]);
    /** Sends a photo under a key that has not reached the main window yet. */
    const sendBeforeKey = async (id: number, ttlSeconds?: number) => {
      link.hold();
      await other.win.v2.rotateEpoch(peer, uid, true);
      await vi.waitFor(() => expect(other.win.v2.hasSendableV2EpochSync(peer, uid)).toBe(true));
      return sendPhoto(other, uid, peer, id, ttlSeconds);
    };
    return {
      uid, peer, main, other, link, openSibling, sendBeforeKey,
    };
  }

  it('links a photo to its Telegram file when it arrives live and when it arrives before its key', async () => {
    const {
      uid, peer, main, other, link, sendBeforeKey,
    } = await openPair(781_001n);
    const live = await sendPhoto(other, uid, peer, 801);
    receive(main, live.message);
    await vi.waitFor(() => expect(shownPhoto(main, 801)).toBe('spdr_tg801'));
    expect(main.win.archive.getSync(uid, live.wireHex)).toBeDefined();

    const early = await sendBeforeKey(802);
    receive(main, early.message);
    await pause(50);
    expect(shownPhoto(main, 802)).toBeUndefined();
    await link.release();
    await vi.waitFor(() => expect(shownPhoto(main, 802)).toBe('spdr_tg802'));

    for (const [id, file] of [[801, live], [802, early]] as const) {
      await download(main, id, file.cipher);
      expect((await main.win.archive.getMediaFile(uid, file.wireHex))?.data).toEqual(FILE);
    }
  });

  it('links a photo to its Telegram file in a sibling window', async () => {
    const {
      uid, peer, main, other, link, openSibling, sendBeforeKey,
    } = await openPair(782_001n);
    const sibling = await openSibling();
    const live = await sendPhoto(other, uid, peer, 811);
    receive(sibling, live.message);
    await vi.waitFor(() => expect(shownPhoto(sibling, 811)).toBe('spdr_tg811'));
    expect(main.win.archive.getSync(uid, live.wireHex)).toBeDefined();

    const early = await sendBeforeKey(812);
    receive(sibling, early.message);
    await pause(100);
    await link.release();
    await vi.waitFor(() => expect(shownPhoto(sibling, 812)).toBe('spdr_tg812'), { timeout: 3000 });
    await download(sibling, 812, early.cipher);
  });

  it('links a photo of an earlier format to its Telegram file in both windows', async () => {
    const [uid, peer] = [783_001n, 783_002n];
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const main = await openWindow(disk, lock, uid, [makeDmChat(peer)]);
    const other = await openWindow(createDisk(), createMemoryAccountLockProvider(), peer, [makeDmChat(uid)]);
    const key = await main.win.keyStore.generate(uid, peer);
    await other.win.keyStore.addKey(makeSpiderChatKey(peer, uid, key.secret, key.created), true);
    const sibling = await openWindow(disk, lock, uid, [makeDmChat(peer)]);

    for (const [id, ttlSeconds] of [[821, undefined], [822, 60]] as const) {
      const photo = await sendPhoto(other, uid, peer, id, ttlSeconds);
      const update = { '@type': 'newMessage', chatId: peer.toString(), id, message: photo.message } as ApiUpdate;
      sibling.win.onWorkerUpdate(update);
      expect(photo.message.content.photo?.id).toBe(`spdr_tg${id}`);
      expect(sibling.win.getMessageMeta(peer.toString(), id)?.viewOnce).toBe(Boolean(ttlSeconds));
      await download(sibling, id, photo.cipher);
      await pause(50);
      expect(Boolean(main.win.archive.getSync(uid, photo.wireHex))).toBe(!ttlSeconds);
      expect(Boolean(await sibling.win.archive.getMediaFile(uid, photo.wireHex))).toBe(!ttlSeconds);
    }
  });

  it('keeps view-once photos out of the archive and marks them in both windows', async () => {
    const {
      uid, peer, main, other, link, openSibling, sendBeforeKey,
    } = await openPair(784_001n);
    const sibling = await openSibling();
    const live = await sendPhoto(other, uid, peer, 831, 60);
    receive(main, live.message);
    receive(sibling, live.message);
    await vi.waitFor(() => expect(shownPhoto(main, 831)).toBe('spdr_tg831'));

    const early = await sendBeforeKey(832, 60);
    receive(main, early.message);
    receive(sibling, early.message);
    await pause(50);
    await link.release();
    await vi.waitFor(() => expect(shownPhoto(main, 832)).toBe('spdr_tg832'));

    for (const [id, file] of [[831, live], [832, early]] as const) {
      await download(main, id, file.cipher);
      for (const { win } of [main, sibling]) {
        expect(win.getMessageMeta(peer.toString(), id)?.viewOnce).toBe(true);
        expect(await win.archive.get(uid, file.wireHex)).toBeUndefined();
        expect(await win.archive.getMediaFile(uid, file.wireHex)).toBeUndefined();
      }
    }
  });

  it('keeps the file and the timer of an encrypted document that Telegram delivers', async () => {
    const { main, other, uid, peer } = await openPair(785_001n);
    const { message } = await sendPhoto(other, uid, peer, 841, 60);
    const media = new GramJs.MessageMediaDocument({
      document: new GramJs.Document({
        id: 841n,
        accessHash: 1n,
        fileReference: new Uint8Array(0),
        date: BASE_TIME,
        mimeType: 'application/octet-stream',
        size: 10n,
        dcId: 1,
        attributes: [new GramJs.DocumentAttributeFilename({ fileName: 'spidergram' })],
      }),
      ttlSeconds: 60,
    });
    const build = (text: string) => buildMessageContent({ message: text, media } as GramJs.Message);

    const content = build(message.content.text!.text);
    expect(content.document?.id).toBe('841');
    expect(content.ttlSeconds).toBe(60);
    expect(build('ordinary caption').document).toBeUndefined();

    receive(main, { ...message, content });
    await vi.waitFor(() => expect(shownPhoto(main, 841)).toBe('spdr_841'));
    expect(main.win.getMessageMeta(peer.toString(), 841)?.viewOnce).toBe(true);
    expect(main.win.archive.countSync(uid)).toBe(0);
  });
});

describe('A change that could not be saved', () => {
  const isAccountSlot = (slot: string) => SHARED_SLOTS.some((shared) => slot.startsWith(shared));

  it('returns to the saved keys and identity, and saves the next change', async () => {
    const [uid, peer] = [791_001n, 791_002n];
    const chat = makeDmChat(peer);
    const disk = createDisk();
    const { win, view, sent } = await openWindow(disk, createMemoryAccountLockProvider(), uid, [chat]);
    const saved = await win.keyStore.generate(uid, peer);

    view.failSave = (slot) => slot === `spider_keys_v2_${uid}`;
    await expect(win.keyStore.generate(uid, peer)).rejects.toThrow();
    expect(win.keyStore.currentForSending(uid, peer)?.keyId).toBe(saved.keyId);

    view.failSave = undefined;
    const next = await win.keyStore.generate(uid, peer);
    expect(win.keyStore.currentForSending(uid, peer)?.keyId).toBe(next.keyId);

    await win.auto.enableChat(uid, peer, false);
    view.failSave = (slot) => slot === `spider_auto_v1_${uid}`;
    await expect(win.auto.agreePlain(uid, peer, 0)).rejects.toThrow();
    expect(win.isPlainWaitConsented(uid, peer)).toBe(false);
    view.failSave = undefined;

    await win.v2.shutdownAll();
    const restarted = await openWindow(disk, createMemoryAccountLockProvider(), uid, [chat]);
    expect(restarted.win.keyStore.keysForChat(uid, peer).map((k) => k.keyId)).toEqual([next.keyId, saved.keyId]);
    expect(JSON.stringify(sent)).not.toContain(SECRET);
  });

  it('never uses an identity that is not on the disk', async () => {
    const uid = 792_001n;
    const disk = createDisk();
    const view = disk.openView();
    const auto = new SpiderAutoEngine(
      view.backend, new SpiderKeyStore(view.backend), new SpiderCapsStore(view.backend),
      { sendControlMessage: () => Promise.resolve() },
    );
    view.failSave = isAccountSlot;
    await expect(auto.ensureIdentity(uid)).rejects.toThrow();
    expect(auto.getIdentity(uid)).toBeUndefined();
    await expect(auto.ensureIdentity(uid)).rejects.toThrow();

    view.failSave = undefined;
    const identity = await auto.ensureIdentity(uid);
    expect(readAuto(disk, uid).ids[uid.toString()]).toBeDefined();
    expect(auto.getIdentity(uid)).toBe(identity);
  });

  it('sends nothing until the disk is read again when the saved state cannot be read either', async () => {
    const [uid, peer] = [793_001n, 793_002n];
    const [chat, otherChat] = [makeDmChat(peer), makeDmChat(793_003n)];
    const disk = createDisk();
    const {
      win, view, sent,
    } = await openWindow(disk, createMemoryAccountLockProvider(), uid, [chat, otherChat]);
    const saved = await win.keyStore.generate(uid, peer);

    view.failSave = isAccountSlot;
    view.failLoad = () => true;
    await expect(win.keyStore.generate(uid, peer)).rejects.toThrow();
    await expect(win.auto.disableChat(uid, 793_003n)).rejects.toThrow();
    expect(win.keyStore.currentForSending(uid, peer)).toBeUndefined();
    expect(win.shouldBlockPlaintext(chat.id)).toBe(true);
    expect(win.shouldBlockPlaintext(otherChat.id)).toBe(true);
    expect(await sendEverywhere(win, chat, otherChat)).toEqual([]);
    expect(JSON.stringify(sent)).not.toContain(SECRET);

    view.failSave = undefined;
    view.failLoad = undefined;
    const res = await win.beforeCallApi('sendMessage', [{ chat, text: SECRET }]);
    const { text } = (res.handled ? {} : res.args[0]) as { text?: string };
    expect(parseEnvelope(text)?.keyId).toBe(saved.keyId);
  });

  it('waits for the key that is being saved before sending with it', async () => {
    const [uid, peer] = [794_001n, 794_002n];
    const chat = makeDmChat(peer);
    const disk = createDisk();
    const { win, view } = await openWindow(disk, createMemoryAccountLockProvider(), uid, [chat]);
    const saved = await win.keyStore.generate(uid, peer);

    view.isSlow = true;
    view.failSave = isAccountSlot;
    const generating = expect(win.keyStore.generate(uid, peer)).rejects.toThrow();
    const sending = win.beforeCallApi('sendMessage', [{ chat, text: SECRET }]);
    await pause(20);
    view.releaseAll();
    await generating;
    const res = await sending;
    const { text } = (res.handled ? {} : res.args[0]) as { text?: string };
    expect(parseEnvelope(text)?.keyId).toBe(saved.keyId);
  });
});

describe('An account that cannot be read', () => {
  it('is read less and less often and is not reported as open in another window', async () => {
    const uid = 795_001n;
    const disk = createDisk();
    disk.files.set(`spider_auto_v1_${uid}`, '{damaged');
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      const lock = createMemoryAccountLockProvider();
      const win = new SpidergramDesktopRuntime(lock, {
        store: disk.openView().backend, archiveBackend: disk.archive, relayHttpClient: OFFLINE_RELAY_HTTP,
      });
      openWindows.push(win);
      const reloads = vi.spyOn(win.auto, 'reload');
      win.setCurrentUser(uid.toString());
      await vi.advanceTimersByTimeAsync(100);
      expect(win.v2.isLeader(uid)).toBe(false);
      expect(win.getSecurityStatusSummary().isStandbyWindow).toBe(true);
      expect(win.getSecurityStatusSummary().standbyText).toBe(V2_TEXT_ACCOUNT_UNREADABLE);
      expect((await win.toggleChatEncryption('795002')).message).toBe(V2_TEXT_ACCOUNT_UNREADABLE);

      reloads.mockClear();
      await vi.advanceTimersByTimeAsync(10 * 60_000);
      expect(reloads.mock.calls.length).toBeGreaterThan(5);
      expect(reloads.mock.calls.length).toBeLessThan(20);

      disk.files.delete(`spider_auto_v1_${uid}`);
      await vi.advanceTimersByTimeAsync(61_000);
      expect(win.v2.isLeader(uid)).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it('reports another window only while that window owns the account', async () => {
    const uid = 796_001n;
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const first = await openWindow(disk, lock, uid);
    const second = await openWindow(disk, lock, uid);
    expect(second.win.getSecurityStatusSummary().standbyText).toBe(V2_TEXT_STANDBY_BLOCKED);

    second.view.failLoad = () => true;
    await first.win.v2.shutdownAll();
    await vi.waitFor(() => {
      expect(second.win.getSecurityStatusSummary().standbyText).toBe(V2_TEXT_ACCOUNT_UNREADABLE);
    });
    const third = await openWindow(disk, lock, uid);
    expect(third.win.v2.isLeader(uid)).toBe(true);
    await vi.waitFor(() => {
      expect(second.win.getSecurityStatusSummary().standbyText).toBe(V2_TEXT_STANDBY_BLOCKED);
    }, { timeout: 5000 });
    second.view.failLoad = undefined;
    // A window that was killed tells nobody that it is gone
    const posting = vi.spyOn(BroadcastChannel.prototype, 'postMessage').mockImplementation(() => undefined);
    try {
      await third.win.v2.shutdownAll();
      await vi.waitFor(() => expect(second.win.v2.isLeader(uid)).toBe(true), { timeout: 1000 });
    } finally {
      posting.mockRestore();
    }
  }, 20_000);
});

describe('Several accounts on one disk', () => {
  it('keeps the keys of both accounts when two windows receive them in turn', async () => {
    const [uidA, uidB] = [751_001n, 752_001n];
    const disk = createDisk();
    const lock = createMemoryAccountLockProvider();
    const a = await openWindow(disk, lock, uidA);
    const b = await openWindow(disk, lock, uidB);
    const keys: [bigint, bigint, number][] = [];
    for (let i = 0n; i < 3n; i++) {
      for (const [{ win }, uid] of [[a, uidA], [b, uidB]] as const) {
        const key = await win.keyStore.generate(uid, 755_000n + i);
        await win.auto.enableChat(uid, 755_000n + i, false);
        await win.securityPrefs.setChatOverride(uid, 755_000n + i, {
          ...win.securityPrefs.getChatOverride(uid, 755_000n + i), alwaysEncrypt: 1,
        });
        await win.capsStore.note(755_000n + i, 1n, 3, uid);
        keys.push([uid, 755_000n + i, key.keyId]);
      }
    }
    const identities = [a.win.auto.getIdentity(uidA)!, b.win.auto.getIdentity(uidB)!];
    await a.win.v2.shutdownAll();
    await b.win.v2.shutdownAll();

    for (const [i, uid] of [uidA, uidB].entries()) {
      const { win } = await openWindow(disk, createMemoryAccountLockProvider(), uid);
      expect(win.auto.getIdentity(uid)!.bundle.deviceId).toBe(identities[i].bundle.deviceId);
      for (const [owner, dialogId, keyId] of keys) {
        if (owner !== uid) continue;
        expect(win.keyStore.keysForChat(uid, dialogId)[0]?.keyId).toBe(keyId);
        expect(win.auto.isAutoEnabled(uid, dialogId)).toBe(true);
        expect(win.securityPrefs.effective(uid, dialogId).alwaysEncrypt).toBe(true);
      }
    }
  });

  it('moves each account out of the shared files and leaves the other account in them', async () => {
    const [uidA, uidB] = [761_001n, 762_001n];
    const peer = 763_001n;
    const source = createDisk();
    const merged: Record<string, Record<string, unknown>> = {};
    const identities = new Map<bigint, bigint>();
    for (const uid of [uidA, uidB]) {
      const { win } = await openWindow(source, createMemoryAccountLockProvider(), uid);
      await win.auto.enableChat(uid, peer, false);
      await win.auto.agreePlain(uid, peer, 0);
      await win.securityPrefs.setGlobal(uid, { ...defaultSecurityGlobal(), alwaysEncrypt: true });
      identities.set(uid, win.auto.getIdentity(uid)!.bundle.deviceId);
      await win.v2.shutdownAll();
    }
    const auto = [uidA, uidB].map((uid) => JSON.parse(source.files.get(`spider_auto_v1_${uid}`)!));
    merged.spider_auto_v1 = {
      ids: { ...auto[0].ids, ...auto[1].ids },
      devs: { ...auto[0].devs, ...auto[1].devs },
      chats: { ...auto[0].chats, ...auto[1].chats },
      optOut: [],
    };
    const keySecret = (uid: bigint) => ({
      chats: {
        [peer.toString()]: {
          send: true,
          keys: [{ s: Buffer.alloc(32, Number(uid % 251n)).toString('base64'), c: String(BASE_TIME) }],
        },
      },
      pruned: [],
      plainTopics: {},
    });
    merged.spider_keys_v2 = { [uidA.toString()]: keySecret(uidA), [uidB.toString()]: keySecret(uidB) };
    const prefs = { ...defaultSecurityGlobal(), alwaysEncrypt: true };
    merged.security_prefs_v1 = { g: { [uidA.toString()]: prefs, [uidB.toString()]: prefs }, c: {} };

    const disk = createDisk();
    for (const [slot, value] of Object.entries(merged)) disk.files.set(slot, JSON.stringify(value));
    const a = await openWindow(disk, createMemoryAccountLockProvider(), uidA);
    expect(a.win.keyStore.keysForChat(uidA, peer)).toHaveLength(1);
    for (const slot of Object.keys(merged)) {
      expect(disk.files.has(`${slot}_${uidA}`)).toBe(true);
    }
    const owners = (entries: object) => Object.keys(entries).map((k) => k.split(':')[0]);
    const left = Object.fromEntries(Object.keys(merged).map((slot) => [slot, JSON.parse(disk.files.get(slot)!)]));
    expect(owners(left.spider_auto_v1.ids)).toEqual([uidB.toString()]);
    expect(owners(left.spider_auto_v1.chats)).toEqual([uidB.toString()]);
    expect(owners(left.spider_keys_v2)).toEqual([uidB.toString()]);
    expect(owners(left.security_prefs_v1.g)).toEqual([uidB.toString()]);

    const b = await openWindow(disk, createMemoryAccountLockProvider(), uidB);
    for (const [{ win }, uid] of [[a, uidA], [b, uidB]] as const) {
      expect(win.auto.getIdentity(uid)!.bundle.deviceId).toBe(identities.get(uid));
      expect(win.auto.isAutoEnabled(uid, peer)).toBe(true);
      expect(win.keyStore.keysForChat(uid, peer)).toHaveLength(1);
      expect(win.securityPrefs.getGlobal(uid).alwaysEncrypt).toBe(true);
    }
    for (const slot of Object.keys(merged)) expect(disk.files.has(slot)).toBe(false);
  });

  it('opens an account when the files of another one are damaged', async () => {
    const [uidA, uidB] = [771_001n, 772_001n];
    const disk = createDisk();
    const a = await openWindow(disk, createMemoryAccountLockProvider(), uidA);
    const key = await a.win.keyStore.generate(uidA, 773_001n);
    await a.win.v2.shutdownAll();
    for (const slot of SHARED_SLOTS) disk.files.set(`${slot}_${uidB}`, '{damaged');

    const restarted = await openWindow(disk, createMemoryAccountLockProvider(), uidA);
    expect(restarted.win.v2.isLeader(uidA)).toBe(true);
    expect(restarted.win.keyStore.keysForChat(uidA, 773_001n)[0].keyId).toBe(key.keyId);

    const damaged = await openWindow(disk, createMemoryAccountLockProvider(), uidB);
    expect(damaged.win.v2.isLeader(uidB)).toBe(false);
    expect(damaged.win.shouldBlockPlaintext('773001')).toBe(true);
    expect(disk.files.get(`spider_auto_v1_${uidB}`)).toBe('{damaged');
  });
});
