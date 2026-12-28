/**
 * Integration tests of several app windows and accounts over one disk, on the real runtime layers.
 */
import {
  afterEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiChat } from '../../api/types';
import type { SecureStoreBackend } from '../core/keys';
import type { RelayHttpClient } from '../engine/relay';

import { ARCHIVE_FLAG_CHANNEL_KNOWN, ARCHIVE_LOCK_TELEGRAM } from '../core/archiveCodec';
import { toHex } from '../core/bytes';
import { CONTEXT_MESSAGE, sealEnvelope, wireChatId } from '../core/codec';
import { bundleKey, createAnnounce, generateIdentity } from '../core/control';
import { randomBytes } from '../core/crypto';
import { packBody } from '../core/formats';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { defaultSecurityGlobal } from '../engine/securityPrefs';
import { SpiderBlockedSendError, SpidergramDesktopRuntime } from '../runtime/spidergramRuntime';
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
  win.registerUpdateEmitter(() => undefined);
  win.registerRawApiCaller((...call: unknown[]) => {
    sent.push(call);
    return Promise.resolve({ id: 1000 + sent.length });
  });
  win.setCurrentUser(uid.toString());
  win.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
  await win.ensureLoaded();
  await win.v2.ensureAccountLoaded(uid);
  win.v2.noteServerTime(BASE_TIME);
  for (const chat of chats) win.onWorkerUpdate({ '@type': 'updateChat', id: chat.id, chat });
  return { win, view, sent };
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

    const peerDisk = createDisk();
    const other = await openWindow(peerDisk, createMemoryAccountLockProvider(), peer, [makeDmChat(uid)]);
    first.win.registerRawApiCaller(async (method, ...args) => {
      const { text } = args[0] as { text?: string };
      if (method === 'sendMessage' && text) {
        await other.win.v2.onControlV2(peer, uid, uid, text, BASE_TIME, false);
      }
      return { id: 1 };
    });
    other.win.registerRawApiCaller(async (method, ...args) => {
      const { text } = args[0] as { text?: string };
      if (method === 'sendMessage' && text) {
        await first.win.v2.onControlV2(uid, peer, peer, text, BASE_TIME, false);
      }
      return { id: 1 };
    });
    await first.win.v2.initFreshV2Chat(uid, peer, false);
    await other.win.v2.initFreshV2Chat(peer, uid, false);
    await first.win.v2.sendAnnounceV2(uid, peer, false);
    await other.win.v2.sendAnnounceV2(peer, uid, false);
    if (!first.win.v2.hasSendableV2EpochSync(uid, peer)) await first.win.v2.rotateEpoch(uid, peer, true);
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
