/**
 * End-to-end runtime checks for key persistence, mailbox item handling,
 * concurrent readers, forwarded stickers, device announcements, catch-up limits,
 * and account logout behavior.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiChat, ApiMessage } from '../../api/types';
import { wireChatId, unwrapBytes, SPIDER_CONTROL } from '../core/codec';
import { createAnnounce, createKeysMessages } from '../core/control';
import { makeSpiderChatKey } from '../core/keys';
import { randomBytes } from '../core/crypto';
import { fromBase64 } from '../core/bytes';
import { isHiddenRelayItem, parseRelayItem, RELAY_TYPE_CONTROL, unhideRelayItem } from '../core/relayCodec';
import { packEffectGzip, packSpiderStickerContainer } from '../core/stickers';
import { spiderDialogIdToWebChatId } from '../engine/peerId';
import { MemoryWalArchiveBackend, type V2AtomicCommitPlan } from '../engine/archive';
import { createMemoryAccountLockProvider, TYPE_ANNOUNCE_V2 } from '../v2';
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

class FaultyArchiveBackend extends MemoryWalArchiveBackend {
  failNextCommitStages = new Set<string>();

  failAllCommits = false;

  override async commitV2Atomic(ownerUid: bigint, plan: V2AtomicCommitPlan): Promise<void> {
    if (this.failAllCommits || this.failNextCommitStages.has(plan.stage)) {
      this.failNextCommitStages.delete(plan.stage);
      throw new Error(`simulated disk write failure at ${plan.stage}`);
    }
    return super.commitV2Atomic(ownerUid, plan);
  }
}

function makeFaultyStore(files: Map<string, string>, control: { failSaves: boolean }) {
  return {
    load: (slot: string) => Promise.resolve(files.get(slot)),
    save: (slot: string, value: string) => {
      if (control.failSaves) return Promise.reject(new Error(`simulated store save failure for ${slot}`));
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

describe('Key persistence on write failures', () => {
  const ALICE = 950_001n;
  const BOB = 950_002n;
  const aliceChat = makeDmChat(ALICE);
  const bobChat = makeDmChat(BOB);

  let mailbox: Mailbox;
  let aliceFiles: Map<string, string>;
  let bobFiles: Map<string, string>;
  let aliceArchive: FaultyArchiveBackend;
  let bobArchive: FaultyArchiveBackend;
  let bobStoreCtrl: { failSaves: boolean };
  let aliceSent: Array<{ chatId: string; text: string }>;
  let bobSent: Array<{ chatId: string; text: string }>;
  let alice: SpidergramDesktopRuntime;
  let bob: SpidergramDesktopRuntime;
  let extraRuntimes: SpidergramDesktopRuntime[];

  async function bootPair(
    uid: bigint,
    peerChat: ApiChat,
    files: Map<string, string>,
    archiveBackend: FaultyArchiveBackend,
    storeCtrl: { failSaves: boolean },
    sentLog: Array<{ chatId: string; text: string }>,
  ): Promise<SpidergramDesktopRuntime> {
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: makeFaultyStore(files, storeCtrl),
      archiveBackend,
      relayHttpClient: mailbox.http,
    });
    rt.registerUpdateEmitter(() => undefined);
    rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      if (fn === 'sendMessage') {
        const p = args[0] as { chat?: ApiChat; text?: string };
        if (p?.chat && p?.text) sentLog.push({ chatId: p.chat.id, text: p.text });
        return { id: sentLog.length + 10 };
      }
      return undefined;
    }) as never);
    rt.setCurrentUser(uid.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid);
    rt.v2.noteServerTime(now());
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
    return rt;
  }

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    aliceFiles = new Map();
    bobFiles = new Map();
    aliceArchive = new FaultyArchiveBackend();
    bobArchive = new FaultyArchiveBackend();
    bobStoreCtrl = { failSaves: false };
    aliceSent = [];
    bobSent = [];
    extraRuntimes = [];

    alice = await bootPair(ALICE, bobChat, aliceFiles, aliceArchive, { failSaves: false }, aliceSent);
    bob = await bootPair(BOB, aliceChat, bobFiles, bobArchive, bobStoreCtrl, bobSent);
  });

  afterEach(async () => {
    for (const r of [alice, bob, ...extraRuntimes]) {
      r.relay.stop();
      await r.v2.shutdownAll();
    }
  });

  it('does not treat a v2 key packet as accepted on disk failure and rereads it after recovery and restart', async () => {
    // Establish initial v2 session between Alice and Bob so both share a relay box
    await alice.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.v2.initFreshV2Chat(BOB, ALICE, false);
    const aAnn = await alice.v2.sendAnnounceV2(ALICE, BOB, true);
    const bAnn = await bob.v2.sendAnnounceV2(BOB, ALICE, true);
    expect(aAnn).toBeTruthy();
    expect(bAnn).toBeTruthy();

    await alice.v2.onControlV2(ALICE, BOB, BOB, bAnn!, now(), false);
    await bob.v2.onControlV2(BOB, ALICE, ALICE, aAnn!, now(), false);
    // Deliver Alice's initial KEYS_V2 to Bob
    const initKeys = aliceSent.filter((m) => m.text !== aAnn);
    expect(initKeys.length).toBeGreaterThan(0);
    for (const k of initKeys) {
      await bob.v2.onControlV2(BOB, ALICE, ALICE, k.text, now(), false);
    }
    expect(bob.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
    const epochBefore = bob.v2.relayBoxesForDialogSync(BOB, ALICE)[0].epochHex;

    // 1. Alice rotates to a new epoch (goes to both Telegram log and Bob's relay mailbox)
    aliceSent.length = 0;
    const rotated = await alice.v2.rotateEpoch(ALICE, BOB, true);
    expect(rotated).toBe(true);
    const newEpochHex = alice.v2.relayBoxesForDialogSync(ALICE, BOB)[0].epochHex;
    expect(newEpochHex).not.toBe(epochBefore);
    const newKeyWires = aliceSent.map((m) => m.text);
    expect(newKeyWires.length).toBeGreaterThan(0);

    // 2. Inject disk write failure on Bob during epoch_install and poll the relay mailbox
    bobArchive.failAllCommits = true;
    await bob.relay.pollDialogForKeys(BOB, ALICE);

    // Bob MUST NOT have the new epoch installed in RAM or on disk
    expect(bob.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === newEpochHex)).toBe(false);

    // 3. Also test sync commitBatch returning false (e.g., archive key error) -> must NOT mark accepted!
    const bobRt = (bob.v2 as unknown as {
      runtimes: Map<bigint, {
        engine: { onKeysV2: (c: bigint, w: string, t: boolean) => { accepted: boolean; reason: string } };
      }>;
    }).runtimes.get(BOB)!;
    const origKeyErr = bob.archive.hasKeyError.bind(bob.archive);
    vi.spyOn(bob.archive, 'hasKeyError').mockReturnValue(true);
    const syncFailRes = bobRt.engine.onKeysV2(wireChatId(BOB, ALICE), newKeyWires[0], true);
    await expect(
      bob.v2.onControlV2(BOB, ALICE, ALICE, newKeyWires[0], now(), true),
    ).rejects.toThrow();
    const tgPlaceholder = await bob.v2.onControlV2(BOB, ALICE, ALICE, newKeyWires[0], now(), false);
    vi.spyOn(bob.archive, 'hasKeyError').mockImplementation(origKeyErr);
    expect(syncFailRes.accepted).toBe(false);
    expect(syncFailRes.reason).toBe('not_saved');
    expect(tgPlaceholder).toBe('🔑 Spidergram: ключ чата обновлён');
    expect(bob.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === newEpochHex)).toBe(false);

    // 4. Recover disk writes -> same running Bob polls mailbox again and accepts the key!
    bobArchive.failAllCommits = false;
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bob.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === newEpochHex)).toBe(true);

    // 5. Now test failure followed by full app RESTART (fresh runtime on same disk/mailbox)
    aliceSent.length = 0;
    expect(await alice.v2.rotateEpoch(ALICE, BOB, true)).toBe(true);
    const thirdEpochHex = alice.v2.relayBoxesForDialogSync(ALICE, BOB)[0].epochHex;
    expect(thirdEpochHex).not.toBe(newEpochHex);

    bobArchive.failAllCommits = true;
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bob.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === thirdEpochHex)).toBe(false);

    // Restart Bob cleanly with disk writes working again
    bob.relay.stop();
    await bob.v2.shutdownAll();
    bobArchive.failAllCommits = false;
    const bobRestarted = await bootPair(BOB, aliceChat, bobFiles, bobArchive, bobStoreCtrl, bobSent);
    extraRuntimes.push(bobRestarted);
    expect(bobRestarted.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === thirdEpochHex)).toBe(false);

    await bobRestarted.relay.pollDialogForKeys(BOB, ALICE);
    expect(bobRestarted.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === thirdEpochHex)).toBe(true);

    // Alice sends a message under the third epoch and restarted Bob decrypts it cleanly
    const sendPre = await alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'После сбоя и перезапуска' }] as never);
    expect(sendPre.handled).toBe(false);
    const msgWire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;
    const incoming: ApiMessage = {
      id: 501,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: { text: { text: msgWire } },
    };
    await bobRestarted.decryptApiMessageAsync(incoming);
    expect(incoming.content.text?.text).toBe('После сбоя и перезапуска');
  });

  it('rejects v1 key packet on store write failure and rereads it from mailbox after recovery', async () => {
    // Establish a v1 chat between Alice and Bob and pin Alice's relay signing identity on Bob
    await alice.auto.enableChat(ALICE, BOB, true);
    const initV1Key = alice.keyStore.keysForChat(ALICE, BOB)[0];
    expect(initV1Key).toBeTruthy();

    const aliceId = alice.auto.getIdentity(ALICE)!;
    const bobId = await bob.auto.ensureIdentity(BOB);
    const wCid = wireChatId(ALICE, BOB);
    const aliceAnn = createAnnounce(aliceId, wCid, BigInt(now()));
    const bobAnn = createAnnounce(bobId, wCid, BigInt(now()));
    await bob.auto.onControlMessage(BOB, ALICE, ALICE, aliceAnn, BigInt(now()));
    await alice.auto.onControlMessage(ALICE, BOB, BOB, bobAnn, BigInt(now()));
    await bob.keyStore.addKey(makeSpiderChatKey(BOB, ALICE, initV1Key.secret, initV1Key.created), true);

    // Put Alice's v1 KEYS packet into the shared v1 mailbox (initV1Key's box)
    const nextSecret = randomBytes(32);
    const nextKey = makeSpiderChatKey(ALICE, BOB, nextSecret, initV1Key.created + 10n);
    const keysWires = createKeysMessages(aliceId, wCid, nextKey.created, nextKey.secret, nextKey.keyId, [bobId.bundle]);
    const aliceRelayDid = aliceId.bundle.deviceId;
    await alice.relay.sendItem(initV1Key, {
      type: RELAY_TYPE_CONTROL,
      flags: 0,
      userId: ALICE,
      deviceId: aliceRelayDid,
      date: BigInt(now()),
      topicId: 0n,
      replyTo: 0,
      envelope: unwrapBytes(keysWires[0])!,
    });

    // Fail Bob's secure store writes when polling the mailbox
    expect(bob.relay.allTargetsForDialog(BOB, ALICE).some((t) => t.boxHex === initV1Key.boxHex)).toBe(true);
    bobStoreCtrl.failSaves = true;
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bob.keyStore.byKeyId(BOB, nextKey.keyId)).toBeUndefined();

    // Recover writes and poll again -> Bob must receive and store the v1 key
    bobStoreCtrl.failSaves = false;
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bob.keyStore.byKeyId(BOB, nextKey.keyId)).toBeDefined();
  });
});

describe('Mailbox batch handling and mid-batch errors', () => {
  const ALICE = 951_001n;
  const BOB = 951_002n;
  const aliceChat = makeDmChat(ALICE);
  const bobChat = makeDmChat(BOB);

  let mailbox: Mailbox;
  let aliceFiles: Map<string, string>;
  let bobFiles: Map<string, string>;
  let aliceArchive: FaultyArchiveBackend;
  let bobArchive: FaultyArchiveBackend;
  let alice: SpidergramDesktopRuntime;
  let bob: SpidergramDesktopRuntime;
  let bobNewMessages: Array<{ id: number; text: string }>;

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    aliceFiles = new Map();
    bobFiles = new Map();
    aliceArchive = new FaultyArchiveBackend();
    bobArchive = new FaultyArchiveBackend();
    bobNewMessages = [];

    const makeRt = async (
      uid: bigint,
      peerChat: ApiChat,
      files: Map<string, string>,
      archive: FaultyArchiveBackend,
      onUpdate?: (u: Record<string, unknown>) => void,
    ) => {
      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: makeFaultyStore(files, { failSaves: false }),
        archiveBackend: archive,
        relayHttpClient: mailbox.http,
      });
      rt.registerUpdateEmitter((u) => onUpdate?.(u as unknown as Record<string, unknown>));
      rt.registerRawApiCaller((async () => ({ id: 100 })) as never);
      rt.setCurrentUser(uid.toString());
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      rt.v2.noteServerTime(now());
      rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
      return rt;
    };

    alice = await makeRt(ALICE, bobChat, aliceFiles, aliceArchive);
    bob = await makeRt(BOB, aliceChat, bobFiles, bobArchive, (u) => {
      if (u['@type'] === 'newMessage') {
        const m = u.message as ApiMessage | undefined;
        if (m?.content.text?.text) {
          bobNewMessages.push({ id: m.id, text: m.content.text.text });
        }
      }
    });

    // Establish v2 session between Alice and Bob
    await alice.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.v2.initFreshV2Chat(BOB, ALICE, false);
    const aSent: string[] = [];
    alice.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      if (fn === 'sendMessage') {
        const p = args[0] as { text?: string };
        if (p?.text) aSent.push(p.text);
        return { id: aSent.length + 10 };
      }
      return undefined;
    }) as never);
    const aAnn = await alice.v2.sendAnnounceV2(ALICE, BOB, true);
    const bAnn = await bob.v2.sendAnnounceV2(BOB, ALICE, true);
    await alice.v2.onControlV2(ALICE, BOB, BOB, bAnn!, now(), false);
    await bob.v2.onControlV2(BOB, ALICE, ALICE, aAnn!, now(), false);
    for (const w of aSent.filter((t) => t !== aAnn)) {
      await bob.v2.onControlV2(BOB, ALICE, ALICE, w, now(), false);
    }
    expect(bob.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
    // Drain any initial control items from the mailbox before starting message batch test
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    bobNewMessages.length = 0;
  });

  afterEach(async () => {
    alice.relay.stop();
    bob.relay.stop();
    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('marks mailbox items handled only after processing and retries after a mid-batch error without duplicating shown messages', async () => {
    // Alice sends 3 messages offline via the backup channel into Bob's mailbox
    alice.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
    for (const body of ['Первое из ящика', 'Второе из ящика', 'Третье из ящика']) {
      const res = await alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: body }] as never);
      expect(res.handled).toBe(true);
    }

    // Fail Bob's disk commit ONLY on the 2nd message in the 3-item batch
    let recvCommitsSeen = 0;
    const origCommit = bobArchive.commitV2Atomic.bind(bobArchive);
    vi.spyOn(bobArchive, 'commitV2Atomic').mockImplementation(async (uid, plan) => {
      if (plan.stage === 'recv_commit' || plan.stage === 'recv_archive_fallback') {
        recvCommitsSeen++;
        if (recvCommitsSeen === 2) {
          throw new Error('simulated mid-batch disk failure on item 2');
        }
      }
      return origCommit(uid, plan);
    });

    // Poll 1: item 1 succeeds and is shown; item 2 fails mid-batch
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bobNewMessages.map((m) => m.text)).toEqual(['Первое из ящика']);

    // Even if cursor was not saved and the server replays items 1..3 from the start,
    // item 1 must NOT be shown twice, while items 2 and 3 are read and shown once.
    (bob.relay as unknown as { cursors: Map<string, number> }).cursors.clear();
    await bob.relay.pollDialogForKeys(BOB, ALICE);
    expect(bobNewMessages.map((m) => m.text)).toEqual([
      'Первое из ящика',
      'Второе из ящика',
      'Третье из ящика',
    ]);
  });
});

describe('Concurrent message and key arrival', () => {
  const ALICE = 952_001n;
  const BOB = 952_002n;
  const aliceChat = makeDmChat(ALICE);
  const bobChat = makeDmChat(BOB);

  let mailbox: Mailbox;
  let aliceArchive: FaultyArchiveBackend;
  let bobArchive: FaultyArchiveBackend;
  let alice: SpidergramDesktopRuntime;
  let bob: SpidergramDesktopRuntime;
  let aliceSent: string[];
  let bobUpdates: Array<Record<string, unknown>>;

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    aliceArchive = new FaultyArchiveBackend();
    bobArchive = new FaultyArchiveBackend();
    aliceSent = [];
    bobUpdates = [];

    const makeRt = async (
      uid: bigint,
      peerChat: ApiChat,
      archive: FaultyArchiveBackend,
      onSend?: (text: string) => void,
      onUpdate?: (u: Record<string, unknown>) => void,
    ) => {
      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: makeFaultyStore(new Map(), { failSaves: false }),
        archiveBackend: archive,
        relayHttpClient: mailbox.http,
      });
      rt.registerUpdateEmitter((u) => onUpdate?.(u as unknown as Record<string, unknown>));
      rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
        if (fn === 'sendMessage') {
          const p = args[0] as { text?: string };
          if (p?.text) onSend?.(p.text);
          return { id: 200 };
        }
        return undefined;
      }) as never);
      rt.setCurrentUser(uid.toString());
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      rt.v2.noteServerTime(now());
      rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
      return rt;
    };

    alice = await makeRt(ALICE, bobChat, aliceArchive, (t) => aliceSent.push(t));
    bob = await makeRt(BOB, aliceChat, bobArchive, undefined, (u) => bobUpdates.push(u));

    await alice.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.v2.initFreshV2Chat(BOB, ALICE, false);
    const aAnn = await alice.v2.sendAnnounceV2(ALICE, BOB, true);
    const bAnn = await bob.v2.sendAnnounceV2(BOB, ALICE, true);
    await alice.v2.onControlV2(ALICE, BOB, BOB, bAnn!, now(), false);
    await bob.v2.onControlV2(BOB, ALICE, ALICE, aAnn!, now(), false);
    for (const w of aliceSent.filter((t) => t !== aAnn)) {
      await bob.v2.onControlV2(BOB, ALICE, ALICE, w, now(), false);
    }
    expect(bob.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
  });

  afterEach(async () => {
    alice.relay.stop();
    bob.relay.stop();
    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('opens a message whose pending record finishes writing after its epoch key has already installed', async () => {
    // Alice rotates to a new epoch and creates an encrypted message under it
    aliceSent.length = 0;
    expect(await alice.v2.rotateEpoch(ALICE, BOB, true)).toBe(true);
    const keyWires = [...aliceSent];
    expect(keyWires.length).toBeGreaterThan(0);

    const sendPre = await alice.beforeCallApi('sendMessage', [{
      chat: bobChat,
      text: 'Пришло одновременно с ключом',
    }] as never);
    expect(sendPre.handled).toBe(false);
    const msgWire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;

    // Delay Bob's onUnknownEpoch entry until AFTER the key packet finishes installing
    // (simulates the real race: message gets UNKNOWN_EPOCH, key installs and runs onEpochInstalled,
    // then onUnknownEpoch persists the pending wire).
    let releaseUnknown!: () => void;
    let unknownEntered!: () => void;
    const enteredPromise = new Promise<void>((r) => { unknownEntered = r; });
    const releasePromise = new Promise<void>((r) => { releaseUnknown = r; });
    const origOnUnknown = bob.v2.onUnknownEpoch.bind(bob.v2);
    let pausedOnce = false;
    vi.spyOn(bob.v2, 'onUnknownEpoch').mockImplementation(async (...args) => {
      if (!pausedOnce) {
        pausedOnce = true;
        unknownEntered();
        await releasePromise;
      }
      return origOnUnknown(...args);
    });

    // 1. Message arrives before the key -> gets UNKNOWN_EPOCH and waits before persisting pending wire
    const incoming: ApiMessage = {
      id: 601,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: { text: { text: msgWire } },
    };
    await bob.decryptApiMessageAsync(incoming);
    await enteredPromise;

    // 2. Key arrives and installs (onEpochInstalled runs before the pending wire is written)
    for (const kw of keyWires) {
      await bob.decryptApiMessageAsync({
        id: 600,
        chatId: aliceChat.id,
        senderId: ALICE.toString(),
        isOutgoing: false,
        date: now(),
        content: { text: { text: kw } },
      });
    }

    // 3. Now onUnknownEpoch persists the pending wire — Bob must still open the message without a restart!
    bobUpdates.length = 0;
    releaseUnknown();

    await vi.waitFor(() => {
      const opened = bobUpdates.find((u) => (
        u['@type'] === 'updateMessage'
        && u.id === 601
        && (u.message as ApiMessage | undefined)?.content?.text?.text === 'Пришло одновременно с ключом'
      ));
      expect(opened).toBeDefined();
    }, { timeout: 1500 });
  });
});

describe('Concurrent mailbox readers (two requests and two windows)', () => {
  const ALICE = 953_001n;
  const BOB = 953_002n;
  const aliceChat = makeDmChat(ALICE);
  const bobChat = makeDmChat(BOB);

  let mailbox: Mailbox;
  let aliceArchive: FaultyArchiveBackend;
  let bobArchive: FaultyArchiveBackend;
  let bobFiles: Map<string, string>;
  let bobLocks: ReturnType<typeof createMemoryAccountLockProvider>;
  let alice: SpidergramDesktopRuntime;
  let bob1: SpidergramDesktopRuntime;
  let bob2: SpidergramDesktopRuntime | undefined;
  let aliceSent: string[];
  let bob1Messages: string[];

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    aliceArchive = new FaultyArchiveBackend();
    bobArchive = new FaultyArchiveBackend();
    bobFiles = new Map();
    bobLocks = createMemoryAccountLockProvider();
    aliceSent = [];
    bob1Messages = [];

    const makeRt = async (
      uid: bigint,
      peerChat: ApiChat,
      files: Map<string, string>,
      archive: FaultyArchiveBackend,
      locks: ReturnType<typeof createMemoryAccountLockProvider>,
      onSend?: (text: string) => void,
      onMsg?: (text: string) => void,
    ) => {
      const rt = new SpidergramDesktopRuntime(locks, {
        store: makeFaultyStore(files, { failSaves: false }),
        archiveBackend: archive,
        relayHttpClient: mailbox.http,
      });
      rt.registerUpdateEmitter((u) => {
        if ((u as { '@type'?: string })['@type'] === 'newMessage') {
          const m = (u as { message?: ApiMessage }).message;
          if (m?.content.text?.text) onMsg?.(m.content.text.text);
        }
      });
      rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
        if (fn === 'sendMessage') {
          const p = args[0] as { text?: string };
          if (p?.text) onSend?.(p.text);
          return { id: 300 };
        }
        return undefined;
      }) as never);
      rt.setCurrentUser(uid.toString());
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      rt.v2.noteServerTime(now());
      rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
      return rt;
    };

    alice = await makeRt(
      ALICE, bobChat, new Map(), aliceArchive, createMemoryAccountLockProvider(),
      (t) => aliceSent.push(t),
    );
    bob1 = await makeRt(BOB, aliceChat, bobFiles, bobArchive, bobLocks, undefined, (t) => bob1Messages.push(t));

    await alice.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob1.v2.initFreshV2Chat(BOB, ALICE, false);
    const aAnn = await alice.v2.sendAnnounceV2(ALICE, BOB, true);
    const bAnn = await bob1.v2.sendAnnounceV2(BOB, ALICE, true);
    await alice.v2.onControlV2(ALICE, BOB, BOB, bAnn!, now(), false);
    await bob1.v2.onControlV2(BOB, ALICE, ALICE, aAnn!, now(), false);
    for (const w of aliceSent.filter((t) => t !== aAnn)) {
      await bob1.v2.onControlV2(BOB, ALICE, ALICE, w, now(), false);
    }
    expect(bob1.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
    await bob1.relay.pollDialogForKeys(BOB, ALICE);
    bob1Messages.length = 0;
  });

  afterEach(async () => {
    alice.relay.stop();
    bob1.relay.stop();
    bob2?.relay.stop();
    await alice.v2.shutdownAll();
    await bob1.v2.shutdownAll();
    if (bob2) await bob2.v2.shutdownAll();
    bob2 = undefined;
  });

  it('prevents duplicate display and key loss when two concurrent requests poll the same mailbox and one write fails', async () => {
    // 1. Alice sends one offline message + rotates epoch (puts KEYS_V2 in the same old mailbox)
    alice.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateBroken' });
    const sendRes = await alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'Одно письмо двум читателям' }] as never);
    expect(sendRes.handled).toBe(true);
    expect(await alice.v2.rotateEpoch(ALICE, BOB, true)).toBe(true);
    const rotatedEpochHex = alice.v2.relayBoxesForDialogSync(ALICE, BOB)[0].epochHex;

    // Slow down Bob's commit slightly so two concurrent polls overlap on both the message and the key,
    // and fail ONLY the first epoch_install write.
    let failedKeyOnce = false;
    const origCommit = bobArchive.commitV2Atomic.bind(bobArchive);
    vi.spyOn(bobArchive, 'commitV2Atomic').mockImplementation(async (uid, plan) => {
      await new Promise((r) => setTimeout(r, 15));
      if (plan.stage === 'epoch_install' && !failedKeyOnce) {
        failedKeyOnce = true;
        throw new Error('first reader failed to persist key');
      }
      return origCommit(uid, plan);
    });

    // Two concurrent polls read the exact same mailbox at once
    await Promise.all([
      bob1.relay.pollDialogForKeys(BOB, ALICE),
      bob1.relay.pollDialogForKeys(BOB, ALICE),
    ]);

    // Message must be shown AT MOST ONCE (not duplicated!)
    expect(bob1Messages).toEqual(['Одно письмо двум читателям']);

    // Follow-up poll after first reader's key write failure must still find and install the key!
    await bob1.relay.pollDialogForKeys(BOB, ALICE);
    expect(bob1.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === rotatedEpochHex)).toBe(true);
    expect(bob1Messages).toEqual(['Одно письмо двум читателям']);
  });

  it('prevents a standby second window from advancing the shared mailbox cursor past an uninstalled key', async () => {
    // Open second window (standby) sharing Bob's storage and lock provider
    bob2 = new SpidergramDesktopRuntime(bobLocks, {
      store: makeFaultyStore(bobFiles, { failSaves: false }),
      archiveBackend: bobArchive,
      relayHttpClient: mailbox.http,
    });
    bob2.registerUpdateEmitter(() => undefined);
    bob2.registerRawApiCaller((async () => undefined) as never);
    bob2.setCurrentUser(BOB.toString());
    bob2.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await bob2.ensureLoaded();
    await bob2.v2.ensureAccountLoaded(BOB);
    bob2.v2.noteServerTime(now());
    expect(bob1.v2.isLeader(BOB)).toBe(true);
    expect(bob2.v2.isLeader(BOB)).toBe(false);

    // Alice rotates epoch -> KEYS_V2 goes into Bob's mailbox
    expect(await alice.v2.rotateEpoch(ALICE, BOB, true)).toBe(true);
    const nextEpochHex = alice.v2.relayBoxesForDialogSync(ALICE, BOB)[0].epochHex;

    // Leader fails its write while standby also tries to poll the mailbox
    bobArchive.failAllCommits = true;
    await Promise.all([
      bob1.relay.pollDialogForKeys(BOB, ALICE),
      bob2.relay.pollDialogForKeys(BOB, ALICE),
    ]);
    expect(bob1.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === nextEpochHex)).toBe(false);

    // Leader shuts down -> bob2 takes over as leader with disk recovered -> key must NOT be lost!
    bobArchive.failAllCommits = false;
    bob1.relay.stop();
    await bob1.v2.shutdownAll();
    await vi.waitFor(() => expect(bob2!.v2.isLeader(BOB)).toBe(true), { timeout: 1500 });

    await bob2.relay.pollDialogForKeys(BOB, ALICE);
    expect(bob2.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === nextEpochHex)).toBe(true);
  });
});

describe('Forwarded stickers and archive file separation', () => {
  const ALICE = 954_001n;
  const BOB = 954_002n;
  const GROUP_ID = -954_001n;
  const aliceChat = makeDmChat(ALICE);
  const bobChat = makeDmChat(BOB);
  const groupWebId = spiderDialogIdToWebChatId(GROUP_ID, true);
  const groupChat = {
    id: groupWebId,
    accessHash: '987654321',
    title: 'Encrypted Sticker Group',
    type: 'chatTypeSuperGroup',
  } as ApiChat;
  const plainChat = makeDmChat(954_009n);

  let mailbox: Mailbox;
  let aliceArchive: FaultyArchiveBackend;
  let bobArchive: FaultyArchiveBackend;
  let alice: SpidergramDesktopRuntime;
  let bob: SpidergramDesktopRuntime;
  let sentCaptures: Array<{ chatId: string; text?: string; attachment?: { blobUrl: string; filename: string } }>;
  let rawMediaByUrl: Map<string, Uint8Array>;

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    aliceArchive = new FaultyArchiveBackend();
    bobArchive = new FaultyArchiveBackend();
    sentCaptures = [];
    rawMediaByUrl = new Map();

    const makeRt = async (uid: bigint, archive: FaultyArchiveBackend, captureSends: boolean) => {
      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: makeFaultyStore(new Map(), { failSaves: false }),
        archiveBackend: archive,
        relayHttpClient: mailbox.http,
      });
      rt.registerUpdateEmitter(() => undefined);
      rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
        if (fn === 'sendMessage') {
          const p = args[0] as { chat?: ApiChat; text?: string; attachment?: { blobUrl: string; filename: string } };
          if (captureSends && p?.chat) {
            sentCaptures.push({ chatId: p.chat.id, text: p.text, attachment: p.attachment });
          }
          return { id: sentCaptures.length + 700 };
        }
        if (fn === 'downloadMedia') {
          const p = args[0] as { url?: string };
          const bytes = p?.url ? rawMediaByUrl.get(p.url) : undefined;
          if (!bytes) return undefined;
          return { dataBlob: new Blob([bytes.slice().buffer], { type: 'application/octet-stream' }), mimeType: 'application/octet-stream' };
        }
        if (fn === 'fetchMembers') {
          return { members: [{ userId: ALICE.toString(), isOwner: true, isAdmin: true }] };
        }
        return undefined;
      }) as never);
      rt.setCurrentUser(uid.toString());
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      rt.v2.noteServerTime(now());
      rt.onWorkerUpdate({ '@type': 'updateChat', id: aliceChat.id, chat: aliceChat });
      rt.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });
      rt.onWorkerUpdate({ '@type': 'updateChat', id: groupChat.id, chat: groupChat });
      rt.onWorkerUpdate({ '@type': 'updateChat', id: plainChat.id, chat: plainChat });
      return rt;
    };

    alice = await makeRt(ALICE, aliceArchive, true);
    bob = await makeRt(BOB, bobArchive, false);

    // Establish v2 DM between Alice & Bob
    await alice.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.v2.initFreshV2Chat(BOB, ALICE, false);
    const aDmAnn = await alice.v2.sendAnnounceV2(ALICE, BOB, true);
    const bDmAnn = await bob.v2.sendAnnounceV2(BOB, ALICE, true);
    await alice.v2.onControlV2(ALICE, BOB, BOB, bDmAnn!, now(), false);
    await bob.v2.onControlV2(BOB, ALICE, ALICE, aDmAnn!, now(), false);
    for (const c of sentCaptures.filter((s) => s.chatId === bobChat.id && s.text && s.text !== aDmAnn)) {
      await bob.v2.onControlV2(BOB, ALICE, ALICE, c.text!, now(), false);
    }
    expect(bob.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);

    // Establish v2 group between Alice (admin) & Bob
    sentCaptures.length = 0;
    const adminInfo = {
      '@type': 'updateChatFullInfo' as const,
      id: groupChat.id,
      fullInfo: {
        adminMembersById: {
          [ALICE.toString()]: { userId: ALICE.toString(), isAdmin: true },
        },
      },
    };
    alice.onWorkerUpdate(adminInfo as never);
    bob.onWorkerUpdate(adminInfo as never);
    await alice.v2.initFreshV2Chat(ALICE, GROUP_ID, false);
    await bob.v2.initFreshV2Chat(BOB, GROUP_ID, false);
    const aGrpAnn = await alice.v2.sendAnnounceV2(ALICE, GROUP_ID, false);
    const bGrpAnn = await bob.v2.sendAnnounceV2(BOB, GROUP_ID, false);
    await alice.v2.onControlV2(ALICE, GROUP_ID, BOB, bGrpAnn!, now(), false);
    await bob.v2.onControlV2(BOB, GROUP_ID, ALICE, aGrpAnn!, now(), false);
    const aliceDev = alice.v2.deviceStateSync(ALICE)!;
    const bobDev = bob.v2.deviceStateSync(BOB)!;
    await bob.v2.approveDevice(BOB, GROUP_ID, ALICE, aliceDev.deviceId, aliceDev.ed25519Pub);
    sentCaptures.length = 0;
    await alice.v2.approveDevice(ALICE, GROUP_ID, BOB, bobDev.deviceId, bobDev.ed25519Pub);
    // Rotate one higher epochSeq on Alice so Alice's group epoch unambiguously wins over Bob's seq=1
    await alice.v2.rotateEpoch(ALICE, GROUP_ID, true);
    for (const c of sentCaptures.filter((s) => s.chatId === groupChat.id && s.text)) {
      await bob.v2.onControlV2(BOB, GROUP_ID, ALICE, c.text!, now(), false);
    }
    expect(alice.v2.hasSendableV2EpochSync(ALICE, GROUP_ID)).toBe(true);
    expect(bob.v2.hasSendableV2EpochSync(BOB, GROUP_ID)).toBe(true);
    sentCaptures.length = 0;
  });

  afterEach(async () => {
    alice.relay.stop();
    bob.relay.stop();
    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('keeps forwarded plain and encrypted stickers as stickers in encrypted DMs and groups without confusing archive files', async () => {
    const lottieJson = new TextEncoder().encode('{"v":"5.7.4","fr":60,"ip":0,"op":60,"w":512,"h":512,"layers":[]}');
    const effectJson = new TextEncoder().encode('{"v":"5.7.4","fr":60,"ip":0,"op":30,"w":512,"h":512,"layers":[{"ty":4}]}');
    const packedContainer = packSpiderStickerContainer(lottieJson, packEffectGzip(effectJson));
    const webpBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50]);

    // 1. Alice sends an encrypted Premium Lottie sticker to Bob (DM)
    rawMediaByUrl.set('sticker88001', packedContainer);
    rawMediaByUrl.set('sticker88001?size=f', effectJson);
    const sendStickerPre = await alice.beforeCallApi('sendMessage', [{
      chat: bobChat,
      sticker: {
        mediaType: 'sticker',
        id: '88001',
        stickerSetInfo: { isMissing: true },
        emoji: '🔥',
        isLottie: true,
        isVideo: false,
        hasEffect: true,
        width: 512,
        height: 512,
      },
    }] as never);
    expect(sendStickerPre.handled).toBe(false);
    const sendStickerArgs = (sendStickerPre as {
      handled: false;
      args: [{ text: string; attachment: { blobUrl: string } }];
    }).args[0];
    const cipherBuf1 = new Uint8Array(await (await fetch(sendStickerArgs.attachment.blobUrl)).arrayBuffer());
    rawMediaByUrl.set('document99001', cipherBuf1);

    // Bob receives and opens the encrypted sticker
    const bobOrigStickerMsg: ApiMessage = {
      id: 801,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: {
        text: { text: sendStickerArgs.text },
        document: { mediaType: 'document', id: '99001', fileName: 'spidergram', size: cipherBuf1.length, mimeType: 'application/octet-stream' },
      },
    };
    await bob.decryptApiMessageAsync(bobOrigStickerMsg);
    expect(bobOrigStickerMsg.content.sticker).toBeDefined();
    expect(bobOrigStickerMsg.content.sticker?.isLottie).toBe(true);
    expect(bobOrigStickerMsg.content.sticker?.emoji).toBe('🔥');
    expect(bobOrigStickerMsg.content.sticker?.hasEffect).toBe(true);

    // Download & decrypt on Bob (caches in decryptedMediaCache + archive media store)
    const dlSticker = await bob.beforeCallApi('downloadMedia', [{
      url: `sticker${bobOrigStickerMsg.content.sticker!.id}`,
      mediaFormat: 2,
    }] as never);
    expect(dlSticker.handled).toBe(true);

    // Clear Bob's RAM cache to also prove forwarding works from encrypted archive media store
    (bob as unknown as { decryptedMediaCache: Map<string, unknown> }).decryptedMediaCache.clear();

    // 2. Alice also sends a regular file in the encrypted group to verify archive separation
    const regularFileBytes = new TextEncoder().encode('Обычный документ в архиве');
    const regularBlobUrl = URL.createObjectURL(new Blob([regularFileBytes], { type: 'text/plain' }));
    const sendFilePre = await alice.beforeCallApi('sendMessage', [{
      chat: groupChat,
      attachment: {
        blobUrl: regularBlobUrl,
        filename: 'report.txt',
        mimeType: 'text/plain',
        size: regularFileBytes.length,
        shouldSendAsFile: true,
        uniqueId: 'file_sep_1',
      },
    }] as never);
    expect(sendFilePre.handled).toBe(false);
    const sendFileArgs = (sendFilePre as {
      handled: false;
      args: [{ text: string; attachment: { blobUrl: string } }];
    }).args[0];
    const cipherFileBuf = new Uint8Array(await (await fetch(sendFileArgs.attachment.blobUrl)).arrayBuffer());
    rawMediaByUrl.set('document99002', cipherFileBuf);
    const bobFileMsg: ApiMessage = {
      id: 802,
      chatId: groupChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: {
        text: { text: sendFileArgs.text },
        document: { mediaType: 'document', id: '99002', fileName: 'spidergram', size: cipherFileBuf.length, mimeType: 'application/octet-stream' },
      },
    };
    await bob.decryptApiMessageAsync(bobFileMsg);
    expect(bobFileMsg.content.document).toBeDefined();
    expect(bobFileMsg.content.sticker).toBeUndefined();

    // 3. Bob forwards the encrypted Lottie sticker from DM into the encrypted GROUP!
    const bobFwdCaptures: Array<{ chatId: string; text?: string; attachment?: { blobUrl: string } }> = [];
    bob.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
      if (fn === 'sendMessage') {
        const p = args[0] as { chat?: ApiChat; text?: string; attachment?: { blobUrl: string } };
        if (p?.chat) bobFwdCaptures.push({ chatId: p.chat.id, text: p.text, attachment: p.attachment });
        return { id: 850 };
      }
      if (fn === 'downloadMedia') {
        const p = args[0] as { url?: string };
        const bytes = p?.url ? rawMediaByUrl.get(p.url) : undefined;
        if (!bytes) return undefined;
        return { dataBlob: new Blob([bytes.slice().buffer], { type: 'application/octet-stream' }), mimeType: 'application/octet-stream' };
      }
      return undefined;
    }) as never);

    const fwdToGroup = await bob.beforeCallApi('forwardMessages', [{
      fromChat: aliceChat,
      toChat: groupChat,
      messages: [bobOrigStickerMsg],
    }] as never);
    expect(fwdToGroup.handled).toBe(true);
    expect(bobFwdCaptures.length).toBe(1);
    const fwdGroupCipher = new Uint8Array(await (await fetch(bobFwdCaptures[0].attachment!.blobUrl)).arrayBuffer());
    rawMediaByUrl.set('document99003', fwdGroupCipher);

    // Alice receives the forwarded sticker in the encrypted group -> MUST stay a sticker with Lottie + emoji + effect!
    const aliceGroupSticker: ApiMessage = {
      id: 851,
      chatId: groupChat.id,
      senderId: BOB.toString(),
      isOutgoing: false,
      date: now(),
      content: {
        text: { text: bobFwdCaptures[0].text! },
        document: { mediaType: 'document', id: '99003', fileName: 'spidergram', size: fwdGroupCipher.length, mimeType: 'application/octet-stream' },
      },
    };
    await alice.decryptApiMessageAsync(aliceGroupSticker);
    expect(aliceGroupSticker.content.sticker).toBeDefined();
    expect(aliceGroupSticker.content.document).toBeUndefined();
    expect(aliceGroupSticker.content.sticker?.isLottie).toBe(true);
    expect(aliceGroupSticker.content.sticker?.emoji).toBe('🔥');
    expect(aliceGroupSticker.content.sticker?.hasEffect).toBe(true);
    expect(aliceGroupSticker.forwardInfo).toBeDefined();

    // 4. Alice forwards a PLAIN WebP sticker from a plain chat into the encrypted DM (Bob)!
    rawMediaByUrl.set('sticker88002', webpBytes);
    sentCaptures.length = 0;
    const plainStickerMsg: ApiMessage = {
      id: 860,
      chatId: plainChat.id,
      senderId: '954009',
      isOutgoing: false,
      date: now(),
      content: {
        sticker: {
          mediaType: 'sticker',
          id: '88002',
          stickerSetInfo: { isMissing: true },
          emoji: '😎',
          isLottie: false,
          isVideo: false,
          width: 512,
          height: 512,
        },
      },
    };
    const fwdPlainToDm = await alice.beforeCallApi('forwardMessages', [{
      fromChat: plainChat,
      toChat: bobChat,
      messages: [plainStickerMsg],
    }] as never);
    expect(fwdPlainToDm.handled).toBe(true);
    expect(sentCaptures.length).toBe(1);
    const fwdDmCipher = new Uint8Array(await (await fetch(sentCaptures[0].attachment!.blobUrl)).arrayBuffer());
    rawMediaByUrl.set('document99004', fwdDmCipher);

    // Bob receives the forwarded plain sticker in DM -> MUST stay a sticker (not a document)!
    const bobDmSticker: ApiMessage = {
      id: 861,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: {
        text: { text: sentCaptures[0].text! },
        document: { mediaType: 'document', id: '99004', fileName: 'spidergram', size: fwdDmCipher.length, mimeType: 'application/octet-stream' },
      },
    };
    await bob.decryptApiMessageAsync(bobDmSticker);
    expect(bobDmSticker.content.sticker).toBeDefined();
    expect(bobDmSticker.content.document).toBeUndefined();
    expect(bobDmSticker.content.sticker?.emoji).toBe('😎');
    expect(bobDmSticker.content.sticker?.isLottie).toBe(false);
    expect(bobDmSticker.content.sticker?.width).toBe(512);
    expect(bobDmSticker.forwardInfo).toBeDefined();

    // 5. Re-reading the earlier regular file from Bob's archive still yields a document, never a sticker
    const bobFileReplay: ApiMessage = {
      id: 802,
      chatId: groupChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: {
        text: { text: sendFileArgs.text },
        document: { mediaType: 'document', id: '99002', fileName: 'spidergram', size: cipherFileBuf.length, mimeType: 'application/octet-stream' },
      },
    };
    await bob.decryptApiMessageAsync(bobFileReplay);
    expect(bobFileReplay.content.document?.fileName).toBe('report.txt');
    expect(bobFileReplay.content.sticker).toBeUndefined();
  });
});

describe('Single v2 device announcement in mailbox', () => {
  const OWNER = 955_001n;
  const PEER = 955_002n;
  const peerChat = makeDmChat(PEER);

  let mailbox: Mailbox;
  let files: Map<string, string>;
  let archive: FaultyArchiveBackend;
  let locks: ReturnType<typeof createMemoryAccountLockProvider>;
  let runtimes: SpidergramDesktopRuntime[];

  async function bootWindow(): Promise<SpidergramDesktopRuntime> {
    const rt = new SpidergramDesktopRuntime(locks, {
      store: makeFaultyStore(files, { failSaves: false }),
      archiveBackend: archive,
      relayHttpClient: mailbox.http,
    });
    rt.registerUpdateEmitter(() => undefined);
    rt.registerRawApiCaller((async () => ({ id: 900 })) as never);
    rt.setCurrentUser(OWNER.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(OWNER);
    rt.v2.noteServerTime(now());
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
    runtimes.push(rt);
    return rt;
  }

  function countAnnounceV2InMailbox(rt: SpidergramDesktopRuntime): number {
    const targets = rt.relay.allTargetsForDialog(OWNER, PEER);
    let count = 0;
    for (const t of targets) {
      const kB64 = Buffer.from(t.relayKey).toString('base64');
      const items = mailbox.boxes.get(kB64) ?? [];
      for (const b64 of items) {
        const raw = fromBase64(b64);
        const v2 = isHiddenRelayItem(raw) ? unhideRelayItem(raw, t.relayKey, t.itemKey) : raw;
        const parsed = v2 ? parseRelayItem(v2) : undefined;
        if (
          parsed?.type === RELAY_TYPE_CONTROL
          && parsed.envelope.length >= 2
          && parsed.envelope[0] === SPIDER_CONTROL
          && parsed.envelope[1] === TYPE_ANNOUNCE_V2
        ) {
          count++;
        }
      }
    }
    return count;
  }

  beforeEach(() => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    files = new Map();
    archive = new FaultyArchiveBackend();
    locks = createMemoryAccountLockProvider();
    runtimes = [];
  });

  afterEach(async () => {
    for (const r of runtimes) {
      r.relay.stop();
      await r.v2.shutdownAll();
    }
  });

  it('posts ANNOUNCE_V2 to the mailbox only once across toggle, chat open, restart, and two windows', async () => {
    const win1 = await bootWindow();
    expect(win1.v2.isLeader(OWNER)).toBe(true);

    // 1. User enables encryption via toggleChatEncryption, then opens the chat (onChatOpened)
    const toggle = await win1.toggleChatEncryption(peerChat.id, undefined, peerChat);
    expect(toggle.ok).toBe(true);
    await win1.v2.onChatOpened(OWNER, PEER);
    await win1.v2.sendAnnounceV2(OWNER, PEER, false);
    expect(countAnnounceV2InMailbox(win1)).toBe(1);

    // 2. Second window opens (standby) and tries to open chat & announce
    const win2 = await bootWindow();
    expect(win2.v2.isLeader(OWNER)).toBe(false);
    await win2.v2.onChatOpened(OWNER, PEER);
    await win2.v2.sendAnnounceV2(OWNER, PEER, false);
    expect(countAnnounceV2InMailbox(win1)).toBe(1);

    // 3. Handover to win2 (leader) -> opening chat and announcing must still not duplicate in mailbox
    win1.relay.stop();
    await win1.v2.shutdownAll();
    await vi.waitFor(() => expect(win2.v2.isLeader(OWNER)).toBe(true), { timeout: 1500 });
    await win2.v2.onChatOpened(OWNER, PEER);
    await win2.v2.sendAnnounceV2(OWNER, PEER, false);
    expect(countAnnounceV2InMailbox(win2)).toBe(1);

    // 4. Full restart -> opening chat and announcing must still not duplicate in mailbox
    win2.relay.stop();
    await win2.v2.shutdownAll();
    const win3 = await bootWindow();
    expect(win3.v2.isLeader(OWNER)).toBe(true);
    await win3.v2.onChatOpened(OWNER, PEER);
    await win3.v2.sendAnnounceV2(OWNER, PEER, false);
    expect(countAnnounceV2InMailbox(win3)).toBe(1);
  });
});

describe('Key catch-up timeouts and automatic retries', () => {
  const ALICE = 956_001n;
  const BOB = 956_002n;
  const aliceChat = makeDmChat(ALICE);
  const bobChat = makeDmChat(BOB);

  let mailbox: Mailbox;
  let aliceArchive: FaultyArchiveBackend;
  let bobArchive: FaultyArchiveBackend;
  let alice: SpidergramDesktopRuntime;
  let bob: SpidergramDesktopRuntime;
  let aliceSent: string[];
  let bobUpdates: Array<Record<string, unknown>>;

  beforeEach(async () => {
    vi.stubGlobal('self', globalThis);
    mailbox = new Mailbox();
    aliceArchive = new FaultyArchiveBackend();
    bobArchive = new FaultyArchiveBackend();
    aliceSent = [];
    bobUpdates = [];

    const makeRt = async (
      uid: bigint,
      peerChat: ApiChat,
      archive: FaultyArchiveBackend,
      onSend?: (text: string) => void,
      onUpdate?: (u: Record<string, unknown>) => void,
    ) => {
      const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
        store: makeFaultyStore(new Map(), { failSaves: false }),
        archiveBackend: archive,
        relayHttpClient: mailbox.http,
      });
      rt.registerUpdateEmitter((u) => onUpdate?.(u as unknown as Record<string, unknown>));
      rt.registerRawApiCaller((async (fn: string, ...args: unknown[]) => {
        if (fn === 'sendMessage') {
          const p = args[0] as { text?: string };
          if (p?.text) onSend?.(p.text);
          return { id: 400 };
        }
        return undefined;
      }) as never);
      rt.setCurrentUser(uid.toString());
      rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(uid);
      rt.v2.noteServerTime(now());
      rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });
      return rt;
    };

    alice = await makeRt(ALICE, bobChat, aliceArchive, (t) => aliceSent.push(t));
    bob = await makeRt(BOB, aliceChat, bobArchive, undefined, (u) => bobUpdates.push(u));

    await alice.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.v2.initFreshV2Chat(BOB, ALICE, false);
    const aAnn = await alice.v2.sendAnnounceV2(ALICE, BOB, true);
    const bAnn = await bob.v2.sendAnnounceV2(BOB, ALICE, true);
    await alice.v2.onControlV2(ALICE, BOB, BOB, bAnn!, now(), false);
    await bob.v2.onControlV2(BOB, ALICE, ALICE, aAnn!, now(), false);
    for (const w of aliceSent.filter((t) => t !== aAnn)) {
      await bob.v2.onControlV2(BOB, ALICE, ALICE, w, now(), false);
    }
    expect(bob.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
  });

  afterEach(async () => {
    alice.relay.stop();
    bob.relay.stop();
    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('bounds wait when Telegram hangs during catch-up, does not block sends, and retries automatically', async () => {
    const v2Any = bob.v2 as unknown as {
      setCatchupTimingsForTest?: (t: { requestTimeoutMs?: number; retryDelayMs?: number; transientRetries?: number }) => void;
    };
    v2Any.setCatchupTimingsForTest?.({ requestTimeoutMs: 80, retryDelayMs: 60, transientRetries: 1 });

    // Alice rotates epoch while Bob is offline
    aliceSent.length = 0;
    expect(await alice.v2.rotateEpoch(ALICE, BOB, true)).toBe(true);
    const newEpochHex = alice.v2.relayBoxesForDialogSync(ALICE, BOB)[0].epochHex;
    const keyWire = aliceSent[0];
    expect(keyWire).toBeTruthy();

    // First 2 fetchMessages calls hang forever; 3rd call (retry) returns Alice's KEYS_V2
    let fetchCalls = 0;
    bob.registerRawApiCaller((async (fn: string) => {
      if (fn === 'fetchMessages') {
        fetchCalls++;
        if (fetchCalls <= 2) {
          return new Promise(() => undefined); // never resolves
        }
        return {
          messages: [{
            id: 901,
            chatId: aliceChat.id,
            senderId: ALICE.toString(),
            isOutgoing: false,
            date: now(),
            content: { text: { text: keyWire } },
          }],
        };
      }
      return { id: 902 };
    }) as never);

    // Simulate >1h offline gap so onTelegramSynced runs Telegram control catch-up
    bob.v2.setTestClockOffsetSeconds(7200);
    bob.v2.onTelegramDisconnected(BOB);
    const catchupPromise = bob.v2.onTelegramSynced(BOB);

    // While catch-up is waiting on hung Telegram, regular encrypted send MUST NOT be blocked
    const quickSend = await Promise.race([
      bob.beforeCallApi('sendMessage', [{ chat: aliceChat, text: 'Не заблокировано догонкой' }] as never),
      new Promise<string>((r) => setTimeout(() => r('BLOCKED'), 300)),
    ]);
    expect(quickSend).not.toBe('BLOCKED');

    // First catch-up pass must finish promptly via timeout (not hang forever)
    const firstDone = await Promise.race([
      catchupPromise.then(() => 'DONE'),
      new Promise<string>((r) => setTimeout(() => r('HUNG'), 800)),
    ]);
    expect(firstDone).toBe('DONE');

    // Automatic retry must pick up Alice's KEYS_V2 once Telegram starts answering
    await vi.waitFor(() => {
      expect(bob.v2.relayBoxesForDialogSync(BOB, ALICE).some((b) => b.epochHex === newEpochHex)).toBe(true);
    }, { timeout: 1500 });
  });

  it('bounds wait when the relay server hangs during missing-key search and still recovers via Telegram and retries', async () => {
    const v2Any = bob.v2 as unknown as {
      setCatchupTimingsForTest?: (t: { requestTimeoutMs?: number; retryDelayMs?: number; transientRetries?: number }) => void;
    };
    v2Any.setCatchupTimingsForTest?.({ requestTimeoutMs: 80, retryDelayMs: 60, transientRetries: 1 });
    const relayAny = bob.relay as unknown as { setRequestTimeoutForTest?: (ms: number) => void };
    relayAny.setRequestTimeoutForTest?.(80);

    // Alice rotates to a new epoch and encrypts a message under it
    aliceSent.length = 0;
    expect(await alice.v2.rotateEpoch(ALICE, BOB, true)).toBe(true);
    const keyWire = aliceSent[0];
    const sendPre = await alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'Раскрылось после таймаута реле' }] as never);
    expect(sendPre.handled).toBe(false);
    const msgWire = ((sendPre as { handled: false; args: [{ text: string }] }).args[0]).text;

    // Make relay HTTP hang forever; Telegram hangs on 1st search, then answers on retry
    mailbox.onAsk = () => new Promise(() => undefined);
    let tgSearchCalls = 0;
    bob.registerRawApiCaller((async (fn: string) => {
      if (fn === 'fetchMessages') {
        tgSearchCalls++;
        if (tgSearchCalls === 1) {
          return new Promise(() => undefined); // hung Telegram on first attempt
        }
        return {
          messages: [{
            id: 920,
            chatId: aliceChat.id,
            senderId: ALICE.toString(),
            isOutgoing: false,
            date: now(),
            content: { text: { text: keyWire } },
          }],
        };
      }
      return { id: 921 };
    }) as never);

    // Message arrives with unknown epoch -> triggers searchEpochKeyBeforeAsking
    bobUpdates.length = 0;
    await bob.decryptApiMessageAsync({
      id: 925,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now(),
      content: { text: { text: msgWire } },
    });

    // Despite hung relay + hung first Telegram search, retry must recover key and open message
    await vi.waitFor(() => {
      const opened = bobUpdates.find((u) => (
        u['@type'] === 'updateMessage'
        && u.id === 925
        && (u.message as ApiMessage | undefined)?.content?.text?.text === 'Раскрылось после таймаута реле'
      ));
      expect(opened).toBeDefined();
    }, { timeout: 1500 });
  });
});

describe('Account logout cleanup and responsiveness', () => {
  const UID = 995_001n;
  const PEER = 995_002n;
  const peerChat = makeDmChat(PEER);

  class PausableArchiveBackend extends MemoryWalArchiveBackend {
    private gate: Promise<void> | undefined;

    pauseWrites(): () => void {
      let release!: () => void;
      this.gate = new Promise<void>((r) => { release = r; });
      return () => {
        this.gate = undefined;
        release();
      };
    }

    override async putRow(
      ownerUid: bigint,
      row: Parameters<MemoryWalArchiveBackend['putRow']>[1],
      replaceSameDialogMsg: boolean,
      replacesWireHex?: string,
    ): Promise<void> {
      if (this.gate) await this.gate;
      return super.putRow(ownerUid, row, replaceSameDialogMsg, replacesWireHex);
    }

    override async commitV2Atomic(ownerUid: bigint, plan: V2AtomicCommitPlan): Promise<void> {
      if (this.gate) await this.gate;
      return super.commitV2Atomic(ownerUid, plan);
    }

    override async setMeta(ownerUid: bigint, key: string, value: string): Promise<void> {
      if (this.gate) await this.gate;
      return super.setMeta(ownerUid, key, value);
    }
  }

  function makePausableStore(files: Map<string, string>) {
    let saveGate: Promise<void> | undefined;
    let loadGate: Promise<void> | undefined;
    return {
      pauseSaves(): () => void {
        let release!: () => void;
        saveGate = new Promise<void>((r) => { release = r; });
        return () => {
          saveGate = undefined;
          release();
        };
      },
      pauseLoads(): () => void {
        let release!: () => void;
        loadGate = new Promise<void>((r) => { release = r; });
        return () => {
          loadGate = undefined;
          release();
        };
      },
      backend: {
        load: async (slot: string) => {
          if (loadGate) await loadGate;
          return files.get(slot);
        },
        save: async (slot: string, value: string) => {
          if (saveGate) await saveGate;
          files.set(slot, value);
        },
        remove: (slot: string) => {
          files.delete(slot);
          return Promise.resolve();
        },
        listPrefix: (prefix: string) => Promise.resolve(Array.from(files.keys()).filter((k) => k.startsWith(prefix))),
      },
    };
  }

  async function expectNoAccountStateOnDisk(
    files: Map<string, string>,
    archiveBackend: MemoryWalArchiveBackend,
    uid: bigint,
  ) {
    const uidStr = uid.toString();
    expect(files.has(`archive_key_${uidStr}`)).toBe(false);
    expect(files.has(`spider_keys_v2_${uidStr}`)).toBe(false);
    expect(files.has(`spider_auto_v1_${uidStr}`)).toBe(false);
    expect(files.has(`spider_caps_v1_${uidStr}`)).toBe(false);
    expect(files.has(`spider_nocopy_v1_${uidStr}`)).toBe(false);
    expect(files.has(`security_prefs_v1_${uidStr}`)).toBe(false);
    expect(files.has(`backup_cfg_${uidStr}`)).toBe(false);
    expect(files.has(`backup_code_${uidStr}`)).toBe(false);
    expect(Array.from(files.keys()).filter((k) => k.startsWith(`v2_pk_${uidStr}_`))).toEqual([]);

    const relayRaw = files.get('spider_relay_v1');
    if (relayRaw) {
      const parsed = JSON.parse(relayRaw) as {
        cursors?: Record<string, number>;
        helloSent?: string[];
        announceSent?: string[];
        wireToLocal?: Record<string, number>;
      };
      expect(Object.keys(parsed.cursors ?? {}).filter((k) => k.startsWith(`${uidStr}:`))).toEqual([]);
      expect((parsed.helloSent ?? []).filter((k) => k.startsWith(`${uidStr}:`))).toEqual([]);
      expect((parsed.announceSent ?? []).filter((k) => k.includes(`:${uidStr}:`))).toEqual([]);
      expect(Object.keys(parsed.wireToLocal ?? {}).filter((k) => k.startsWith(`${uidStr}:`))).toEqual([]);
    }
    const outboxRaw = files.get('spider_relay_v2_outbox_v1');
    if (outboxRaw) {
      const items = JSON.parse(outboxRaw) as Array<{ ownerUid: string }>;
      expect(items.filter((i) => i.ownerUid === uidStr)).toEqual([]);
    }

    expect(await archiveBackend.getAllRows(uid)).toHaveLength(0);
    expect(await archiveBackend.getMeta(uid, 'later')).toBeUndefined();
    const snap = await archiveBackend.loadV2Snapshot(uid);
    expect(snap.deviceBlob).toBeUndefined();
    expect(snap.chats).toHaveLength(0);
    expect(snap.epochKeys).toHaveLength(0);
    expect(snap.pendingWires).toHaveLength(0);
    expect(snap.v2Meta).toHaveLength(0);
  }

  it('completes logout promptly without waiting for long in-flight tasks', async () => {
    vi.stubGlobal('self', globalThis);
    const files = new Map<string, string>();
    const pausableStore = makePausableStore(files);
    const archiveBackend = new PausableArchiveBackend();
    const mailbox = new Mailbox();
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: pausableStore.backend,
      archiveBackend,
      relayHttpClient: mailbox.http,
    });
    const rtAny = rt as unknown as { setForgetDrainTimeoutForTest?: (ms: number) => void };
    rtAny.setForgetDrainTimeoutForTest?.(60);

    rt.registerRawApiCaller((async () => ({ id: 100 })) as never);
    rt.setCurrentUser(UID.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(UID);
    await rt.archive.loadAccount(UID);
    rt.v2.noteServerTime(now());
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });

    await rt.v2.initFreshV2Chat(UID, PEER, false);
    await rt.keyStore.generate(UID, PEER);
    await rt.auto.ensureIdentity(UID);

    // Pause storage & network to simulate long-running background work on v2, archive, keyStore, and relay
    const releaseArchive = archiveBackend.pauseWrites();
    const releaseStoreSaves = pausableStore.pauseSaves();
    mailbox.onAsk = () => new Promise(() => undefined);

    const longV2Task = rt.v2.sendAnnounceV2(UID, PEER, false).catch(() => undefined);
    const longArchiveTask = rt.archive.put(UID, {
      wireId: randomBytes(16),
      dialogId: PEER,
      topicId: 0n,
      msgId: 501,
      senderId: UID,
      date: now(),
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: 1,
      flags: 0,
      body: new TextEncoder().encode('in-flight archive write'),
    }).catch(() => undefined);
    const longKeyTask = rt.keyStore.generate(UID, PEER + 10n).catch(() => undefined);
    const longRelayTask = rt.relay.pollDialogForKeys(UID, PEER).catch(() => undefined);

    // Logout must finish promptly instead of hanging on those long tasks
    const result = await Promise.race([
      rt.forgetAccount(UID).then(() => 'DONE'),
      new Promise<string>((r) => setTimeout(() => r('HUNG'), 400)),
    ]);
    try {
      expect(result).toBe('DONE');
      expect(rt.getCurrentUserId()).toBe(0n);
      expect(rt.v2.storeFor(UID)).toBeUndefined();
      expect(rt.later.isActive()).toBe(false);
    } finally {
      releaseArchive();
      releaseStoreSaves();
    }

    await Promise.allSettled([longV2Task, longArchiveTask, longKeyTask]);
    void longRelayTask;
    await new Promise((r) => setTimeout(r, 80));

    await expectNoAccountStateOnDisk(files, archiveBackend, UID);
    await rt.v2.shutdownAll();
  });

  it('prevents in-flight archive, key, relay, and scheduled work from recreating account state after logout, while allowing a fresh login', async () => {
    vi.stubGlobal('self', globalThis);
    const files = new Map<string, string>();
    const pausableStore = makePausableStore(files);
    const archiveBackend = new PausableArchiveBackend();
    const mailbox = new Mailbox();
    const rt = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), {
      store: pausableStore.backend,
      archiveBackend,
      relayHttpClient: mailbox.http,
    });
    const rtAny = rt as unknown as { setForgetDrainTimeoutForTest?: (ms: number) => void };
    rtAny.setForgetDrainTimeoutForTest?.(60);

    rt.registerRawApiCaller((async () => ({ id: 200 })) as never);
    rt.setCurrentUser(UID.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(UID);
    await rt.archive.loadAccount(UID);
    await rt.later.start(UID);
    rt.v2.noteServerTime(now());
    rt.onWorkerUpdate({ '@type': 'updateChat', id: peerChat.id, chat: peerChat });

    await rt.auto.enableChat(UID, PEER, false);
    await rt.keyStore.generate(UID, PEER);
    await rt.v2.initFreshV2Chat(UID, PEER, false);
    await rt.v2.sendAnnounceV2(UID, PEER, false);
    await rt.backup.createOrRotateRecoveryCode(UID);

    // Ensure relay has persisted cursor/announce state before logout
    await rt.relay.pollDialogForKeys(UID, PEER);
    expect(files.has(`archive_key_${UID}`)).toBe(true);
    expect(files.has(`spider_keys_v2_${UID}`)).toBe(true);
    expect(files.has(`backup_code_${UID}`)).toBe(true);

    // Stage in-flight scheduled message placement, archive write, key write, relay poll, and later.start
    let releaseRelay!: () => void;
    const relayGate = new Promise<void>((r) => { releaseRelay = r; });
    mailbox.onAsk = async () => { await relayGate; };

    const releaseArchive = archiveBackend.pauseWrites();
    const releaseStoreSaves = pausableStore.pauseSaves();

    const inFlightSchedule = rt.beforeCallApi('sendMessage', [{
      chat: peerChat,
      text: 'Отложенное в момент выхода',
      scheduledAt: now() + 3600,
    }] as never).catch(() => undefined);
    const inFlightArchiveSecret = rt.archive.putSecretText(UID, 'later', '[{"own":"deadbeef"}]').catch(() => undefined);
    const inFlightArchivePut = rt.archive.put(UID, {
      wireId: randomBytes(16),
      dialogId: PEER,
      topicId: 0n,
      msgId: 777,
      senderId: UID,
      date: now(),
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: 1,
      flags: 0,
      body: new TextEncoder().encode('post-logout record'),
    }).catch(() => undefined);
    const inFlightKey = rt.keyStore.generate(UID, PEER + 20n).catch(() => undefined);
    const inFlightBackupCfg = rt.backup.saveSettings(UID, rt.backup.getSettings(UID)).catch(() => undefined);
    const inFlightRelay = rt.relay.pollDialogForKeys(UID, PEER).catch(() => undefined);
    const inFlightLaterStart = rt.later.start(UID).catch(() => false);

    // Log out while all of the above are in flight
    const logoutStatus = await Promise.race([
      rt.forgetAccount(UID).then(() => 'DONE'),
      new Promise<string>((r) => setTimeout(() => r('HUNG'), 400)),
    ]);

    // Now let every in-flight operation resume and complete after logout
    releaseArchive();
    releaseStoreSaves();
    releaseRelay();
    mailbox.onAsk = undefined;
    expect(logoutStatus).toBe('DONE');

    await Promise.allSettled([
      inFlightSchedule,
      inFlightArchiveSecret,
      inFlightArchivePut,
      inFlightKey,
      inFlightBackupCfg,
      inFlightRelay,
      inFlightLaterStart,
    ]);
    await new Promise((r) => setTimeout(r, 80));

    // Nothing of the logged-out account may exist on disk or in active queues
    expect(rt.later.isActive()).toBe(false);
    expect(rt.getLaterCount()).toBe(0);
    await expectNoAccountStateOnDisk(files, archiveBackend, UID);

    // Late callbacks firing after logout (before any new login) must also not recreate archive, keys, or queues
    await rt.archive.put(UID, {
      wireId: randomBytes(16),
      dialogId: PEER,
      topicId: 0n,
      msgId: 778,
      senderId: UID,
      date: now(),
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: 1,
      flags: 0,
      body: new TextEncoder().encode('late callback record'),
    }).catch(() => undefined);
    await rt.archive.putSecretText(UID, 'later', '[{"own":"cafe"}]').catch(() => undefined);
    await rt.archive.getMediaFile(UID, '00112233445566778899aabbccddeeff').catch(() => undefined);
    expect(await rt.v2.ensureAccountLoaded(UID)).toBeUndefined();
    await rt.keyStore.generate(UID, PEER + 30n).catch(() => undefined);
    await rt.relay.pollDialogForKeys(UID, PEER).catch(() => undefined);
    await expectNoAccountStateOnDisk(files, archiveBackend, UID);

    // A fresh explicit login of the same account must work cleanly afterward
    rt.setCurrentUser(UID.toString());
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(UID);
    await rt.archive.loadAccount(UID);
    expect(rt.v2.isLeader(UID)).toBe(true);
    expect(files.has(`archive_key_${UID}`)).toBe(true);
    const freshKey = await rt.keyStore.generate(UID, PEER);
    expect(freshKey.ownerUid).toBe(UID);
    expect(files.has(`spider_keys_v2_${UID}`)).toBe(true);
    await rt.archive.put(UID, {
      wireId: randomBytes(16),
      dialogId: PEER,
      topicId: 0n,
      msgId: 888,
      senderId: UID,
      date: now(),
      editDate: 0,
      replyToMsgId: 0,
      groupedId: 0n,
      lockKind: 1,
      flags: 0,
      body: new TextEncoder().encode('fresh login record'),
    });
    expect(await archiveBackend.getAllRows(UID)).toHaveLength(1);

    rt.relay.stop();
    await rt.v2.shutdownAll();
  });
});
