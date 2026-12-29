/**
 * End-to-end runtime checks for key persistence, mailbox item handling,
 * concurrent readers, forwarded stickers, device announcements, catch-up limits,
 * and account logout behavior.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiChat, ApiMessage } from '../../api/types';
import { wireChatId, unwrapBytes } from '../core/codec';
import { createAnnounce, createKeysMessages } from '../core/control';
import { makeSpiderChatKey } from '../core/keys';
import { randomBytes } from '../core/crypto';
import { RELAY_TYPE_CONTROL } from '../core/relayCodec';
import { MemoryWalArchiveBackend, type V2AtomicCommitPlan } from '../engine/archive';
import { createMemoryAccountLockProvider } from '../v2';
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
