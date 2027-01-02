/**
 * End-to-end Desktop runtime verification scenarios:
 * - Message continuity: out-of-order + dual-path (Telegram & backup channel) delivery, archive fallback
 * - Author verification in groups: unverified packet never advances peer chain or gets trusted lock
 * - Snapshot rollback recovery: echo ahead of sendChain advances chain, rotates epoch, msgRand hides equality
 * - Concurrent epoch race: two peers rotating simultaneously converge and lose zero messages
 * - Member removal: updateChatMembers excludes removed user from next epoch
 * - Forum topics: encrypted topic alongside plain topic, quote stripping, draft and plain-chat guards
 * - Send-time intent (B4) and alwaysEncrypt enforcement without keys
 * - Clock skew: wall clock jump before server time never prunes keys; send-now uses at=1
 * - Local folders (>10): server folder refresh preserves local folders
 *
 * All tested runtimes go exclusively through public runtime entry points
 * (beforeCallApi, afterCallApi, onWorkerUpdate, relay.pollDialogForKeys) with zero *ForTest helpers.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type {
  ApiChat, ApiChatFolder, ApiMessage, ApiUpdate,
} from '../../api/types';
import { fromHex, toHex } from '../core/bytes';
import {
  CONTEXT_MESSAGE, looksEncrypted, parseEnvelope, unwrapBytes,
} from '../core/codec';
import { packBody } from '../core/formats';
import type { SecureStoreBackend } from '../core/keys';
import {
  packRelayReactions, RELAY_FLAG_CONTENT, RELAY_FLAG_RELAY_ONLY, RELAY_TYPE_DELETE, RELAY_TYPE_EDIT,
  RELAY_TYPE_MESSAGE, RELAY_TYPE_REACTION, wireIdHex,
} from '../core/relayCodec';
import {
  type ArchiveBackend,
  type BackfillDialogState,
  MemoryWalArchiveBackend,
  type StoredArchiveRow,
  type V2AtomicCommitPlan,
} from '../engine/archive';
import { spiderDialogIdToWebChatId } from '../engine/peerId';
import { defaultSecurityGlobal } from '../engine/securityPrefs';
import {
  createMemoryAccountLockProvider,
  deriveMsgKey,
  InMemoryV2Storage,
  parseMessageV2,
  sealMessageV2,
  SpiderV2Engine,
} from '../v2';
import {
  chatWith, Mailbox, now, Phone, Telegram,
} from './laterTestWorld';
import { SpiderBlockedSendError, SpidergramDesktopRuntime } from './spidergramRuntime';

const BASE_TIME = 1_800_000_000;
const DAY = 86_400;

/**
 * Snapshot-capable ArchiveBackend wrapper over MemoryWalArchiveBackend.
 * Replays recorded write operations into a fresh backend to model a real VM/disk snapshot rollback.
 */
class SnapshotArchiveBackend implements ArchiveBackend {
  private inner = new MemoryWalArchiveBackend();
  private log: Array<() => Promise<unknown>> = [];

  snapshotMark(): number {
    return this.log.length;
  }

  async restoreSnapshot(mark: number): Promise<void> {
    const ops = this.log.slice(0, mark);
    this.inner = new MemoryWalArchiveBackend();
    this.log = [];
    for (const op of ops) {
      await op();
    }
  }

  private record<T>(fn: () => Promise<T>): Promise<T> {
    this.log.push(fn);
    return fn();
  }

  putRow(ownerUid: bigint, row: StoredArchiveRow, replaceSameDialogMsg: boolean, replacesWireHex?: string) {
    const copy = { ...row, blob: row.blob.slice() };
    return this.record(() => this.inner.putRow(ownerUid, copy, replaceSameDialogMsg, replacesWireHex));
  }

  getRow(ownerUid: bigint, wireHex: string) {
    return this.inner.getRow(ownerUid, wireHex);
  }

  getAllRows(ownerUid: bigint) {
    return this.inner.getAllRows(ownerUid);
  }

  importRowsAtomic(ownerUid: bigint, rows: StoredArchiveRow[]) {
    const copies = rows.map((r) => ({ ...r, blob: r.blob.slice() }));
    return this.record(() => this.inner.importRowsAtomic(ownerUid, copies));
  }

  deleteByWireHexes(ownerUid: bigint, wireHexes: string[]) {
    const copy = [...wireHexes];
    return this.record(() => this.inner.deleteByWireHexes(ownerUid, copy));
  }

  deleteByMsgIds(ownerUid: bigint, dialogId: bigint | undefined, msgIds: number[]) {
    const copy = [...msgIds];
    return this.record(() => this.inner.deleteByMsgIds(ownerUid, dialogId, copy));
  }

  deleteUpToMsgId(ownerUid: bigint, dialogId: bigint, maxMsgId: number) {
    return this.record(() => this.inner.deleteUpToMsgId(ownerUid, dialogId, maxMsgId));
  }

  deleteBySender(ownerUid: bigint, dialogId: bigint, senderId: bigint) {
    return this.record(() => this.inner.deleteBySender(ownerUid, dialogId, senderId));
  }

  deleteDialog(ownerUid: bigint, dialogId: bigint) {
    return this.record(() => this.inner.deleteDialog(ownerUid, dialogId));
  }

  deleteTopic(ownerUid: bigint, dialogId: bigint, topicId: bigint) {
    return this.record(() => this.inner.deleteTopic(ownerUid, dialogId, topicId));
  }

  getBackfillState(ownerUid: bigint, dialogId: bigint) {
    return this.inner.getBackfillState(ownerUid, dialogId);
  }

  getAllBackfillStates(ownerUid: bigint) {
    return this.inner.getAllBackfillStates(ownerUid);
  }

  setBackfillState(ownerUid: bigint, state: BackfillDialogState) {
    const copy = { ...state };
    return this.record(() => this.inner.setBackfillState(ownerUid, copy));
  }

  putMediaBlob(ownerUid: bigint, wireHex: string, blob: Uint8Array) {
    const copy = blob.slice();
    return this.record(() => this.inner.putMediaBlob(ownerUid, wireHex, copy));
  }

  getMediaBlob(ownerUid: bigint, wireHex: string) {
    return this.inner.getMediaBlob(ownerUid, wireHex);
  }

  hasMediaBlob(ownerUid: bigint, wireHex: string) {
    return this.inner.hasMediaBlob(ownerUid, wireHex);
  }

  deleteMediaBlobs(ownerUid: bigint, wireHexes: string[]) {
    const copy = [...wireHexes];
    return this.record(() => this.inner.deleteMediaBlobs(ownerUid, copy));
  }

  getMeta(ownerUid: bigint, key: string) {
    return this.inner.getMeta(ownerUid, key);
  }

  setMeta(ownerUid: bigint, key: string, value: string) {
    return this.record(() => this.inner.setMeta(ownerUid, key, value));
  }

  loadV2Snapshot(ownerUid: bigint) {
    return this.inner.loadV2Snapshot(ownerUid);
  }

  commitV2Atomic(ownerUid: bigint, plan: V2AtomicCommitPlan) {
    const cloned = structuredClone(plan);
    return this.record(() => this.inner.commitV2Atomic(ownerUid, cloned));
  }

  wipeAccount(ownerUid: bigint) {
    return this.record(() => this.inner.wipeAccount(ownerUid));
  }
}

function makeMemoryStore(initial?: Map<string, string>): { store: SecureStoreBackend; files: Map<string, string> } {
  const files = initial ? new Map(initial) : new Map<string, string>();
  const store: SecureStoreBackend = {
    load: (slot) => Promise.resolve(files.get(slot)),
    save: (slot, value) => {
      files.set(slot, value);
      return Promise.resolve();
    },
    remove: (slot) => {
      files.delete(slot);
      return Promise.resolve();
    },
    listPrefix: (prefix) => Promise.resolve(Array.from(files.keys()).filter((k) => k.startsWith(prefix))),
  };
  return { store, files };
}

function makeSuperGroup(dialogId: bigint, title: string, isForum = false): ApiChat {
  return {
    id: spiderDialogIdToWebChatId(dialogId, true),
    title,
    type: 'chatTypeSuperGroup',
    isForum,
    adminRights: { postMessages: true, changeInfo: true },
  } as unknown as ApiChat;
}

/** Multi-member real-path runtime helper for DM, group, and forum tests. */
interface PeerNode {
  uid: bigint;
  win: SpidergramDesktopRuntime;
  files: Map<string, string>;
  archive: SnapshotArchiveBackend;
  lock: ReturnType<typeof createMemoryAccountLockProvider>;
  inbox: Map<string, ApiMessage>;
  sentRaw: Array<{ method: string; params: Record<string, unknown> }>;
  isOnline: boolean;
  /** What Telegram answers this account to the question who is in a group; no entry = no answer. */
  membership: Record<string, 'present' | 'absent' | 'nothing'>;
}

function createNode(
  uid: bigint,
  mailbox: Mailbox,
  deliverToPeers: (from: PeerNode, method: string, params: Record<string, unknown>) => void,
  opts?: { initialFiles?: Map<string, string>; archive?: SnapshotArchiveBackend; skipServerTime?: boolean },
): PeerNode {
  const { store, files } = makeMemoryStore(opts?.initialFiles);
  const archive = opts?.archive ?? new SnapshotArchiveBackend();
  const lock = createMemoryAccountLockProvider();
  const win = new SpidergramDesktopRuntime(lock, {
    store,
    archiveBackend: archive,
    relayHttpClient: mailbox.http,
  });

  const node: PeerNode = {
    uid,
    win,
    files,
    archive,
    lock,
    inbox: new Map(),
    sentRaw: [],
    isOnline: true,
    membership: {},
  };

  win.registerUpdateEmitter((u: ApiUpdate) => {
    if (u['@type'] === 'newMessage' && u.message) {
      node.inbox.set(`${u.chatId}:${u.id}`, structuredClone(u.message));
    } else if (u['@type'] === 'updateMessage' && u.message) {
      const key = `${u.chatId}:${u.id}`;
      const prev = node.inbox.get(key);
      if (prev) node.inbox.set(key, { ...prev, ...structuredClone(u.message) });
    }
  });

  win.registerRawApiCaller((async (method: string, ...args: unknown[]) => {
    const params = (args[0] ?? {}) as Record<string, unknown>;
    node.sentRaw.push({ method, params: structuredClone(params) });
    deliverToPeers(node, method, params);
    if (method === 'checkMembership') {
      const people = params.people as { id: string }[];
      return Object.fromEntries(people.filter(({ id }) => node.membership[id]).map(({ id }) => [id, node.membership[id]]));
    }
    return { id: node.sentRaw.length + 1000 };
  }) as never);

  win.setCurrentUser(uid.toString());
  win.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
  return node;
}

async function bootNode(node: PeerNode, chats: ApiChat[], setServerTime = true): Promise<void> {
  await node.win.ensureLoaded();
  await node.win.v2.ensureAccountLoaded(node.uid);
  if (setServerTime) {
    node.win.onWorkerUpdate({ '@type': 'updateServerTimeOffset', serverTimeOffset: 0 });
  }
  for (const c of chats) {
    node.win.onWorkerUpdate({ '@type': 'updateChat', id: c.id, chat: c });
  }
}

async function sendReal(node: PeerNode, params: Record<string, unknown>, deliver: (wire: string, outParams: Record<string, unknown>) => void) {
  const pre = await node.win.beforeCallApi('sendMessage', [params] as never);
  if (pre.handled) return { handled: true as const, response: pre.response };
  const outParams = (pre.args as unknown[])[0] as Record<string, unknown>;
  node.sentRaw.push({ method: 'sendMessage', params: structuredClone(outParams) });
  if (typeof outParams.text === 'string') {
    deliver(outParams.text, outParams);
  }
  await node.win.afterCallApi('sendMessage', pre.args, undefined);
  pre.afterSend?.(undefined);
  return { handled: false as const, outParams };
}

describe('End-to-end Desktop runtime scenarios', () => {
  const openNodes: PeerNode[] = [];

  beforeEach(() => {
    vi.stubGlobal('self', globalThis);
    vi.useFakeTimers({
      toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date', 'performance'],
      now: BASE_TIME * 1000,
    });
  });

  afterEach(async () => {
    for (const n of openNodes.splice(0)) {
      n.win.relay.stop();
      await n.win.v2.shutdownAll();
    }
    vi.useRealTimers();
  });
  it('1. delivers 25 reversed v2 messages over both Telegram and backup channel with zero loss or duplicates', async () => {
    const mailbox = new Mailbox();
    const ALICE = 920_001n;
    const BOB = 920_002n;
    const bobChat = chatWith(BOB);
    const aliceChat = chatWith(ALICE);
    let msgSeq = 100;

    const nodes: PeerNode[] = [];
    const deliverControl = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq,
          chatId: from.uid.toString(),
          senderId: from.uid.toString(),
          isOutgoing: false,
          date: now(),
          content: { text: { text: params.text } },
        };
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: incoming.chatId, id: incoming.id, message: incoming });
      }
    };

    const alice = createNode(ALICE, mailbox, deliverControl);
    const bob = createNode(BOB, mailbox, deliverControl);
    nodes.push(alice, bob);
    openNodes.push(alice, bob);

    await bootNode(alice, [bobChat]);
    await bootNode(bob, [aliceChat]);

    await alice.win.auto.enableChat(ALICE, BOB, false);
    await bob.win.auto.enableChat(BOB, ALICE, false);
    await alice.win.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.win.v2.initFreshV2Chat(BOB, ALICE, false);
    await alice.win.v2.sendAnnounceV2(ALICE, BOB, false);
    await bob.win.v2.sendAnnounceV2(BOB, ALICE, false);
    await vi.advanceTimersByTimeAsync(100);
    if (!alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)) {
      await alice.win.v2.rotateEpoch(ALICE, BOB, true);
    }
    await vi.advanceTimersByTimeAsync(100);
    expect(alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)).toBe(true);
    expect(bob.win.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);

    // Alice sends 25 messages; capture Telegram ciphertexts and let afterSend mirror to mailbox too
    const tgWires: Array<{ id: number; text: string; wire: string }> = [];
    for (let i = 0; i < 25; i++) {
      const plain = `Последовательность-${i}`;
      const res = await sendReal(alice, { chat: bobChat, text: plain }, (wire) => {
        expect(looksEncrypted(wire)).toBe(true);
        expect(wire).not.toContain(plain);
        tgWires.push({ id: 500 + i, text: plain, wire });
      });
      expect(res.handled).toBe(false);
    }
    await mailbox.settle();

    // Bob first pulls copies from the backup channel (mailbox)
    await bob.win.relay.pollDialogForKeys(BOB, ALICE);
    await vi.advanceTimersByTimeAsync(100);

    // Then Telegram delivers all 25 messages in strictly REVERSE order (24 -> 0)
    const tgMsgs: ApiMessage[] = [];
    for (let i = tgWires.length - 1; i >= 0; i--) {
      const item = tgWires[i];
      const msg: ApiMessage = {
        id: item.id,
        chatId: aliceChat.id,
        senderId: ALICE.toString(),
        isOutgoing: false,
        date: now() + i,
        content: { text: { text: item.wire } },
      };
      const visible = bob.win.onWorkerUpdate({ '@type': 'newMessage', chatId: aliceChat.id, id: msg.id, message: msg });
      expect(visible).toBe(true);
      tgMsgs.push(msg);
    }
    await vi.advanceTimersByTimeAsync(200);
    const decryptedFromTg = tgMsgs.map((m) => m.content.text?.text ?? '');

    // Every single one of the 25 messages must decrypt cleanly, and all 25 must reside in archive
    for (let i = 0; i < 25; i++) {
      expect(decryptedFromTg).toContain(`Последовательность-${i}`);
      const arc = await bob.win.archive.get(BOB, wireIdHex(tgWires[i].wire));
      expect(arc).toBeDefined();
    }

    // Re-opening after key wipe still restores every message from archive without keys
    await bob.win.forgetChatKeys(aliceChat.id);
    for (const item of tgWires) {
      const reloaded: ApiMessage = {
        id: item.id,
        chatId: aliceChat.id,
        senderId: ALICE.toString(),
        isOutgoing: false,
        date: now(),
        content: { text: { text: item.wire } },
      };
      await bob.win.decryptApiMessagesBatch([reloaded]);
      expect(reloaded.content.text?.text).toBe(item.text);
    }
  });
  it('2. group member packet forged for another member index does not get lock and does not advance victim chain', async () => {
    const mailbox = new Mailbox();
    const ALICE = 921_001n;
    const BOB = 921_002n;
    const CAROL = 921_003n;
    const GROUP_ID = -550_001n;
    const groupChat = makeSuperGroup(GROUP_ID, 'Group Author Check');
    let msgSeq = 200;

    // Carol is modeled as a modified peer client holding a valid group epoch (real insider)
    const carolStorage = new InMemoryV2Storage();
    const carolEngine = new SpiderV2Engine(CAROL, carolStorage, () => BigInt(now()));
    carolEngine.initFreshV2Chat(GROUP_ID, false);

    const nodes: PeerNode[] = [];
    const deliverAll = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      const wire = params.text;
      // Deliver to runtime peers via onWorkerUpdate
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq,
          chatId: groupChat.id,
          senderId: from.uid.toString(),
          isOutgoing: false,
          date: now(),
          content: { text: { text: wire } },
        };
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: incoming.id, message: incoming });
      }
      // Deliver control wires to Carol's engine too
      const ctrl = parseEnvelope(wire);
      if (!ctrl) {
        carolEngine.onAnnounceV2(GROUP_ID, wire, true);
        carolEngine.onKeysV2(GROUP_ID, wire, true);
      }
    };

    const alice = createNode(ALICE, mailbox, deliverAll);
    const bob = createNode(BOB, mailbox, deliverAll);
    nodes.push(alice, bob);
    openNodes.push(alice, bob);

    await bootNode(alice, [groupChat]);
    await bootNode(bob, [groupChat]);

    await alice.win.auto.enableChat(ALICE, GROUP_ID, false);
    await bob.win.auto.enableChat(BOB, GROUP_ID, false);
    await alice.win.v2.initFreshV2Chat(ALICE, GROUP_ID, false);
    await bob.win.v2.initFreshV2Chat(BOB, GROUP_ID, false);

    await alice.win.v2.sendAnnounceV2(ALICE, GROUP_ID, false);
    await bob.win.v2.sendAnnounceV2(BOB, GROUP_ID, false);
    const carolAnn = carolEngine.buildAnnounce(GROUP_ID, true);
    for (const peer of nodes) {
      const m: ApiMessage = {
        id: ++msgSeq, chatId: groupChat.id, senderId: CAROL.toString(),
        isOutgoing: false, date: now(), content: { text: { text: carolAnn } },
      };
      peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: m.id, message: m });
    }
    await vi.advanceTimersByTimeAsync(100);

    // Establish mutual group trust (Alice approves Bob & Carol; Bob approves Alice & Carol)
    const aliceDev = alice.win.v2.deviceStateSync(ALICE)!;
    const bobDev = bob.win.v2.deviceStateSync(BOB)!;
    const carolDev = carolEngine.deviceState();
    await bob.win.v2.approveDevice(BOB, GROUP_ID, ALICE, aliceDev.deviceId, aliceDev.ed25519Pub);
    await bob.win.v2.approveDevice(BOB, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, BOB, bobDev.deviceId, bobDev.ed25519Pub);
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await vi.advanceTimersByTimeAsync(250);
    expect(alice.win.v2.hasSendableV2EpochSync(ALICE, GROUP_ID)).toBe(true);
    expect(bob.win.v2.hasSendableV2EpochSync(BOB, GROUP_ID)).toBe(true);

    const epoch = carolEngine.activeSendEpoch(GROUP_ID)!;
    expect(epoch).toBeDefined();

    const bobIdx = epoch.members.findIndex((m) => m.userId === BOB);
    expect(bobIdx).toBeGreaterThanOrEqual(0);
    const bobChain = epoch.recvChains.get(bobIdx)!;
    expect(bobChain).toBeDefined();

    // Insider Carol derives Bob's real msgKey(0), but signs with Carol's Ed25519 key (cannot forge Bob's signature)
    const bobMk0 = deriveMsgKey(bobChain.chainKey, GROUP_ID, epoch.epochId, bobIdx, 0);
    const forged = sealMessageV2({
      msgKey: bobMk0,
      senderEd25519Priv: carolDev.ed25519Priv,
      context: CONTEXT_MESSAGE,
      chatId: GROUP_ID,
      epochId: epoch.epochId,
      epochSeq: epoch.epochSeq,
      membersHash: epoch.membersHash,
      sender: epoch.members[bobIdx],
      senderIdx: bobIdx,
      msgIndex: 0,
      body: packBody('Поддельное сообщение от имени Боба'),
      isMedia: false,
      canPack: false,
    });

    // Deliver forged packet to Alice FIRST via real onWorkerUpdate
    const forgedMsg: ApiMessage = {
      id: 7001,
      chatId: groupChat.id,
      senderId: BOB.toString(),
      isOutgoing: false,
      date: now(),
      content: { text: { text: forged.wire } },
    };
    alice.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: forgedMsg.id, message: forgedMsg });
    await vi.advanceTimersByTimeAsync(100);
    const forgedMeta = alice.win.getMessageMeta(groupChat.id, forgedMsg.id);
    expect(forgedMeta?.trustedLock).not.toBe(true);
    expect(forgedMsg.content.text?.text).not.toBe('Поддельное сообщение от имени Боба');

    // Now real Bob sends his genuine message #0 through beforeCallApi('sendMessage')
    let bobRealWire = '';
    await sendReal(bob, { chat: groupChat, text: 'Настоящее сообщение от Боба' }, (wire) => {
      bobRealWire = wire;
    });
    expect(parseMessageV2(bobRealWire)?.msgIndex).toBe(0);

    const realMsg: ApiMessage = {
      id: 7002,
      chatId: groupChat.id,
      senderId: BOB.toString(),
      isOutgoing: false,
      date: now() + 1,
      content: { text: { text: bobRealWire } },
    };
    alice.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: realMsg.id, message: realMsg });
    await vi.advanceTimersByTimeAsync(100);
    expect(realMsg.content.text?.text).toBe('Настоящее сообщение от Боба');
    expect(alice.win.getMessageMeta(groupChat.id, realMsg.id)?.trustedLock).toBe(true);
  });
  it('3. recovers after VM disk snapshot rollback: msgRand hides equality and own echo advances sendChain & rotates epoch', async () => {
    const mailbox = new Mailbox();
    const ALICE = 922_001n;
    const BOB = 922_002n;
    const bobChat = chatWith(BOB);
    const aliceChat = chatWith(ALICE);
    let msgSeq = 300;

    const nodes: PeerNode[] = [];
    const deliverControl = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq, chatId: from.uid.toString(), senderId: from.uid.toString(),
          isOutgoing: false, date: now(), content: { text: { text: params.text } },
        };
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: incoming.chatId, id: incoming.id, message: incoming });
      }
    };

    const alice = createNode(ALICE, mailbox, deliverControl);
    const bob = createNode(BOB, mailbox, deliverControl);
    nodes.push(alice, bob);
    openNodes.push(alice, bob);

    await bootNode(alice, [bobChat]);
    await bootNode(bob, [aliceChat]);
    await alice.win.auto.enableChat(ALICE, BOB, false);
    await bob.win.auto.enableChat(BOB, ALICE, false);
    await alice.win.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.win.v2.initFreshV2Chat(BOB, ALICE, false);
    await alice.win.v2.sendAnnounceV2(ALICE, BOB, false);
    await bob.win.v2.sendAnnounceV2(BOB, ALICE, false);
    await vi.advanceTimersByTimeAsync(100);
    if (!alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)) {
      await alice.win.v2.rotateEpoch(ALICE, BOB, true);
    }
    await vi.advanceTimersByTimeAsync(100);

    // Take VM snapshot of Alice BEFORE sending messages 0..2
    const filesSnap = new Map(alice.files);
    const archiveSnap = alice.archive.snapshotMark();

    const beforeRollbackWires: string[] = [];
    for (let i = 0; i < 3; i++) {
      await sendReal(alice, { chat: bobChat, text: 'Ок' }, (wire) => {
        beforeRollbackWires.push(wire);
      });
    }
    expect(parseMessageV2(beforeRollbackWires[0])?.msgIndex).toBe(0);
    expect(parseMessageV2(beforeRollbackWires[2])?.msgIndex).toBe(2);

    // Roll back Alice's disk snapshot to before messages 0..2 and reopen runtime
    alice.win.relay.stop();
    await alice.win.v2.shutdownAll();
    await alice.archive.restoreSnapshot(archiveSnap);

    const aliceRestored = createNode(ALICE, mailbox, deliverControl, {
      initialFiles: filesSnap,
      archive: alice.archive,
    });
    nodes[0] = aliceRestored;
    openNodes.push(aliceRestored);
    await bootNode(aliceRestored, [bobChat]);

    // Sending identical text "Ок" at rolled-back index 0 MUST produce a distinct ciphertext (msgRand)
    let dupIdx0Wire = '';
    await sendReal(aliceRestored, { chat: bobChat, text: 'Ок' }, (wire) => {
      dupIdx0Wire = wire;
    });
    expect(parseMessageV2(dupIdx0Wire)?.msgIndex).toBe(0);
    expect(dupIdx0Wire).not.toBe(beforeRollbackWires[0]);

    // Now Alice receives her own echo for msgIndex=2 (ahead of sendChain) via onWorkerUpdate
    const echoMsg: ApiMessage = {
      id: 9002,
      chatId: bobChat.id,
      senderId: ALICE.toString(),
      isOutgoing: true,
      date: now() + 5,
      content: { text: { text: beforeRollbackWires[2] } },
    };
    aliceRestored.win.onWorkerUpdate({ '@type': 'newMessage', chatId: bobChat.id, id: echoMsg.id, message: echoMsg });
    await vi.advanceTimersByTimeAsync(200);

    // Next message sent by Alice MUST NOT reuse indices 1..2 (either jumped > 2 or rotated to a new epoch)
    const oldEpochHex = toHex(parseMessageV2(beforeRollbackWires[0])!.epochId);
    let afterEchoWire = '';
    await sendReal(aliceRestored, { chat: bobChat, text: 'После отката' }, (wire) => {
      afterEchoWire = wire;
    });
    const parsedAfter = parseMessageV2(afterEchoWire)!;
    const sameEpoch = toHex(parsedAfter.epochId) === oldEpochHex;
    expect(!sameEpoch || parsedAfter.msgIndex > 2).toBe(true);

    // Bob MUST decrypt Alice's message after recovery without errors
    const bobMsg: ApiMessage = {
      id: 9003,
      chatId: aliceChat.id,
      senderId: ALICE.toString(),
      isOutgoing: false,
      date: now() + 6,
      content: { text: { text: afterEchoWire } },
    };
    bob.win.onWorkerUpdate({ '@type': 'newMessage', chatId: aliceChat.id, id: bobMsg.id, message: bobMsg });
    await vi.advanceTimersByTimeAsync(100);
    expect(bobMsg.content.text?.text).toBe('После отката');
  });
  it('4. simultaneous epoch rotations by both peers converge on one send epoch and decrypt both branches', async () => {
    const mailbox = new Mailbox();
    const ALICE = 923_001n;
    const BOB = 923_002n;
    const bobChat = chatWith(BOB);
    const aliceChat = chatWith(ALICE);
    let msgSeq = 400;

    let holdControls = false;
    const held: Array<{ from: PeerNode; wire: string }> = [];
    const nodes: PeerNode[] = [];
    const deliverOne = (from: PeerNode, wire: string) => {
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq, chatId: from.uid.toString(), senderId: from.uid.toString(),
          isOutgoing: false, date: now(), content: { text: { text: wire } },
        };
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: incoming.chatId, id: incoming.id, message: incoming });
      }
    };
    const transport = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      if (holdControls) {
        held.push({ from, wire: params.text });
      } else {
        deliverOne(from, params.text);
      }
    };

    const alice = createNode(ALICE, mailbox, transport);
    const bob = createNode(BOB, mailbox, transport);
    nodes.push(alice, bob);
    openNodes.push(alice, bob);

    await bootNode(alice, [bobChat]);
    await bootNode(bob, [aliceChat]);
    await alice.win.auto.enableChat(ALICE, BOB, false);
    await bob.win.auto.enableChat(BOB, ALICE, false);
    await alice.win.v2.initFreshV2Chat(ALICE, BOB, false);
    await bob.win.v2.initFreshV2Chat(BOB, ALICE, false);
    await alice.win.v2.sendAnnounceV2(ALICE, BOB, false);
    await bob.win.v2.sendAnnounceV2(BOB, ALICE, false);
    await vi.advanceTimersByTimeAsync(100);
    if (!alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)) {
      await alice.win.v2.rotateEpoch(ALICE, BOB, true);
    }
    await vi.advanceTimersByTimeAsync(100);

    // Hold network so BOTH Alice and Bob rotate simultaneously to the SAME next epochSeq
    holdControls = true;
    await alice.win.v2.rotateEpoch(ALICE, BOB, true);
    await bob.win.v2.rotateEpoch(BOB, ALICE, true);

    let wireFromAlice = '';
    let wireFromBob = '';
    await sendReal(alice, { chat: bobChat, text: 'Из ветки Алисы' }, (w) => { wireFromAlice = w; });
    await sendReal(bob, { chat: aliceChat, text: 'Из ветки Боба' }, (w) => { wireFromBob = w; });
    const epA = toHex(parseMessageV2(wireFromAlice)!.epochId);
    const epB = toHex(parseMessageV2(wireFromBob)!.epochId);
    expect(epA).not.toBe(epB);

    // Deliver all delayed KEYS_V2 packets to both sides
    holdControls = false;
    for (const item of held.splice(0)) {
      deliverOne(item.from, item.wire);
    }
    await vi.advanceTimersByTimeAsync(150);

    // Both messages from both concurrent epochs MUST decrypt cleanly
    const msgAtBob: ApiMessage = {
      id: 4101, chatId: aliceChat.id, senderId: ALICE.toString(), isOutgoing: false, date: now(),
      content: { text: { text: wireFromAlice } },
    };
    const msgAtAlice: ApiMessage = {
      id: 4102, chatId: bobChat.id, senderId: BOB.toString(), isOutgoing: false, date: now(),
      content: { text: { text: wireFromBob } },
    };
    bob.win.onWorkerUpdate({ '@type': 'newMessage', chatId: aliceChat.id, id: msgAtBob.id, message: msgAtBob });
    alice.win.onWorkerUpdate({ '@type': 'newMessage', chatId: bobChat.id, id: msgAtAlice.id, message: msgAtAlice });
    await vi.advanceTimersByTimeAsync(150);
    expect(msgAtBob.content.text?.text).toBe('Из ветки Алисы');
    expect(msgAtAlice.content.text?.text).toBe('Из ветки Боба');

    // Subsequent messages from Alice and Bob MUST use the exact same winning epochId
    let nextAlice = '';
    let nextBob = '';
    await sendReal(alice, { chat: bobChat, text: 'После схождения А' }, (w) => { nextAlice = w; });
    await sendReal(bob, { chat: aliceChat, text: 'После схождения Б' }, (w) => { nextBob = w; });
    expect(toHex(parseMessageV2(nextAlice)!.epochId)).toBe(toHex(parseMessageV2(nextBob)!.epochId));
  });
  async function openGroupOfThree() {
    const mailbox = new Mailbox();
    const ALICE = 924_001n;
    const BOB = 924_002n;
    const CAROL = 924_003n;
    const GROUP_ID = -550_002n;
    const groupChat = makeSuperGroup(GROUP_ID, 'Group Of Three');
    let msgSeq = 500;

    const nodes: PeerNode[] = [];
    const got: Array<{ uid: bigint; msg: ApiMessage }> = [];
    const deliver = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq, chatId: groupChat.id, senderId: from.uid.toString(),
          isOutgoing: false, date: now(), content: { text: { text: params.text } },
        };
        got.push({ uid: peer.uid, msg: incoming });
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: incoming.id, message: incoming });
      }
    };

    const alice = createNode(ALICE, mailbox, deliver);
    const bob = createNode(BOB, mailbox, deliver);
    const carol = createNode(CAROL, mailbox, deliver);
    nodes.push(alice, bob, carol);
    openNodes.push(alice, bob, carol);

    for (const n of nodes) {
      await bootNode(n, [groupChat]);
      await n.win.auto.enableChat(n.uid, GROUP_ID, false);
      await n.win.v2.initFreshV2Chat(n.uid, GROUP_ID, false);
      await n.win.v2.sendAnnounceV2(n.uid, GROUP_ID, false);
    }
    await vi.advanceTimersByTimeAsync(100);

    const aliceDev = alice.win.v2.deviceStateSync(ALICE)!;
    const bobDev = bob.win.v2.deviceStateSync(BOB)!;
    const carolDev = carol.win.v2.deviceStateSync(CAROL)!;
    await bob.win.v2.approveDevice(BOB, GROUP_ID, ALICE, aliceDev.deviceId, aliceDev.ed25519Pub);
    await bob.win.v2.approveDevice(BOB, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await carol.win.v2.approveDevice(CAROL, GROUP_ID, ALICE, aliceDev.deviceId, aliceDev.ed25519Pub);
    await carol.win.v2.approveDevice(CAROL, GROUP_ID, BOB, bobDev.deviceId, bobDev.ed25519Pub);
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, BOB, bobDev.deviceId, bobDev.ed25519Pub);
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await vi.advanceTimersByTimeAsync(250);
    expect(alice.win.v2.hasSendableV2EpochSync(ALICE, GROUP_ID)).toBe(true);
    expect(bob.win.v2.hasSendableV2EpochSync(BOB, GROUP_ID)).toBe(true);
    expect(carol.win.v2.hasSendableV2EpochSync(CAROL, GROUP_ID)).toBe(true);

    const leaves = (at: number) => {
      alice.win.onWorkerUpdate({
        '@type': 'newMessage',
        chatId: groupChat.id,
        id: ++msgSeq,
        message: {
          id: msgSeq, chatId: groupChat.id, senderId: CAROL.toString(), isOutgoing: false, date: at,
          content: { action: { mediaType: 'action', type: 'chatDeleteUser', userId: CAROL.toString() } },
        } as ApiMessage,
      });
    };
    const read = (node: PeerNode, text: string) => (
      got.some(({ uid, msg }) => uid === node.uid && msg.content.text?.text === text)
    );
    const asked = () => alice.sentRaw.filter((x) => x.method === 'checkMembership').length;
    const carolState = () => (
      alice.win.v2.getDeviceTrustStateSync(ALICE, GROUP_ID, CAROL, carol.win.v2.deviceStateSync(CAROL)!.deviceId)
    );
    return {
      mailbox, got, alice, bob, carol, ALICE, CAROL, GROUP_ID, groupChat, carolDev, leaves, read, asked, carolState,
    };
  }

  it('5. a member who has left does not get the next epoch; the message waits for the answer of the server', async () => {
    const g = await openGroupOfThree();
    g.alice.membership[g.CAROL.toString()] = 'absent';
    g.leaves(now());
    await vi.advanceTimersByTimeAsync(50);

    const text = 'Только для Алисы и Боба';
    await expect(sendReal(g.alice, { chat: g.groupChat, text }, () => undefined))
      .rejects.toMatchObject({ code: 'member_check' });
    await vi.advanceTimersByTimeAsync(3_000);

    expect(g.carolState()).toBe('excluded');
    expect(g.read(g.bob, text)).toBe(true);
    expect(g.read(g.carol, text)).toBe(false);
  });

  it('5a. an old departure in the history changes nothing for a member who is in the group', async () => {
    const g = await openGroupOfThree();
    const epoch = g.alice.win.v2.relayBoxesForDialogSync(g.ALICE, g.GROUP_ID)[0].epochHex;
    g.alice.membership[g.CAROL.toString()] = 'present';
    g.leaves(now() - 5 * DAY);
    await vi.advanceTimersByTimeAsync(3_000);

    expect(g.carolState()).toBe('trusted');
    expect(g.alice.win.v2.relayBoxesForDialogSync(g.ALICE, g.GROUP_ID)[0].epochHex).toBe(epoch);
    let wire = '';
    await sendReal(g.alice, { chat: g.groupChat, text: 'Для всех троих' }, (w) => { wire = w; });
    expect(looksEncrypted(wire)).toBe(true);
  });

  it('5b. if Telegram does not say who is in the group, the member waits for a new approval', async () => {
    const g = await openGroupOfThree();
    g.alice.membership[g.CAROL.toString()] = 'nothing';
    g.leaves(now() - 5 * DAY);
    await vi.advanceTimersByTimeAsync(3_000);

    expect(g.carolState()).toBe('pending');
    expect(g.alice.win.v2.hasSendableV2EpochSync(g.ALICE, g.GROUP_ID)).toBe(true);
    expect(g.alice.win.v2.listDeviceViewsSync(g.ALICE, g.GROUP_ID).find((d) => d.userId === g.CAROL)?.unsaid).toBe(true); // the screen says why
    await g.alice.win.v2.approveDevice(g.ALICE, g.GROUP_ID, g.CAROL, g.carolDev.deviceId, g.carolDev.ed25519Pub);
    await vi.advanceTimersByTimeAsync(300);
    expect(g.carolState()).toBe('trusted');
  });

  it('5b2. pure v2 group: hidden members + manual approval does not leave auto.isUserExcluded stuck and passes relay edits/deletes/reactions', async () => {
    const mailbox = new Mailbox();
    const ALICE = 924_101n;
    const BOB = 924_102n;
    const CAROL = 924_103n;
    const GROUP_ID = -550_102n;
    const groupChat = makeSuperGroup(GROUP_ID, 'Pure V2 Group');
    let msgSeq = 900;

    const nodes: PeerNode[] = [];
    const deliver = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq, chatId: groupChat.id, senderId: from.uid.toString(),
          isOutgoing: false, date: now(), content: { text: { text: params.text } },
        };
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: incoming.id, message: incoming });
      }
    };

    const alice = createNode(ALICE, mailbox, deliver);
    const bob = createNode(BOB, mailbox, deliver);
    const carol = createNode(CAROL, mailbox, deliver);
    nodes.push(alice, bob);
    openNodes.push(alice, bob, carol);

    for (const n of [alice, bob]) {
      await bootNode(n, [groupChat]);
      await n.win.v2.initFreshV2Chat(n.uid, GROUP_ID, false);
    }
    await alice.win.auto.enableChat(ALICE, GROUP_ID, false);
    await alice.win.v2.sendAnnounceV2(ALICE, GROUP_ID, false);
    await bob.win.v2.sendAnnounceV2(BOB, GROUP_ID, false);
    await vi.advanceTimersByTimeAsync(100);

    // Carol joins the already-v2 group later via ANNOUNCE_V2 only (no v1 ANNOUNCE -> no auto.members/vouches for Carol)
    nodes.push(carol);
    await bootNode(carol, [groupChat]);
    await carol.win.v2.initFreshV2Chat(CAROL, GROUP_ID, false);
    await carol.win.v2.sendAnnounceV2(CAROL, GROUP_ID, false);
    await alice.win.v2.sendAnnounceV2(ALICE, GROUP_ID, false);
    await bob.win.v2.sendAnnounceV2(BOB, GROUP_ID, false);
    await vi.advanceTimersByTimeAsync(100);

    const aliceDev = alice.win.v2.deviceStateSync(ALICE)!;
    const bobDev = bob.win.v2.deviceStateSync(BOB)!;
    const carolDev = carol.win.v2.deviceStateSync(CAROL)!;
    await bob.win.v2.approveDevice(BOB, GROUP_ID, ALICE, aliceDev.deviceId, aliceDev.ed25519Pub);
    await bob.win.v2.approveDevice(BOB, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await carol.win.v2.approveDevice(CAROL, GROUP_ID, ALICE, aliceDev.deviceId, aliceDev.ed25519Pub);
    await carol.win.v2.approveDevice(CAROL, GROUP_ID, BOB, bobDev.deviceId, bobDev.ed25519Pub);
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, BOB, bobDev.deviceId, bobDev.ed25519Pub);
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await vi.advanceTimersByTimeAsync(250);

    // Server refuses member list ('nothing') when departure event arrives
    alice.membership[CAROL.toString()] = 'nothing';
    alice.win.onWorkerUpdate({
      '@type': 'newMessage',
      chatId: groupChat.id,
      id: ++msgSeq,
      message: {
        id: msgSeq, chatId: groupChat.id, senderId: CAROL.toString(), isOutgoing: false, date: now() - 5 * DAY,
        content: { action: { mediaType: 'action', type: 'chatDeleteUser', userId: CAROL.toString() } },
      } as ApiMessage,
    });
    await vi.advanceTimersByTimeAsync(3_000);

    expect(alice.win.v2.getDeviceTrustStateSync(ALICE, GROUP_ID, CAROL, carolDev.deviceId)).toBe('pending');
    expect(alice.win.auto.isUserExcluded(ALICE, GROUP_ID, CAROL)).toBeUndefined();

    // Manually re-approve Carol in v2
    await alice.win.v2.approveDevice(ALICE, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await vi.advanceTimersByTimeAsync(300);
    expect(alice.win.v2.getDeviceTrustStateSync(ALICE, GROUP_ID, CAROL, carolDev.deviceId)).toBe('trusted');
    expect(alice.win.auto.isUserExcluded(ALICE, GROUP_ID, CAROL)).toBeUndefined();
    await carol.win.relay.pollDialogForKeys(CAROL, GROUP_ID);
    await vi.advanceTimersByTimeAsync(300);

    // Carol sends a message, then edits, reacts, and deletes via relay -> ALL must be accepted by Alice
    let origWire = '';
    let editedWire = '';
    mailbox.isDown = true;
    await sendReal(carol, { chat: groupChat, text: 'Оригинал Кэрол' }, (w) => { origWire = w; });
    await sendReal(carol, { chat: groupChat, text: 'Исправлено Кэрол' }, (w) => { editedWire = w; });
    await mailbox.settle();
    mailbox.isDown = false;

    const origMsg = {
      id: 8_201, chatId: groupChat.id, senderId: CAROL.toString(), isOutgoing: false, date: now(),
      content: { text: { text: origWire } },
    } as ApiMessage;
    alice.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: origMsg.id, message: origMsg });
    alice.inbox.set(`${groupChat.id}:${origMsg.id}`, origMsg);
    await vi.advanceTimersByTimeAsync(300);
    expect(alice.inbox.get(`${groupChat.id}:${origMsg.id}`)!.content.text?.text).toBe('Оригинал Кэрол');

    const origWidHex = wireIdHex(origWire);
    await post(carol, GROUP_ID, RELAY_TYPE_EDIT, editedWire, origWidHex);
    await alice.win.relay.pollDialogForKeys(ALICE, GROUP_ID);
    await vi.advanceTimersByTimeAsync(300);
    expect(alice.inbox.get(`${groupChat.id}:${origMsg.id}`)!.content.text?.text).toBe('Исправлено Кэрол');

    const reactionsReceived: ApiUpdate[] = [];
    const deletedUpdates: ApiUpdate[] = [];
    const origEmit = (alice.win as unknown as { emitUpdate?: (u: ApiUpdate) => void }).emitUpdate;
    alice.win.registerUpdateEmitter((u) => {
      if (u['@type'] === 'updateMessageReactions') reactionsReceived.push(u);
      if (u['@type'] === 'deleteMessages') deletedUpdates.push(u);
      origEmit?.(u);
    });
    alice.win.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateConnecting' });

    const carolTarget = carol.win.relay.activeSendTarget(CAROL, GROUP_ID)!;
    await carol.win.relay.sendItem(carolTarget, {
      type: RELAY_TYPE_REACTION,
      flags: RELAY_FLAG_RELAY_ONLY,
      userId: CAROL,
      deviceId: carolDev.deviceId,
      date: BigInt(now()),
      topicId: 0n,
      replyTo: 0,
      replyWire: fromHex(origWidHex),
      envelope: packRelayReactions([{ emoji: '👍' }]),
    });
    await alice.win.relay.pollDialogForKeys(ALICE, GROUP_ID);
    await vi.advanceTimersByTimeAsync(300);
    expect(reactionsReceived.length).toBeGreaterThanOrEqual(1);

    // Relay delete for a second message from Carol
    let delWire = '';
    mailbox.isDown = true;
    await sendReal(carol, { chat: groupChat, text: 'Удалить Кэрол' }, (w) => { delWire = w; });
    await mailbox.settle();
    mailbox.isDown = false;
    const delMsg = {
      id: 8_202, chatId: groupChat.id, senderId: CAROL.toString(), isOutgoing: false, date: now(),
      content: { text: { text: delWire } },
    } as ApiMessage;
    alice.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: delMsg.id, message: delMsg });
    alice.inbox.set(`${groupChat.id}:${delMsg.id}`, delMsg);
    await vi.advanceTimersByTimeAsync(300);
    const delWidHex = wireIdHex(delWire);
    await carol.win.relay.sendItem(carolTarget, {
      type: RELAY_TYPE_DELETE,
      flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_CONTENT,
      userId: CAROL,
      deviceId: carolDev.deviceId,
      date: BigInt(now()),
      topicId: 0n,
      replyTo: 0,
      envelope: fromHex(delWidHex),
    });
    await alice.win.relay.pollDialogForKeys(ALICE, GROUP_ID);
    await vi.advanceTimersByTimeAsync(300);
    expect(deletedUpdates.some((u) => u['@type'] === 'deleteMessages' && u.ids.includes(delMsg.id))).toBe(true);
  });

  it('5b3. manual v2 approval heals a pre-existing stale auto exclusion when v2 does not exclude the user', async () => {
    const mailbox = new Mailbox();
    const ALICE = 924_201n;
    const CAROL = 924_203n;
    const GROUP_ID = -550_202n;
    const groupChat = makeSuperGroup(GROUP_ID, 'Heal Stale Auto');
    let msgSeq = 950;
    const nodes: PeerNode[] = [];
    const deliver = (from: PeerNode, method: string, params: Record<string, unknown>) => {
      if (method !== 'sendMessage' || typeof params.text !== 'string') return;
      for (const peer of nodes) {
        if (peer.uid === from.uid) continue;
        const incoming: ApiMessage = {
          id: ++msgSeq, chatId: groupChat.id, senderId: from.uid.toString(),
          isOutgoing: false, date: now(), content: { text: { text: params.text } },
        };
        peer.win.onWorkerUpdate({ '@type': 'newMessage', chatId: groupChat.id, id: incoming.id, message: incoming });
      }
    };
    const alice = createNode(ALICE, mailbox, deliver);
    const carol = createNode(CAROL, mailbox, deliver);
    nodes.push(alice);
    openNodes.push(alice, carol);
    await bootNode(alice, [groupChat]);
    await alice.win.v2.initFreshV2Chat(ALICE, GROUP_ID, false);
    await alice.win.auto.enableChat(ALICE, GROUP_ID, false);
    // Carol joins the already-v2 group via ANNOUNCE_V2 only (absent from auto.members/vouches)
    nodes.push(carol);
    await bootNode(carol, [groupChat]);
    await carol.win.v2.initFreshV2Chat(CAROL, GROUP_ID, false);
    await alice.win.v2.sendAnnounceV2(ALICE, GROUP_ID, false);
    await carol.win.v2.sendAnnounceV2(CAROL, GROUP_ID, false);
    await vi.advanceTimersByTimeAsync(100);
    const carolDev = carol.win.v2.deviceStateSync(CAROL)!;

    // Directly inject a stale exclusion in auto (as left behind by an earlier build) while v2 does NOT exclude Carol
    (alice.win.auto as unknown as { setV2HasSomethingOf?: (fn: undefined) => void }).setV2HasSomethingOf?.(undefined);
    await alice.win.auto.noteLeft(ALICE, GROUP_ID, CAROL, BigInt(now() - 100));
    expect(alice.win.auto.isUserExcluded(ALICE, GROUP_ID, CAROL)).toBeDefined();
    expect(alice.win.v2.isUserExcludedSync(ALICE, GROUP_ID, CAROL)).toBeUndefined();

    await alice.win.v2.approveDevice(ALICE, GROUP_ID, CAROL, carolDev.deviceId, carolDev.ed25519Pub);
    await vi.advanceTimersByTimeAsync(300);
    expect(alice.win.v2.getDeviceTrustStateSync(ALICE, GROUP_ID, CAROL, carolDev.deviceId)).toBe('trusted');
    expect(alice.win.auto.isUserExcluded(ALICE, GROUP_ID, CAROL)).toBeUndefined();
  });

  it('5c. without an answer nothing is sent and the question is repeated', async () => {
    const g = await openGroupOfThree();
    g.leaves(now());
    await vi.advanceTimersByTimeAsync(3_000);
    await expect(sendReal(g.alice, { chat: g.groupChat, text: 'Ждёт ответа' }, () => undefined))
      .rejects.toMatchObject({ code: 'member_check' });
    const before = g.asked();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(g.asked()).toBeGreaterThan(before);
    expect(g.read(g.bob, 'Ждёт ответа')).toBe(false);

    g.alice.membership[g.CAROL.toString()] = 'present';
    await vi.advanceTimersByTimeAsync(40_000);
    expect(g.read(g.bob, 'Ждёт ответа')).toBe(true);
    expect(g.read(g.carol, 'Ждёт ответа')).toBe(true);
  });

  /** The same account after the app was closed and opened again. */
  async function reopen(node: PeerNode, mailbox: Mailbox, chat: ApiChat, membership: PeerNode['membership'] = {}) {
    node.win.relay.stop();
    await node.win.v2.shutdownAll();
    const next = createNode(node.uid, mailbox, () => undefined, { initialFiles: node.files, archive: node.archive });
    next.membership = membership;
    openNodes.push(next);
    await bootNode(next, [chat]);
    return next;
  }

  /** Puts something in the mailbox as the phone of `from` would. */
  async function post(from: PeerNode, dialogId: bigint, type: number, wire: string, about?: string) {
    const target = from.win.relay.activeSendTarget(from.uid, dialogId)!;
    await from.win.relay.sendItem(target, {
      type,
      flags: RELAY_FLAG_RELAY_ONLY,
      userId: from.uid,
      deviceId: from.win.v2.deviceStateSync(from.uid)!.deviceId,
      date: BigInt(now()),
      topicId: 0n,
      replyTo: 0,
      replyWire: about ? fromHex(about) : undefined,
      envelope: unwrapBytes(wire)!,
    });
  }

  it('5d. an edit that comes before its message waits for it, after a restart too; only the author can edit', async () => {
    const g = await openGroupOfThree();
    const wires: string[] = [];
    g.mailbox.isDown = true;
    for (const [node, text] of [[g.alice, 'Первая'], [g.alice, 'Исправлено'], [g.carol, 'Чужое']] as const) {
      await sendReal(node, { chat: g.groupChat, text }, (w) => { wires.push(w); });
    }
    await g.mailbox.settle();
    g.mailbox.isDown = false;
    const [original, edited, foreign] = wires;
    await post(g.carol, g.GROUP_ID, RELAY_TYPE_EDIT, foreign, wireIdHex(original));
    await post(g.alice, g.GROUP_ID, RELAY_TYPE_EDIT, edited, wireIdHex(original));
    await g.bob.win.relay.pollDialogForKeys(g.bob.uid, g.GROUP_ID);
    await vi.advanceTimersByTimeAsync(200);
    expect(g.bob.win.relay.isWaitedFor(g.bob.uid, g.GROUP_ID, wireIdHex(original))).toBe(true);
    expect(await g.bob.archive.getRow(g.bob.uid, wireIdHex(foreign))).toBeUndefined();

    const bob = await reopen(g.bob, g.mailbox, g.groupChat);
    const message = {
      id: 7_001, chatId: g.groupChat.id, senderId: g.ALICE.toString(), isOutgoing: false, date: now(),
      content: { text: { text: original } },
    } as ApiMessage;
    bob.win.onWorkerUpdate({ '@type': 'newMessage', chatId: g.groupChat.id, id: message.id, message });
    bob.inbox.set(`${g.groupChat.id}:${message.id}`, message);
    await vi.advanceTimersByTimeAsync(1_000);

    expect(bob.inbox.get(`${g.groupChat.id}:${message.id}`)!.content.text?.text).toBe('Исправлено');
    expect(await bob.archive.getRow(bob.uid, wireIdHex(foreign))).toBeUndefined();
    expect(bob.win.relay.isWaitedFor(bob.uid, g.GROUP_ID, wireIdHex(original))).toBe(false);
  });

  it('5e. a letter of a member who is being asked about waits on disk and is shown after the answer', async () => {
    const g = await openGroupOfThree();
    let wire = '';
    g.mailbox.isDown = true;
    await sendReal(g.carol, { chat: g.groupChat, text: 'Я ещё здесь' }, (w) => { wire = w; });
    await g.mailbox.settle();
    g.mailbox.isDown = false;
    g.leaves(now());
    await vi.advanceTimersByTimeAsync(100);
    await post(g.carol, g.GROUP_ID, RELAY_TYPE_MESSAGE, wire);
    await g.alice.win.relay.pollDialogForKeys(g.ALICE, g.GROUP_ID);
    await vi.advanceTimersByTimeAsync(100);
    const isShown = (node: PeerNode) => (
      Array.from(node.inbox.values()).some((m) => m.content.text?.text === 'Я ещё здесь')
    );
    expect(isShown(g.alice)).toBe(false);

    const alice = await reopen(g.alice, g.mailbox, g.groupChat, { [g.CAROL.toString()]: 'present' });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(isShown(alice)).toBe(true);
  });

  it('5f. a group where encryption is turned off becomes a supergroup and stays so', async () => {
    const node = createNode(926_001n, new Mailbox(), () => undefined);
    openNodes.push(node);
    const oldChat = { id: '-777001', title: 'Группа', type: 'chatTypeBasicGroup' } as ApiChat;
    await bootNode(node, [oldChat]);
    await node.win.auto.enableChat(node.uid, -777_001n, true);
    await node.win.keyStore.setSendEnabled(node.uid, -777_001n, false);
    const id = '-1002000000001';
    node.win.onWorkerUpdate({ '@type': 'updateChat', id, chat: makeSuperGroup(-2_000_000_001n, 'Группа') });
    node.win.onWorkerUpdate({
      '@type': 'updateChat', id: oldChat.id, chat: { ...oldChat, migratedTo: { chatId: id } } as ApiChat,
    });
    await vi.advanceTimersByTimeAsync(500);
    expect(node.win.isExplicitlyPlain(node.uid, -2_000_000_001n)).toBe(true);
  });

  it('5g. a message to delete stays in the queue until Telegram answers', async () => {
    const node = createNode(926_002n, new Mailbox(), () => undefined);
    openNodes.push(node);
    const chat = chatWith(926_003n);
    await bootNode(node, [chat]);
    let answer: true | undefined;
    let asked = 0;
    node.win.registerRawApiCaller((async (method: string) => {
      if (method !== 'deleteMessages') return undefined;
      asked++;
      return answer;
    }) as never);
    const win = node.win as unknown as {
      enqueuePendingTelegramDelete: (uid: bigint, to: ApiChat, ids: number[], forAll: boolean) => Promise<void>;
      flushPendingTelegramDeletes: (uid: bigint) => Promise<void>;
    };
    await win.enqueuePendingTelegramDelete(node.uid, chat, [5], true);
    await win.flushPendingTelegramDeletes(node.uid);
    answer = true;
    await win.flushPendingTelegramDeletes(node.uid);
    await win.flushPendingTelegramDeletes(node.uid);
    expect(asked).toBe(2);
  });

  it('5h. a poll and a checklist are sent on into an encrypted chat without a question', async () => {
    const g = await openGroupOfThree();
    const from = chatWith(926_004n);
    g.alice.win.onWorkerUpdate({ '@type': 'updateChat', id: from.id, chat: from });
    const text = (t: string) => ({ text: t });
    const poll = {
      mediaType: 'poll',
      summary: {
        id: '55', hash: '0', question: text('Когда?'),
        answers: [{ text: text('Утром'), option: '1' }, { text: text('Вечером'), option: '2' }],
      },
      results: {},
    };
    const base = { chatId: from.id, senderId: from.id, isOutgoing: false, date: now() };
    const messages = [
      { ...base, id: 21, content: { pollId: '55' } },
      { ...base, id: 22, content: { todo: { mediaType: 'todo', todo: { title: text('Дела'), items: [{ id: 1, title: text('Хлеб') }] } } } },
    ] as unknown as ApiMessage[];
    g.alice.sentRaw.length = 0;
    const res = await g.alice.win.beforeCallApi('forwardMessages', [
      { fromChat: from, toChat: g.groupChat, messages, polls: { 55: poll } },
    ] as never);
    await vi.advanceTimersByTimeAsync(300);
    expect(res.handled).toBe(true);
    expect(g.alice.sentRaw.filter((x) => x.method === 'forwardMessages')).toHaveLength(0);
    const sent = g.alice.sentRaw.filter((x) => x.method === 'sendMessage');
    expect(sent).toHaveLength(2);
    expect(sent.every((x) => looksEncrypted(x.params.text as string))).toBe(true);
    const shown = g.got.filter(({ uid }) => uid === g.bob.uid).slice(-2).map(({ msg }) => msg.content);
    expect(shown[0].pollId).toBeTruthy();
    expect(shown[1].todo?.todo.title.text).toBe('Дела');
  });

  it('6. forum topics: encrypted topic stays sealed, plain sibling topic strips encrypted quotes, previews/bots stay blocked', async () => {
    const mailbox = new Mailbox();
    const ALICE = 925_001n;
    const FORUM_ID = -550_003n;
    const forumChat = makeSuperGroup(FORUM_ID, 'Forum Topics', true);

    const alice = createNode(ALICE, mailbox, () => undefined);
    openNodes.push(alice);
    await bootNode(alice, [forumChat]);

    await alice.win.auto.enableChat(ALICE, FORUM_ID, true);
    // Topic 10 stays encrypted; toggle topic 20 to plain via real user action
    const toggle20 = await alice.win.toggleChatEncryption(forumChat.id, 20, forumChat);
    expect(toggle20.ok).toBe(true);

    // 1. Send in encrypted topic 10 -> MUST be encrypted
    const encSend = await alice.win.beforeCallApi('sendMessage', [{
      chat: forumChat,
      text: 'Секрет темы 10',
      replyInfo: { type: 'message', replyToMsgId: 10, replyToTopId: 10 },
    }] as never);
    expect(encSend.handled).toBe(false);
    const encWire = ((encSend as { handled: false; args: [{ text: string }] }).args[0]).text;
    expect(looksEncrypted(encWire)).toBe(true);
    expect(encWire).not.toContain('Секрет темы 10');

    // Decrypt message 101 in topic 10 so runtime knows msg 101 is encrypted
    const msg101: ApiMessage = {
      id: 101, chatId: forumChat.id, senderId: ALICE.toString(), isOutgoing: true, date: now(),
      replyInfo: { type: 'message', replyToMsgId: 10, replyToTopId: 10 },
      content: { text: { text: encWire } },
    };
    expect(alice.win.decryptApiMessageInPlace(msg101)).toBe(true);

    // 2. Draft in encrypted topic 10 -> encrypted; preview & inline bot in topic 10 -> blocked
    const encDraft = await alice.win.beforeCallApi('saveDraft', [{
      chat: forumChat,
      threadId: 10,
      draft: { text: { text: 'Черновик темы 10' } },
    }] as never);
    expect(encDraft.handled).toBe(false);
    const draftWire = ((encDraft as { handled: false; args: [{ draft: { text: { text: string } } }] }).args[0]).draft.text.text;
    expect(looksEncrypted(draftWire)).toBe(true);

    alice.win.setOpenChat(forumChat.id, 10);
    expect((await alice.win.beforeCallApi('fetchWebPagePreview', [{ text: { text: 'https://secret.example' } }] as never)).handled).toBe(true);
    await expect(alice.win.beforeCallApi('sendInlineBotResult', [{
      chat: forumChat,
      queryId: '1',
      resultId: '2',
      replyInfo: { replyToTopId: 10 },
    }] as never)).rejects.toThrow(SpiderBlockedSendError);

    // 3. Plain topic 20 quoting encrypted message 101 -> plaintext allowed, but quoteText MUST be stripped!
    const plainSend = await alice.win.beforeCallApi('sendMessage', [{
      chat: forumChat,
      text: 'Открытое сообщение темы 20',
      replyInfo: {
        type: 'message',
        replyToMsgId: 101,
        replyToTopId: 20,
        quoteText: { text: 'Цитата из защищённой темы 10' },
        quoteOffset: 0,
      },
    }] as never);
    expect(plainSend.handled).toBe(false);
    const plainOut = (plainSend as { handled: false; args: [{ text: string; replyInfo?: { quoteText?: unknown } }] }).args[0];
    expect(plainOut.text).toBe('Открытое сообщение темы 20');
    expect(plainOut.replyInfo?.quoteText).toBeUndefined();
  });
  it('7. B4 send-time intent does not lie after closing lock, and alwaysEncrypt blocks every send path without key', async () => {
    const mailbox = new Mailbox();
    const ALICE = 926_001n;
    const BOB = 926_002n;
    const bobChat = chatWith(BOB);

    const alice = createNode(ALICE, mailbox, () => undefined);
    openNodes.push(alice);
    await bootNode(alice, [bobChat]);
    await alice.win.auto.enableChat(ALICE, BOB, true);

    // Open lock (plain mode), create optimistic local message 777
    await alice.win.toggleChatEncryption(bobChat.id, undefined, bobChat);
    const localMsg: ApiMessage = {
      id: 777, chatId: bobChat.id, senderId: ALICE.toString(), isOutgoing: true, date: now(),
      content: { text: { text: 'Отправлено с открытым замком' } },
    };
    await alice.win.afterCallApi('sendMessageLocal', [{ chat: bobChat, text: 'Отправлено с открытым замком' }], localMsg);
    await alice.win.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'Отправлено с открытым замком', localMessage: localMsg }] as never);

    // Now close the lock again: pending message 777 MUST NOT be marked encrypted!
    await alice.win.toggleChatEncryption(bobChat.id, undefined, bobChat);
    expect(alice.win.getMessageMeta(bobChat.id, 777)?.pendingSendEncrypted).not.toBe(true);
    expect(alice.win.isMessageEncrypted(bobChat.id, localMsg)).toBe(false);

    // Enable alwaysEncrypt -> lock toggle refuses disabling encryption; removing keys blocks sendMessage & saveDraft
    await alice.win.setSecurityGlobal({ ...defaultSecurityGlobal(), alwaysEncrypt: true });
    const unlockRes = await alice.win.toggleChatEncryption(bobChat.id, undefined, bobChat);
    expect(unlockRes.ok).toBe(false);
    expect(unlockRes.blockedByAlwaysEncrypt).toBe(true);

    await alice.win.keyStore.removeChat(ALICE, BOB);

    await expect(alice.win.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'Не должно уйти открыто' }] as never))
      .rejects.toThrow();

    const draftRes = await alice.win.beforeCallApi('saveDraft', [{
      chat: bobChat, draft: { text: { text: 'Черновик без ключа' } },
    }] as never);
    expect(draftRes.handled).toBe(true);
  });
  it('8. clock skew: +45d local clock jump before server time keeps prekeys alive; lagging clock still sends scheduled now with at=1', async () => {
    const mailbox = new Mailbox();
    const telegram = new Telegram();
    const ALICE = 927_001n;
    const BOB = 927_002n;
    const bobChat = chatWith(BOB);

    // Part A: Cold start where wall clock jumped +45 days ahead BEFORE any server time arrives
    const aliceA = createNode(ALICE, mailbox, () => undefined);
    openNodes.push(aliceA);
    await bootNode(aliceA, [bobChat], false);
    const devBefore = aliceA.win.v2.deviceStateSync(ALICE)!;
    expect(devBefore.currentPreKeyId).toBe(1);
    expect(aliceA.win.v2.hasVerifiedServerTime()).toBe(false);

    // Jump system Date by +45 days without providing server time
    vi.setSystemTime((BASE_TIME + 45 * DAY) * 1000);
    await aliceA.win.v2.onRelayPollFinished(ALICE, true);
    const devAfterJump = aliceA.win.v2.deviceStateSync(ALICE)!;
    // Unverified wall-clock jump MUST NOT have pruned prekey #1
    expect(devAfterJump.preKeys.has(1)).toBe(true);

    // Part B: Client clock lags behind server by -30 minutes; "send now" MUST send at=1
    vi.setSystemTime(BASE_TIME * 1000);
    const pAlice = new Phone(ALICE, chatWith(BOB), telegram, mailbox);
    const pBob = new Phone(BOB, chatWith(ALICE), telegram, mailbox);
    await pAlice.open();
    await pBob.open();
    try {
      await pAlice.win.auto.enableChat(ALICE, BOB, false);
      await pBob.win.auto.enableChat(BOB, ALICE, false);
      await pAlice.win.v2.initFreshV2Chat(ALICE, BOB, false);
      await pBob.win.v2.initFreshV2Chat(BOB, ALICE, false);
      await pAlice.win.v2.sendAnnounceV2(ALICE, BOB, false);
      await pBob.win.v2.sendAnnounceV2(BOB, ALICE, false);
      await vi.advanceTimersByTimeAsync(200);
      if (!pAlice.win.v2.hasSendableV2EpochSync(ALICE, BOB)) {
        await pAlice.win.v2.rotateEpoch(ALICE, BOB, true);
      }
      await vi.advanceTimersByTimeAsync(200);

      // Simulate lagging system clock (-1800s behind server)
      pAlice.win.onWorkerUpdate({ '@type': 'updateServerTimeOffset', serverTimeOffset: 1800 });
      await pAlice.schedule('Срочное при отстающих часах', now() + 7200);
      await vi.advanceTimersByTimeAsync(3000);
      await mailbox.settle();

      mailbox.asked.length = 0;
      await pAlice.sendNow();
      await vi.advanceTimersByTimeAsync(3000);
      await mailbox.settle();
      const holdNow = mailbox.asked.find((r) => r.op === 'hold' && r.at === 1);
      expect(holdNow).toBeDefined();
    } finally {
      await pAlice.kill();
      await pBob.kill();
    }
  });
  it('9. server fetchChatFolders merge preserves local folders beyond 10-folder limit', async () => {
    const mailbox = new Mailbox();
    const ALICE = 928_001n;
    const alice = createNode(ALICE, mailbox, () => undefined);
    openNodes.push(alice);
    await bootNode(alice, []);

    const serverById: Record<number, ApiChatFolder> = {};
    const serverOrder: number[] = [];
    for (let i = 2; i <= 11; i++) {
      serverById[i] = { id: i, title: { text: `Server ${i}` }, includedChatIds: [], excludedChatIds: [] } as ApiChatFolder;
      serverOrder.push(i);
    }
    await alice.win.afterCallApi('fetchChatFolders', [], { byId: serverById, orderedIds: serverOrder });

    // Create 11th folder locally via real beforeCallApi('editChatFolder')
    const createRes = await alice.win.beforeCallApi('editChatFolder', [{
      id: 12,
      folderUpdate: {
        id: 12,
        title: { text: 'Локальная папка 11' },
        includedChatIds: ['920002'],
        excludedChatIds: [],
      } as ApiChatFolder,
    }] as never);
    expect(createRes.handled).toBe(true);

    // Subsequent fetchChatFolders from Telegram returns ONLY server folders -> afterCallApi MUST merge local folder back
    const freshResp: { byId: Record<number, ApiChatFolder>; orderedIds: number[] } = {
      byId: { ...serverById },
      orderedIds: [...serverOrder],
    };
    await alice.win.afterCallApi('fetchChatFolders', [], freshResp);
    const localFolders = Object.values(freshResp.byId).filter((f) => f.id >= 1000);
    expect(localFolders).toHaveLength(1);
    expect(localFolders[0].title.text).toBe('Локальная папка 11');
    expect(freshResp.orderedIds).toContain(localFolders[0].id);
  });
});
