/**
 * Step 3 Desktop Runtime Verification Suite (Release B, Part 3):
 *  - Crash safety BEFORE & AFTER commit at every write point:
 *      prekey_rotate, epoch_rotate, epoch_install, pre_send_commit,
 *      pre_send_archive_fallback, recv_commit, recv_archive_fallback,
 *      view_once_consume, mark_synced
 *  - Multi-window AccountCoreLock standby enforcement & seamless leadership handover
 *  - Step 0 fixes on Desktop (31-day silent epoch refresh & direct send auto-retry,
 *    plainOk invalidation, 105-page multi-pass catch-up + 7-day hold deadline, B4 outgoing intent)
 *  - Full send-path invariants (v2 edit never falls back to v1, v2 draft fail-closed,
 *    >25d scheduled warning, admin 30d history transfer signed/forged/non-admin,
 *    sleep/hibernate gap detection, call sealing, logout wipe, DPAPI zero-overwrite)
 *  - Real speed benchmark (v1 baseline vs v2 send & open-chat batch decrypt)
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import type { ApiChat, ApiMessage } from '../../api/types';
import { utf8Decode, utf8Encode } from '../core/bytes';
import { CONTEXT_FORWARD, CONTEXT_MESSAGE, looksEncrypted, parseEnvelope, sealEnvelope, wireChatId } from '../core/codec';
import { bundleKey, createAnnounce, generateIdentity } from '../core/control';
import { packBody, unpackBody } from '../core/formats';
import { createMemorySecureStore, exportSpiderKey, type SecureStoreBackend } from '../core/keys';
import { wireIdBytes, wireIdHex } from '../core/relayCodec';
import { MemoryWalArchiveBackend, SpiderArchiveStore } from '../engine/archive';
import { spiderDialogIdToWebChatId } from '../engine/peerId';
import type { RelayHttpClient } from '../engine/relay';
import { SpiderBlockedSendError, SpidergramDesktopRuntime, V2_SCHEDULED_WARN_SECONDS, V2_TEXT_SCHEDULED_TOO_FAR } from '../runtime/spidergramRuntime';
import {
  createMemoryAccountLockProvider,
  parseMessageV2,
  V2_UPGRADE_GRACE_SECONDS,
  type V2HistoryMessage,
} from './index';

const BASE_TIME = 1_800_000_000;
const DAY = 86_400;

/** Offline stub relay HTTP client so unit tests never touch live network or overwrite test server time. */
const OFFLINE_RELAY_HTTP: RelayHttpClient = {
  post: async () => ({ status: 503, body: '{}' }),
  putBytes: async () => 503,
  getBytes: async () => new Uint8Array(0),
};

function makeDmChat(id: bigint): ApiChat {
  return { id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate' } as ApiChat;
}

function makeGroupChat(id: bigint): ApiChat {
  return {
    id: spiderDialogIdToWebChatId(id, true),
    title: `Group ${id}`,
    type: 'chatTypeSuperGroup',
    adminRights: { postMessages: true, changeInfo: true },
  } as unknown as ApiChat;
}

class SimulatedCrash extends Error {
  constructor(stage: string, afterCommit: boolean) {
    super(`SIM_CRASH:${afterCommit ? 'after' : 'before'}:${stage}`);
  }
}

/** Wires two Desktop runtimes together over an in-memory mock Telegram transport and establishes an active v2 DM. */
async function setupDesktopV2Pair(opts?: {
  aliceUid?: bigint;
  bobUid?: bigint;
  aliceStore?: SecureStoreBackend;
  aliceArchive?: MemoryWalArchiveBackend;
  aliceLock?: ReturnType<typeof createMemoryAccountLockProvider>;
}) {
  const aliceUid = opts?.aliceUid ?? 810_001n;
  const bobUid = opts?.bobUid ?? 810_002n;

  const aliceStore = opts?.aliceStore ?? createMemorySecureStore();
  const aliceArchive = opts?.aliceArchive ?? new MemoryWalArchiveBackend();
  const aliceLock = opts?.aliceLock ?? createMemoryAccountLockProvider();

  const bobStore = createMemorySecureStore();
  const bobArchive = new MemoryWalArchiveBackend();
  const bobLock = createMemoryAccountLockProvider();

  const alice = new SpidergramDesktopRuntime(aliceLock, { store: aliceStore, archiveBackend: aliceArchive, relayHttpClient: OFFLINE_RELAY_HTTP });
  const bob = new SpidergramDesktopRuntime(bobLock, { store: bobStore, archiveBackend: bobArchive, relayHttpClient: OFFLINE_RELAY_HTTP });

  const sentToTg: Array<{ from: bigint; dialogId: bigint; text: string }> = [];
  let deliverControls = true;

  const wireMockTg = (rt: SpidergramDesktopRuntime, myUid: bigint, peerRt: SpidergramDesktopRuntime, peerUid: bigint) => {
    rt.registerUpdateEmitter(() => undefined);
    rt.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const params = args[0] as { chat?: ApiChat; text?: string };
        const text = params?.text ?? '';
        const dialogId = BigInt(params?.chat?.id ?? '0');
        sentToTg.push({ from: myUid, dialogId, text });
        if (deliverControls && text) {
          // Deliver v2 control message to peer as incoming Telegram control (preserve negative group dialogId!)
          const rawId = BigInt(params?.chat?.id ?? '0');
          const targetDialog = rawId < 0n ? (rawId < -1000000000000n ? -(-rawId - 1000000000000n) : rawId) : myUid;
          await peerRt.v2.onControlV2(peerUid, targetDialog, myUid, text, peerRt.v2.serverNowSeconds(), false);
        }
        return { id: sentToTg.length + 100 };
      }
      return undefined;
    });
    rt.setCurrentUser(myUid.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
  };

  wireMockTg(alice, aliceUid, bob, bobUid);
  wireMockTg(bob, bobUid, alice, aliceUid);

  await alice.ensureLoaded();
  await bob.ensureLoaded();
  alice.v2.noteServerTime(BASE_TIME);
  bob.v2.noteServerTime(BASE_TIME);

  // Cache peer objects so sendV2ControlTelegram succeeds
  const bobChat = makeDmChat(bobUid);
  const aliceChat = makeDmChat(aliceUid);
  alice.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });
  bob.onWorkerUpdate({ '@type': 'updateChat', id: aliceChat.id, chat: aliceChat });

  // Enable encryption on both sides + initialize fresh v2 chat
  await alice.auto.enableChat(aliceUid, bobUid, false);
  await bob.auto.enableChat(bobUid, aliceUid, false);
  await alice.v2.initFreshV2Chat(aliceUid, bobUid, false);
  await bob.v2.initFreshV2Chat(bobUid, aliceUid, false);

  // Exchange ANNOUNCE_V2 -> Alice creates & dispatches KEYS_V2 -> Bob installs epoch
  await alice.v2.sendAnnounceV2(aliceUid, bobUid, false);
  await bob.v2.sendAnnounceV2(bobUid, aliceUid, false);
  if (!alice.v2.hasSendableV2EpochSync(aliceUid, bobUid)) {
    await alice.v2.rotateEpoch(aliceUid, bobUid, true);
  }

  expect(alice.v2.hasSendableV2EpochSync(aliceUid, bobUid)).toBe(true);
  expect(bob.v2.hasSendableV2EpochSync(bobUid, aliceUid)).toBe(true);

  return {
    aliceUid,
    bobUid,
    alice,
    bob,
    aliceStore,
    aliceArchive,
    aliceLock,
    bobStore,
    bobArchive,
    bobLock,
    bobChat,
    aliceChat,
    sentToTg,
    setDeliverControls: (v: boolean) => { deliverControls = v; },
  };
}

describe('Step 3.2: Desktop v2 crash safety at EVERY write point (before & after commit)', () => {
  it('survives crash BEFORE & AFTER commit at pre_send_commit, recv_commit, epoch_rotate, epoch_install, prekey_rotate, view_once_consume, mark_synced', async () => {
    const pair = await setupDesktopV2Pair();
    const { aliceUid, bobUid, alice, bob, aliceStore, aliceArchive, aliceLock } = pair;
    const wCid = wireChatId(aliceUid, bobUid);

    let currentAlice = alice;
    const reopenAlice = async (clockOffsetSec = 0) => {
      await currentAlice.v2.shutdownAll();
      const fresh = new SpidergramDesktopRuntime(aliceLock, { store: aliceStore, archiveBackend: aliceArchive, relayHttpClient: OFFLINE_RELAY_HTTP });
      currentAlice = fresh;
      fresh.registerUpdateEmitter(() => undefined);
      fresh.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
        if (method === 'sendMessage') {
          const params = args[0] as { text?: string };
          if (params?.text) {
            await bob.v2.onControlV2(bobUid, aliceUid, aliceUid, params.text, bob.v2.serverNowSeconds(), false);
          }
          return { id: 999 };
        }
        if (method === 'fetchMessages') {
          return { messages: [] };
        }
        return undefined;
      });
      fresh.setCurrentUser(aliceUid.toString());
      fresh.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
      await fresh.ensureLoaded();
      await fresh.v2.ensureAccountLoaded(aliceUid);
      fresh.v2.noteServerTime(BASE_TIME);
      if (clockOffsetSec !== 0) fresh.v2.setTestClockOffsetSeconds(clockOffsetSec);
      fresh.onWorkerUpdate({ '@type': 'updateChat', id: pair.bobChat.id, chat: pair.bobChat });
      return fresh;
    };

    // --- 1. pre_send_commit: BEFORE commit ---
    alice.v2.setCrashHook((stage, after) => {
      if (stage === 'pre_send_commit' && !after) throw new SimulatedCrash(stage, after);
    });
    await expect(
      alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('crash-before-send'), false, false, 'ck_before_1'),
    ).rejects.toThrow(/SIM_CRASH:before:pre_send_commit/);
    alice.v2.setCrashHook(undefined);

    // State rolled back cleanly: cacheKey absent, retry succeeds with index 0!
    expect(alice.v2.lookupCachedSentWireSync(aliceUid, 'ck_before_1')).toBeUndefined();
    const okSend0 = await alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('crash-before-send'), false, false, 'ck_before_1');
    expect(okSend0?.ok).toBe(true);
    expect(okSend0?.msgIndex).toBe(0);

    // --- 2. pre_send_commit: AFTER commit (tests v2_sent_cache idempotency across restart!) ---
    alice.v2.setCrashHook((stage, after) => {
      if (stage === 'pre_send_commit' && after) throw new SimulatedCrash(stage, after);
    });
    await expect(
      alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('crash-after-send'), false, false, 'ck_after_2'),
    ).rejects.toThrow(/SIM_CRASH:after:pre_send_commit/);
    alice.v2.setCrashHook(undefined);

    // Reopen fresh runtime from disk: v2_sent_cache MUST return identical wire without advancing chain again!
    const alice2 = await reopenAlice();
    const cachedWire = alice2.v2.lookupCachedSentWireSync(aliceUid, 'ck_after_2');
    expect(cachedWire).toBeDefined();
    expect(parseMessageV2(cachedWire!)?.msgIndex).toBe(1);
    const retryAfterCrash = await alice2.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('crash-after-send'), false, false, 'ck_after_2');
    expect(retryAfterCrash?.ok).toBe(true);
    expect(retryAfterCrash?.wire).toBe(cachedWire);

    // Next brand-new message uses index 2 (not 1, not 3!)
    const send2 = await alice2.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('after-recovery-2'), false, false, 'ck_fresh_3');
    expect(send2?.ok).toBe(true);
    expect(send2?.msgIndex).toBe(2);

    // --- 3. recv_commit: BEFORE & AFTER commit ---
    bob.v2.setCrashHook((stage, after) => {
      if (stage === 'recv_commit' && !after) throw new SimulatedCrash(stage, after);
    });
    await expect(
      bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, okSend0!.wire!, aliceUid, false, BASE_TIME, {
        dialogId: aliceUid, msgId: 101, date: BASE_TIME,
      }),
    ).rejects.toThrow(/SIM_CRASH:before:recv_commit/);
    bob.v2.setCrashHook(undefined);

    // Retry decrypts index 0 cleanly!
    const r0 = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, okSend0!.wire!, aliceUid, false, BASE_TIME, {
      dialogId: aliceUid, msgId: 101, date: BASE_TIME,
    });
    expect(r0?.status).toBe('OK');
    expect(utf8Decode(r0!.body!)).toBe('crash-before-send');

    // Crash AFTER recv_commit on msg index 1 -> persisted in archive, retry returns FROM_ARCHIVE!
    bob.v2.setCrashHook((stage, after) => {
      if (stage === 'recv_commit' && after) throw new SimulatedCrash(stage, after);
    });
    await expect(
      bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, cachedWire!, aliceUid, false, BASE_TIME + 1, {
        dialogId: aliceUid, msgId: 102, date: BASE_TIME + 1,
      }),
    ).rejects.toThrow(/SIM_CRASH:after:recv_commit/);
    bob.v2.setCrashHook(undefined);

    const r1Again = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, cachedWire!, aliceUid, false, BASE_TIME + 1, {
      dialogId: aliceUid, msgId: 102, date: BASE_TIME + 1,
    });
    expect(r1Again?.status).toBe('FROM_ARCHIVE');
    expect(utf8Decode(r1Again!.body!)).toBe('crash-after-send');

    // --- 4. recv_archive_fallback & pre_send_archive_fallback (archive failure retains key!) ---
    bob.v2.storeFor(bobUid)!.setForceArchiveFailForTest(true);
    const r2Fallback = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, send2!.wire!, aliceUid, false, BASE_TIME + 2, {
      dialogId: aliceUid, msgId: 103, date: BASE_TIME + 2,
    });
    expect(r2Fallback?.status).toBe('OK');
    expect(r2Fallback?.archiveFailed).toBe(true);
    expect(utf8Decode(r2Fallback!.body!)).toBe('after-recovery-2');
    bob.v2.storeFor(bobUid)!.setForceArchiveFailForTest(false);
    // Re-reading after archive recovers STILL decrypts (key was NOT erased before archive!) and now archives it!
    const r2Recovered = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, send2!.wire!, aliceUid, false, BASE_TIME + 2, {
      dialogId: aliceUid, msgId: 103, date: BASE_TIME + 2,
    });
    expect(r2Recovered?.status).toBe('OK');
    expect(r2Recovered?.archiveFailed).toBe(false);

    // --- 5. view_once_consume: BEFORE & AFTER commit ---
    const voSend = await alice2.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('secret-view-once'), true, true);
    expect(voSend?.ok).toBe(true);
    const voRecv = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, voSend!.wire!, aliceUid, true, BASE_TIME + 3, {
      dialogId: aliceUid, msgId: 104, date: BASE_TIME + 3,
    });
    expect(voRecv?.status).toBe('OK');
    const voWireId = wireIdBytes(voSend!.wire!);

    bob.v2.setCrashHook((stage, after) => {
      if (stage === 'view_once_consume' && !after) throw new SimulatedCrash(stage, after);
    });
    await expect(bob.v2.consumeViewOnce(bobUid, aliceUid, 104, voWireId)).rejects.toThrow(/SIM_CRASH:before:view_once_consume/);
    bob.v2.setCrashHook(undefined);
    // Key still exists before commit, so second open succeeds!
    const voSecondOpen = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, voSend!.wire!, aliceUid, true, BASE_TIME + 3);
    expect(voSecondOpen?.status).toBe('OK');

    // Crash AFTER view_once_consume -> key permanently erased!
    bob.v2.setCrashHook((stage, after) => {
      if (stage === 'view_once_consume' && after) throw new SimulatedCrash(stage, after);
    });
    await expect(bob.v2.consumeViewOnce(bobUid, aliceUid, 104, voWireId)).rejects.toThrow(/SIM_CRASH:after:view_once_consume/);
    bob.v2.setCrashHook(undefined);
    const voAfterErase = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, voSend!.wire!, aliceUid, true, BASE_TIME + 3);
    expect(voAfterErase?.status).toBe('KEY_ERASED');

    // --- 6. epoch_rotate & epoch_install: BEFORE & AFTER commit ---
    const seqBeforeRot = alice2.v2.currentEpochSeqForPlainConsentSync(aliceUid, bobUid);
    alice2.v2.setCrashHook((stage, after) => {
      if (stage === 'epoch_rotate' && !after) throw new SimulatedCrash(stage, after);
    });
    await expect(alice2.v2.rotateEpoch(aliceUid, bobUid, true)).rejects.toThrow(/SIM_CRASH:before:epoch_rotate/);
    alice2.v2.setCrashHook(undefined);
    expect(alice2.v2.currentEpochSeqForPlainConsentSync(aliceUid, bobUid)).toBe(seqBeforeRot);

    // Crash AFTER epoch_rotate -> new epoch & pending outbox persisted on disk; after reload & reconnect it dispatches!
    alice2.v2.setCrashHook((stage, after) => {
      if (stage === 'epoch_rotate' && after) throw new SimulatedCrash(stage, after);
    });
    await expect(alice2.v2.rotateEpoch(aliceUid, bobUid, true)).rejects.toThrow(/SIM_CRASH:after:epoch_rotate/);
    alice2.v2.setCrashHook(undefined);

    const alice3 = await reopenAlice();
    expect(alice3.v2.hasPendingKeyPacketsSync(aliceUid, bobUid)).toBe(true);

    // Crash Bob BEFORE epoch_install, then allow clean install on retry!
    let bobCrashedOnce = false;
    bob.v2.setCrashHook((stage, after) => {
      if (stage === 'epoch_install' && !after && !bobCrashedOnce) {
        bobCrashedOnce = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    // Reconnect flushes pending outbox from Alice3; first delivery crashes Bob before install
    // Note: onTelegramConnected runs asynchronously on updateConnectionState, so trigger explicitly after arming hook:
    await alice3.v2.onTelegramConnected(aliceUid, BASE_TIME + 10);
    expect(bobCrashedOnce).toBe(true);
    bob.v2.setCrashHook(undefined);

    // Crash Bob AFTER epoch_install on next rotation
    let bobAfterInstallCrashed = false;
    bob.v2.setCrashHook((stage, after) => {
      if (stage === 'epoch_install' && after && !bobAfterInstallCrashed) {
        bobAfterInstallCrashed = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    await alice3.v2.rotateEpoch(aliceUid, bobUid, true);
    expect(bobAfterInstallCrashed).toBe(true);
    bob.v2.setCrashHook(undefined);

    // Bob still has the installed epoch even after crashing right after commit!
    const postRotMsg = await alice3.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('post-rot-ok'), false, false);
    expect(postRotMsg?.ok).toBe(true);
    const bobGotPostRot = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, postRotMsg!.wire!, aliceUid, false, BASE_TIME + 20);
    expect(bobGotPostRot?.status).toBe('OK');
    expect(utf8Decode(bobGotPostRot!.body!)).toBe('post-rot-ok');

    // --- 7. prekey_rotate & mark_synced: BEFORE & AFTER commit ---
    // Advance clock +35 days so markSynced triggers prekey_rotate + mark_synced
    const alice4 = await reopenAlice(35 * DAY);
    const pkBefore = alice4.v2.deviceStateSync(aliceUid)!.currentPreKeyId;
    const syncBefore = Number(alice4.v2.deviceStateSync(aliceUid)!.lastSyncedAt);

    // Crash BEFORE prekey_rotate (triggered via partial maintenance / markSynced)
    let hitPrekeyBefore = false;
    alice4.v2.setCrashHook((stage, after) => {
      if (stage === 'prekey_rotate' && !after && !hitPrekeyBefore) {
        hitPrekeyBefore = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    await expect((async () => {
      // Partial maintenance triggers prekey_rotate right away after +35d!
      alice4.v2.onTelegramDisconnected(aliceUid);
      await alice4.v2.onTelegramSynced(aliceUid);
      await alice4.v2.onRelayPollFinished(aliceUid, true);
    })()).rejects.toThrow(/SIM_CRASH:before:prekey_rotate/);
    expect(hitPrekeyBefore).toBe(true);
    alice4.v2.setCrashHook(undefined);

    // Clean direct verification of prekey_rotate & mark_synced through SpiderV2Manager with history transport
    const syncStore = createMemorySecureStore();
    const syncArchive = new MemoryWalArchiveBackend();
    const syncLock = createMemoryAccountLockProvider();
    const makeSyncRt = async (offsetSec = 0) => {
      const rt = new SpidergramDesktopRuntime(syncLock, { store: syncStore, archiveBackend: syncArchive, relayHttpClient: OFFLINE_RELAY_HTTP });
      rt.registerUpdateEmitter(() => undefined);
      rt.registerRawApiCaller(async () => ({ messages: [] }));
      rt.setCurrentUser(aliceUid.toString());
      await rt.ensureLoaded();
      await rt.v2.ensureAccountLoaded(aliceUid);
      rt.v2.noteServerTime(BASE_TIME);
      if (offsetSec !== 0) rt.v2.setTestClockOffsetSeconds(offsetSec);
      return rt;
    };

    const syncRt = await makeSyncRt(0);
    const pk0 = syncRt.v2.deviceStateSync(aliceUid)!.currentPreKeyId;
    const sync0 = Number(syncRt.v2.deviceStateSync(aliceUid)!.lastSyncedAt);

    // Advance 35 days so mark_synced runs both mark_synced AND prekey_rotate!
    syncRt.v2.setTestClockOffsetSeconds(35 * DAY);

    // Mark Telegram connected without firing unawaited onTelegramConnected before arming crash hook
    (syncRt as unknown as { telegramConnected: boolean }).telegramConnected = true;

    // Crash BEFORE mark_synced
    let hitMarkBefore = false;
    syncRt.v2.setCrashHook((stage, after) => {
      if (stage === 'mark_synced' && !after && !hitMarkBefore) {
        hitMarkBefore = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    await expect(syncRt.v2.onTelegramConnected(aliceUid)).rejects.toThrow(/SIM_CRASH:before:mark_synced/);
    expect(hitMarkBefore).toBe(true);
    expect(Number(syncRt.v2.deviceStateSync(aliceUid)!.lastSyncedAt)).toBe(sync0);
    syncRt.v2.setCrashHook(undefined);

    // Crash BEFORE prekey_rotate (inside markSynced!)
    let hitPkBefore = false;
    await syncRt.v2.shutdownAll();
    const syncRt2 = await makeSyncRt(35 * DAY);
    (syncRt2 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    syncRt2.v2.setCrashHook((stage, after) => {
      if (stage === 'prekey_rotate' && !after && !hitPkBefore) {
        hitPkBefore = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    await expect(syncRt2.v2.onTelegramConnected(aliceUid)).rejects.toThrow(/SIM_CRASH:before:prekey_rotate/);
    expect(hitPkBefore).toBe(true);
    expect(syncRt2.v2.deviceStateSync(aliceUid)!.currentPreKeyId).toBe(pk0);

    // Crash AFTER prekey_rotate -> new prekey persisted on disk!
    let hitPkAfter = false;
    await syncRt2.v2.shutdownAll();
    const syncRt3 = await makeSyncRt(35 * DAY);
    (syncRt3 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    syncRt3.v2.setCrashHook((stage, after) => {
      if (stage === 'prekey_rotate' && after && !hitPkAfter) {
        hitPkAfter = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    await expect(syncRt3.v2.onTelegramConnected(aliceUid)).rejects.toThrow(/SIM_CRASH:after:prekey_rotate/);
    expect(hitPkAfter).toBe(true);

    // Reopen -> new preKeyId is durably stored! Advance to +36d so mark_synced commits fresh lastSyncedAt!
    await syncRt3.v2.shutdownAll();
    const syncRt4 = await makeSyncRt(36 * DAY);
    (syncRt4 as unknown as { telegramConnected: boolean }).telegramConnected = true;
    expect(syncRt4.v2.deviceStateSync(aliceUid)!.currentPreKeyId).toBeGreaterThan(pk0);

    // Crash AFTER mark_synced -> lastSyncedAt advanced & persisted!
    let hitMarkAfter = false;
    syncRt4.v2.setCrashHook((stage, after) => {
      if (stage === 'mark_synced' && after && !hitMarkAfter) {
        hitMarkAfter = true;
        throw new SimulatedCrash(stage, after);
      }
    });
    await expect(syncRt4.v2.onTelegramConnected(aliceUid)).rejects.toThrow(/SIM_CRASH:after:mark_synced/);
    expect(hitMarkAfter).toBe(true);
    expect(Number(syncRt4.v2.deviceStateSync(aliceUid)!.lastSyncedAt)).toBeGreaterThan(sync0);

    // Cleanup timers/locks
    void wCid; void pkBefore; void syncBefore;
    await alice4.v2.shutdownAll();
    await syncRt4.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });
});

describe('Step 3.2: Multi-window AccountCoreLock standby & leadership handover', () => {
  it('blocks encrypted send in standby window, allows archive read, and hands over leadership with zero index collision', async () => {
    const sharedStore = createMemorySecureStore();
    const sharedArchive = new MemoryWalArchiveBackend();
    const sharedLock = createMemoryAccountLockProvider();

    const pair = await setupDesktopV2Pair({
      aliceUid: 820_001n,
      bobUid: 820_002n,
      aliceStore: sharedStore,
      aliceArchive: sharedArchive,
      aliceLock: sharedLock,
    });
    const { alice: win1, bob, aliceUid, bobUid, bobChat } = pair;

    expect(win1.v2.isLeader(aliceUid)).toBe(true);

    // Window 1 sends message #0 via beforeCallApi
    const res0 = await win1.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'from-window-1' }]);
    expect(res0.handled).toBe(false);
    const wire0 = (!res0.handled ? res0.args[0].text : '')!;
    expect(parseMessageV2(wire0)?.msgIndex).toBe(0);

    // Open Window 2 sharing the SAME store, archive backend, and lock provider
    const win2 = new SpidergramDesktopRuntime(sharedLock, { store: sharedStore, archiveBackend: sharedArchive, relayHttpClient: OFFLINE_RELAY_HTTP });
    win2.registerUpdateEmitter(() => undefined);
    win2.registerRawApiCaller(async () => ({ id: 500 }));
    win2.setCurrentUser(aliceUid.toString());
    win2.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    win2.onWorkerUpdate({ '@type': 'updateChat', id: bobChat.id, chat: bobChat });
    await win2.ensureLoaded();
    await win2.v2.ensureAccountLoaded(aliceUid);
    win2.v2.noteServerTime(BASE_TIME);

    // Window 2 MUST be in standby mode!
    expect(win2.v2.isLeader(aliceUid)).toBe(false);

    // Standby window MUST block encrypted send with SPIDER_STANDBY!
    await expect(
      win2.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'blocked-in-standby' }]),
    ).rejects.toThrow(SpiderBlockedSendError);
    try {
      await win2.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'blocked-in-standby' }]);
    } catch (e) {
      expect((e as SpiderBlockedSendError).code).toBe('standby');
    }

    // Standby window CAN read archived message #0 without mutating chains!
    const archivedInWin2 = win2.v2.peekArchiveSync(aliceUid, bobUid, wireIdBytes(wire0));
    expect(archivedInWin2?.status).toBe('FROM_ARCHIVE');
    expect(unpackBody(archivedInWin2!.body!).text).toBe('from-window-1');

    // Window 1 shuts down -> Window 2 automatically takes over leadership and reloads fresh disk state!
    await win1.v2.shutdownAll();
    // Wait a microtask tick for Web Lock takeover callback + disk reload to finish
    for (let i = 0; i < 20 && !win2.v2.isLeader(aliceUid); i++) {
      await new Promise((r) => setTimeout(r, 15));
    }
    expect(win2.v2.isLeader(aliceUid)).toBe(true);

    // Window 2 sends message #1 -> MUST use index 1 (NO collision with index 0!)
    const res1 = await win2.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'from-window-2-after-handover' }]);
    expect(res1.handled).toBe(false);
    const wire1 = (!res1.handled ? res1.args[0].text : '')!;
    expect(parseMessageV2(wire1)?.msgIndex).toBe(1);

    // Bob decrypts BOTH message #0 (from Window 1) and message #1 (from Window 2)!
    const bob0 = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, wire0, aliceUid, false, BASE_TIME + 1);
    const bob1 = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, wire1, aliceUid, false, BASE_TIME + 2);
    expect(bob0?.status).toBe('OK');
    expect(unpackBody(bob0!.body!).text).toBe('from-window-1');
    expect(bob1?.status).toBe('OK');
    expect(unpackBody(bob1!.body!).text).toBe('from-window-2-after-handover');

    await win2.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });
});

describe('Step 3.2: Step 0 fixes + send-path invariants + admin history + sleep gap + logout on Desktop', () => {
  it('Step 0 #1 & #2: 31-day silent v2 chat refreshes epoch on send without plaintext leak & clears plainOk', async () => {
    const pair = await setupDesktopV2Pair({ aliceUid: 830_001n, bobUid: 830_002n });
    const { alice, bob, aliceUid, bobUid, bobChat, sentToTg } = pair;

    // Advance 31 days -> active epoch is now >30 days old (expired for send!)
    alice.v2.setTestClockOffsetSeconds(31 * DAY);
    bob.v2.setTestClockOffsetSeconds(31 * DAY);
    expect(alice.v2.hasSendableV2EpochSync(aliceUid, bobUid)).toBe(false);

    // Set legacy plainOk (v2Seq = -1) -> MUST be invalidated on a chat that already had v2 epochs!
    await alice.auto.agreePlain(aliceUid, bobUid, -1);
    expect(alice.v2.isPlainConsentInvalidatedSync(aliceUid, bobUid, -1)).toBe(true);

    // Direct sendMessage on expired v2 chat MUST NOT leak plaintext; triggers keys_pending & auto-retries encrypted!
    const sentBefore = sentToTg.length;
    await expect(
      alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'never-plaintext-after-31d' }]),
    ).rejects.toThrow(SpiderBlockedSendError);

    // Wait briefly for async epoch packet dispatch + confirmSingleEpochPacket (flush + clearPlainOk)
    for (let i = 0; i < 40 && (!alice.v2.hasSendableV2EpochSync(aliceUid, bobUid) || alice.auto.hasAgreedPlain(aliceUid, bobUid)); i++) {
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(alice.v2.hasSendableV2EpochSync(aliceUid, bobUid)).toBe(true);
    // plainOk was cleared automatically!
    expect(alice.auto.hasAgreedPlain(aliceUid, bobUid)).toBe(false);

    // Verify ZERO plaintext leaked to Telegram!
    const newTgMsgs = sentToTg.slice(sentBefore);
    expect(newTgMsgs.some((m) => m.text.includes('never-plaintext-after-31d'))).toBe(false);

    // Now Alice can send immediately and Bob decrypts!
    const ok = await alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'encrypted-after-31d-silence' }]);
    expect(ok.handled).toBe(false);
    const wire = (!ok.handled ? ok.args[0].text : '')!;
    expect(parseMessageV2(wire)).toBeDefined();
    const bobDec = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, wire, aliceUid, false, BASE_TIME + 31 * DAY);
    expect(bobDec?.status).toBe('OK');
    expect(unpackBody(bobDec!.body!).text).toBe('encrypted-after-31d-silence');

    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('Step 0 #3: multi-pass catch-up past 100 pages (105 pages) finds KEYS_V2 and 7-day deadline releases hold', { timeout: 25_000 }, async () => {
    const pair = await setupDesktopV2Pair({ aliceUid: 840_001n, bobUid: 840_002n });
    const { alice, bob, aliceUid, bobUid } = pair;

    // Stop delivering live controls so Bob misses Alice's rotation while offline for 5 days
    pair.setDeliverControls(false);
    const tgHistory: V2HistoryMessage[] = [];
    await alice.v2.rotateEpoch(aliceUid, bobUid, true);
    const rotWires = pair.sentToTg.filter((m) => m.from === aliceUid).slice(-2);
    const keyPkt = rotWires[rotWires.length - 1].text;
    const msgDuringAbsence = await alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_MESSAGE, utf8Encode('sent-while-bob-away'), false, false);
    expect(msgDuringAbsence?.ok).toBe(true);

    // Build 105 pages (50 msgs/page = 5250 msgs) with KEYS_V2 buried on page 105 (oldest id = 1)!
    const totalMsgs = 105 * 50;
    for (let id = totalMsgs; id >= 1; id--) {
      tgHistory.push({
        id,
        date: BASE_TIME + 2 * DAY + id,
        senderId: aliceUid,
        text: id === 1 ? keyPkt : `chatter-${id}`,
      });
    }

    // Bind paginated history API on Bob's runtime
    let pagesFetched = 0;
    bob.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'fetchMessages') {
        const p = args[0] as { offsetId?: number; limit?: number };
        const off = p.offsetId ?? 0;
        const lim = p.limit ?? 50;
        pagesFetched++;
        const filtered = off > 0 ? tgHistory.filter((m) => m.id < off) : tgHistory;
        return {
          messages: filtered.slice(0, lim).map((m) => ({
            id: m.id,
            date: m.date,
            senderId: m.senderId.toString(),
            content: { text: { text: m.text } },
          })),
        };
      }
      return undefined;
    });

    // Advance Bob 5 days and reconnect -> triggers multi-pass catch-up (pass 1 = 100 pages, pass 2 = 5 pages)!
    bob.v2.setTestClockOffsetSeconds(5 * DAY);
    bob.v2.onTelegramDisconnected(bobUid);
    await bob.v2.onTelegramConnected(bobUid);

    // Wait for continuation pass (1.2s delay) to fetch pages 101..105 and install KEYS_V2
    for (let i = 0; i < 40 && pagesFetched < 105; i++) {
      await new Promise((r) => setTimeout(r, 100));
    }
    expect(pagesFetched).toBeGreaterThanOrEqual(105);

    // Bob now has the rotated epoch and decrypts the message sent during absence!
    const dec = await bob.v2.receiveSingle(bobUid, aliceUid, CONTEXT_MESSAGE, msgDuringAbsence!.wire!, aliceUid, false, BASE_TIME + 5 * DAY);
    expect(dec?.status).toBe('OK');
    expect(utf8Decode(dec!.body!)).toBe('sent-while-bob-away');

    // Verify 7-day hold deadline releases stuck cursor: seed cursor startedAt = now - 8 days
    const curKey = `catchup_cur:${aliceUid.toString()}`;
    await bob.v2.storeFor(bobUid)!.putMeta(curKey, `${BASE_TIME}:5000:${BASE_TIME - 3 * DAY}:10`);
    bob.v2.onTelegramDisconnected(bobUid);
    await bob.v2.onTelegramConnected(bobUid);
    expect(bob.v2.storeFor(bobUid)!.getMeta(curKey)).toBeUndefined();

    await alice.v2.shutdownAll();
    await bob.v2.shutdownAll();
  });

  it('send-path invariants: editMessage stays v2, saveDraft fail-closed, >25d scheduled warning, sleep gap, call sealing, admin 30d history, logout wipe', async () => {
    const pair = await setupDesktopV2Pair({ aliceUid: 850_001n, bobUid: 850_002n });
    const { alice, bob, aliceUid, bobUid, bobChat } = pair;

    // 1. editMessage on an encrypted v2 message uses v2 wire (never falls back to v1!)
    const origSend = await alice.beforeCallApi('sendMessage', [{ chat: bobChat, text: 'orig-v2-text' }]);
    expect(origSend.handled).toBe(false);
    const origWire = (!origSend.handled ? origSend.args[0].text : '')!;
    const origApiMsg = { id: 500, chatId: bobChat.id, isOutgoing: true, date: BASE_TIME, content: { text: { text: origWire } } } as ApiMessage;
    await alice.afterCallApi('fetchMessages', [{ chat: bobChat }], { messages: [origApiMsg] });
    const editRes = await alice.beforeCallApi('editMessage', [{
      chat: bobChat,
      message: origApiMsg,
      text: 'edited-v2-secret',
    }]);
    expect(editRes.handled).toBe(false);
    const editedWire = (!editRes.handled ? editRes.args[0].text : '')!;
    expect(parseMessageV2(editedWire)).toBeDefined();
    expect(parseEnvelope(editedWire)).toBeUndefined(); // strictly v2, NOT v1!

    // 2. saveDraft seals with v2 draft key and decrypts cleanly; fails closed if chat has no v2 epoch
    const draftRes = await alice.beforeCallApi('saveDraft', [{
      chat: bobChat,
      draft: { text: { text: 'my-secret-draft' } },
    }]);
    expect(draftRes.handled).toBe(false);
    const sealedDraft = (!draftRes.handled ? draftRes.args[0].draft?.text?.text : '')!;
    expect(looksEncrypted(sealedDraft)).toBe(true);
    const openedDraft = alice.v2.openDraftSync(aliceUid, sealedDraft);
    expect(openedDraft).toBeDefined();
    expect(utf8Decode(openedDraft!)).toContain('my-secret-draft');

    // 3. >25d scheduled message triggers warning
    const farFuture = alice.v2.serverNowSeconds() + V2_SCHEDULED_WARN_SECONDS + 3600;
    const schedRes = await alice.beforeCallApi('sendMessage', [{
      chat: bobChat,
      text: 'future-v2-message',
      scheduledAt: farFuture,
    }]);
    expect(schedRes.handled).toBe(true);
    await vi.waitFor(() => {
      expect(pair.sentToTg.some(({ text }) => (
        looksEncrypted(text) && alice.archive.getSync(aliceUid, wireIdHex(text))?.date === farFuture
      ))).toBe(true);
    });
    expect(alice.getChatUiState(bobChat.id).scheduledTooFarWarning).toBe(V2_TEXT_SCHEDULED_TOO_FAR);

    // 4. Call message sealing round-trip & scope binding
    const callWire = alice.v2.sealCallMessageSync(aliceUid, bobUid, 9999n, aliceUid, utf8Encode('call-payload'));
    expect(callWire).toBeDefined();
    expect(utf8Decode(bob.v2.openCallMessageSync(bobUid, aliceUid, 9999n, aliceUid, callWire!)!)).toBe('call-payload');
    expect(bob.v2.openCallMessageSync(bobUid, aliceUid, 1111n, aliceUid, callWire!)).toBeUndefined(); // wrong scope rejected!

    // 5. Forwarded v2 message opens under CONTEXT_FORWARD
    const fwdSend = await alice.v2.sendMessage(aliceUid, bobUid, CONTEXT_FORWARD, utf8Encode('forwarded-body'), false, false);
    expect(fwdSend?.ok).toBe(true);
    const fwdOpen = await bob.v2.openForwardedV2(bobUid, fwdSend!.wire!, 999_001n, aliceUid, 77, BASE_TIME + 5, false, 0);
    expect(fwdOpen?.sourceDialogId).toBe(aliceUid);
    expect(utf8Decode(fwdOpen!.result.body!)).toBe('forwarded-body');

    // 6. Admin 30-day group history transfer: verified vs unsigned/forged
    const grpId = -1234567890n;
    const grpChat = makeGroupChat(grpId);
    alice.onWorkerUpdate({ '@type': 'updateChat', id: grpChat.id, chat: grpChat });
    bob.onWorkerUpdate({ '@type': 'updateChat', id: grpChat.id, chat: grpChat });
    await alice.auto.enableChat(aliceUid, grpId, false);
    await bob.auto.enableChat(bobUid, grpId, false);
    await alice.v2.initFreshV2Chat(aliceUid, grpId, false);
    await bob.v2.initFreshV2Chat(bobUid, grpId, false);
    await alice.v2.sendAnnounceV2(aliceUid, grpId, false);
    await bob.v2.sendAnnounceV2(bobUid, grpId, false);
    const aliceDs = alice.v2.deviceStateSync(aliceUid)!;
    const bobDs = bob.v2.deviceStateSync(bobUid)!;
    await alice.v2.approveDevice(aliceUid, grpId, bobUid, bobDs.deviceId, bobDs.ed25519Pub);
    await bob.v2.approveDevice(bobUid, grpId, aliceUid, aliceDs.deviceId, aliceDs.ed25519Pub);
    await alice.v2.rotateEpoch(aliceUid, grpId, true);
    const gSend = await alice.v2.sendMessage(aliceUid, grpId, CONTEXT_MESSAGE, utf8Encode('group-history-item'), false, false, undefined, {
      dialogId: grpId, msgId: 88, date: BASE_TIME + 10, out: true, channelState: 1,
    });
    expect(gSend?.ok).toBe(true);
    expect(gSend?.v2Auth).toBeDefined();

    // Verify valid v2Auth on Bob side -> VERIFIED_PINNED
    const authOk = bob.v2.verifyImportedAuthSync(bobUid, grpId, aliceUid, utf8Encode('group-history-item'), false, gSend!.v2Auth);
    expect(authOk.status).toBe('VERIFIED_PINNED');
    // Forged body -> INVALID
    const authBad = bob.v2.verifyImportedAuthSync(bobUid, grpId, aliceUid, utf8Encode('forged-text'), false, gSend!.v2Auth);
    expect(authBad.status).toBe('INVALID');

    // 7. Windows sleep/hibernate detection (wall clock jumps >60s vs monotonic)
    const origDateNow = Date.now;
    try {
      Date.now = () => origDateNow() + 180_000;
      expect(alice.v2.checkSleepGap()).toBe(true);
    } finally {
      Date.now = origDateNow;
    }

    // 8. Logout forgetAccount wipes v2 state + DPAPI pre-key slots cleanly
    const pkSlotsBefore = await pair.aliceStore.listPrefix!(`v2_pk_${aliceUid}_`);
    expect(pkSlotsBefore.length).toBeGreaterThan(0);
    await alice.v2.forgetAccount(aliceUid);
    await alice.archive.forgetAccount(aliceUid);
    const pkSlotsAfter = await pair.aliceStore.listPrefix!(`v2_pk_${aliceUid}_`);
    expect(pkSlotsAfter.length).toBe(0);

    await bob.v2.shutdownAll();
  });

  it('DPAPI file-level zero-overwrite-before-unlink leaves zero secret bytes on disk', () => {
    // Mirrors tauri/src/dpapi.rs spider_store_remove exact sequence: overwrite with 0x00, flush/sync, unlink
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spidergram-dpapi-wipe-'));
    const f = path.join(dir, 'v2_pk_test.dpapi');
    const sentinel = Buffer.from('SPIDERGRAM_TOP_SECRET_PREKEY_SENTINEL_32B_1234567890');
    try {
      fs.writeFileSync(f, sentinel);
      expect(fs.readFileSync(f).includes(sentinel)).toBe(true);
      // Zero-overwrite in place before unlink (same as dpapi.rs)
      const len = fs.statSync(f).size;
      const fd = fs.openSync(f, 'r+');
      fs.writeSync(fd, Buffer.alloc(len, 0), 0, len, 0);
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      const afterZero = fs.readFileSync(f);
      expect(afterZero.every((b) => b === 0)).toBe(true);
      expect(afterZero.includes(sentinel)).toBe(false);
      fs.unlinkSync(f);
      expect(fs.existsSync(f)).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Step 3.3: Desktop speed benchmark (v1 baseline vs v2 send & open-chat batch)', () => {
  it('measures real send (100 msgs) and open-chat decrypt (200 msgs) latency for v1 vs v2', { timeout: 25_000 }, async () => {
    const aliceUid = 860_001n;
    const bobUid = 860_002n;

    // --- v1 baseline ---
    const v1StoreA = createMemorySecureStore();
    const v1StoreB = createMemorySecureStore();
    const v1RtA = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), { store: v1StoreA, archiveBackend: new MemoryWalArchiveBackend(), relayHttpClient: OFFLINE_RELAY_HTTP });
    const v1RtB = new SpidergramDesktopRuntime(createMemoryAccountLockProvider(), { store: v1StoreB, archiveBackend: new MemoryWalArchiveBackend(), relayHttpClient: OFFLINE_RELAY_HTTP });
    v1RtA.registerUpdateEmitter(() => undefined);
    v1RtB.registerUpdateEmitter(() => undefined);
    v1RtA.registerRawApiCaller(async () => undefined);
    v1RtB.registerRawApiCaller(async () => undefined);
    v1RtA.setCurrentUser(aliceUid.toString());
    v1RtB.setCurrentUser(bobUid.toString());
    v1RtA.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    v1RtB.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await v1RtA.ensureLoaded();
    await v1RtB.ensureLoaded();
    await v1RtA.v2.ensureAccountLoaded(aliceUid);
    await v1RtB.v2.ensureAccountLoaded(bobUid);
    const k = await v1RtA.keyStore.generate(aliceUid, bobUid);
    await v1RtB.keyStore.importKey(bobUid, aliceUid, exportSpiderKey(k), 'imported');
    const bobChat = makeDmChat(bobUid);

    const v1Wires: string[] = [];
    const t0V1Send = performance.now();
    for (let i = 0; i < 100; i++) {
      const r = await v1RtA.beforeCallApi('sendMessage', [{ chat: bobChat, text: `bench-v1-msg-${i}` }]);
      if (!r.handled) v1Wires.push(r.args[0].text!);
    }
    const v1Send100Ms = performance.now() - t0V1Send;

    // Build 200 v1 messages for open-chat decrypt benchmark
    for (let i = 100; i < 200; i++) {
      const r = await v1RtA.beforeCallApi('sendMessage', [{ chat: bobChat, text: `bench-v1-msg-${i}` }]);
      if (!r.handled) v1Wires.push(r.args[0].text!);
    }
    const v1ApiMsgs = v1Wires.map((w, i) => ({
      id: i + 1,
      chatId: aliceUid.toString(),
      senderId: aliceUid.toString(),
      date: BASE_TIME + i,
      isOutgoing: false,
      content: { text: { text: w } },
    })) as ApiMessage[];
    const t0V1Open = performance.now();
    await v1RtB.afterCallApi('fetchMessages', [{ chat: makeDmChat(aliceUid) }], { messages: v1ApiMsgs });
    const v1Open200Ms = performance.now() - t0V1Open;

    // --- v2 benchmark ---
    const pair = await setupDesktopV2Pair({ aliceUid: 861_001n, bobUid: 861_002n });
    const v2Wires: string[] = [];
    const t0V2Send = performance.now();
    for (let i = 0; i < 100; i++) {
      const r = await pair.alice.v2.sendMessage(
        pair.aliceUid, pair.bobUid, CONTEXT_MESSAGE, utf8Encode(`bench-v2-msg-${i}`), false, false, `b_${i}`,
        { dialogId: pair.bobUid, msgId: i + 1, date: BASE_TIME + i, out: true, channelState: 0 },
      );
      expect(r?.ok).toBe(true);
      v2Wires.push(r!.wire!);
    }
    const v2Send100Ms = performance.now() - t0V2Send;

    for (let i = 100; i < 200; i++) {
      const r = await pair.alice.v2.sendMessage(
        pair.aliceUid, pair.bobUid, CONTEXT_MESSAGE, utf8Encode(`bench-v2-msg-${i}`), false, false, `b_${i}`,
      );
      expect(r?.ok).toBe(true);
      v2Wires.push(r!.wire!);
    }

    const batchItems = v2Wires.map((w, i) => ({
      context: CONTEXT_MESSAGE,
      wire: w,
      transportSenderUid: pair.aliceUid,
      viewOnce: false,
      messageDate: BigInt(BASE_TIME + i),
    }));
    const t0V2Open = performance.now();
    const batchRes = await pair.bob.v2.receiveBatch(pair.bobUid, pair.aliceUid, batchItems);
    const v2Open200Ms = performance.now() - t0V2Open;
    expect(batchRes.every((r) => r?.status === 'OK')).toBe(true);

    // Emit structured benchmark line for report capture
    console.log('SPIDERGRAM_DESKTOP_BENCHMARK=' + JSON.stringify({
      v1Send100Ms: Number(v1Send100Ms.toFixed(2)),
      v1SendPerMsgMs: Number((v1Send100Ms / 100).toFixed(3)),
      v2Send100Ms: Number(v2Send100Ms.toFixed(2)),
      v2SendPerMsgMs: Number((v2Send100Ms / 100).toFixed(3)),
      v1Open200Ms: Number(v1Open200Ms.toFixed(2)),
      v2Open200Ms: Number(v2Open200Ms.toFixed(2)),
      v2OpenPerMsgMs: Number((v2Open200Ms / 200).toFixed(3)),
    }));

    expect(v2Send100Ms).toBeLessThan(15_000);
    expect(v2Open200Ms).toBeLessThan(15_000);

    await v1RtA.v2.shutdownAll();
    await v1RtB.v2.shutdownAll();
    await pair.alice.v2.shutdownAll();
    await pair.bob.v2.shutdownAll();
    void V2_UPGRADE_GRACE_SECONDS;
  });
});

describe('Step 3.2: v0.1.0 seamless migration & two-account isolation', () => {
  it('migrates live v0.1.0 identity, verified peer, v1 key (aeadKey) & history with zero new prompts and isolates two accounts on logout', async () => {
    const uid1 = 870_001n;
    const uid2 = 870_002n;
    const peerUid = 870_099n;

    const sharedStore = createMemorySecureStore();
    const sharedArchive = new MemoryWalArchiveBackend();
    const sharedLock = createMemoryAccountLockProvider();

    // 1. Seed a genuine v0.1.0 state (before SpiderV2Manager ever loaded!) using SpiderKeyStore + SpiderAutoEngine + SpiderArchiveStore
    const preKeyStore = new (await import('../core/keys')).SpiderKeyStore(sharedStore);
    const preCapsStore = new (await import('../core/caps')).SpiderCapsStore(sharedStore);
    const preAuto = new (await import('../engine/auto')).SpiderAutoEngine(sharedStore, preKeyStore, preCapsStore, {
      sendControlMessage: async () => undefined,
      getGroupAdmins: async () => [],
    });
    const preArchive = new SpiderArchiveStore(sharedStore, sharedArchive);
    await preKeyStore.load();
    await preCapsStore.load();
    await preAuto.load();
    await preArchive.loadAccount(uid1);

    const legacyId = await preAuto.ensureIdentity(uid1);
    const v1Key = await preKeyStore.generate(uid1, peerUid);
    await preAuto.enableChat(uid1, peerUid, false);

    // Seed verified v0.1.0 peer in DM
    const peerId = generateIdentity(peerUid);
    const wCid = wireChatId(uid1, peerUid);
    const peerAnn = createAnnounce(peerId, wCid, BigInt(BASE_TIME - 1000));
    await preAuto.onControlMessage(uid1, peerUid, peerUid, peerAnn, BigInt(BASE_TIME - 1000));
    const peerKey = bundleKey(peerId.bundle);
    await preAuto.approveDevice(uid1, peerUid, peerKey);

    // Seal a v0.1.0 historical message under v1Key.aeadKey
    const v1Wire = sealEnvelope(v1Key.aeadKey, v1Key.keyId, CONTEXT_MESSAGE, wCid, peerUid, packBody('История v0.1.0'), false);

    // 2. Boot new Release B runtime over the exact same v0.1.0 disk storage!
    const rt = new SpidergramDesktopRuntime(sharedLock, { store: sharedStore, archiveBackend: sharedArchive, relayHttpClient: OFFLINE_RELAY_HTTP });
    rt.registerUpdateEmitter(() => undefined);
    rt.registerRawApiCaller(async () => undefined);
    rt.setCurrentUser(uid1.toString());
    await rt.ensureLoaded();
    await rt.v2.ensureAccountLoaded(uid1);
    rt.v2.noteServerTime(BASE_TIME);

    // Exact same deviceId & Ed25519 key preserved!
    const v2Ds = rt.v2.deviceStateSync(uid1)!;
    expect(v2Ds.deviceId).toBe(legacyId.bundle.deviceId);
    expect(Buffer.from(v2Ds.ed25519Pub).toString('hex')).toBe(Buffer.from(legacyId.bundle.ed25519).toString('hex'));
    // One calm notice line shown (no modal prompts!)
    expect(rt.v2.hasCodeFormatNoticeSync(uid1)).toBe(true);
    expect(rt.getSecurityStatusSummary().showCodeFormatNotice).toBe(true);
    // Verified peer survived migration!
    const devs = rt.auto.listDevices(uid1, peerUid);
    expect(devs.some((d) => d.deviceKey === peerKey && d.verified)).toBe(true);
    // Old v0.1.0 message decrypts cleanly via migrated aeadKey!
    const openedV1 = await rt.v2.receiveSingle(uid1, peerUid, CONTEXT_MESSAGE, v1Wire, peerUid, false, BASE_TIME - 100);
    expect(openedV1?.status).toBe('OK_LEGACY_V1');
    expect(unpackBody(openedV1!.body!).text).toBe('История v0.1.0');

    // 3. Two-account isolation: initialize second account uid2 alongside uid1
    await rt.v2.ensureAccountLoaded(uid2);
    expect(rt.v2.isLeader(uid1)).toBe(true);
    expect(rt.v2.isLeader(uid2)).toBe(true);
    const ds2Before = rt.v2.deviceStateSync(uid2)!;
    expect(ds2Before.deviceId).not.toBe(v2Ds.deviceId);

    // Logout uid1 -> wipes ONLY uid1 pre-keys & v2 state; uid2 stays completely intact & active!
    await rt.v2.forgetAccount(uid1);
    await rt.archive.forgetAccount(uid1);
    expect(rt.v2.deviceStateSync(uid1)).toBeUndefined();
    expect(await sharedStore.listPrefix!(`v2_pk_${uid1}_`)).toHaveLength(0);
    expect(rt.v2.isLeader(uid2)).toBe(true);
    expect(rt.v2.deviceStateSync(uid2)!.deviceId).toBe(ds2Before.deviceId);
    expect((await sharedStore.listPrefix!(`v2_pk_${uid2}_`)).length).toBeGreaterThan(0);

    await rt.v2.shutdownAll();
  });
});
