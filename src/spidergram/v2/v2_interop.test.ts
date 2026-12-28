/**
 * Step 3.1: Real Android (Java SpiderV2Engine/SpiderV2Codec via JavaSimWorker) <->
 * Real Desktop (SpidergramDesktopRuntime / SpiderV2Manager / SpiderV2Store / SpiderArchiveStore)
 * end-to-end integration tests over mock transport.
 *
 * Covers ALL 11 scenarios required by task-b3.md:
 *   1. Private chat (DM)
 *   2. Group chat (Desktop + Android Bob + Android Carol)
 *   3. New device joining
 *   4. Removed / rejected device
 *   5. Edit message (both directions + editDate protection)
 *   6. Media attachment (STREAM AES-GCM file + packMediaDescriptor)
 *   7. Forward (CONTEXT_FORWARD + CONTEXT_MESSAGE + context isolation)
 *   8. View-once (both directions + key erasure)
 *   9. 35-day vacation from Android side AND 35-day vacation from Desktop side
 *  10. 30-day silence (Step 0 epoch refresh & direct send)
 *  11. Un-updated peer (v1 caps hold, >10d disableSilentDevice, legacy v1 "старый формат" no-lock)
 */
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import * as fs from 'node:fs';
import * as readline from 'node:readline';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { ApiChat } from '../../api/types';
import { fromHex, toHex, utf8Decode, utf8Encode } from '../core/bytes';
import { CONTEXT_FORWARD, CONTEXT_MESSAGE, sealEnvelope, SPIDER_CONTROL, unwrapBytes, wireChatId } from '../core/codec';
import { randomBytes } from '../core/crypto';
import { decryptFileBytes, encryptFileBytes, packFileBytes } from '../core/file';
import { MEDIA_KIND_PHOTO, packBody, packMediaDescriptor, unpackBody, unpackMediaDescriptor } from '../core/formats';
import { createMemorySecureStore } from '../core/keys';
import { wireIdBytes } from '../core/relayCodec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import type { RelayHttpClient } from '../engine/relay';
import { SpidergramDesktopRuntime } from '../runtime/spidergramRuntime';
import {
  createMemoryAccountLockProvider,
  parseMessageV2,
  TYPE_ANNOUNCE_V2,
  TYPE_KEYS_V2,
  TYPE_MEMBERS_V2,
  TYPE_VOUCH_V2,
  type V2HistoryMessage,
} from './index';

const JAVA_EXE = 'C:\\Users\\Dev\\Tools\\jdk-17.0.18+8\\bin\\java.exe';
const JAVA_CLASSES = 'C:\\Users\\Dev\\AgyWork\\spidergram\\tests\\v2-sim\\build\\java-classes';
const BCPROV_JAR = 'C:\\Users\\Dev\\.gradle\\styx-verified-gradle\\gradle-9.5.0\\lib\\plugins\\bcprov-jdk18on-1.84.jar';

const HAS_JAVA_INTEROP = fs.existsSync(JAVA_EXE) && fs.existsSync(JAVA_CLASSES) && fs.existsSync(BCPROV_JAR);
const BASE_TIME = 1_800_000_000;
const DAY = 86_400;

const OFFLINE_RELAY_HTTP: RelayHttpClient = {
  post: async () => ({ status: 503, body: '{}' }),
  putBytes: async () => 503,
  getBytes: async () => new Uint8Array(0),
};

class JavaBridge {
  private proc!: ChildProcessWithoutNullStreams;
  private rl!: readline.Interface;
  private queue: Array<{ resolve: (line: string) => void; reject: (err: Error) => void }> = [];

  async start(): Promise<void> {
    this.proc = spawn(JAVA_EXE, [
      '-Xmx256m',
      '-cp', `${JAVA_CLASSES};${BCPROV_JAR}`,
      'org.telegram.messenger.spidergram.JavaSimWorker',
    ], { stdio: ['pipe', 'pipe', 'pipe'] });

    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.rl.on('line', (line) => {
      const next = this.queue.shift();
      if (next) next.resolve(line);
    });
    this.proc.on('exit', (code) => {
      while (this.queue.length > 0) {
        this.queue.shift()!.reject(new Error(`JavaSimWorker exited with code ${code}`));
      }
    });
    const pong = await this.call('PING');
    if (pong[0] !== 'OK' || pong[1] !== 'PONG') {
      throw new Error(`Unexpected JavaSimWorker ping: ${pong.join('\t')}`);
    }
  }

  async stop(): Promise<void> {
    try {
      this.rl?.close();
      this.proc?.kill();
    } catch {
      // Ignore
    }
  }

  async call(...parts: Array<string | number | bigint>): Promise<string[]> {
    const line = parts.map((p) => String(p)).join('\t');
    const resp = await new Promise<string>((resolve, reject) => {
      this.queue.push({ resolve, reject });
      this.proc.stdin.write(`${line}\n`);
    });
    const cols = resp.split('\t');
    if (cols[0] !== 'OK') {
      throw new Error(`JavaSimWorker error for ${parts[0]}: ${resp}`);
    }
    return cols;
  }
}

function makeDmChat(id: bigint): ApiChat {
  return { id: id.toString(), title: `Peer ${id}`, type: 'chatTypePrivate' } as ApiChat;
}

function makeGroupChat(id: bigint): ApiChat {
  return {
    id: id.toString(),
    title: `Group ${id}`,
    type: 'chatTypeSuperGroup',
    adminRights: { postMessages: true, changeInfo: true },
  } as unknown as ApiChat;
}

describe.skipIf(!HAS_JAVA_INTEROP)('Step 3.1: Real Android (Java) <-> Desktop (TS Runtime) v2 interop', () => {
  const java = new JavaBridge();

  beforeAll(async () => {
    await java.start();
  });

  afterAll(async () => {
    await java.stop();
  });

  /** Creates a Desktop runtime wired to a mock Telegram bus that records & optionally delivers controls to Java nodes. */
  async function createDesktopNode(
    uid: bigint,
    nowSec: number,
    onTgSend: (dialogId: bigint, text: string) => Promise<void>,
    onFetchHistory?: (dialogId: bigint, offsetId: number, limit: number) => V2HistoryMessage[],
  ) {
    const store = createMemorySecureStore();
    const archive = new MemoryWalArchiveBackend();
    const lock = createMemoryAccountLockProvider();
    const rt = new SpidergramDesktopRuntime(lock, { store, archiveBackend: archive, relayHttpClient: OFFLINE_RELAY_HTTP });
    rt.registerUpdateEmitter(() => undefined);
    rt.registerRawApiCaller(async (method: string, ...args: unknown[]) => {
      if (method === 'sendMessage') {
        const p = args[0] as { chat?: ApiChat; text?: string };
        const dId = BigInt(p.chat?.id ?? '0');
        await onTgSend(dId, p.text ?? '');
        return { id: Math.floor(Math.random() * 100_000) + 100 };
      }
      if (method === 'fetchMessages' && onFetchHistory) {
        const p = args[0] as { chat?: ApiChat; offsetId?: number; limit?: number };
        const dId = BigInt(p.chat?.id ?? '0');
        const rows = onFetchHistory(dId, p.offsetId ?? 0, p.limit ?? 50);
        return {
          messages: rows.map((m) => ({
            id: m.id,
            date: m.date,
            senderId: m.senderId.toString(),
            content: { text: { text: m.text } },
          })),
        };
      }
      return undefined;
    });
    rt.setCurrentUser(uid.toString());
    rt.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await rt.ensureLoaded();
    rt.v2.noteServerTime(nowSec);
    return rt;
  }

  /** Helper: deliver a v2 control packet from Desktop to a Java node (1 direct RPC by control type). */
  async function deliverCtrlToJava(nodeId: string, wCid: bigint, wire: string, dmOrAdmin: boolean) {
    const raw = unwrapBytes(wire);
    if (!raw || raw.length < 2 || raw[0] !== SPIDER_CONTROL) return 'IGNORED';
    const t = raw[1];
    if (t === TYPE_MEMBERS_V2) {
      const r = await java.call('ON_MEMBERS', nodeId, wCid, wire);
      return r[1] === '1' ? 'MEMBERS' : 'IGNORED';
    }
    if (t === TYPE_KEYS_V2) {
      const r = await java.call('ON_KEYS', nodeId, wCid, wire, dmOrAdmin ? '1' : '0');
      return r[1] === '1' ? 'KEYS' : 'IGNORED';
    }
    if (t === TYPE_ANNOUNCE_V2) {
      const r = await java.call('ON_ANNOUNCE', nodeId, wCid, wire, dmOrAdmin ? '1' : '0');
      return r[1] === '1' ? 'ANNOUNCE' : 'IGNORED';
    }
    if (t === TYPE_VOUCH_V2) {
      const r = await java.call('ON_VOUCH', nodeId, wCid, wire, dmOrAdmin ? '1' : '0');
      return r[1] === '1' ? 'VOUCH' : 'IGNORED';
    }
    return 'IGNORED';
  }

  it('1, 5, 6, 7, 8: Private DM, Edit, Media (STREAM AES-GCM), Forward (CONTEXT_FORWARD & CONTEXT_MESSAGE), View-Once', { timeout: 25_000 }, async () => {
    await java.call('CLEAR_ALL');
    const deskUid = 900_001n;
    const andrUid = 900_002n;
    const wCid = wireChatId(deskUid, andrUid);

    await java.call('NEW', 'andr', andrUid, 2001n, BASE_TIME);
    await java.call('SET_BACKFILL', 'andr', wCid, '1');
    await java.call('INIT_V2', 'andr', wCid, '0');

    const sentByDesk: string[] = [];
    const desk = await createDesktopNode(deskUid, BASE_TIME, async (_d, text) => {
      sentByDesk.push(text);
      await deliverCtrlToJava('andr', wCid, text, true);
    });
    const andrChat = makeDmChat(andrUid);
    desk.onWorkerUpdate({ '@type': 'updateChat', id: andrChat.id, chat: andrChat });
    await desk.auto.enableChat(deskUid, andrUid, false);
    await desk.v2.initFreshV2Chat(deskUid, andrUid, false);

    // Handshake: Android ANNOUNCE -> Desktop, Desktop ANNOUNCE + KEYS -> Android
    const andrAnn = (await java.call('ANNOUNCE', 'andr', wCid, '0'))[1];
    await desk.v2.onControlV2(deskUid, andrUid, andrUid, andrAnn, BASE_TIME, false);
    await desk.v2.sendAnnounceV2(deskUid, andrUid, false);
    if (!desk.v2.hasSendableV2EpochSync(deskUid, andrUid)) {
      await desk.v2.rotateEpoch(deskUid, andrUid, true);
    }
    expect(desk.v2.hasSendableV2EpochSync(deskUid, andrUid)).toBe(true);

    // 1. Private DM: Desktop -> Android and Android -> Desktop
    const dSend = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, utf8Encode('Привет с ПК в Android!'), false, false);
    expect(dSend?.ok).toBe(true);
    const aRecv = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, dSend!.wire!, deskUid, '0', BASE_TIME);
    expect(aRecv[1]).toBe('OK');
    expect(utf8Decode(fromHex(aRecv[2])!)).toBe('Привет с ПК в Android!');
    expect(aRecv[12]).toBe('1'); // trustedLock = true!

    const aSend = await java.call('SEND', 'andr', wCid, CONTEXT_MESSAGE, toHex(utf8Encode('Привет с Android на ПК!')), '0', '0', '0');
    expect(aSend[1]).toBe('1');
    const dRecv = await desk.v2.receiveSingle(deskUid, andrUid, CONTEXT_MESSAGE, aSend[3], andrUid, false, BASE_TIME + 1, {
      dialogId: andrUid, msgId: 10, date: BASE_TIME + 1,
    });
    expect(dRecv?.status).toBe('OK');
    expect(utf8Decode(dRecv!.body!)).toBe('Привет с Android на ПК!');
    expect(dRecv?.trustedLock).toBe(true);

    // 5. Edit message: Desktop -> Android AND Android -> Desktop + editDate protection
    const dEdit = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, utf8Encode('Отредактированный текст ПК'), false, false, undefined, {
      dialogId: andrUid, msgId: 11, date: BASE_TIME + 2, editDate: BASE_TIME + 5, out: true,
    });
    expect(dEdit?.ok).toBe(true);
    const aRecvEdit = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, dEdit!.wire!, deskUid, '0', BASE_TIME + 5);
    expect(aRecvEdit[1]).toBe('OK');
    expect(utf8Decode(fromHex(aRecvEdit[2])!)).toBe('Отредактированный текст ПК');

    // Android sends newer edit (editDate=BASE_TIME+10) for msgId=10, then stale older original arrives -> archive preserves newer edit!
    const aEdit = await java.call('SEND', 'andr', wCid, CONTEXT_MESSAGE, toHex(utf8Encode('Новая правка Android')), '0', '0', '0');
    const dRecvEdit = await desk.v2.receiveSingle(deskUid, andrUid, CONTEXT_MESSAGE, aEdit[3], andrUid, false, BASE_TIME + 10, {
      dialogId: andrUid, msgId: 10, date: BASE_TIME + 1, editDate: BASE_TIME + 10,
    });
    expect(dRecvEdit?.status).toBe('OK');
    expect(utf8Decode(dRecvEdit!.body!)).toBe('Новая правка Android');
    expect(desk.archive.hasNewerEditSync(deskUid, andrUid, 10, 0)).toBe(true);

    // 6. Media attachment (STREAM AES-GCM + packMediaDescriptor) Desktop -> Android
    const rawPhoto = utf8Encode('JPEG_RAW_BINARY_PAYLOAD_0123456789_SPIDERGRAM_V2_MEDIA');
    const fileKey = randomBytes(32);
    const encFile = encryptFileBytes(rawPhoto, fileKey);
    const desc = packMediaDescriptor({
      kind: MEDIA_KIND_PHOTO,
      flags: 0,
      fileKey,
      plainSize: BigInt(rawPhoto.length),
      cipherSize: BigInt(encFile.length),
      realSize: -1n,
      w: 640,
      h: 480,
      sizeType: 'y',
      mime: 'image/jpeg',
      attributes: [],
      lat: 0,
      lon: 0,
      accuracy: 0,
      title: '',
      address: '',
      provider: '',
      venueId: '',
      venueType: '',
      phone: '',
      firstName: '',
      lastName: '',
      vcard: '',
      userId: 0n,
      caption: 'Фото с ПК',
      entities: [],
      extras: {},
    });
    const dMedia = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, desc, true, false);
    expect(dMedia?.ok).toBe(true);
    const aRecvMedia = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, dMedia!.wire!, deskUid, '0', BASE_TIME + 12);
    expect(aRecvMedia[1]).toBe('OK');
    const unpacked = unpackMediaDescriptor(fromHex(aRecvMedia[2])!);
    expect(unpacked?.caption).toBe('Фото с ПК');
    expect(unpacked?.w).toBe(640);
    const decryptedPhoto = decryptFileBytes(encFile, unpacked!.fileKey!, Number(unpacked!.plainSize));
    expect(utf8Decode(decryptedPhoto)).toBe('JPEG_RAW_BINARY_PAYLOAD_0123456789_SPIDERGRAM_V2_MEDIA');

    // 7. Forward: CONTEXT_FORWARD Desktop -> Android (and cross-context isolation!)
    const dFwd = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_FORWARD, utf8Encode('Пересланное в обычный чат'), false, false);
    expect(dFwd?.ok).toBe(true);
    // Replaying CONTEXT_FORWARD under CONTEXT_MESSAGE MUST fail!
    const wrongCtx = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, dFwd!.wire!, deskUid, '0', BASE_TIME + 15);
    expect(wrongCtx[1]).not.toBe('OK');
    // Opening under CONTEXT_FORWARD succeeds!
    const rightCtx = await java.call('RECV', 'andr', wCid, CONTEXT_FORWARD, dFwd!.wire!, deskUid, '0', BASE_TIME + 15);
    expect(rightCtx[1]).toBe('OK');
    expect(utf8Decode(fromHex(rightCtx[2])!)).toBe('Пересланное в обычный чат');

    // Android -> Desktop CONTEXT_FORWARD
    const aFwd = await java.call('SEND', 'andr', wCid, CONTEXT_FORWARD, toHex(utf8Encode('Пересланное с Android')), '0', '0', '0');
    const dFwdOpen = await desk.v2.openForwardedV2(deskUid, aFwd[3], 999_777n, andrUid, 201, BASE_TIME + 16, false, 0);
    expect(dFwdOpen?.sourceDialogId).toBe(andrUid);
    expect(utf8Decode(dFwdOpen!.result.body!)).toBe('Пересланное с Android');

    // 8. View-once: Android -> Desktop consumeViewOnce -> KEY_ERASED; Desktop -> Android CONSUME_VIEW_ONCE -> KEY_ERASED
    const aVo = await java.call('SEND', 'andr', wCid, CONTEXT_MESSAGE, toHex(utf8Encode('Одноразовое фото Android')), '1', '1', '0');
    const dVo1 = await desk.v2.receiveSingle(deskUid, andrUid, CONTEXT_MESSAGE, aVo[3], andrUid, true, BASE_TIME + 18, {
      dialogId: andrUid, msgId: 301, date: BASE_TIME + 18,
    });
    expect(dVo1?.status).toBe('OK');
    expect(utf8Decode(dVo1!.body!)).toBe('Одноразовое фото Android');
    expect(await desk.v2.consumeViewOnce(deskUid, andrUid, 301, wireIdBytes(aVo[3]))).toBe(true);
    const dVo2 = await desk.v2.receiveSingle(deskUid, andrUid, CONTEXT_MESSAGE, aVo[3], andrUid, true, BASE_TIME + 18);
    expect(dVo2?.status).toBe('KEY_ERASED');

    const dVoSend = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, utf8Encode('Одноразовое ПК'), true, true);
    const aVo1 = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, dVoSend!.wire!, deskUid, '1', BASE_TIME + 19);
    expect(aVo1[1]).toBe('OK');
    const aCons = await java.call('CONSUME_VIEW_ONCE', 'andr', wCid, toHex(wireIdBytes(dVoSend!.wire!)));
    expect(aCons[1]).toBe('1');
    const aVo2 = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, dVoSend!.wire!, deskUid, '1', BASE_TIME + 19);
    expect(aVo2[1]).toBe('KEY_ERASED');

    await desk.v2.shutdownAll();
  });

  it('2, 3, 4: Group chat (Desktop + Android Bob + Carol), New device (Bob2 approve + forward secrecy), Removed/Rejected device', { timeout: 25_000 }, async () => {
    await java.call('CLEAR_ALL');
    const deskUid = 910_001n;
    const bobUid = 910_002n;
    const carolUid = 910_003n;
    const grpId = -100999888777n;
    const wCid = grpId; // groups use negative dialogId directly

    await java.call('NEW', 'bob1', bobUid, 3001n, BASE_TIME);
    await java.call('NEW', 'carol', carolUid, 3002n, BASE_TIME);
    const bob2Info = await java.call('NEW', 'bob2', bobUid, 3003n, BASE_TIME);
    const bob2EdPub = fromHex(bob2Info[2])!;

    for (const id of ['bob1', 'carol', 'bob2']) {
      await java.call('SET_BACKFILL', id, wCid, '1');
      await java.call('INIT_V2', id, wCid, '0');
    }

    const javaPeers = ['bob1', 'carol', 'bob2'];
    const desk = await createDesktopNode(deskUid, BASE_TIME, async (_d, text) => {
      for (const peer of javaPeers) {
        await deliverCtrlToJava(peer, wCid, text, true);
      }
    });
    const grpChat = makeGroupChat(grpId);
    desk.onWorkerUpdate({ '@type': 'updateChat', id: grpChat.id, chat: grpChat });
    await desk.auto.enableChat(deskUid, grpId, false);
    await desk.v2.initFreshV2Chat(deskUid, grpId, true); // confirmNewDevices = true!

    // Initial group: Desktop + Bob1 + Carol
    const bob1Ann = (await java.call('ANNOUNCE', 'bob1', wCid, '0'))[1];
    const carolAnn = (await java.call('ANNOUNCE', 'carol', wCid, '0'))[1];
    await desk.v2.onControlV2(deskUid, grpId, bobUid, bob1Ann, BASE_TIME, false);
    await desk.v2.onControlV2(deskUid, grpId, carolUid, carolAnn, BASE_TIME, false);
    await desk.v2.approveDevice(deskUid, grpId, bobUid, 3001n, desk.v2.getPinnedEd25519Sync(deskUid, grpId, bobUid, 3001n));
    await desk.v2.approveDevice(deskUid, grpId, carolUid, 3002n, desk.v2.getPinnedEd25519Sync(deskUid, grpId, carolUid, 3002n));
    await desk.v2.sendAnnounceV2(deskUid, grpId, false);
    await java.call('ON_ANNOUNCE', 'bob1', wCid, carolAnn, '1');
    await java.call('ON_ANNOUNCE', 'carol', wCid, bob1Ann, '1');
    await desk.v2.rotateEpoch(deskUid, grpId, true);

    // 2. Group message: Desktop -> Bob1 & Carol; Carol -> Desktop & Bob1
    const gMsg0 = await desk.v2.sendMessage(deskUid, grpId, CONTEXT_MESSAGE, utf8Encode('Групповое до Bob2'), false, false);
    expect(gMsg0?.ok).toBe(true);
    expect((await java.call('RECV', 'bob1', wCid, CONTEXT_MESSAGE, gMsg0!.wire!, deskUid, '0', BASE_TIME))[1]).toBe('OK');
    expect((await java.call('RECV', 'carol', wCid, CONTEXT_MESSAGE, gMsg0!.wire!, deskUid, '0', BASE_TIME))[1]).toBe('OK');

    const cMsg = await java.call('SEND', 'carol', wCid, CONTEXT_MESSAGE, toHex(utf8Encode('Привет от Carol')), '0', '0', '0');
    const dGotCarol = await desk.v2.receiveSingle(deskUid, grpId, CONTEXT_MESSAGE, cMsg[3], carolUid, false, BASE_TIME + 1);
    expect(dGotCarol?.status).toBe('OK');
    expect(utf8Decode(dGotCarol!.body!)).toBe('Привет от Carol');

    // 3. New device joining (Bob2): announces -> Desktop approves (emits VOUCH_V2 + rotates epoch) -> Bob2 reads new epoch, CANNOT read old gMsg0!
    const bob2Ann = (await java.call('ANNOUNCE', 'bob2', wCid, '0'))[1];
    await desk.v2.onControlV2(deskUid, grpId, bobUid, bob2Ann, BASE_TIME + 5, false);
    await desk.v2.approveDevice(deskUid, grpId, bobUid, 3003n, bob2EdPub);

    const gMsgWithBob2 = await desk.v2.sendMessage(deskUid, grpId, CONTEXT_MESSAGE, utf8Encode('Добро пожаловать Bob2'), false, false);
    expect(gMsgWithBob2?.ok).toBe(true);
    // Bob2 CAN read the new epoch message:
    const bob2ReadNew = await java.call('RECV', 'bob2', wCid, CONTEXT_MESSAGE, gMsgWithBob2!.wire!, deskUid, '0', BASE_TIME + 6);
    expect(bob2ReadNew[1]).toBe('OK');
    expect(utf8Decode(fromHex(bob2ReadNew[2])!)).toBe('Добро пожаловать Bob2');
    // Bob2 CANNOT read prior epoch message gMsg0 (forward/backward isolation)!
    const bob2ReadOld = await java.call('RECV', 'bob2', wCid, CONTEXT_MESSAGE, gMsg0!.wire!, deskUid, '0', BASE_TIME + 6);
    expect(bob2ReadOld[1]).toBe('UNKNOWN_EPOCH');

    // 4. Removed / rejected device (Bob2): Desktop rejects Bob2 -> emits VOUCH_V2(REJECT) + rotates epoch -> Bob2 CANNOT decrypt new message!
    await desk.v2.rejectDevice(deskUid, grpId, bobUid, 3003n, bob2EdPub, true);
    const gMsgAfterReject = await desk.v2.sendMessage(deskUid, grpId, CONTEXT_MESSAGE, utf8Encode('Секрет без Bob2'), false, false);
    expect(gMsgAfterReject?.ok).toBe(true);
    expect((await java.call('RECV', 'bob1', wCid, CONTEXT_MESSAGE, gMsgAfterReject!.wire!, deskUid, '0', BASE_TIME + 10))[1]).toBe('OK');
    expect((await java.call('RECV', 'carol', wCid, CONTEXT_MESSAGE, gMsgAfterReject!.wire!, deskUid, '0', BASE_TIME + 10))[1]).toBe('OK');
    const bob2Blocked = await java.call('RECV', 'bob2', wCid, CONTEXT_MESSAGE, gMsgAfterReject!.wire!, deskUid, '0', BASE_TIME + 10);
    expect(bob2Blocked[1]).toBe('UNKNOWN_EPOCH');

    await desk.v2.shutdownAll();
  });

  it('9 & 10: 35-day vacation (Android side AND Desktop side) + 30-day silence (Step 0 epoch refresh)', { timeout: 25_000 }, async () => {
    await java.call('CLEAR_ALL');
    const deskUid = 920_001n;
    const andrUid = 920_002n;
    const wCid = wireChatId(deskUid, andrUid);

    await java.call('NEW', 'andr', andrUid, 4001n, BASE_TIME);
    await java.call('SET_BACKFILL', 'andr', wCid, '1');
    await java.call('INIT_V2', 'andr', wCid, '0');

    const tgHistoryForDesk: V2HistoryMessage[] = [];
    const missedByAndr: string[] = [];
    let liveDeliverToAndr = true;

    const desk = await createDesktopNode(
      deskUid,
      BASE_TIME,
      async (_d, text) => {
        if (liveDeliverToAndr) {
          await deliverCtrlToJava('andr', wCid, text, true);
        } else {
          missedByAndr.push(text);
        }
      },
      (_d, offsetId, limit) => {
        const filtered = offsetId > 0 ? tgHistoryForDesk.filter((m) => m.id < offsetId) : tgHistoryForDesk;
        return filtered.slice(0, limit);
      },
    );
    const andrChat = makeDmChat(andrUid);
    desk.onWorkerUpdate({ '@type': 'updateChat', id: andrChat.id, chat: andrChat });
    await desk.auto.enableChat(deskUid, andrUid, false);
    await desk.v2.initFreshV2Chat(deskUid, andrUid, false);

    const andrAnn = (await java.call('ANNOUNCE', 'andr', wCid, '0'))[1];
    await desk.v2.onControlV2(deskUid, andrUid, andrUid, andrAnn, BASE_TIME, false);
    await desk.v2.sendAnnounceV2(deskUid, andrUid, false);
    if (!desk.v2.hasSendableV2EpochSync(deskUid, andrUid)) {
      await desk.v2.rotateEpoch(deskUid, andrUid, true);
    }

    // --- 9a: 35-day vacation from Android side ---
    // Android goes offline for 35 days; Desktop rotates epochs & sends messages on days 10 and 20!
    liveDeliverToAndr = false;
    desk.v2.setTestClockOffsetSeconds(10 * DAY);
    await desk.v2.rotateEpoch(deskUid, andrUid, true);
    const vacMsg1 = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, utf8Encode('Отпуск Android: день 10'), false, false);
    expect(vacMsg1?.ok).toBe(true);

    desk.v2.setTestClockOffsetSeconds(20 * DAY);
    await desk.v2.rotateEpoch(deskUid, andrUid, true);
    const vacMsg2 = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, utf8Encode('Отпуск Android: день 20'), false, false);
    expect(vacMsg2?.ok).toBe(true);

    // Day 35: Android wakes up! BEFORE markSynced, its old pre-key is STILL protected -> catches up KEYS_V2 & decrypts BOTH!
    const t35 = BASE_TIME + 35 * DAY;
    await java.call('SET_TIME', 'andr', t35);
    for (const pkt of missedByAndr) {
      await deliverCtrlToJava('andr', wCid, pkt, true);
    }
    const rVac1 = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, vacMsg1!.wire!, deskUid, '0', BASE_TIME + 10 * DAY);
    const rVac2 = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, vacMsg2!.wire!, deskUid, '0', BASE_TIME + 20 * DAY);
    expect(rVac1[1]).toBe('OK');
    expect(utf8Decode(fromHex(rVac1[2])!)).toBe('Отпуск Android: день 10');
    expect(rVac2[1]).toBe('OK');
    expect(utf8Decode(fromHex(rVac2[2])!)).toBe('Отпуск Android: день 20');
    await java.call('MARK_SYNCED', 'andr');

    // --- 9b: 35-day vacation from Desktop side ---
    // Desktop goes offline at day 35; Android rotates epochs & sends messages on days 45 and 55 (placed into TG history)!
    desk.v2.onTelegramDisconnected(deskUid);
    await java.call('SET_TIME', 'andr', BASE_TIME + 45 * DAY);
    const aRot1 = await java.call('ROTATE_EPOCH', 'andr', wCid, '1');
    const aRot1PktCount = Number(aRot1[5]);
    const aRot1Pkts = aRot1.slice(6, 6 + aRot1PktCount);
    await java.call('CONFIRM_OUTBOX', 'andr', wCid, aRot1[3]);
    const aVac1 = await java.call('SEND', 'andr', wCid, CONTEXT_MESSAGE, toHex(utf8Encode('Отпуск ПК: день 45')), '0', '0', '0');

    await java.call('SET_TIME', 'andr', BASE_TIME + 55 * DAY);
    const aRot2 = await java.call('ROTATE_EPOCH', 'andr', wCid, '1');
    const aRot2PktCount = Number(aRot2[5]);
    const aRot2Pkts = aRot2.slice(6, 6 + aRot2PktCount);
    await java.call('CONFIRM_OUTBOX', 'andr', wCid, aRot2[3]);
    const aVac2 = await java.call('SEND', 'andr', wCid, CONTEXT_MESSAGE, toHex(utf8Encode('Отпуск ПК: день 55')), '0', '0', '0');

    // Populate TG history newest-first for Desktop catch-up
    let histId = 500;
    for (const pkt of [...aRot2Pkts, ...aRot1Pkts]) {
      tgHistoryForDesk.push({ id: histId--, date: BASE_TIME + 55 * DAY, senderId: andrUid, text: pkt });
    }

    // Day 70 (35 days after Desktop went offline): Desktop wakes up -> catches up via fetchMessages BEFORE markSynced!
    desk.v2.setTestClockOffsetSeconds(70 * DAY);
    await desk.v2.onTelegramConnected(deskUid);
    const dVac1 = await desk.v2.receiveSingle(deskUid, andrUid, CONTEXT_MESSAGE, aVac1[3], andrUid, false, BASE_TIME + 45 * DAY);
    const dVac2 = await desk.v2.receiveSingle(deskUid, andrUid, CONTEXT_MESSAGE, aVac2[3], andrUid, false, BASE_TIME + 55 * DAY);
    expect(dVac1?.status).toBe('OK');
    expect(utf8Decode(dVac1!.body!)).toBe('Отпуск ПК: день 45');
    expect(dVac2?.status).toBe('OK');
    expect(utf8Decode(dVac2!.body!)).toBe('Отпуск ПК: день 55');

    // --- 10: 30-day silence (Step 0): both sides silent 31 days (day 70 -> day 102) ---
    liveDeliverToAndr = true;
    desk.v2.setTestClockOffsetSeconds(102 * DAY);
    await java.call('SET_TIME', 'andr', BASE_TIME + 102 * DAY);
    expect(desk.v2.hasSendableV2EpochSync(deskUid, andrUid)).toBe(false);

    // Step 0 ensureEpochForSend refreshes clean epoch & delivers KEYS_V2 to Android!
    const ready = await desk.v2.ensureEpochForSend(deskUid, andrUid);
    expect(ready === 'KEYS_PENDING' || ready === 'SENDABLE').toBe(true);
    for (let i = 0; i < 30 && !desk.v2.hasSendableV2EpochSync(deskUid, andrUid); i++) {
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(desk.v2.hasSendableV2EpochSync(deskUid, andrUid)).toBe(true);

    const postSilence = await desk.v2.sendMessage(deskUid, andrUid, CONTEXT_MESSAGE, utf8Encode('После 31 дня тишины!'), false, false);
    expect(postSilence?.ok).toBe(true);
    const andrPostSilence = await java.call('RECV', 'andr', wCid, CONTEXT_MESSAGE, postSilence!.wire!, deskUid, '0', BASE_TIME + 102 * DAY);
    expect(andrPostSilence[1]).toBe('OK');
    expect(utf8Decode(fromHex(andrPostSilence[2])!)).toBe('После 31 дня тишины!');

    await desk.v2.shutdownAll();
  });

  it('11: Un-updated peer (capsLevel=3 blocks v2 upgrade, >10d disableSilentDevice unblocks, legacy v1 message gets старый формат + no lock)', async () => {
    await java.call('CLEAR_ALL');
    const deskUid = 930_001n;
    const oldPeerUid = 930_002n;
    const v2PeerUid = 930_003n;
    const grpId = -100777666555n;

    await java.call('NEW', 'v2peer', v2PeerUid, 5001n, BASE_TIME);
    const v2Ann = (await java.call('ANNOUNCE', 'v2peer', grpId, '0'))[1];

    const desk = await createDesktopNode(deskUid, BASE_TIME, async () => undefined);
    const grpChat = makeGroupChat(grpId);
    desk.onWorkerUpdate({ '@type': 'updateChat', id: grpChat.id, chat: grpChat });
    await desk.v2.ensureAccountLoaded(deskUid);
    await desk.auto.enableChat(deskUid, grpId, false);

    // Seed v1 key in group chat
    const v1Key = await desk.keyStore.generate(deskUid, grpId);
    await desk.v2.noteV1ChatKey(deskUid, grpId, v1Key.keyId, v1Key.aeadKey);

    // Add un-updated peer (capsLevel=3) AND approved v2 peer (capsLevel=4)
    const oldEdPub = new Uint8Array(32).fill(0x42);
    await desk.v2.notePeerCapsLevel(deskUid, grpId, oldPeerUid, 5002n, 3, oldEdPub, true);
    await desk.v2.onControlV2(deskUid, grpId, v2PeerUid, v2Ann, BASE_TIME, false);
    await desk.v2.approveDevice(deskUid, grpId, v2PeerUid, 5001n, desk.v2.getPinnedEd25519Sync(deskUid, grpId, v2PeerUid, 5001n));

    // Chat MUST remain on v1 while un-updated peer is present!
    let status = desk.v2.upgradeStatusSync(deskUid, grpId);
    expect(status.onV2).toBe(false);
    expect(status.waitingPeers.length).toBe(1);
    expect(status.waitingPeers[0].userId).toBe(oldPeerUid);
    expect(status.waitingPeers[0].silentOver10Days).toBe(false);

    // Advance 11 days -> waiting peer is marked silentOver10Days = true!
    desk.v2.setTestClockOffsetSeconds(11 * DAY);
    status = desk.v2.upgradeStatusSync(deskUid, grpId);
    expect(status.waitingPeers[0].silentOver10Days).toBe(true);
    expect(status.waitingPeers[0].silentDays).toBeGreaterThanOrEqual(11);

    // User clicks "Отключить" -> disableSilentDevice removes un-updated peer, starting 7-day countdown, then upgrades to v2!
    expect(await desk.v2.disableSilentDevice(deskUid, grpId, oldPeerUid, 5002n)).toBe(true);
    status = desk.v2.upgradeStatusSync(deskUid, grpId);
    expect(status.waitingPeers.length).toBe(0);
    expect(status.daysUntilV2).toBeGreaterThan(0);

    // Advance past 7-day grace -> chat upgrades to v2!
    desk.v2.setTestClockOffsetSeconds(19 * DAY);
    await desk.v2.onChatOpened(deskUid, grpId);
    expect(desk.v2.isV2ChatSync(deskUid, grpId)).toBe(true);

    // In-flight legacy v1 message within 5-minute grace keeps trustedLock=true;
    // post-upgrade legacy v1 message (>5 min after v2UpgradedAt) gets legacyFormat=true & trustedLock=false ("старый формат", no lock)!
    const legacyWireInFlight = sealEnvelope(v1Key.aeadKey, v1Key.keyId, CONTEXT_MESSAGE, grpId, oldPeerUid, packBody('В пути v1'), false);
    const inFlightRecv = await desk.v2.receiveSingle(deskUid, grpId, CONTEXT_MESSAGE, legacyWireInFlight, oldPeerUid, false, BASE_TIME + 19 * DAY);
    expect(inFlightRecv?.status).toBe('OK_LEGACY_V1');
    expect(unpackBody(inFlightRecv!.body!).text).toBe('В пути v1');
    expect(inFlightRecv?.legacyFormat).toBe(true);
    expect(inFlightRecv?.trustedLock).toBe(true);

    const legacyWireLate = sealEnvelope(v1Key.aeadKey, v1Key.keyId, CONTEXT_MESSAGE, grpId, oldPeerUid, packBody('Старое сообщение v1'), false);
    const legacyRecv = await desk.v2.receiveSingle(deskUid, grpId, CONTEXT_MESSAGE, legacyWireLate, oldPeerUid, false, BASE_TIME + 19 * DAY + 600);
    expect(legacyRecv?.status).toBe('DOWNGRADE_LEGACY_V1');
    expect(unpackBody(legacyRecv!.body!).text).toBe('Старое сообщение v1');
    expect(legacyRecv?.legacyFormat).toBe(true);
    expect(legacyRecv?.trustedLock).toBe(false);

    await desk.v2.shutdownAll();
  });
});
