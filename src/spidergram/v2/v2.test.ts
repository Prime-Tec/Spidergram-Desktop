import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex, utf8Decode, utf8Encode } from '../core/bytes';
import { CONTEXT_CALL, CONTEXT_DRAFT, CONTEXT_MESSAGE, sealEnvelope } from '../core/codec';
import { randomBytes } from '../core/crypto';
import { ed25519Generate, ed25519Public, mlKemGenerate, x25519Generate } from '../core/pq';
import {
  ANNOUNCE_FLAG_NEED_EPOCH,
  buildAnnounceV2,
  buildKeysV2Packets,
  buildVouchV2,
  canonicalMembers,
  CAPS_LEVEL_V2,
  computeEpochId,
  computeMembersHash,
  deriveChainKey0,
  deriveMsgKey,
  deriveNextChainKey,
  deriveServiceKeys,
  openMessageV2,
  openServiceV2,
  parseAnnounceV2,
  parseKeysV2,
  parseMessageV2,
  parseVouchV2,
  sealMessageV2,
  sealServiceV2,
  v2FullSafetyCode24,
  v2IdentityHash,
  v2SafetyCode16,
  VERDICT_APPROVE,
  verifyV2Auth,
} from './codec';
import {
  CALL_KEY_KEEP_AFTER_SUPERSEDE_SECONDS,
  decodeChatState,
  decodeDeviceState,
  decodePreKeySecret,
  DRAFT_KEY_KEEP_AFTER_SUPERSEDE_SECONDS,
  encodeChatState,
  encodeDeviceState,
  EPOCH_KEEP_SECONDS,
  EPOCH_ROTATE_MESSAGES,
  InMemoryV2Storage,
  KEY_KIND_PENDING_ARCHIVE,
  KEY_KIND_SKIPPED,
  KEY_KIND_VIEW_ONCE,
  PREKEY_ACK_GRACE_SECONDS,
  PREKEY_KEEP_AFTER_ROTATE_SECONDS,
  PREKEY_MAX_LIFETIME_SECONDS,
  PREKEY_ROTATE_SECONDS,
  SERVICE_KEY_MAX_LIFETIME_SECONDS,
  SpiderV2Engine,
  V1_IN_FLIGHT_GRACE_SECONDS,
  V2_UPGRADE_GRACE_SECONDS,
} from './engine';

function seqBytes(len: number, start: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (start + i * 17) & 0xff;
  return out;
}

describe('Spidergram v2 core (codec, transactional engine & cross-platform vectors)', () => {
  it('matches Java SpiderV2Codec & SpiderV2Engine byte-for-byte in both directions', () => {
    const jdkBin = 'C:\\Users\\Dev\\Tools\\jdk-17.0.18+8\\bin';
    const bcJar = 'C:\\Users\\Dev\\.gradle\\styx-verified-gradle\\gradle-9.5.0\\lib\\plugins\\bcprov-jdk18on-1.84.jar';
    const androidSrc = 'C:\\Users\\Dev\\Desktop\\Code\\Spidergram\\TMessagesProj\\src\\main\\java\\org\\telegram\\messenger\\spidergram';
    const javaTest = 'C:\\Users\\Dev\\AgyWork\\spidergram\\tests\\java-v2\\V2VectorsTest.java';
    const buildDir = 'C:\\Users\\Dev\\AgyWork\\spidergram\\tests\\java-v2\\build';

    if (!existsSync(`${jdkBin}\\javac.exe`) || !existsSync(bcJar) || !existsSync(javaTest)) {
      return;
    }
    mkdirSync(buildDir, { recursive: true });
    execFileSync(`${jdkBin}\\javac.exe`, [
      '-encoding', 'UTF-8', '-cp', bcJar, '-d', buildDir,
      `${androidSrc}\\SpiderPackDict.java`,
      `${androidSrc}\\SpiderPack.java`,
      `${androidSrc}\\SpiderPq.java`,
      `${androidSrc}\\SpiderCrypto.java`,
      `${androidSrc}\\SpiderCodec.java`,
      `${androidSrc}\\SpiderControl.java`,
      `${androidSrc}\\SpiderRelayCodec.java`,
      `${androidSrc}\\SpiderArchiveCodec.java`,
      `${androidSrc}\\SpiderV2Codec.java`,
      `${androidSrc}\\SpiderV2Engine.java`,
      javaTest,
    ], { stdio: 'pipe' });

    const selfOut = execFileSync(`${jdkBin}\\java.exe`, ['-Dfile.encoding=UTF-8', '-cp', `${buildDir};${bcJar}`, 'org.telegram.messenger.spidergram.V2VectorsTest'], { encoding: 'utf8' });
    expect(selfOut.trim()).toBe('JAVA_V2_SELF_OK');

    const emitOut = execFileSync(`${jdkBin}\\java.exe`, ['-Dfile.encoding=UTF-8', '-cp', `${buildDir};${bcJar}`, 'org.telegram.messenger.spidergram.V2VectorsTest', 'emit'], { encoding: 'utf8' });
    const kv = new Map<string, string>();
    for (const line of emitOut.split(/\r?\n/)) {
      const idx = line.indexOf('=');
      if (idx > 0) kv.set(line.slice(0, idx), line.slice(idx + 1));
    }

    const chatId = -10099887766n;
    const aliceUid = 1001n;
    const aliceDid = 111111n;
    const bobUid = 2002n;
    const bobDid = 222222n;
    const aliceEdPriv = seqBytes(32, 1);
    const aliceEdPub = ed25519Public(aliceEdPriv);
    const bobEdPriv = seqBytes(32, 41);
    const bobEdPub = ed25519Public(bobEdPriv);
    const canonical = canonicalMembers([
      { userId: bobUid, deviceId: bobDid, ed25519Pub: bobEdPub },
      { userId: aliceUid, deviceId: aliceDid, ed25519Pub: aliceEdPub },
    ]);
    const membersHash = computeMembersHash(canonical);
    const epochSecret = seqBytes(32, 99);
    const epochSeq = 7;
    const epochCreated = 1766000000n;
    const epochId = computeEpochId(chatId, epochSeq, epochCreated, aliceUid, aliceDid, membersHash, epochSecret);

    expect(toHex(v2IdentityHash(aliceUid, aliceDid, aliceEdPub))).toBe(kv.get('ID_HASH_A'));
    expect(v2SafetyCode16(aliceEdPub)).toBe(kv.get('CODE16_A'));
    expect(v2FullSafetyCode24(aliceEdPub)).toBe(kv.get('CODE24_A'));
    expect(toHex(membersHash)).toBe(kv.get('MEMBERS_HASH'));
    expect(toHex(epochId)).toBe(kv.get('EPOCH_ID'));

    const ck0A = deriveChainKey0(epochSecret, chatId, epochId, epochSeq, membersHash, canonical[0], 0);
    const mk0A = deriveMsgKey(ck0A, chatId, epochId, 0, 0);
    const ck1A = deriveNextChainKey(ck0A, chatId, epochId, 0, 0);
    const svc = deriveServiceKeys(epochSecret, chatId, epochId);
    expect(toHex(ck0A)).toBe(kv.get('CK0_A'));
    expect(toHex(mk0A)).toBe(kv.get('MK0_A'));
    expect(toHex(ck1A)).toBe(kv.get('CK1_A'));
    expect(toHex(svc.relayKey)).toBe(kv.get('RELAY_KEY'));
    expect(toHex(svc.relayItemKey)).toBe(kv.get('RELAY_ITEM_KEY'));
    expect(toHex(svc.draftKey)).toBe(kv.get('DRAFT_KEY'));
    expect(toHex(svc.callKey)).toBe(kv.get('CALL_KEY'));

    const body = utf8Encode('Привет из Java v2! Тестовый вектор для двусторонней сверки с TypeScript.');
    const tsSealed = sealMessageV2({
      msgKey: mk0A,
      senderEd25519Priv: aliceEdPriv,
      context: CONTEXT_MESSAGE,
      chatId,
      epochId,
      epochSeq,
      membersHash,
      sender: canonical[0],
      senderIdx: 0,
      msgIndex: 0,
      body,
      isMedia: false,
      canPack: true,
      explicitMsgRand: seqBytes(8, 200),
    });
    expect(tsSealed.wire).toBe(kv.get('MSG_WIRE'));
    expect(toHex(tsSealed.wireId)).toBe(kv.get('MSG_WIRE_ID'));
    expect(toHex(tsSealed.v2Auth)).toBe(kv.get('MSG_V2AUTH'));

    const parsedJava = parseMessageV2(kv.get('MSG_WIRE')!);
    expect(parsedJava).toBeDefined();
    const openedJava = openMessageV2({
      parsed: parsedJava!,
      msgKey: mk0A,
      expectedContext: CONTEXT_MESSAGE,
      expectedChatId: chatId,
      epochSeq,
      membersHash,
      sender: canonical[0],
    });
    expect(openedJava.status).toBe('OK');
    expect(utf8Decode(openedJava.body!)).toBe('Привет из Java v2! Тестовый вектор для двусторонней сверки с TypeScript.');
    expect(verifyV2Auth(chatId, aliceUid, openedJava.body!, false, openedJava.v2Auth!, aliceEdPub).status).toBe('VERIFIED_PINNED');
    expect(verifyV2Auth(chatId, aliceUid, openedJava.body!, false, openedJava.v2Auth!).status).toBe('UNVERIFIED_UNKNOWN_DEVICE');
    expect(verifyV2Auth(chatId, aliceUid, openedJava.body!, false, openedJava.v2Auth!, bobEdPub).status).toBe('INVALID');

    const svcNonce = seqBytes(12, 77);
    expect(sealServiceV2({
      svcKey: svc.draftKey, subtype: CONTEXT_DRAFT, epochId, scopeId: chatId, senderId: aliceUid,
      body: utf8Encode('Черновик v2'), canPack: true, explicitNonce: svcNonce,
    })).toBe(kv.get('DRAFT_WIRE'));
    expect(utf8Decode(openServiceV2({
      wire: kv.get('CALL_WIRE')!, svcKey: svc.callKey, expectedSubtype: CONTEXT_CALL,
      expectedEpochId: epochId, expectedScopeId: 555666777n, expectedSenderId: aliceUid,
    })!)).toBe('Голосовой чат v2');

    const parsedAnn = parseAnnounceV2(kv.get('ANN_WIRE')!);
    expect(parsedAnn?.preKeyId).toBe(3);
    expect(parsedAnn?.capsLevel).toBe(CAPS_LEVEL_V2);
    const parsedVouch = parseVouchV2(kv.get('VOUCH_WIRE')!);
    expect(parsedVouch?.verdict).toBe(VERDICT_APPROVE);

    const bobPk = {
      preKeyId: 5,
      x25519Priv: fromHex(kv.get('BOB_X_PRIV')!)!,
      x25519Pub: fromHex(kv.get('BOB_X_PUB')!)!,
      mlkemPriv: fromHex(kv.get('BOB_KEM_PRIV')!)!,
      mlkemPub: fromHex(kv.get('BOB_KEM_PUB')!)!,
    };
    const parsedKeys = parseKeysV2(kv.get('KEYS_WIRE')!, bobUid, bobDid, (id) => (id === 5 ? bobPk : undefined));
    expect(parsedKeys?.epochSecretForMe).toBeDefined();
    expect(toHex(parsedKeys!.epochSecretForMe!)).toBe(toHex(epochSecret));

    // TS -> Java full packet & SPV2 v2 binary state round-trip
    const tsX = x25519Generate();
    const tsKem = mlKemGenerate();
    const bobX2 = x25519Generate();
    const bobKem2 = mlKemGenerate();
    const tsAnn = buildAnnounceV2({
      chatId, userId: aliceUid, deviceId: aliceDid, created: epochCreated,
      capsLevel: CAPS_LEVEL_V2, flags: ANNOUNCE_FLAG_NEED_EPOCH,
      ed25519Pub: aliceEdPub, ed25519Priv: aliceEdPriv,
      preKeyId: 4, preKeyCreated: epochCreated, x25519Pub: tsX.publicKey, mlkemPub: tsKem.publicKey,
    });
    const tsVouch = buildVouchV2({
      chatId, userId: aliceUid, deviceId: aliceDid, ed25519Pub: aliceEdPub, ed25519Priv: aliceEdPriv,
      verdict: VERDICT_APPROVE, targetUserId: bobUid, targetDeviceId: bobDid,
      targetEd25519Pub: bobEdPub, created: epochCreated,
    });
    const tsSecret = randomBytes(32);
    const tsKeysList = buildKeysV2Packets({
      chatId, senderUserId: aliceUid, senderDeviceId: aliceDid, senderEd25519Pub: aliceEdPub, senderEd25519Priv: aliceEdPriv,
      senderCapsLevel: CAPS_LEVEL_V2, senderPreKeyId: 4, senderPreKeyCreated: epochCreated,
      senderX25519Pub: tsX.publicKey, senderMlKemPub: tsKem.publicKey,
      epochSeq: 8, epochCreated, epochSecret: tsSecret, canonicalMembers: canonical,
      recipients: [{ userId: bobUid, deviceId: bobDid, preKeyId: 9, x25519Pub: bobX2.publicKey, mlkemPub: bobKem2.publicKey }],
    });
    const tsEpochId = computeEpochId(chatId, 8, epochCreated, aliceUid, aliceDid, membersHash, tsSecret);
    const tsCk0 = deriveChainKey0(tsSecret, chatId, tsEpochId, 8, membersHash, canonical[0], 0);
    const tsMk0 = deriveMsgKey(tsCk0, chatId, tsEpochId, 0, 0);
    const tsMsg = sealMessageV2({
      msgKey: tsMk0, senderEd25519Priv: aliceEdPriv, context: CONTEXT_MESSAGE, chatId,
      epochId: tsEpochId, epochSeq: 8, membersHash, sender: canonical[0], senderIdx: 0, msgIndex: 0,
      body: utf8Encode('Привет из TypeScript v2!'), isMedia: false, canPack: true,
    });
    const tsSvc = deriveServiceKeys(tsSecret, chatId, tsEpochId);
    const tsDraft = sealServiceV2({
      svcKey: tsSvc.draftKey, subtype: CONTEXT_DRAFT, epochId: tsEpochId, scopeId: chatId,
      senderId: aliceUid, body: utf8Encode('TS черновик'), canPack: true,
    });

    const stStore = new InMemoryV2Storage();
    const eng = new SpiderV2Engine(aliceUid, stStore, () => epochCreated);
    eng.ensureInitialized(aliceDid);
    eng.initFreshV2Chat(chatId);
    eng.rotateEpoch(chatId, true);

    const stdinPayload = [
      `CHAT_ID=${chatId}`,
      `BOB_UID=${bobUid}`,
      `BOB_DID=${bobDid}`,
      `BOB_PREKEY_ID=9`,
      `BOB_X_PRIV=${toHex(bobX2.privateKey)}`,
      `BOB_X_PUB=${toHex(bobX2.publicKey)}`,
      `BOB_KEM_PRIV=${toHex(bobKem2.privateKey)}`,
      `BOB_KEM_PUB=${toHex(bobKem2.publicKey)}`,
      `TS_ANN_WIRE=${tsAnn}`,
      `TS_VOUCH_WIRE=${tsVouch}`,
      `TS_KEYS_WIRE=${tsKeysList[0]}`,
      `TS_MSG_WIRE=${tsMsg.wire}`,
      `TS_DRAFT_WIRE=${tsDraft}`,
      `TS_DEVICE_STATE=${toHex(encodeDeviceState(eng.deviceState()))}`,
      `TS_CHAT_STATE=${toHex(encodeChatState(eng.chat(chatId)))}`,
    ].join('\n');

    const verifyOut = execFileSync(
      `${jdkBin}\\java.exe`,
      ['-Dfile.encoding=UTF-8', '-cp', `${buildDir};${bcJar}`, 'org.telegram.messenger.spidergram.V2VectorsTest', 'verify-stdin'],
      { input: stdinPayload, encoding: 'utf8' },
    );
    expect(verifyOut.trim()).toBe('JAVA_VERIFY_TS_V2_OK');
  }, 60000);

  it('covers own-chain separation, <=14d prekey pruning, 4000 reverse history, dynamic trust, KEYS_V2 outbox, and >30d offline wakeup', () => {
    const DAY = 86400n;
    let now = 1_800_000_000n;
    const clock = () => now;
    const chatId = -600001n;

    const mkNode = (uid: bigint, did: bigint, confirm = false) => {
      const storage = new InMemoryV2Storage();
      const engine = new SpiderV2Engine(uid, storage, clock);
      engine.ensureInitialized(did);
      engine.initFreshV2Chat(chatId, confirm);
      return { storage, engine, uid, did };
    };
    const meet = (...ns: ReturnType<typeof mkNode>[]) => {
      for (const a of ns) {
        for (const b of ns) {
          if (a !== b) a.engine.onAnnounceV2(chatId, b.engine.buildAnnounce(chatId, false), true);
        }
      }
    };
    const rot = (a: ReturnType<typeof mkNode>, ...others: ReturnType<typeof mkNode>[]) => {
      const r = a.engine.rotateEpoch(chatId, true);
      expect(r.ok).toBe(true);
      for (const b of others) {
        for (const p of r.packets) b.engine.onKeysV2(chatId, p, true);
      }
      for (const p of r.packets) a.engine.confirmEpochPacketSent(chatId, r.epochId!, p);
      return r;
    };

    // 1. Own sent messages have NO recvChains[myIdx] on disk
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n);
      meet(A, B);
      rot(A, B);
      const wires = ['one', 'two', 'three'].map((t) => A.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode(t), false, false, false).wire!);
      for (const w of wires) expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, w, 1n, false).status).toBe('OK');
      const dumped = decodeChatState(A.storage.loadChatMeta(chatId)!)!;
      const ep = Array.from(dumped.epochs.values())[0];
      expect(ep.recvChains.has(ep.myIdx)).toBe(false);
      expect(ep.sendChain.nextIndex).toBe(3);
    }

    // 2. Superseded pre-keys expire within <= 14 days (and <= 8 days with peer ACK)
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n);
      meet(A, B);
      const r0 = rot(A, B);
      const msg = A.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('day0'), false, false, false);
      expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, msg.wire!, 1n, false).status).toBe('OK');

      let lastDayWithPreKey = 0;
      for (let day = 1; day <= 30; day++) {
        now += DAY;
        for (const x of [A, B]) {
          if (x.engine.maybeRotatePreKey(false)) meet(A, B);
          x.engine.pruneExpiredPreKeys(true);
        }
        if (day % 7 === 0) rot(A, B);
        A.engine.maintenance(chatId);
        B.engine.maintenance(chatId);
        const rawPk = B.storage.loadPreKey(1);
        if (rawPk) {
          const pkMeta = B.engine.deviceState().preKeys.get(1);
          const parsedK = pkMeta
            ? parseKeysV2(r0.packets[0], 2n, 22n, (id) => (id === 1 ? decodePreKeySecret(rawPk, 1, pkMeta.x25519Pub, pkMeta.mlkemPub) : undefined))
            : undefined;
          if (parsedK?.epochSecretForMe) lastDayWithPreKey = day;
        }
      }
      expect(lastDayWithPreKey).toBeLessThanOrEqual(8);

      // Even WITHOUT any peer rotation/ACK, superseded prekey MUST be pruned by day 14!
      const C = mkNode(3n, 33n);
      const D = mkNode(4n, 44n);
      meet(C, D);
      rot(C, D);
      now += PREKEY_ROTATE_SECONDS;
      expect(D.engine.maybeRotatePreKey(false)).toBe(true);
      now += PREKEY_KEEP_AFTER_ROTATE_SECONDS - 1n;
      expect(D.engine.pruneExpiredPreKeys(true)).toBe(0);
      expect(D.storage.loadPreKey(1)).toBeDefined();
      now += 1n;
      expect(D.engine.pruneExpiredPreKeys(true)).toBe(1);
      expect(D.storage.loadPreKey(1)).toBeUndefined();
      expect(PREKEY_MAX_LIFETIME_SECONDS).toBe(14n * DAY);
      expect(PREKEY_ACK_GRACE_SECONDS).toBe(DAY);

      // Regression (sim seed=501): markSynced() after >14d automatically rotates & prunes stale pre-key!
      const E = mkNode(5n, 55n);
      now += 18n * DAY;
      expect(E.engine.markSynced()).toBe(1);
      expect(E.storage.loadPreKey(1)).toBeUndefined();
      expect(E.engine.deviceState().currentPreKeyId).toBe(2);
    }

    // 3. Reverse-order history (4000 messages newest first) loses ZERO messages (and batch commit collapses skipped rows)
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n);
      meet(A, B);
      rot(A, B);
      const wires: string[] = [];
      for (let i = 0; i < 4000; i++) {
        const r = A.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode(`m-${i}`), false, false, false);
        expect(r.ok).toBe(true);
        wires.push(r.wire!);
      }
      // Receive newest-first in batches of 200
      let okCount = 0;
      for (let end = wires.length; end > 0; end -= 200) {
        const start = Math.max(0, end - 200);
        const batch = [];
        for (let i = end - 1; i >= start; i--) {
          batch.push({ context: CONTEXT_MESSAGE, wire: wires[i], transportSenderUid: 1n, viewOnce: false });
        }
        const results = B.engine.receiveMessageBatch(chatId, batch);
        for (const r of results) if (r.status === 'OK') okCount++;
      }
      expect(okCount).toBe(4000);
      expect(B.storage.listEpochKeys(chatId, undefined, KEY_KIND_SKIPPED).length).toBe(0);
    }

    // 4 & 5. Rejecting a device immediately blocks sending to its epoch AND rejects new messages from it (archived stays intact)
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n);
      const X = mkNode(1n, 33n);
      meet(A, B, X);
      rot(A, B, X);
      const preReject = X.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('before-reject'), false, false, false);
      expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, preReject.wire!, 1n, false).status).toBe('OK');

      B.engine.rejectDevice(chatId, 1n, 33n);
      expect(B.engine.activeSendEpoch(chatId)).toBeUndefined();
      expect(B.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('secret'), false, false, false).ok).toBe(false);

      // Concurrent rotation race: A rotates WITH X, B rotates WITHOUT X -> B keeps sending only in its clean epoch!
      const rAWithX = A.engine.rotateEpoch(chatId, true);
      const rBNoX = B.engine.rotateEpoch(chatId, true);
      for (const p of rBNoX.packets) B.engine.confirmEpochPacketSent(chatId, rBNoX.epochId!, p);
      for (const p of rAWithX.packets) B.engine.onKeysV2(chatId, p, true);
      const activeB = B.engine.activeSendEpoch(chatId)!;
      expect(activeB.members.some((m) => m.deviceId === 33n)).toBe(false);

      // Already-archived message from X still reads from archive; NEW message from X gets SENDER_REJECTED!
      expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, preReject.wire!, 1n, false).status).toBe('FROM_ARCHIVE');
      const postReject = X.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('after-reject'), false, false, false);
      const postRes = B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, postReject.wire!, 1n, false);
      expect(postRes.status).toBe('SENDER_REJECTED');
      expect(postRes.trustedLock).toBe(false);

      // Regression (sim seed=251): rejecting a late joiner MUST NOT roll back sending to a superseded older epoch!
      const A2 = mkNode(11n, 111n);
      const B2 = mkNode(22n, 222n);
      meet(A2, B2);
      rot(A2, B2); // epoch 1: {A2, B2}
      const Late = mkNode(33n, 333n);
      meet(A2, B2, Late);
      rot(A2, B2, Late); // epoch 2: {A2, B2, Late}
      A2.engine.rejectDevice(chatId, 33n, 333n);
      expect(A2.engine.activeSendEpoch(chatId)).toBeUndefined();
      expect(A2.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('no-rollback'), false, false, false).ok).toBe(false);
    }

    // 6. confirmNewDevices blocks KEYS_V2-first untrusted device AND rejects creator_not_in_D
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n, true);
      A.engine.onAnnounceV2(chatId, B.engine.buildAnnounce(chatId, false), true);
      B.engine.onAnnounceV2(chatId, A.engine.buildAnnounce(chatId, false), true);
      B.engine.approveDevice(chatId, 1n, 11n);
      rot(B, A);

      const X = mkNode(1n, 66n);
      X.engine.onAnnounceV2(chatId, B.engine.buildAnnounce(chatId, false), true);
      X.engine.onAnnounceV2(chatId, A.engine.buildAnnounce(chatId, false), true);
      X.engine.chat(chatId).maxEpochSeq = 5;
      const rX = X.engine.rotateEpoch(chatId, true);
      const kRes = B.engine.onKeysV2(chatId, rX.packets[0], true);
      expect(kRes.accepted).toBe(false);
      expect(kRes.reason).toBe('held_untrusted_sender');
      expect(B.engine.chat(chatId).knownDevices.get('1:66')?.trusted).toBe(false);
      // B still sends on clean {A,B} epoch, so X cannot read!
      const bMsg = B.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('for A only'), false, false, false);
      expect(bMsg.ok).toBe(true);
      expect(X.engine.receiveMessage(chatId, CONTEXT_MESSAGE, bMsg.wire!, 2n, false).status).toBe('UNKNOWN_EPOCH');

      // Crafted KEYS_V2 where creator omits itself from D -> strictly rejected with creator_not_in_D!
      const dX = X.engine.deviceState();
      const pkX = X.engine.currentPreKeyMeta();
      const pkB = B.engine.currentPreKeyMeta();
      const dB = B.engine.deviceState();
      const dA = A.engine.deviceState();
      const noCreatorD = canonicalMembers([
        { userId: 1n, deviceId: 11n, ed25519Pub: dA.ed25519Pub },
        { userId: 2n, deviceId: 22n, ed25519Pub: dB.ed25519Pub },
      ]);
      const sneaky = buildKeysV2Packets({
        chatId,
        senderUserId: 1n,
        senderDeviceId: 66n,
        senderEd25519Pub: dX.ed25519Pub,
        senderEd25519Priv: dX.ed25519Priv,
        senderCapsLevel: CAPS_LEVEL_V2,
        senderPreKeyId: pkX.preKeyId,
        senderPreKeyCreated: pkX.createdAt,
        senderX25519Pub: pkX.x25519Pub,
        senderMlKemPub: pkX.mlkemPub,
        epochSeq: 9,
        epochCreated: now,
        epochSecret: randomBytes(32),
        canonicalMembers: noCreatorD,
        recipients: [{ userId: 2n, deviceId: 22n, preKeyId: pkB.preKeyId, x25519Pub: pkB.x25519Pub, mlkemPub: pkB.mlkemPub }],
      });
      expect(B.engine.onKeysV2(chatId, sneaky[0], true).reason).toBe('creator_not_in_D');
    }

    // 7. Crash immediately after saving new epoch preserves pendingKeyPackets and avoids sending into undelivered epoch
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n);
      meet(A, B);
      rot(A, B);
      A.storage.crashAfterStage = 'epoch_rotate';
      expect(() => A.engine.rotateEpoch(chatId, true)).toThrow();
      const A2 = new SpiderV2Engine(1n, A.storage, clock);
      const pending = A2.pendingEpochPackets(chatId);
      expect(pending.length).toBe(1);
      // Even sending BEFORE delivering pending packets safely uses confirmed ep1 (and surfaces pending packets)
      const s = A2.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('after-crash'), false, false, false);
      expect(s.ok).toBe(true);
      expect(s.rotationPackets.length).toBeGreaterThan(0);
      expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, s.wire!, 1n, false).status).toBe('OK');
      // Delivering pending packets + confirming switches seamlessly to ep2
      for (const p of pending[0].packets) expect(B.engine.onKeysV2(chatId, p, true).accepted).toBe(true);
      for (const p of pending[0].packets) expect(A2.confirmEpochPacketSent(chatId, pending[0].epochId, p)).toBe(true);
      const s2 = A2.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('on-ep2'), false, false, false);
      expect(toHex(s2.epochId!)).toBe(toHex(pending[0].epochId));
      expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, s2.wire!, 1n, false).status).toBe('OK');
    }

    // 8. Phone offline >= 31 days still accepts KEYS_V2 sealed to its last pre-key (expiry measured from lastSyncedAt)
    {
      const A = mkNode(1n, 11n);
      const B = mkNode(2n, 22n);
      meet(A, B);
      const r = A.engine.rotateEpoch(chatId, true);
      for (const p of r.packets) A.engine.confirmEpochPacketSent(chatId, r.epochId!, p);
      const m = A.engine.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('while-away'), false, false, false);
      now += 35n * DAY;
      expect(B.engine.onKeysV2(chatId, r.packets[0], true).reason).toBe('installed');
      expect(B.engine.receiveMessage(chatId, CONTEXT_MESSAGE, m.wire!, 1n, false).status).toBe('OK');
      // Once synced at day 35, an unseen 35-day-old epoch IS rejected as epoch_expired
      B.engine.markSynced();
      const stale = A.engine.rotateEpoch(chatId, true);
      now += EPOCH_KEEP_SECONDS + 10n;
      B.engine.markSynced();
      expect(B.engine.onKeysV2(chatId, stale.packets[0], true).reason).toBe('epoch_expired');
    }
  }, 60000);

  it('covers legacy v1 in-flight/downgrade, short draft/call TTL, pinned v2Auth, prekey-gated upgrade, viewOnce, and archive-failure retention', () => {
    const DAY = 86400n;
    let now = 1_850_000_000n;
    const clock = () => now;
    const chatId = -600002n;

    // 9 & 12. Upgrade requires BOTH capsLevel >= 4 AND valid prekey; in-flight v1 & historical v1 open, new post-upgrade v1 gets no lock
    {
      const aStore = new InMemoryV2Storage();
      const bStore = new InMemoryV2Storage();
      const alice = new SpiderV2Engine(101n, aStore, clock);
      const bob = new SpiderV2Engine(202n, bStore, clock);
      alice.ensureInitialized(1n);
      bob.ensureInitialized(2n);
      const v1Secret = randomBytes(32);
      alice.initV1Chat(chatId, 7, v1Secret, [], false);
      bob.initV1Chat(chatId, 7, v1Secret, [], false);
      aStore.backfillComplete.add(chatId.toString());
      // Bob only sent HELLO level 4 (no ANNOUNCE_V2 prekey yet!) -> MUST NOT start v2 upgrade!
      alice.notePeerCapsLevel(chatId, 202n, 2n, CAPS_LEVEL_V2, bob.deviceState().ed25519Pub, true);
      expect(alice.checkV2Upgrade(chatId)).toBe(false);
      now += V2_UPGRADE_GRACE_SECONDS + 10n;
      expect(alice.checkV2Upgrade(chatId)).toBe(false);

      // Now Bob sends real ANNOUNCE_V2 with pre-key -> 7-day timer starts and completes cleanly!
      alice.onAnnounceV2(chatId, bob.buildAnnounce(chatId, false), true);
      bob.onAnnounceV2(chatId, alice.buildAnnounce(chatId, false), true);
      expect(alice.checkV2Upgrade(chatId)).toBe(false);
      expect(bob.checkV2Upgrade(chatId)).toBe(false);
      now += V2_UPGRADE_GRACE_SECONDS;
      expect(alice.checkV2Upgrade(chatId)).toBe(true);
      expect(bob.checkV2Upgrade(chatId)).toBe(true);
      expect(alice.canSendV1(chatId)).toBe(false);

      // Alice (complete backfill) prunes v1 keys; Bob (incomplete backfill) retains v1 keys
      expect(alice.maybePruneLegacyV1Keys(chatId)).toBe(true);
      expect(bob.maybePruneLegacyV1Keys(chatId)).toBe(false);

      // Historical / in-flight v1 on Bob -> OK_LEGACY_V1 (trustedLock=true)
      const inFlightV1 = sealEnvelope(v1Secret, 7, CONTEXT_MESSAGE, chatId, 101n, utf8Encode('in-flight'), false, false);
      const rInFlight = bob.receiveMessage(chatId, CONTEXT_MESSAGE, inFlightV1, 101n, false, now + V1_IN_FLIGHT_GRACE_SECONDS - 10n);
      expect(rInFlight.status).toBe('OK_LEGACY_V1');
      expect(rInFlight.trustedLock).toBe(true);
      expect(rInFlight.legacyFormat).toBe(true);

      // New v1 after upgrade on Bob -> DOWNGRADE_LEGACY_V1 (opened, NO trusted lock!)
      const lateV1 = sealEnvelope(v1Secret, 7, CONTEXT_MESSAGE, chatId, 101n, utf8Encode('new-v1'), false, false);
      const rLate = bob.receiveMessage(chatId, CONTEXT_MESSAGE, lateV1, 101n, false, now + V1_IN_FLIGHT_GRACE_SECONDS + 60n);
      expect(rLate.status).toBe('DOWNGRADE_LEGACY_V1');
      expect(rLate.trustedLock).toBe(false);
      expect(rLate.legacyFormat).toBe(true);
      expect(utf8Decode(rLate.body!).replace(/\0+$/, '')).toBe('new-v1');

      // On Alice (v1 keys pruned) -> DOWNGRADE_REJECTED
      expect(alice.receiveMessage(chatId, CONTEXT_MESSAGE, lateV1, 202n, false, now + 600n).status).toBe('DOWNGRADE_REJECTED');
    }

    // 10. Short TTL for draftKey (24h after supersede / 8d max) & callKey (1h after supersede / 8d max)
    {
      const aStore = new InMemoryV2Storage();
      const bStore = new InMemoryV2Storage();
      const alice = new SpiderV2Engine(101n, aStore, clock);
      const bob = new SpiderV2Engine(202n, bStore, clock);
      alice.ensureInitialized(1n);
      bob.ensureInitialized(2n);
      alice.initFreshV2Chat(chatId);
      bob.initFreshV2Chat(chatId);
      alice.onAnnounceV2(chatId, bob.buildAnnounce(chatId, false), true);
      bob.onAnnounceV2(chatId, alice.buildAnnounce(chatId, false), true);
      const r1 = alice.rotateEpoch(chatId, true);
      for (const p of r1.packets) alice.confirmEpochPacketSent(chatId, r1.epochId!, p);
      for (const p of r1.packets) bob.onKeysV2(chatId, p, true);

      const draft = alice.sealDraft(chatId, utf8Encode('secret draft'))!;
      const callMsg = alice.sealCallMessage(chatId, 999n, 101n, utf8Encode('hello call'))!;
      expect(utf8Decode(alice.openDraft(chatId, draft)!)).toBe('secret draft');
      expect(utf8Decode(bob.openCallMessage(chatId, 999n, 101n, callMsg)!)).toBe('hello call');

      // Supersede epoch 1
      const r2 = alice.rotateEpoch(chatId, true);
      for (const p of r2.packets) alice.confirmEpochPacketSent(chatId, r2.epochId!, p);
      for (const p of r2.packets) bob.onKeysV2(chatId, p, true);

      now += CALL_KEY_KEEP_AFTER_SUPERSEDE_SECONDS;
      bob.maintenance(chatId);
      expect(bob.openCallMessage(chatId, 999n, 101n, callMsg)).toBeUndefined();

      now += DRAFT_KEY_KEEP_AFTER_SUPERSEDE_SECONDS;
      alice.maintenance(chatId);
      expect(alice.openDraft(chatId, draft)).toBeUndefined();
      expect(decodeChatState(aStore.loadChatMeta(chatId)!)!.epochs.get(toHex(r1.epochId!))?.draftKey).toBeUndefined();

      // Active epoch draftKey also expires at SERVICE_KEY_MAX_LIFETIME_SECONDS (8d) via markSynced() even without explicit maintenance
      now += SERVICE_KEY_MAX_LIFETIME_SECONDS;
      alice.markSynced();
      expect(alice.sealDraft(chatId, utf8Encode('too old'))).toBeUndefined();
      expect(decodeChatState(aStore.loadChatMeta(chatId)!)!.epochs.get(toHex(r2.epochId!))?.draftKey).toBeUndefined();
    }

    // 11. verifyImportedAuth enforces pinned Ed25519 key (rejects admin key substitution, marks unknown device unverified)
    {
      const aStore = new InMemoryV2Storage();
      const bStore = new InMemoryV2Storage();
      const alice = new SpiderV2Engine(101n, aStore, clock);
      const bob = new SpiderV2Engine(202n, bStore, clock);
      alice.ensureInitialized(1n);
      bob.ensureInitialized(2n);
      alice.initFreshV2Chat(chatId);
      bob.initFreshV2Chat(chatId);
      alice.onAnnounceV2(chatId, bob.buildAnnounce(chatId, false), true);
      bob.onAnnounceV2(chatId, alice.buildAnnounce(chatId, false), true);
      const r = alice.rotateEpoch(chatId, true);
      for (const p of r.packets) alice.confirmEpochPacketSent(chatId, r.epochId!, p);
      for (const p of r.packets) bob.onKeysV2(chatId, p, true);

      const msg = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('authentic'), false, false, false);
      expect(bob.verifyImportedAuth(chatId, 101n, utf8Encode('authentic'), false, msg.v2Auth!).status).toBe('VERIFIED_PINNED');

      // Rogue admin crafts v2Auth for Alice's known deviceId=1 using admin's own Ed25519 key -> MUST be INVALID!
      const rogueEd = ed25519Generate();
      const fakeSealed = sealMessageV2({
        msgKey: randomBytes(32),
        senderEd25519Priv: rogueEd.privateKey,
        context: CONTEXT_MESSAGE,
        chatId,
        epochId: r.epochId!,
        epochSeq: 1,
        membersHash: randomBytes(32),
        sender: { userId: 101n, deviceId: 1n, ed25519Pub: rogueEd.publicKey },
        senderIdx: 0,
        msgIndex: 0,
        body: utf8Encode('forged by admin'),
        isMedia: false,
        canPack: true,
      });
      expect(bob.verifyImportedAuth(chatId, 101n, utf8Encode('forged by admin'), false, fakeSealed.v2Auth).status).toBe('INVALID');

      // Unknown deviceId=999 -> UNVERIFIED_UNKNOWN_DEVICE (never VERIFIED_PINNED!)
      const unknownSealed = sealMessageV2({
        msgKey: randomBytes(32),
        senderEd25519Priv: rogueEd.privateKey,
        context: CONTEXT_MESSAGE,
        chatId,
        epochId: r.epochId!,
        epochSeq: 1,
        membersHash: randomBytes(32),
        sender: { userId: 101n, deviceId: 999n, ed25519Pub: rogueEd.publicKey },
        senderIdx: 0,
        msgIndex: 0,
        body: utf8Encode('from unknown dev'),
        isMedia: false,
        canPack: true,
      });
      expect(bob.verifyImportedAuth(chatId, 101n, utf8Encode('from unknown dev'), false, unknownSealed.v2Auth).status)
        .toBe('UNVERIFIED_UNKNOWN_DEVICE');
    }

    // 13 & 14. viewOnce retains key until consumeViewOnce(), never writes to archive; archive failure parks key & auto-recovers
    {
      const aStore = new InMemoryV2Storage();
      const bStore = new InMemoryV2Storage();
      const alice = new SpiderV2Engine(101n, aStore, clock);
      const bob = new SpiderV2Engine(202n, bStore, clock);
      alice.ensureInitialized(1n);
      bob.ensureInitialized(2n);
      alice.initFreshV2Chat(chatId);
      bob.initFreshV2Chat(chatId);
      alice.onAnnounceV2(chatId, bob.buildAnnounce(chatId, false), true);
      bob.onAnnounceV2(chatId, alice.buildAnnounce(chatId, false), true);
      const r = alice.rotateEpoch(chatId, true);
      for (const p of r.packets) alice.confirmEpochPacketSent(chatId, r.epochId!, p);
      for (const p of r.packets) bob.onKeysV2(chatId, p, true);

      const vo = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('secret-photo'), true, true, false);
      expect(vo.ok).toBe(true);
      expect(aStore.getArchive(vo.wireId!)).toBeUndefined();
      // First reload (before user opens) -> OK, NOT archived, key held in VIEW_ONCE
      const voR1 = bob.receiveMessage(chatId, CONTEXT_MESSAGE, vo.wire!, 101n, true);
      expect(voR1.status).toBe('OK');
      expect(bStore.getArchive(vo.wireId!)).toBeUndefined();
      expect(bStore.listEpochKeys(chatId, undefined, KEY_KIND_VIEW_ONCE).length).toBe(1);
      // Telegram reloads history again before user opens -> STILL OK!
      const voR2 = bob.receiveMessage(chatId, CONTEXT_MESSAGE, vo.wire!, 101n, true);
      expect(voR2.status).toBe('OK');
      // User views -> consumeViewOnce erases key immediately!
      expect(bob.consumeViewOnce(chatId, vo.wireId!)).toBe(true);
      expect(bStore.listEpochKeys(chatId, undefined, KEY_KIND_VIEW_ONCE).length).toBe(0);
      expect(bob.receiveMessage(chatId, CONTEXT_MESSAGE, vo.wire!, 101n, true).status).toBe('KEY_ERASED');

      // Archive failure on normal message -> atomic rollback + fallback parks mk in PENDING_ARCHIVE -> succeeds on retry
      const norm = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('durable-msg'), false, false, false);
      bStore.archiveFailMode = 1;
      const nr1 = bob.receiveMessage(chatId, CONTEXT_MESSAGE, norm.wire!, 101n, false);
      expect(nr1.status).toBe('OK');
      expect(nr1.archiveFailed).toBe(true);
      expect(bStore.listEpochKeys(chatId, undefined, KEY_KIND_PENDING_ARCHIVE).length).toBe(1);
      const nr2 = bob.receiveMessage(chatId, CONTEXT_MESSAGE, norm.wire!, 101n, false);
      expect(nr2.status).toBe('OK');
      expect(nr2.archiveFailed).toBe(false);
      expect(bStore.listEpochKeys(chatId, undefined, KEY_KIND_PENDING_ARCHIVE).length).toBe(0);
      expect(bob.receiveMessage(chatId, CONTEXT_MESSAGE, norm.wire!, 101n, false).status).toBe('FROM_ARCHIVE');

      // Auto-rotation at EPOCH_ROTATE_MESSAGES still works seamlessly
      const epBefore = toHex(alice.activeSendEpoch(chatId)!.epochId);
      alice.activeSendEpoch(chatId)!.sendChain.nextIndex = EPOCH_ROTATE_MESSAGES;
      const autoRot = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('post-4096'), false, false, true);
      expect(autoRot.ok).toBe(true);
      expect(autoRot.rotationPackets.length).toBeGreaterThan(0);
      expect(toHex(autoRot.epochId!)).not.toBe(epBefore);

      // Post-restart markSynced() iterates storage.listChatIds() and scrubs expired draftKey/callKey in unopened chats
      const draftWire = alice.sealDraft(chatId, utf8Encode('temp-draft'));
      expect(draftWire).toBeDefined();
      now += SERVICE_KEY_MAX_LIFETIME_SECONDS + 10n;
      const aliceRestarted = new SpiderV2Engine(101n, aStore, clock);
      aliceRestarted.ensureInitialized(1n);
      aliceRestarted.markSynced();
      const reloadedMeta = decodeChatState(aStore.loadChatMeta(chatId)!)!;
      for (const ep of reloadedMeta.epochs.values()) {
        expect(ep.draftKey).toBeUndefined();
        expect(ep.callKey).toBeUndefined();
      }
      expect(aliceRestarted.openDraft(chatId, draftWire!)).toBeUndefined();
      expect(DAY).toBe(86400n);
    }

    // 9. Incoming KEYS_V2 cannot upgrade a v1 chat prematurely (untrusted, newcomer, or legacy peer present)
    {
      const c2 = -600009n;
      const v1Sec = randomBytes(32);
      const makeRaw = (uid: bigint, did: bigint) => {
        const storage = new InMemoryV2Storage();
        const engine = new SpiderV2Engine(uid, storage, clock);
        engine.ensureInitialized(did);
        return { storage, engine, uid, did };
      };
      const alice = makeRaw(101n, 1n);
      const bob = makeRaw(202n, 2n);
      const legacy = makeRaw(303n, 3n);
      const stranger = makeRaw(404n, 4n);
      alice.engine.initV1Chat(c2, 1, v1Sec, undefined, false);
      alice.engine.onAnnounceV2(c2, bob.engine.buildAnnounce(c2, false), true);
      alice.engine.notePeerCapsLevel(c2, 303n, 3n, 3, legacy.engine.deviceState().ed25519Pub, true);

      // Untrusted newcomer with confirmNewDevices=true -> stays v1
      alice.engine.setConfirmNewDevices(c2, true);
      stranger.engine.initFreshV2Chat(c2, false);
      stranger.engine.onAnnounceV2(c2, alice.engine.buildAnnounce(c2, false), true);
      const rS = stranger.engine.rotateEpoch(c2, true);
      alice.engine.onKeysV2(c2, rS.packets[0], true);
      expect(alice.engine.chat(c2).protocolVersion).toBe(1);

      // Newly joined device with confirmNewDevices=false -> stays v1
      alice.engine.setConfirmNewDevices(c2, false);
      const newcomer = makeRaw(505n, 5n);
      newcomer.engine.initFreshV2Chat(c2, false);
      newcomer.engine.onAnnounceV2(c2, alice.engine.buildAnnounce(c2, false), true);
      const rN = newcomer.engine.rotateEpoch(c2, true);
      alice.engine.onKeysV2(c2, rN.packets[0], true);
      expect(alice.engine.chat(c2).protocolVersion).toBe(1);

      // Trusted peer while legacy v1 peer (caps=3) is active -> stays v1
      bob.engine.initFreshV2Chat(c2, false);
      bob.engine.onAnnounceV2(c2, alice.engine.buildAnnounce(c2, false), true);
      const rB1 = bob.engine.rotateEpoch(c2, true);
      alice.engine.onKeysV2(c2, rB1.packets[0], true);
      expect(alice.engine.chat(c2).protocolVersion).toBe(1);

      // After removing/rejecting legacy & newcomers -> trusted peer's KEYS_V2 upgrades to v2
      alice.engine.rejectDevice(c2, 303n, 3n);
      alice.engine.rejectDevice(c2, 404n, 4n);
      alice.engine.rejectDevice(c2, 505n, 5n);
      const rB2 = bob.engine.rotateEpoch(c2, true);
      alice.engine.onKeysV2(c2, rB2.packets[0], true);
      expect(alice.engine.chat(c2).protocolVersion).toBe(2);

      // Preserving existing Ed25519 identity on migration
      const edExisting = ed25519Generate();
      const migStore = new InMemoryV2Storage();
      const migEng = new SpiderV2Engine(707n, migStore, clock);
      const ds = migEng.ensureInitialized(77n, edExisting);
      expect(ds.deviceId).toBe(77n);
      expect(toHex(ds.ed25519Pub)).toBe(toHex(edExisting.publicKey));
    }
  }, 20000);

  it('confirms multi-packet epoch outbox per packet', () => {
    const now = 1_750_000_000n;
    const clock = () => now;
    const chatId = -700010n;
    const aStore = new InMemoryV2Storage();
    const alice = new SpiderV2Engine(101n, aStore, clock);
    alice.ensureInitialized(1n);
    alice.initFreshV2Chat(chatId, false);

    // Register 36 trusted v2 devices (> 32 inline limit) so rotateEpoch emits MEMBERS_V2 + 2 KEYS_V2 chunks = 3 packets
    for (let i = 0; i < 36; i++) {
      const pStore = new InMemoryV2Storage();
      const peer = new SpiderV2Engine(BigInt(2000 + i), pStore, clock);
      peer.ensureInitialized(BigInt(100 + i));
      const ann = peer.buildAnnounce(chatId, false);
      alice.onAnnounceV2(chatId, ann, true);
    }

    const rot = alice.rotateEpoch(chatId, true);
    expect(rot.ok).toBe(true);
    expect(rot.packets.length).toBeGreaterThanOrEqual(3);
    expect(alice.activeSendEpoch(chatId)).toBeUndefined();

    // Confirming only the first packet must keep all remaining packets pending and keep epoch unconfirmed
    expect(alice.confirmEpochPacketSent(chatId, rot.epochId!, rot.packets[0])).toBe(true);

    const afterOne = alice.pendingEpochPackets(chatId);
    expect(afterOne.length).toBe(1);
    expect(afterOne[0].packets.length).toBe(rot.packets.length - 1);
    expect(afterOne[0].packets).not.toContain(rot.packets[0]);
    expect(alice.activeSendEpoch(chatId)).toBeUndefined();

    // Confirming remaining packets one by one activates the epoch only after the final packet
    for (let i = 1; i < rot.packets.length - 1; i++) {
      expect(alice.confirmEpochPacketSent(chatId, rot.epochId!, rot.packets[i])).toBe(true);
      expect(alice.activeSendEpoch(chatId)).toBeUndefined();
    }
    expect(alice.confirmEpochPacketSent(chatId, rot.epochId!, rot.packets[rot.packets.length - 1])).toBe(true);
    expect(alice.pendingEpochPackets(chatId).length).toBe(0);
    expect(alice.activeSendEpoch(chatId)).toBeDefined();
  }, 20000);
});
