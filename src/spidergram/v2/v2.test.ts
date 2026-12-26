import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex, utf8Decode, utf8Encode } from '../core/bytes';
import { CONTEXT_CALL, CONTEXT_DRAFT, CONTEXT_MESSAGE, sealEnvelope } from '../core/codec';
import { randomBytes } from '../core/crypto';
import { ed25519Public, mlKemGenerate, x25519Generate } from '../core/pq';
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
  decodeChatState,
  decodeDeviceState,
  encodeChatState,
  encodeDeviceState,
  EPOCH_KEEP_SECONDS,
  EPOCH_ROTATE_MESSAGES,
  PREKEY_KEEP_SECONDS,
  PREKEY_ROTATE_SECONDS,
  SpiderV2Engine,
  V2_UPGRADE_GRACE_SECONDS,
  type V2ArchiveEntry,
  type V2ArchiveSink,
  type V2Storage,
} from './engine';

function seqBytes(len: number, start: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (start + i * 17) & 0xff;
  return out;
}

class MemoryV2Storage implements V2Storage {
  device?: Uint8Array;
  readonly chats = new Map<string, Uint8Array>();
  readonly preKeys = new Map<number, Uint8Array>();
  readonly stages: string[] = [];
  crashOnStage?: string;

  loadDeviceState(): Uint8Array | undefined { return this.device?.slice(); }
  saveDeviceState(stage: string, data: Uint8Array): void {
    this.stages.push(stage);
    if (this.crashOnStage === stage) throw new Error(`SIGKILL@${stage}`);
    this.device = data.slice();
  }
  loadChatState(chatId: bigint): Uint8Array | undefined { return this.chats.get(chatId.toString())?.slice(); }
  saveChatState(chatId: bigint, stage: string, data: Uint8Array): void {
    this.stages.push(stage);
    if (this.crashOnStage === stage) throw new Error(`SIGKILL@${stage}`);
    this.chats.set(chatId.toString(), data.slice());
  }
  loadPreKey(preKeyId: number): Uint8Array | undefined { return this.preKeys.get(preKeyId)?.slice(); }
  savePreKey(preKeyId: number, secretBlob: Uint8Array): void { this.preKeys.set(preKeyId, secretBlob.slice()); }
  deletePreKey(preKeyId: number): void { this.preKeys.delete(preKeyId); }
}

class MemoryV2Archive implements V2ArchiveSink {
  readonly rows = new Map<string, V2ArchiveEntry>();
  readonly backfillDone = new Set<string>();
  failNextPut = false;
  alwaysFailPut = false;

  putDurable(entry: V2ArchiveEntry): boolean {
    if (this.alwaysFailPut || this.failNextPut) {
      this.failNextPut = false;
      return false;
    }
    this.rows.set(toHex(entry.wireId), entry);
    return true;
  }
  get(wireId: Uint8Array): V2ArchiveEntry | undefined { return this.rows.get(toHex(wireId)); }
  isDialogBackfillComplete(chatId: bigint): boolean { return this.backfillDone.has(chatId.toString()); }
}

describe('Spidergram v2 core (codec, engine, security properties & Java<->TS interop)', () => {
  it('matches Java SpiderV2Codec & SpiderV2Engine byte-for-byte in both directions', () => {
    const jdkBin = 'C:\\Users\\Dev\\Tools\\jdk-17.0.18+8\\bin';
    const bcJar = 'C:\\Users\\Dev\\.gradle\\styx-verified-gradle\\gradle-9.5.0\\lib\\plugins\\bcprov-jdk18on-1.84.jar';
    const androidSrc = 'C:\\Users\\Dev\\Desktop\\Code\\Spidergram\\TMessagesProj\\src\\main\\java\\org\\telegram\\messenger\\spidergram';
    const javaTest = 'C:\\Users\\Dev\\AgyWork\\spidergram\\tests\\java-v2\\V2VectorsTest.java';
    const buildDir = 'C:\\Users\\Dev\\AgyWork\\spidergram\\tests\\java-v2\\build';

    if (!existsSync(`${jdkBin}\\javac.exe`) || !existsSync(bcJar) || !existsSync(javaTest)) {
      return; // Skip cross-JVM check in CI runners without local Android repo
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

    // 1. Run Java self-test (incl. 35-member external MEMBERS_V2)
    const selfOut = execFileSync(`${jdkBin}\\java.exe`, ['-Dfile.encoding=UTF-8', '-cp', `${buildDir};${bcJar}`, 'org.telegram.messenger.spidergram.V2VectorsTest'], { encoding: 'utf8' });
    expect(selfOut.trim()).toBe('JAVA_V2_SELF_OK');

    // 2. Java -> TS exact byte-for-byte vector match!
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

    // Open Java's wire in TS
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
    expect(verifyV2Auth(chatId, aliceUid, openedJava.body!, false, openedJava.v2Auth!)).toBe(true);

    // Open Java's SERVICE_V2 (draft & call), ANNOUNCE_V2, VOUCH_V2, KEYS_V2 in TS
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

    // 3. TS -> Java full packet & binary state verification!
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
      verdict: VERDICT_APPROVE, targetUserId: bobUid, targetDeviceId: bobDid, targetEd25519Pub: bobEdPub, created: epochCreated,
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

    // Also build a TS engine state to verify cross-platform binary state serialization!
    const stStore = new MemoryV2Storage();
    const stArc = new MemoryV2Archive();
    const eng = new SpiderV2Engine(aliceUid, stStore, stArc, () => epochCreated);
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
      `TS_DEVICE_STATE=${toHex(encodeDeviceState(eng.deviceState()!))}`,
      `TS_CHAT_STATE=${toHex(encodeChatState(eng.chat(chatId)))}`,
    ].join('\n');

    const verifyOut = execFileSync(
      `${jdkBin}\\java.exe`,
      ['-Dfile.encoding=UTF-8', '-cp', `${buildDir};${bcJar}`, 'org.telegram.messenger.spidergram.V2VectorsTest', 'verify-stdin'],
      { input: stdinPayload, encoding: 'utf8' },
    );
    expect(verifyOut.trim()).toBe('JAVA_VERIFY_TS_V2_OK');
  }, 20000);

  it('enforces archive-before-erase, blocks insider key-burning forgery, blocks downgrade/replay, and decouples v2 upgrade from archive backfill', () => {
    let now = 1_800_000_000n;
    const clock = () => now;
    const chatId = -50001n;

    const aStore = new MemoryV2Storage();
    const aArc = new MemoryV2Archive();
    const alice = new SpiderV2Engine(101n, aStore, aArc, clock);
    alice.ensureInitialized(1n);

    const bStore = new MemoryV2Storage();
    const bArc = new MemoryV2Archive();
    const bob = new SpiderV2Engine(202n, bStore, bArc, clock);
    bob.ensureInitialized(2n);

    const mStore = new MemoryV2Storage();
    const mArc = new MemoryV2Archive();
    const mallory = new SpiderV2Engine(303n, mStore, mArc, clock);
    mallory.ensureInitialized(3n);

    // Start on v1 with legacy key; Bob has permanently incomplete archive backfill!
    const v1Secret = randomBytes(32);
    alice.initV1Chat(chatId, 123, v1Secret, [], false);
    bob.initV1Chat(chatId, 123, v1Secret, [], false);
    mallory.initV1Chat(chatId, 123, v1Secret, [], false);
    aArc.backfillDone.add(chatId.toString());
    // Note: bArc.backfillDone is NOT set (simulates broken Keystore / unloaded chat on Bob!)

    const annA = alice.buildAnnounce(chatId, false);
    const annB = bob.buildAnnounce(chatId, false);
    const annM = mallory.buildAnnounce(chatId, false);
    for (const eng of [alice, bob, mallory]) {
      eng.onAnnounceV2(chatId, annA, true);
      eng.onAnnounceV2(chatId, annB, true);
      eng.onAnnounceV2(chatId, annM, true);
    }

    // Before 7 days: still v1
    expect(alice.checkV2Upgrade(chatId)).toBe(false);
    expect(bob.checkV2Upgrade(chatId)).toBe(false);
    expect(mallory.checkV2Upgrade(chatId)).toBe(false);
    now += V2_UPGRADE_GRACE_SECONDS - 1n;
    expect(alice.checkV2Upgrade(chatId)).toBe(false);

    // At 7 days: BOTH Alice and Bob upgrade to v2 even though Bob's archive backfill is incomplete!
    now += 1n;
    expect(alice.checkV2Upgrade(chatId)).toBe(true);
    expect(bob.checkV2Upgrade(chatId)).toBe(true);
    expect(mallory.checkV2Upgrade(chatId)).toBe(true);

    // Alice (complete backfill) erases v1 key; Bob (incomplete backfill) KEEPS v1 key!
    expect(alice.maybePruneLegacyV1Keys(chatId)).toBe(true);
    expect(alice.chat(chatId).legacyV1Keys.size).toBe(0);
    expect(bob.maybePruneLegacyV1Keys(chatId)).toBe(false);
    expect(bob.chat(chatId).legacyV1Keys.size).toBe(1);

    // v1 messages are rejected after v2 upgrade
    const v1Wire = sealEnvelope(v1Secret, 123, CONTEXT_MESSAGE, chatId, 101n, utf8Encode('v1 msg'), false, false);
    expect(bob.receiveMessage(chatId, CONTEXT_MESSAGE, v1Wire, 101n, false).status).toBe('DOWNGRADE_REJECTED');

    // Rotate into first v2 epoch
    const rot = alice.rotateEpoch(chatId, true);
    expect(rot.ok).toBe(true);
    for (const p of rot.packets) {
      expect(bob.onKeysV2(chatId, p, true).accepted).toBe(true);
      expect(mallory.onKeysV2(chatId, p, true).accepted).toBe(true);
    }
    // Replaying the same KEYS_V2 must be rejected!
    expect(bob.onKeysV2(chatId, rot.packets[0], true).reason).toBe('epoch_replay');

    // Insider forgery test: Mallory knows E's derived chain for Alice (idx=0) and crafts a valid AEAD packet
    // claiming to be Alice at i=0, signed with Mallory's Ed25519 key!
    const mEp = mallory.activeSendEpoch(chatId)!;
    const aliceIdx = mEp.members.findIndex((m) => m.userId === 101n);
    const stolenMk0 = deriveMsgKey(mEp.recvChains.get(aliceIdx)!.chainKey, chatId, mEp.epochId, aliceIdx, 0);
    const forged = sealMessageV2({
      msgKey: stolenMk0,
      senderEd25519Priv: mallory.deviceState()!.ed25519Priv,
      context: CONTEXT_MESSAGE,
      chatId,
      epochId: mEp.epochId,
      epochSeq: mEp.epochSeq,
      membersHash: mEp.membersHash,
      sender: mEp.members[aliceIdx],
      senderIdx: aliceIdx,
      msgIndex: 0,
      body: utf8Encode('Подделка от Мэллори!'),
      isMedia: false,
      canPack: true,
    });
    const forgedRecv = bob.receiveMessage(chatId, CONTEXT_MESSAGE, forged.wire, 101n, false);
    expect(forgedRecv.status).toBe('INVALID_SIGNATURE');
    // Crucial: Bob MUST NOT have burned Alice's chain index 0!
    expect(bob.activeSendEpoch(chatId)!.recvChains.get(aliceIdx)!.nextIndex).toBe(0);

    // Real Alice sends i=0, Bob's archive FAILS on first attempt -> key MUST NOT be erased!
    const realMsg = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('Настоящая Алиса'), false, false, false);
    expect(realMsg.ok).toBe(true);
    bArc.failNextPut = true;
    const recv1 = bob.receiveMessage(chatId, CONTEXT_MESSAGE, realMsg.wire!, 101n, false);
    expect(recv1.status).toBe('OK');
    expect(recv1.archiveFailed).toBe(true);
    expect(utf8Decode(recv1.body!)).toBe('Настоящая Алиса');
    expect(bob.activeSendEpoch(chatId)!.pendingArchiveKeys.size).toBe(1);

    // Archive recovers: second receive writes to archive and erases the message key!
    const recv2 = bob.receiveMessage(chatId, CONTEXT_MESSAGE, realMsg.wire!, 101n, false);
    expect(recv2.status).toBe('OK');
    expect(recv2.archiveFailed).toBe(false);
    expect(bob.activeSendEpoch(chatId)!.pendingArchiveKeys.size).toBe(0);
    // Third receive reads from archive (even though key is gone!)
    expect(bob.receiveMessage(chatId, CONTEXT_MESSAGE, realMsg.wire!, 101n, false).status).toBe('FROM_ARCHIVE');

    // Cross-chat AAD check: replaying Alice's message into another chat fails!
    expect(bob.receiveMessage(-99999n, CONTEXT_MESSAGE, realMsg.wire!, 101n, false).status).toBe('UNKNOWN_EPOCH');

    // Pre-key rollback rejected
    now += PREKEY_ROTATE_SECONDS + 1n;
    expect(alice.maybeRotatePreKey(false)).toBe(true);
    const annA2 = alice.buildAnnounce(chatId, false);
    expect(bob.onAnnounceV2(chatId, annA2, true).accepted).toBe(true);
    // Replaying older annA (preKeyId=1 < 2) must be rejected!
    expect(bob.onAnnounceV2(chatId, annA, true).reason).toBe('prekey_rollback');

    // Old preKey erased after 30 days
    now += PREKEY_KEEP_SECONDS + 1n;
    expect(alice.pruneExpiredPreKeys(true)).toBe(1);
    expect(aStore.loadPreKey(1)).toBeUndefined();

    // >2000 messages without dropping + auto-rotation at 4096
    const rot2 = alice.rotateEpoch(chatId, true);
    for (const p of rot2.packets) bob.onKeysV2(chatId, p, true);
    let lastWire = '';
    for (let k = 0; k < 2500; k++) {
      const s = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode(`bulk-${k}`), false, false, false);
      expect(s.ok).toBe(true);
      if (k === 2499) lastWire = s.wire!;
    }
    const bulkRecv = bob.receiveMessage(chatId, CONTEXT_MESSAGE, lastWire, 101n, false);
    expect(bulkRecv.status).toBe('OK');
    expect(utf8Decode(bulkRecv.body!)).toBe('bulk-2499');

    // Advance epoch counter past EPOCH_ROTATE_MESSAGES -> autoRotate starts a fresh epoch
    const epBefore = toHex(alice.activeSendEpoch(chatId)!.epochId);
    alice.activeSendEpoch(chatId)!.sendChain.nextIndex = EPOCH_ROTATE_MESSAGES;
    const autoRotSend = alice.sendMessage(chatId, CONTEXT_MESSAGE, utf8Encode('after-4096'), false, false, true);
    expect(autoRotSend.ok).toBe(true);
    expect(autoRotSend.rotationPackets.length).toBeGreaterThan(0);
    expect(toHex(autoRotSend.epochId!)).not.toBe(epBefore);

    // State round-trip check
    expect(decodeDeviceState(encodeDeviceState(alice.deviceState()!))?.deviceId).toBe(1n);
    expect(decodeChatState(encodeChatState(alice.chat(chatId)))?.protocolVersion).toBe(2);

    // Old epoch pruned after 30 days
    now += EPOCH_KEEP_SECONDS + 10n;
    expect(alice.maintenance(chatId)).toBe(true);
    expect(alice.chat(chatId).epochs.size).toBe(1);
  }, 20000);
});
