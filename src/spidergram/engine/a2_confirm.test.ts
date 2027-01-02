import { describe, expect, it } from 'vitest';

import {
  ARCHIVE_FLAG_OUT,
  ARCHIVE_LOCK_TELEGRAM,
  bundleKey,
  createKeysMessages,
  createMemorySecureStore,
  openHistoryTransfer,
  packExtras,
  sealHistoryForOwnDevice,
  SpiderKeyStore,
  type SpiderArchiveRecord,
  TAG_CONFIRM_DEVICES,
  unpackExtras,
  wireChatId,
} from '../core';
import { SpiderCapsStore } from '../core/caps';
import { MemoryWalArchiveBackend, SpiderArchiveStore } from './archive';
import {
  DEVICE_STATE_PENDING,
  DEVICE_STATE_TRUSTED,
  MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY,
  SpiderAutoEngine,
} from './auto';
import { defaultSecurityGlobal, SpiderSecurityPrefsStore } from './securityPrefs';

interface BusMsg {
  fromUid: bigint;
  fromDevKey: string;
  dialogId: bigint;
  wire: string;
  date: bigint;
}

function makeArchiveRecord(dialogId: bigint, senderId: bigint, msgId: number, text: string, idx: number): SpiderArchiveRecord {
  const wireId = new Uint8Array(16);
  wireId[0] = 0xa2;
  wireId[15] = idx & 0xff;
  return {
    wireId,
    dialogId,
    topicId: 0n,
    msgId,
    senderId,
    date: 1735100000 + idx,
    editDate: 0,
    replyToMsgId: 0,
    groupedId: 0n,
    lockKind: ARCHIVE_LOCK_TELEGRAM,
    flags: ARCHIVE_FLAG_OUT,
    body: new TextEncoder().encode(text),
    v2Auth: new Uint8Array(0),
  };
}

describe('A2 DM new device rotation, own-device history transfer & A5 DM device confirmation', () => {
  it('immediately rotates DM key on new device, never shares past keys, prevents loops and enforces 8/day cap', async () => {
    let now = 1735100000n;
    const bus: BusMsg[] = [];

    const makePeer = (uid: bigint) => {
      const store = createMemorySecureStore();
      const keys = new SpiderKeyStore(store, () => now);
      const caps = new SpiderCapsStore(store);
      const prefs = new SpiderSecurityPrefsStore(store, () => Number(now));
      const auto = new SpiderAutoEngine(store, keys, caps, {
        async sendControlMessage(ownerUid, dialogId, wire) {
          const selfKey = bundleKey(auto.getIdentity(ownerUid)!.bundle);
          bus.push({ fromUid: ownerUid, fromDevKey: selfKey, dialogId, wire, date: now });
        },
      }, () => now, prefs);
      return { store, keys, caps, prefs, auto };
    };

    const alice = makePeer(1001n);
    const bob1 = makePeer(2002n);
    const bob2 = makePeer(2002n);

    const peers = [
      { uid: 1001n, dialogId: 2002n, p: alice },
      { uid: 2002n, dialogId: 1001n, p: bob1 },
    ];

    const drain = async (activePeers = peers) => {
      let steps = 0;
      while (bus.length > 0) {
        steps++;
        expect(steps).toBeLessThan(60); // no infinite loop!
        const msg = bus.shift()!;
        for (const target of activePeers) {
          const targetId = target.p.auto.getIdentity(target.uid);
          if (targetId && bundleKey(targetId.bundle) === msg.fromDevKey) continue;
          await target.p.auto.onControlMessage(target.uid, target.dialogId, msg.fromUid, msg.wire, msg.date);
        }
      }
    };

    await alice.auto.enableChat(1001n, 2002n, true);
    await bob1.auto.enableChat(2002n, 1001n, false);
    await drain();

    const preJoinKey = alice.keys.currentForSending(1001n, 2002n)!;
    expect(preJoinKey).toBeDefined();
    expect(bob1.keys.currentForSending(2002n, 1001n)?.keyId).toBe(preJoinKey.keyId);

    // Now Bob logs in on a second device (bob2)
    now += 60n;
    const allThree = [...peers, { uid: 2002n, dialogId: 1001n, p: bob2 }];
    await bob2.auto.enableChat(2002n, 1001n, false);
    await drain(allThree);

    // Key MUST have rotated immediately; bob2 MUST NOT hold preJoinKey!
    const postJoinKeyAlice = alice.keys.currentForSending(1001n, 2002n)!;
    const postJoinKeyBob1 = bob1.keys.currentForSending(2002n, 1001n)!;
    const postJoinKeyBob2 = bob2.keys.currentForSending(2002n, 1001n)!;

    expect(postJoinKeyAlice.keyId).not.toBe(preJoinKey.keyId);
    expect(postJoinKeyBob1.keyId).toBe(postJoinKeyAlice.keyId);
    expect(postJoinKeyBob2.keyId).toBe(postJoinKeyAlice.keyId);
    expect(bob2.keys.byKeyId(2002n, preJoinKey.keyId)).toBeUndefined();

    // Repeated ANNOUNCE from bob2 must NOT cause another rotation
    const keysBeforeRepeat = alice.keys.keysForChat(1001n, 2002n).length;
    now += 10n;
    await bob2.auto.announceIfNeeded(2002n, 1001n, true);
    await drain(allThree);
    expect(alice.keys.keysForChat(1001n, 2002n).length).toBe(keysBeforeRepeat);

    // Daily cap (8/day): flood 10 more brand-new Bob devices within 24h
    const aliceKeysAtStartOfFlood = alice.keys.keysForChat(1001n, 2002n).length;
    // Alice already rotated for bob1 (initial) and bob2 (2 rotations so far)
    for (let i = 0; i < 10; i++) {
      now += 30n;
      const floodDev = makePeer(2002n);
      await floodDev.auto.enableChat(2002n, 1001n, false);
      // Deliver only to Alice to test Alice's daily cap cleanly
      while (bus.length > 0) {
        const msg = bus.shift()!;
        if (msg.fromUid === 2002n) {
          await alice.auto.onControlMessage(1001n, 2002n, 2002n, msg.wire, msg.date);
        }
      }
    }
    const totalRotationsAfterFlood = alice.keys.keysForChat(1001n, 2002n).length - aliceKeysAtStartOfFlood;
    // Alice did 2 new-device rotations before flood, so at most (MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY - 2) more
    expect(totalRotationsAfterFlood).toBeLessThanOrEqual(MAX_DM_NEW_DEVICE_ROTATIONS_PER_DAY);
    expect(totalRotationsAfterFlood).toBeLessThan(10); // cap actually kicked in!
  });

  it('transfers A3 archive strictly between own devices via hybrid PQ+Ed25519 and rejects peer or tampered packets', async () => {
    const now = 1735200000n;
    const store1 = createMemorySecureStore();
    const store2 = createMemorySecureStore();
    const storePeer = createMemorySecureStore();
    const keys1 = new SpiderKeyStore(store1, () => now);
    const keys2 = new SpiderKeyStore(store2, () => now);
    const keysPeer = new SpiderKeyStore(storePeer, () => now);
    const arch1 = new SpiderArchiveStore(store1, new MemoryWalArchiveBackend());
    const arch2 = new SpiderArchiveStore(store2, new MemoryWalArchiveBackend());

    const auto1 = new SpiderAutoEngine(store1, keys1, new SpiderCapsStore(store1), {
      async sendControlMessage() {},
    }, () => now);
    const auto2 = new SpiderAutoEngine(store2, keys2, new SpiderCapsStore(store2), {
      async sendControlMessage() {},
    }, () => now);
    const autoPeer = new SpiderAutoEngine(storePeer, keysPeer, new SpiderCapsStore(storePeer), {
      async sendControlMessage() {},
    }, () => now);

    const id1 = await auto1.ensureIdentity(1001n);
    const id2 = await auto2.ensureIdentity(1001n);
    const idPeer = await autoPeer.ensureIdentity(2002n);

    // Exchange announces so own devices pin each other
    const bus: Array<{ uid: bigint; wire: string }> = [];
    const auto1Bus = new SpiderAutoEngine(store1, keys1, new SpiderCapsStore(store1), {
      async sendControlMessage(uid, _d, wire) { bus.push({ uid, wire }); },
    }, () => now);
    const auto2Bus = new SpiderAutoEngine(store2, keys2, new SpiderCapsStore(store2), {
      async sendControlMessage(uid, _d, wire) { bus.push({ uid, wire }); },
    }, () => now);
    await auto1Bus.enableChat(1001n, 2002n, true);
    await auto2Bus.enableChat(1001n, 2002n, false);
    for (const m of bus) {
      await auto1Bus.onControlMessage(1001n, 2002n, m.uid, m.wire, now);
      await auto2Bus.onControlMessage(1001n, 2002n, m.uid, m.wire, now);
    }

    // Old device has a history offer for own new device (never for peer)
    const offers = auto1Bus.pendingHistoryOffers(1001n, 2002n);
    expect(offers.some((o) => o.deviceKey === bundleKey(id2.bundle))).toBe(true);

    // Populate archive on old device
    const rec1 = makeArchiveRecord(2002n, 1001n, 10, 'Старое сообщение 1', 1);
    const rec2 = makeArchiveRecord(2002n, 2002n, 11, 'Старое сообщение 2', 2);
    await arch1.put(1001n, rec1);
    await arch1.put(1001n, rec2);

    const exported = await arch1.exportRecords(1001n, { dialogId: 2002n });
    const packet = await auto1Bus.sealOwnHistoryTransfer(1001n, 2002n, bundleKey(id2.bundle), exported);

    // New own device opens & atomically imports
    const opened = auto2Bus.openOwnHistoryTransfer(1001n, packet);
    expect(opened).toBeDefined();
    expect(opened!.records.length).toBe(2);
    const imported = await arch2.importRecordsAtomic(1001n, opened!.records);
    expect(imported).toBe(2);
    const got = await arch2.exportRecords(1001n, { dialogId: 2002n });
    expect(got.map((r) => new TextDecoder().decode(r.body))).toEqual(['Старое сообщение 1', 'Старое сообщение 2']);

    // Peer MUST NOT be able to seal own-device transfer to Alice
    expect(() => sealHistoryForOwnDevice(idPeer, id2.bundle, 1001n, exported, now)).toThrow();
    // Tampering any byte invalidates Ed25519 signature
    const tampered = packet.slice();
    tampered[tampered.length - 10] ^= 0x01;
    expect(openHistoryTransfer(tampered, id2, id1.bundle)).toBeUndefined();
    // Wrong recipient identity cannot open
    expect(openHistoryTransfer(packet, idPeer, id1.bundle)).toBeUndefined();
  });

  it('enforces A5 confirmNewDevices in DM: in-band signaling, read-only epochs against older peer, no loops, and lost-device recovery', async () => {
    let now = 1735300000n;
    const bus: BusMsg[] = [];

    const makePeer = (uid: bigint) => {
      const store = createMemorySecureStore();
      const keys = new SpiderKeyStore(store, () => now);
      const caps = new SpiderCapsStore(store);
      const prefs = new SpiderSecurityPrefsStore(store, () => Number(now));
      const auto = new SpiderAutoEngine(store, keys, caps, {
        async sendControlMessage(ownerUid, dialogId, wire) {
          const selfKey = bundleKey(auto.getIdentity(ownerUid)!.bundle);
          bus.push({ fromUid: ownerUid, fromDevKey: selfKey, dialogId, wire, date: now });
        },
      }, () => now, prefs);
      return { store, keys, caps, prefs, auto };
    };

    const alice = makePeer(1001n);
    const bob = makePeer(2002n);
    const bobNew = makePeer(2002n);

    const drainTwo = async () => {
      let steps = 0;
      while (bus.length > 0) {
        steps++;
        expect(steps).toBeLessThan(40);
        const m = bus.shift()!;
        const aliceId = alice.auto.getIdentity(1001n);
        const bobId = bob.auto.getIdentity(2002n);
        if (!aliceId || bundleKey(aliceId.bundle) !== m.fromDevKey) {
          await alice.auto.onControlMessage(1001n, 2002n, m.fromUid, m.wire, m.date);
        }
        if (!bobId || bundleKey(bobId.bundle) !== m.fromDevKey) {
          await bob.auto.onControlMessage(2002n, 1001n, m.fromUid, m.wire, m.date);
        }
      }
    };

    // Establish working DM between Alice and Bob
    await alice.auto.enableChat(1001n, 2002n, true);
    await bob.auto.enableChat(2002n, 1001n, false);
    await drainTwo();
    const bobDevKey = bundleKey(bob.auto.getIdentity(2002n)!.bundle);

    // 1. Alice turns ON confirmNewDevices (Bob keeps his OFF)
    now += 30n;
    await alice.prefs.setGlobal(1001n, { ...defaultSecurityGlobal(), confirmNewDevices: true });
    await alice.prefs.touchMyConfirmTimestamp(1001n, 2002n);
    await alice.auto.onConfirmDevicesSettingChanged(1001n, 2002n);

    // Existing Bob device remains TRUSTED (not locked out!)
    expect(alice.auto.listDevices(1001n, 2002n).find((d) => d.deviceKey === bobDevKey)?.state).toBe(DEVICE_STATE_TRUSTED);

    // In-band TAG_CONFIRM_DEVICES travels inside encrypted message extras from Alice to Bob
    const outRule = alice.prefs.outgoingConfirmRule(1001n, 2002n)!;
    expect(outRule.on).toBe(true);
    const unpacked = unpackExtras(packExtras({ confirmDevices: outRule }));
    expect(unpacked.confirmDevices).toEqual(outRule);
    expect(TAG_CONFIRM_DEVICES).toBe(13);

    // Bob receives Alice's rule -> Bob now also enforces confirmation for new devices!
    const changedOnBob = await bob.prefs.onIncomingConfirmRule(2002n, 1001n, false, unpacked.confirmDevices!);
    expect(changedOnBob).toBe(true);
    await bob.auto.onConfirmDevicesSettingChanged(2002n, 1001n);
    expect(bob.prefs.effectiveConfirmNewDevices(2002n, 1001n)).toBe(true);

    // 2. Bob's new device announces -> BOTH Alice and Bob hold it PENDING and give it NO keys!
    now += 30n;
    await bobNew.auto.enableChat(2002n, 1001n, false);
    const bobNewKey = bundleKey(bobNew.auto.getIdentity(2002n)!.bundle);
    while (bus.length > 0) {
      const m = bus.shift()!;
      await alice.auto.onControlMessage(1001n, 2002n, m.fromUid, m.wire, m.date);
      await bob.auto.onControlMessage(2002n, 1001n, m.fromUid, m.wire, m.date);
    }
    expect(alice.auto.pendingDevices(1001n, 2002n).map((d) => d.deviceKey)).toContain(bobNewKey);
    expect(bob.auto.pendingDevices(2002n, 1001n).map((d) => d.deviceKey)).toContain(bobNewKey);
    expect(bobNew.keys.keysForChat(2002n, 1001n).length).toBe(0);

    // 3. Simulate an OLDER peer build on Bob that ignored TAG_CONFIRM_DEVICES and sent KEYS including unconfirmed bobNew
    now += 30n;
    const bobId = bob.auto.getIdentity(2002n)!;
    const aliceBundle = alice.auto.getIdentity(1001n)!.bundle;
    const bobNewBundle = bobNew.auto.getIdentity(2002n)!.bundle;
    const leakyEpoch = await bob.keys.generate(2002n, 1001n, now);
    const leakyWires = createKeysMessages(
      bobId, wireChatId(2002n, 1001n), leakyEpoch.created, leakyEpoch.secret, leakyEpoch.keyId, [aliceBundle, bobNewBundle],
    );
    bus.length = 0;
    for (const w of leakyWires) {
      await alice.auto.onControlMessage(1001n, 2002n, 2002n, w, now);
    }
    // Alice CAN READ leakyEpoch, MUST NOT SEND with it, flags warning, and rotated ONCE to a clean epoch!
    expect(alice.keys.byKeyId(1001n, leakyEpoch.keyId)).toBeDefined();
    expect(alice.keys.isReadOnlyForSending(1001n, leakyEpoch.keyId)).toBe(true);
    expect(alice.keys.currentForSending(1001n, 2002n)!.keyId).not.toBe(leakyEpoch.keyId);
    expect(alice.auto.hasPeerOutdatedConfirmWarning(1001n, 2002n)).toBe(true);
    const cleanKeyCount = alice.keys.keysForChat(1001n, 2002n).length;

    // If old-build Bob repeats another leaky epoch with same unconfirmed bobNew, Alice marks it read-only and does NOT loop-rotate!
    now += 10n;
    const leaky2 = await bob.keys.generate(2002n, 1001n, now);
    const leaky2Wires = createKeysMessages(
      bobId, wireChatId(2002n, 1001n), leaky2.created, leaky2.secret, leaky2.keyId, [aliceBundle, bobNewBundle],
    );
    for (const w of leaky2Wires) {
      await alice.auto.onControlMessage(1001n, 2002n, 2002n, w, now);
    }
    expect(alice.keys.isReadOnlyForSending(1001n, leaky2.keyId)).toBe(true);
    expect(alice.keys.currentForSending(1001n, 2002n)!.keyId).not.toBe(leaky2.keyId);
    expect(alice.keys.keysForChat(1001n, 2002n).length).toBe(cleanKeyCount + 1); // only stored leaky2, no extra rotation!

    // 4. Alice taps 1-tap Confirm on bobNew -> bobNew gets a freshly rotated key and becomes TRUSTED
    now += 30n;
    bus.length = 0;
    const ok = await alice.auto.approveDevice(1001n, 2002n, bobNewKey);
    expect(ok).toBe(true);
    while (bus.length > 0) {
      const m = bus.shift()!;
      await bobNew.auto.onControlMessage(2002n, 1001n, m.fromUid, m.wire, m.date);
    }
    expect(bobNew.keys.currentForSending(2002n, 1001n)).toBeDefined();
    expect(alice.auto.listDevices(1001n, 2002n).find((d) => d.deviceKey === bobNewKey)?.state).toBe(DEVICE_STATE_TRUSTED);

    // 5. Deadlock recovery: Alice loses ALL old devices and logs in on fresh aliceFresh with confirmNewDevices ON
    now += 60n;
    const aliceFresh = makePeer(1001n);
    await aliceFresh.prefs.setGlobal(1001n, { ...defaultSecurityGlobal(), confirmNewDevices: true });
    bus.length = 0;
    await aliceFresh.auto.enableChat(1001n, 2002n, false);
    const aliceFreshKey = bundleKey(aliceFresh.auto.getIdentity(1001n)!.bundle);
    // Deliver AliceFresh's ANNOUNCE to Bob -> Bob sees it PENDING
    while (bus.length > 0) {
      const m = bus.shift()!;
      await bob.auto.onControlMessage(2002n, 1001n, m.fromUid, m.wire, m.date);
    }
    expect(bob.auto.pendingDevices(2002n, 1001n).map((d) => d.deviceKey)).toContain(aliceFreshKey);
    // Bob confirms AliceFresh -> AliceFresh accepts Bob's KEYS immediately with zero deadlock
    // (and if AliceFresh rotates cleanly to exclude the lost old device, Bob & AliceFresh converge!)
    await bob.auto.approveDevice(2002n, 1001n, aliceFreshKey);
    let steps = 0;
    while (bus.length > 0) {
      steps++;
      expect(steps).toBeLessThan(20);
      const m = bus.shift()!;
      if (m.fromUid === 2002n) {
        await aliceFresh.auto.onControlMessage(1001n, 2002n, m.fromUid, m.wire, m.date);
      } else {
        await bob.auto.onControlMessage(2002n, 1001n, m.fromUid, m.wire, m.date);
      }
    }
    expect(aliceFresh.keys.currentForSending(1001n, 2002n)).toBeDefined();
    expect(aliceFresh.keys.currentForSending(1001n, 2002n)!.keyId).toBe(bob.keys.currentForSending(2002n, 1001n)!.keyId);
  });
});
