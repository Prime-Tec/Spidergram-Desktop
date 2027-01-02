import { describe, expect, it, vi } from 'vitest';

import {
  bundleKey,
  CONTEXT_MESSAGE,
  createMemorySecureStore,
  openEnvelope,
  parseEnvelope,
  RELAY_FLAG_RELAY_ONLY,
  RELAY_TYPE_MESSAGE,
  sealEnvelope,
  SpiderCapsStore,
  SpiderKeyStore,
  unwrapBytes,
  utf8Decode,
  utf8Encode,
  wireChatId,
} from '../core';
import { DEVICE_STATE_PENDING, DEVICE_STATE_REJECTED, DEVICE_STATE_TRUSTED, SpiderAutoEngine } from './auto';
import {
  RELAY_DOWN_FAST_MS,
  RELAY_SWEEP_UP_MS,
  RELAY_UP_SLOW_MS,
  type RelayDeliveredMessage,
  type RelayHttpClient,
  SpiderRelayEngine,
} from './relay';

function createInMemoryRelayServer(): RelayHttpClient {
  const boxes = new Map<string, Array<{ s: number; d: string }>>();
  const lives = new Map<string, Map<string, string>>();
  const objects = new Map<string, Uint8Array>();

  return {
    async post(url: string, bodyJson: string) {
      const req = JSON.parse(bodyJson) as Record<string, unknown>;
      if (req.op === 'ping') {
        return { status: 200, body: JSON.stringify({ ok: true }) };
      }
      if (req.op === 'send') {
        const k = req.k as string;
        const d = req.d as string;
        let list = boxes.get(k);
        if (!list) {
          list = [];
          boxes.set(k, list);
        }
        const seq = list.length + 1;
        list.push({ s: seq, d });
        return { status: 200, body: JSON.stringify({ seq }) };
      }
      if (req.op === 'live') {
        const k = req.k as string;
        const dev = req.dev as string;
        const d = req.d as string;
        let m = lives.get(k);
        if (!m) {
          m = new Map();
          lives.set(k, m);
        }
        m.set(dev, d);
        return { status: 200, body: JSON.stringify({ ok: true }) };
      }
      if (req.op === 'poll') {
        const reqBoxes = req.boxes as Array<{ k: string; after: number }>;
        const out = reqBoxes.map((b) => {
          const list = boxes.get(b.k) ?? [];
          const items = list.filter((it) => it.s > b.after);
          const liveMap = lives.get(b.k);
          const live = liveMap ? Array.from(liveMap.values(), (d) => [1, d] as [number, string]) : [];
          return { last: list.length, items, live };
        });
        return { status: 200, body: JSON.stringify({ boxes: out, more: false }) };
      }
      return { status: 400, body: JSON.stringify({ error: `unknown op ${url}` }) };
    },
    async putBytes(url: string, data: Uint8Array) {
      const u = new URL(url);
      objects.set(`${u.searchParams.get('o')}_${u.searchParams.get('n')}`, data.slice());
      return 200;
    },
    async getBytes(url: string) {
      const u = new URL(url);
      const val = objects.get(`${u.searchParams.get('o')}_${u.searchParams.get('n')}`);
      if (!val) throw new Error('404');
      return val.slice();
    },
  };
}

describe('SpiderAutoEngine & SpiderRelayEngine', () => {
  it('completes DM TOFU key exchange, device approval, rejection + key rotation', async () => {
    let now = 1735000000n;
    const aliceStore = createMemorySecureStore();
    const bobStore = createMemorySecureStore();
    const aliceKeys = new SpiderKeyStore(aliceStore, () => now);
    const bobKeys = new SpiderKeyStore(bobStore, () => now);
    const aliceCaps = new SpiderCapsStore(aliceStore, () => now);
    const bobCaps = new SpiderCapsStore(bobStore, () => now);

    const bus: Array<{ from: bigint; to: bigint; wire: string; date: bigint }> = [];

    const aliceAuto = new SpiderAutoEngine(aliceStore, aliceKeys, aliceCaps, {
      async sendControlMessage(ownerUid, dialogId, wire) {
        bus.push({ from: ownerUid, to: dialogId, wire, date: now });
      },
    }, () => now);

    const bobAuto = new SpiderAutoEngine(bobStore, bobKeys, bobCaps, {
      async sendControlMessage(ownerUid, dialogId, wire) {
        bus.push({ from: ownerUid, to: dialogId, wire, date: now });
      },
    }, () => now);

    const drainBus = async () => {
      while (bus.length > 0) {
        const msg = bus.shift()!;
        if (msg.from === 1001n) {
          await bobAuto.onControlMessage(2002n, 1001n, 1001n, msg.wire, msg.date);
        } else {
          await aliceAuto.onControlMessage(1001n, 2002n, 2002n, msg.wire, msg.date);
        }
      }
    };

    // Alice enables encryption with new key in DM with Bob (2002)
    await aliceAuto.enableChat(1001n, 2002n, true);
    await bobAuto.enableChat(2002n, 1001n, false);
    await drainBus();

    // Bob has sent ANNOUNCE, Alice should TOFU-serve current key to Bob!
    const aliceKey = aliceKeys.currentForSending(1001n, 2002n);
    const bobKey = bobKeys.currentForSending(2002n, 1001n);
    expect(aliceKey).toBeDefined();
    expect(bobKey).toBeDefined();
    expect(bobKey!.keyId).toBe(aliceKey!.keyId);

    // Bob's device is trusted in Alice's device list
    const bobDevKey = bundleKey(bobAuto.getIdentity(2002n)!.bundle);
    const devs = aliceAuto.listDevices(1001n, 2002n);
    expect(devs.find((d) => d.deviceKey === bobDevKey)?.state).toBe(DEVICE_STATE_TRUSTED);

    // Alice rejects Bob's device -> key rotates and Bob does NOT get the new key
    now += 10n;
    await aliceAuto.rejectDevice(1001n, 2002n, bobDevKey);
    await drainBus();
    const rotatedKey = aliceKeys.currentForSending(1001n, 2002n)!;
    expect(rotatedKey.keyId).not.toBe(aliceKey!.keyId);
    expect(bobKeys.byKeyId(2002n, rotatedKey.keyId)).toBeUndefined();
    expect(aliceAuto.listDevices(1001n, 2002n).find((d) => d.deviceKey === bobDevKey)?.state).toBe(DEVICE_STATE_REJECTED);
  });

  it('enforces Group admin TOFU on fresh join and VOUCH approval for members', async () => {
    const now = 1735001000n;
    const groupId = -1004365131683n;
    const admins = new Set([1001n]);

    const adminStore = createMemorySecureStore();
    const memberStore = createMemorySecureStore();
    const adminKeys = new SpiderKeyStore(adminStore, () => now);
    const memberKeys = new SpiderKeyStore(memberStore, () => now);
    const adminCaps = new SpiderCapsStore(adminStore, () => now);
    const memberCaps = new SpiderCapsStore(memberStore, () => now);

    const bus: Array<{ from: bigint; wire: string }> = [];
    const adminAuto = new SpiderAutoEngine(adminStore, adminKeys, adminCaps, {
      async sendControlMessage(ownerUid, _dialogId, wire) {
        bus.push({ from: ownerUid, wire });
      },
      async getGroupAdmins() {
        return admins;
      },
    }, () => now);

    const memberAuto = new SpiderAutoEngine(memberStore, memberKeys, memberCaps, {
      async sendControlMessage(ownerUid, _dialogId, wire) {
        bus.push({ from: ownerUid, wire });
      },
      async getGroupAdmins() {
        return admins;
      },
    }, () => now);

    const drain = async () => {
      while (bus.length > 0) {
        const msg = bus.shift()!;
        if (msg.from === 1001n) {
          await memberAuto.onControlMessage(2002n, groupId, 1001n, msg.wire, now);
        } else {
          await adminAuto.onControlMessage(1001n, groupId, 2002n, msg.wire, now);
        }
      }
    };

    await adminAuto.enableChat(1001n, groupId, true);
    await memberAuto.enableChat(2002n, groupId, false);
    await drain();

    // Member joined and announced, but is PENDING until admin approves (no key yet!)
    const memberDk = bundleKey(memberAuto.getIdentity(2002n)!.bundle);
    expect(memberKeys.currentForSending(2002n, groupId)).toBeUndefined();
    expect(adminAuto.listDevices(1001n, groupId).find((d) => d.deviceKey === memberDk)?.state).toBe(DEVICE_STATE_PENDING);

    // Admin approves member -> sends VOUCH + KEYS -> member accepts via Admin TOFU!
    await adminAuto.approveDevice(1001n, groupId, memberDk);
    await drain();

    expect(memberKeys.currentForSending(2002n, groupId)?.keyId).toBe(adminKeys.currentForSending(1001n, groupId)?.keyId);
    expect(adminAuto.listDevices(1001n, groupId).find((d) => d.deviceKey === memberDk)?.state).toBe(DEVICE_STATE_TRUSTED);
  });

  it('delivers encrypted messages, live presence, and chunked attachments through backup relay', async () => {
    const now = 1735002000n;
    const groupId = -100777888n;
    const server = createInMemoryRelayServer();

    const aStore = createMemorySecureStore();
    const bStore = createMemorySecureStore();
    const aKeys = new SpiderKeyStore(aStore, () => now);
    const bKeys = new SpiderKeyStore(bStore, () => now);
    const aCaps = new SpiderCapsStore(aStore, () => now);
    const bCaps = new SpiderCapsStore(bStore, () => now);

    const bus: Array<{ from: bigint; wire: string }> = [];
    const aAuto = new SpiderAutoEngine(aStore, aKeys, aCaps, {
      async sendControlMessage(uid, _d, wire) { bus.push({ from: uid, wire }); },
      async getGroupAdmins() { return new Set([1001n]); },
    }, () => now);
    const bAuto = new SpiderAutoEngine(bStore, bKeys, bCaps, {
      async sendControlMessage(uid, _d, wire) { bus.push({ from: uid, wire }); },
      async getGroupAdmins() { return new Set([1001n]); },
    }, () => now);

    const drain = async () => {
      while (bus.length > 0) {
        const m = bus.shift()!;
        if (m.from === 1001n) await bAuto.onControlMessage(2002n, groupId, 1001n, m.wire, now);
        else await aAuto.onControlMessage(1001n, groupId, 2002n, m.wire, now);
      }
    };

    await aAuto.enableChat(1001n, groupId, true);
    await bAuto.enableChat(2002n, groupId, false);
    await drain();
    await aAuto.approveDevice(1001n, groupId, bundleKey(bAuto.getIdentity(2002n)!.bundle));
    await drain();

    const delivered: RelayDeliveredMessage[] = [];
    let liveReceived = false;

    const aRelay = new SpiderRelayEngine(aStore, aKeys, aAuto, aCaps, {}, server);
    const bRelay = new SpiderRelayEngine(bStore, bKeys, bAuto, bCaps, {
      onRelayMessage(msg) { delivered.push(msg); },
      onRelayLive() { liveReceived = true; },
    }, server);

    // Check Android-compatible poll delays (never faster than Android!)
    bRelay.setContext({ ownerUid: 2002n, openDialogId: groupId, telegramConnected: false, windowFocused: true });
    expect(bRelay.computeNextDelayMs()).toBeGreaterThanOrEqual(RELAY_DOWN_FAST_MS);
    bRelay.setContext({ telegramConnected: true });
    expect(bRelay.computeNextDelayMs()).toBeGreaterThanOrEqual(RELAY_UP_SLOW_MS);
    bRelay.setContext({ openDialogId: 0n, telegramConnected: true });
    expect(bRelay.computeNextDelayMs()).toBeGreaterThanOrEqual(RELAY_SWEEP_UP_MS);

    // Alice posts encrypted message + live typing over relay
    const key = aKeys.currentForSending(1001n, groupId)!;
    const wire = sealEnvelope(
      key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChatId(1001n, groupId), 1001n,
      utf8Encode('Сообщение без VPN!'), false, true,
    );
    await aRelay.sendItem(key, {
      type: RELAY_TYPE_MESSAGE,
      flags: RELAY_FLAG_RELAY_ONLY,
      userId: 1001n,
      deviceId: aAuto.getIdentity(1001n)!.bundle.deviceId,
      date: now,
      topicId: 0n,
      replyTo: 0,
      envelope: unwrapBytes(wire)!,
    });
    await aRelay.sendLive(key, 1, 0n);

    // Bob polls and decrypts
    bRelay.setContext({ ownerUid: 2002n, openDialogId: groupId, telegramConnected: false, windowFocused: true });
    await bRelay.pollTick();
    expect(delivered.length).toBe(1);
    expect(delivered[0].localId).toBeLessThan(0);
    expect(delivered[0].relayOnly).toBe(true);
    const env = parseEnvelope(delivered[0].wire)!;
    const plain = openEnvelope(env, key.aeadKey, CONTEXT_MESSAGE, wireChatId(2002n, groupId), 1001n);
    expect(utf8Decode(plain)).toBe('Сообщение без VPN!');
    expect(liveReceived).toBe(true);

    // Relay attachment upload/download
    const payload = new Uint8Array(64 * 1024 + 500);
    payload.fill(0x5a);
    const objId = await aRelay.uploadAttachment(payload);
    const fetched = await bRelay.downloadAttachment(objId, payload.length);
    expect(fetched).toEqual(payload);
  });

  it('preserves wake() and context changes arriving while an HTTP poll is in flight', async () => {
    vi.useFakeTimers();
    try {
      const now = 1_750_000_000n;
      const ownerUid = 3001n;
      const groupId = -100999888n;
      const store = createMemorySecureStore();
      const keys = new SpiderKeyStore(store, () => now);
      const caps = new SpiderCapsStore(store, () => now);
      const auto = new SpiderAutoEngine(store, keys, caps, {
        async sendControlMessage() {},
      }, () => now);
      await keys.generate(ownerUid, groupId, now);

      let pollCount = 0;
      let releasePoll: (() => void) | undefined;
      const http: RelayHttpClient = {
        async post(_url: string, bodyJson: string) {
          const req = JSON.parse(bodyJson) as Record<string, unknown>;
          if (req.op === 'poll') {
            pollCount++;
            if (pollCount === 1) {
              await new Promise<void>((resolve) => { releasePoll = resolve; });
            }
            return { status: 200, body: JSON.stringify({ boxes: [], more: false }) };
          }
          return { status: 200, body: JSON.stringify({ ok: true }) };
        },
        async putBytes() { return 200; },
        async getBytes() { return new Uint8Array(0); },
      };

      const relay = new SpiderRelayEngine(store, keys, auto, caps, {}, http);
      // No open chat & Telegram connected => normal next poll delay is RELAY_SWEEP_UP_MS (60s)
      relay.setContext({ ownerUid, openDialogId: 0n, telegramConnected: true, windowFocused: true });
      relay.start();

      // Trigger first poll (start schedules at RELAY_MIN_GAP_MS)
      await vi.advanceTimersByTimeAsync(1_600);
      expect(pollCount).toBe(1);
      expect(releasePoll).toBeDefined();

      // While poll #1 is blocked in HTTP, wake() arrives
      relay.wake();
      // Finish poll #1
      releasePoll!();
      await vi.advanceTimersByTimeAsync(2_500);

      // Must NOT have been cancelled and pushed out to 60s
      expect(pollCount).toBe(2);

      // Second scenario: open chat + Telegram disconnect while poll #3 is in flight
      let releasePoll3: (() => void) | undefined;
      const origPost = http.post;
      http.post = async (url: string, bodyJson: string) => {
        const req = JSON.parse(bodyJson) as Record<string, unknown>;
        if (req.op === 'poll' && pollCount === 2) {
          pollCount++;
          await new Promise<void>((resolve) => { releasePoll3 = resolve; });
          return { status: 200, body: JSON.stringify({ boxes: [], more: false }) };
        }
        return origPost(url, bodyJson);
      };

      relay.wake();
      await vi.advanceTimersByTimeAsync(1_600);
      expect(pollCount).toBe(3);
      expect(releasePoll3).toBeDefined();

      relay.setContext({ openDialogId: groupId, telegramConnected: false });
      releasePoll3!();
      await vi.advanceTimersByTimeAsync(2_500);

      expect(pollCount).toBe(4);
      relay.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it('retries after remaining min gap on 1ms-early timer fire and handles backward clock jump', async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2026-12-20T12:00:00.000Z'));
      const store = createMemorySecureStore();
      const ownerUid = 91_002n;
      const groupId = -501_002n;
      const now = 1_797_768_000n;
      const keys = new SpiderKeyStore(store, () => now);
      const caps = new SpiderCapsStore(store, () => now);
      const auto = new SpiderAutoEngine(store, keys, caps, {
        sendControlMessage: async () => undefined,
      }, () => now);
      await keys.generate(ownerUid, groupId, now);

      let pollCount = 0;
      let releaseFirst: (() => void) | undefined;
      const http: RelayHttpClient = {
        async post(_url: string, bodyJson: string) {
          const req = JSON.parse(bodyJson) as Record<string, unknown>;
          if (req.op === 'poll') {
            pollCount++;
            if (pollCount === 1) {
              await new Promise<void>((resolve) => { releaseFirst = resolve; });
            }
            return { status: 200, body: JSON.stringify({ boxes: [], more: false }) };
          }
          return { status: 200, body: JSON.stringify({ ok: true }) };
        },
        async putBytes() { return 200; },
        async getBytes() { return new Uint8Array(0); },
      };

      const relay = new SpiderRelayEngine(store, keys, auto, caps, {}, http);
      relay.setContext({ ownerUid, openDialogId: 0n, telegramConnected: true, windowFocused: true });
      relay.start();

      // Poll #1 starts at t = 1500ms; wake() arrives while poll #1 is in flight
      await vi.advanceTimersByTimeAsync(1_500);
      expect(pollCount).toBe(1);
      relay.wake();
      releaseFirst!();
      // Let finally run: wakePending is now false and rescheduleSoon() scheduled timer at +1500ms
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();

      // Simulate Chromium/WebView2 timer firing 1ms early relative to wall clock (since === 1499 < 1500)
      await vi.advanceTimersByTimeAsync(1_499);
      await relay.pollTick();
      expect(pollCount).toBe(1);

      // Must reschedule for the remaining 1ms, NOT sleep 60s
      await vi.advanceTimersByTimeAsync(100);
      expect(pollCount).toBe(2);

      // Backward system clock jump by 1 hour: wake() must NOT stall for 1 hour
      const beforeJump = Date.now();
      vi.setSystemTime(new Date(beforeJump - 3_600_000));
      relay.wake();
      await vi.advanceTimersByTimeAsync(100);
      expect(pollCount).toBe(3);

      relay.stop();
    } finally {
      vi.useRealTimers();
    }
  });
});
