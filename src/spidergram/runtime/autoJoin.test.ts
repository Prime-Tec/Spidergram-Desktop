/** A new device in a chat where the others already use encryption: it takes part without a click on the lock. */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import { envelopeKind, SPIDER_CONTROL, unwrapBytes } from '../core/codec';
import { TYPE_ANNOUNCE } from '../core/control';
import {
  chatWith, Mailbox, now, Phone, Telegram,
} from './laterTestWorld';

const BASE_TIME = 1_800_000_000;
const ALICE = 910_001n;
const BOB = 910_002n;

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

async function createWorld() {
  const mailbox = new Mailbox();
  const telegram = new Telegram();
  const alice = new Phone(ALICE, chatWith(BOB), telegram, mailbox);
  const bob = new Phone(BOB, chatWith(ALICE), telegram, mailbox);
  /** The computer of Bob: the same account, nothing on the disk. */
  const pc = new Phone(BOB, chatWith(ALICE), telegram, mailbox);
  const pass = async (seconds: number) => {
    for (let i = 0; i < seconds; i++) {
      await vi.advanceTimersByTimeAsync(1000);
      await mailbox.settle();
      for (const { win } of [alice, bob, pc]) win?.v2.noteServerTime(now());
    }
  };
  /** The program shows the chat and loads its messages. */
  const look = async (phone: Phone) => {
    phone.win.setOpenChat(phone.peer.id);
    const { messages } = await phone.api('fetchMessages', {});
    for (const m of messages) phone.chat.set(m.id, m);
    await pass(15);
  };
  const controls = (phone: Phone, from = 0) => telegram.messages.slice(from)
    .filter(({ owner, text }) => owner === phone.uid && envelopeKind(text) === SPIDER_CONTROL);

  await alice.open();
  await bob.open();
  return {
    telegram, alice, bob, pc, pass, look, controls,
    close: async () => {
      for (const phone of telegram.phones) if (phone.win) await phone.kill();
    },
  };
}

let world: Awaited<ReturnType<typeof createWorld>>;

beforeEach(async () => {
  vi.stubGlobal('self', globalThis);
  vi.useFakeTimers({
    toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date', 'performance'],
    now: BASE_TIME * 1000,
  });
  world = await createWorld();
});

afterEach(async () => {
  await world.close();
  vi.useRealTimers();
});

async function startV1() {
  const { alice, bob, pass } = world;
  await alice.win.toggleChatEncryption(alice.peer.id, undefined, alice.peer);
  await pass(10);
  await alice.api('sendMessage', { text: 'до компьютера' });
  await pass(2);
  expect(bob.texts()).toContain('до компьютера');
}

async function startV2() {
  const { alice, bob, pass } = world;
  for (const [me, other] of [[alice, bob], [bob, alice]] as const) {
    await me.win.auto.enableChat(me.uid, other.uid, false);
    await me.win.v2.initFreshV2Chat(me.uid, other.uid, false);
  }
  await alice.win.v2.sendAnnounceV2(ALICE, BOB, false);
  await bob.win.v2.sendAnnounceV2(BOB, ALICE, false);
  await pass(5);
  if (!alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)) await alice.win.v2.rotateEpoch(ALICE, BOB, true);
  await pass(5);
  await alice.api('sendMessage', { text: 'до компьютера' });
  await pass(2);
  expect(bob.texts()).toContain('до компьютера');
}

describe('a new device in an encrypted chat', () => {
  it.each([['v1', startV1], ['v2', startV2]])('joins when the chat is opened, without the lock: %s', async (_, start) => {
    const {
      alice, bob, pc, pass, look, telegram,
    } = world;
    await start();
    // The key exchange is higher in the history than what the program loads
    telegram.messages = telegram.messages.filter(({ text }) => envelopeKind(text) !== SPIDER_CONTROL);
    await pc.open();
    await look(pc);
    expect(pc.win.auto.isAutoEnabled(BOB, ALICE)).toBe(true);
    await alice.api('sendMessage', { text: 'после компьютера' });
    await pass(5);
    expect(pc.texts()).toContain('после компьютера');
    await pc.api('sendMessage', { text: 'ответ' });
    await pass(5);
    expect(alice.texts()).toContain('ответ');
    expect(bob.texts()).toContain('ответ');
  });

  it('joins when the first message comes into the open chat', async () => {
    const { alice, pc, pass } = world;
    await pc.open();
    pc.win.setOpenChat(pc.peer.id);
    await pass(5);
    expect(pc.win.auto.isAutoEnabled(BOB, ALICE)).toBe(false);
    await alice.win.toggleChatEncryption(alice.peer.id, undefined, alice.peer);
    await pass(15);
    await alice.api('sendMessage', { text: 'первое' });
    await pass(5);
    expect(pc.texts()).toContain('первое');
  });

  it('sends nothing while the chat is closed', async () => {
    const {
      alice, pc, pass, telegram, controls,
    } = world;
    await startV1();
    await pc.open();
    const before = telegram.messages.length;
    await alice.api('sendMessage', { text: 'чат закрыт' });
    await pass(15);
    expect(controls(pc, before)).toEqual([]);
    expect(pc.win.auto.isAutoEnabled(BOB, ALICE)).toBe(false);
  });

  it('does not join where the user has turned encryption off', async () => {
    const {
      pc, look, telegram, controls,
    } = world;
    await startV1();
    await pc.open();
    await pc.win.auto.disableChat(BOB, ALICE);
    const before = telegram.messages.length;
    await look(pc);
    expect(controls(pc, before)).toEqual([]);
    expect(pc.win.auto.isAutoEnabled(BOB, ALICE)).toBe(false);
  });

  it('a forwarded message does not turn encryption on', async () => {
    const { pc, pass, telegram } = world;
    await startV1();
    const { text } = telegram.messages.find((m) => envelopeKind(m.text) === 1)!;
    telegram.messages = [];
    await pc.open();
    pc.win.setOpenChat(pc.peer.id);
    pc.receive({
      '@type': 'newMessage',
      chatId: pc.peer.id,
      id: 900,
      message: {
        id: 900, chatId: pc.peer.id, senderId: pc.peer.id, date: now(), isOutgoing: false,
        forwardInfo: { date: now(), isChannelPost: false }, content: { text: { text } },
      },
    } as never);
    await pass(15);
    expect(pc.win.auto.isAutoEnabled(BOB, ALICE)).toBe(false);
    expect(telegram.messages).toEqual([]);
  });

  it.each([[true], [false]])('in a group looks who is an admin: %s', async (isAdmin) => {
    const { pc, pass, telegram } = world;
    await startV1();
    const { text } = telegram.messages.find((m) => envelopeKind(m.text) === 1)!;
    await pc.open();
    const chatId = '-777';
    vi.spyOn(pc.win as any, 'fetchGroupAdmins').mockResolvedValue(new Set([isAdmin ? ALICE : 5n]));
    const enable = vi.spyOn(pc.win.auto, 'enableChat').mockResolvedValue();
    pc.win.setOpenChat(chatId);
    pc.receive({
      '@type': 'newMessage',
      chatId,
      id: 901,
      message: {
        id: 901, chatId, senderId: ALICE.toString(), date: now(), isOutgoing: false, content: { text: { text } },
      },
    } as never);
    await pass(10);
    expect(enable).toHaveBeenCalledTimes(isAdmin ? 1 : 0);
  });

  it('asks once for a key that it has missed', async () => {
    const {
      alice, pc, pass, look, telegram, controls,
    } = world;
    await startV1();
    await pc.open();
    await look(pc);
    await pass(7 * 3600);
    await pc.kill();
    // A key that was given out without the computer
    const key = await (alice.win as any).keyStore.generate(ALICE, BOB, BigInt(now()));
    expect(key).toBeTruthy();
    await alice.api('sendMessage', { text: 'раз' });
    await alice.api('sendMessage', { text: 'два' });
    const before = telegram.messages.length;
    await pc.open();
    await look(pc);
    const asked = controls(pc, before).filter(({ text }) => unwrapBytes(text)?.[1] === TYPE_ANNOUNCE);
    expect(asked).toHaveLength(1);
    await alice.api('sendMessage', { text: 'три' });
    await pass(5);
    expect(pc.texts()).toContain('три');
  });
});
