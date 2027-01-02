/** A new device in a chat where the others already use encryption: it takes part without a click on the lock. */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import {
  envelopeKind, looksEncrypted, SPIDER_CONTROL, unwrapBytes,
} from '../core/codec';
import { createAnnounce, generateIdentity, TYPE_ANNOUNCE } from '../core/control';
import { TYPE_ANNOUNCE_V2 } from '../v2/codec';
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
    telegram, mailbox, alice, bob, pc, pass, look, controls,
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
  bob.win.setOpenChat(bob.peer.id);
  await alice.win.toggleChatEncryption(alice.peer.id, undefined, alice.peer);
  await pass(10);
  await alice.api('sendMessage', { text: 'до компьютера' });
  await pass(2);
  expect(bob.texts()).toContain('до компьютера');
  bob.win.setOpenChat(undefined);
}

/** Counts the keys that this very device makes: `controls` cannot tell the devices of one person apart. */
const watchNewKeys = (phone: Phone) => vi.spyOn((phone.win as any).keyStore, 'generate');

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
  it.each([
    ['v1', startV1], ['v2', startV2],
  ])('joins when the chat is opened, without the lock: %s', async (_, start) => {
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

  const typesOf = (phone: Phone, from: number) => world.controls(phone, from).map(({ text }) => unwrapBytes(text)![1]);
  const count = (types: number[], type: number) => types.filter((t) => t === type).length;

  it.each([
    ['v1', startV1], ['v2', startV2],
  ])('introduces itself once when the history holds the key exchange: %s', async (_, start) => {
    const {
      alice, pc, pass, look, telegram,
    } = world;
    await start();
    await pc.open();
    const before = telegram.messages.length;
    await look(pc);
    await pass(30);
    // The phone of Bob is another phone of the same account, and it is silent
    const types = typesOf(pc, before);
    expect([count(types, TYPE_ANNOUNCE), count(types, TYPE_ANNOUNCE_V2)]).toEqual([1, 1]);
    await alice.api('sendMessage', { text: 'после компьютера' });
    await pass(5);
    expect(pc.texts()).toContain('после компьютера');
  });

  it.each([TYPE_ANNOUNCE, TYPE_ANNOUNCE_V2])('a key request %i in a closed chat changes nothing', async (type) => {
    const {
      alice, pc, pass, telegram,
    } = world;
    await pc.open();
    await world.bob.kill();
    await alice.win.auto.enableChat(ALICE, BOB, false);
    await alice.win.v2.sendAnnounceV2(ALICE, BOB, true);
    const { text } = telegram.messages.find((m) => unwrapBytes(m.text)?.[1] === type)!;
    await alice.kill();
    telegram.messages = [];
    await pass(5);
    pc.receive({
      '@type': 'newMessage',
      chatId: pc.peer.id,
      id: 902,
      message: {
        id: 902, chatId: pc.peer.id, senderId: pc.peer.id, date: now(), isOutgoing: false, content: { text: { text } },
      },
    } as never);
    await pass(30);
    expect(telegram.messages).toEqual([]);
    expect(pc.win.auto.isAutoEnabled(BOB, ALICE)).toBe(false);
    expect(pc.win.shouldBlockPlaintext(pc.peer.id)).toBe(false);
  });

  it('a key request of a member who is not an admin changes nothing in an open group', async () => {
    const { pc, pass, telegram } = world;
    await pc.open();
    const chatId = '-777';
    pc.win.onWorkerUpdate({
      '@type': 'updateChat', id: chatId, chat: { id: chatId, title: 'Group', type: 'chatTypeBasicGroup' },
    });
    vi.spyOn(pc.win as any, 'fetchGroupAdmins').mockResolvedValue(new Set([5n]));
    pc.win.setOpenChat(chatId);
    const text = createAnnounce(generateIdentity(ALICE), -777n, BigInt(now()));
    pc.receive({
      '@type': 'newMessage',
      chatId,
      id: 903,
      message: {
        id: 903, chatId, senderId: ALICE.toString(), date: now(), isOutgoing: false, content: { text: { text } },
      },
    } as never);
    await pass(30);
    expect(telegram.messages).toEqual([]);
    expect(pc.win.auto.isAutoEnabled(BOB, -777n)).toBe(false);
    expect(pc.win.shouldBlockPlaintext(chatId)).toBe(false);
  });

  it('notices an admin who writes right after somebody else', async () => {
    const { pc, pass, telegram } = world;
    await startV1();
    const { text } = telegram.messages.find((m) => envelopeKind(m.text) === 1)!;
    await pc.open();
    const chatId = '-777';
    vi.spyOn(pc.win as any, 'fetchGroupAdmins').mockResolvedValue(new Set([ALICE]));
    const enable = vi.spyOn(pc.win.auto, 'enableChat').mockResolvedValue();
    pc.win.setOpenChat(chatId);
    for (const [id, senderId] of [[904, '5'], [905, ALICE.toString()]] as const) {
      pc.receive({
        '@type': 'newMessage',
        chatId,
        id,
        message: {
          id, chatId, senderId, date: now(), isOutgoing: false, content: { text: { text } },
        },
      } as never);
      await pass(1);
    }
    await pass(10);
    expect(enable).toHaveBeenCalledTimes(1);
  });

  it('looks again when Telegram did not say who is an admin', async () => {
    const { pc, pass, telegram } = world;
    await startV1();
    const { text } = telegram.messages.find((m) => envelopeKind(m.text) === 1)!;
    await pc.open();
    const chatId = '-777';
    const ask = vi.spyOn(pc.win as any, 'fetchGroupAdmins').mockResolvedValue(undefined);
    const enable = vi.spyOn(pc.win.auto, 'enableChat').mockResolvedValue();
    pc.win.setOpenChat(chatId);
    pc.receive({
      '@type': 'newMessage',
      chatId,
      id: 906,
      message: {
        id: 906, chatId, senderId: ALICE.toString(), date: now(), isOutgoing: false, content: { text: { text } },
      },
    } as never);
    await pass(60);
    expect(ask.mock.calls.length).toBeLessThan(4);
    ask.mockResolvedValue(new Set([ALICE]));
    pc.win.setOpenChat(chatId);
    await pass(5);
    expect(enable).toHaveBeenCalledTimes(1);
  });

  it('asks again when the first request did not reach Telegram', async () => {
    const {
      alice, pc, pass, look, telegram,
    } = world;
    await startV1();
    await pc.open();
    telegram.onAsk = (method) => {
      if (method === 'sendMessage') throw new Error('FLOOD_WAIT');
    };
    await look(pc);
    expect(typesOf(pc, 0)).toEqual(typesOf(world.bob, 0));
    telegram.onAsk = undefined;
    await look(pc);
    await pass(10);
    await alice.api('sendMessage', { text: 'после сбоя' });
    await pass(5);
    expect(pc.texts()).toContain('после сбоя');
  });

  it('asks again after a while when nobody has answered', async () => {
    const {
      alice, bob, pc, pass, look, telegram, controls,
    } = world;
    await startV1();
    await alice.kill();
    await bob.kill();
    await pass(3600);
    await pc.open();
    const before = telegram.messages.length;
    await look(pc);
    const asked = () => controls(pc, before).filter(({ text }) => unwrapBytes(text)![1] === TYPE_ANNOUNCE).length;
    expect(asked()).toBe(1);
    await look(pc);
    expect(asked()).toBe(1);
    await pass(7 * 3600);
    await look(pc);
    expect(asked()).toBe(2);
  });
});

describe('the computer of the person with the smaller number', () => {
  it('takes the key of the chat and does not make its own', async () => {
    const {
      telegram, alice, bob, pass, look,
    } = world;
    await startV1();
    const pc = new Phone(ALICE, chatWith(BOB), telegram, world.mailbox);
    await pc.open();
    const newKeys = watchNewKeys(pc);
    await look(pc);
    expect(newKeys).not.toHaveBeenCalled();
    await pc.api('sendMessage', { text: 'с компьютера' });
    await pass(5);
    expect(bob.texts()).toContain('с компьютера');
    expect(alice.texts()).toContain('с компьютера');
  });
});

describe('two people without a key', () => {
  it('get one key although both wait for the other', async () => {
    const { alice, bob, pass } = world;
    await alice.win.auto.enableChat(ALICE, BOB, false);
    await bob.win.auto.enableChat(BOB, ALICE, false);
    await pass(20);
    await alice.api('sendMessage', { text: 'от А' });
    await bob.api('sendMessage', { text: 'от Б' });
    await pass(5);
    expect(bob.texts()).toContain('от А');
    expect(alice.texts()).toContain('от Б');
  });
});

describe('the lock on a new device', () => {
  /** The program has seen only the last message of the chat. */
  async function openWithLastMessage() {
    const { pc, telegram } = world;
    await pc.open();
    const { id, date, text } = telegram.messages[telegram.messages.length - 1];
    telegram.messages = [];
    pc.receive({
      '@type': 'newMessage',
      chatId: pc.peer.id,
      id,
      message: {
        id, chatId: pc.peer.id, senderId: pc.peer.id, date, isOutgoing: false, content: { text: { text } },
      },
    } as never);
  }

  it('waits for the key of a chat that is encrypted already', async () => {
    const {
      alice, bob, pc, pass,
    } = world;
    await startV1();
    await openWithLastMessage();
    const newKeys = watchNewKeys(pc);
    await pc.win.toggleChatEncryption(pc.peer.id, undefined, pc.peer);
    await pass(15);
    expect(newKeys).not.toHaveBeenCalled();
    await pc.api('sendMessage', { text: 'потом' });
    await pass(5);
    for (const phone of [alice, bob]) {
      expect(phone.texts()).toContain('потом');
      expect(phone.texts().filter((text) => text && looksEncrypted(text))).toEqual([]);
    }
  });

  it('sends nothing under a key that only this device has', async () => {
    const {
      alice, bob, pc, pass,
    } = world;
    await startV1();
    await openWithLastMessage();
    await pc.win.toggleChatEncryption(pc.peer.id, undefined, pc.peer);
    const sent = pc.api('sendMessage', { text: 'сразу' }).catch(() => undefined);
    await pass(30);
    await sent;
    for (const phone of [alice, bob]) {
      expect(phone.texts().filter((text) => text && looksEncrypted(text))).toEqual([]);
    }
  });

  it('makes a key at once where the others have been silent for days', async () => {
    const {
      alice, bob, pc, pass,
    } = world;
    await startV1();
    await alice.kill();
    await bob.kill();
    vi.setSystemTime(Date.now() + 4 * 86400 * 1000);
    await openWithLastMessage();
    await pc.win.toggleChatEncryption(pc.peer.id, undefined, pc.peer);
    await pass(1);
    expect(pc.win.hasAnySendableKey(BOB, ALICE)).toBe(true);
  });

  it('asks the devices that it knows after the keys were deleted', async () => {
    const {
      alice, pc, pass, look,
    } = world;
    await startV1();
    await pc.open();
    await look(pc);
    await pc.win.forgetChatKeys(pc.peer.id);
    vi.setSystemTime(Date.now() + 4 * 86400 * 1000);
    await pass(1);
    const newKeys = watchNewKeys(pc);
    expect(await pc.win.toggleChatEncryption(pc.peer.id, undefined, pc.peer)).toEqual({ ok: true });
    await pass(15);
    expect(newKeys).not.toHaveBeenCalled();
    await alice.api('sendMessage', { text: 'с новым ключом' });
    await pass(5);
    expect(pc.texts()).toContain('с новым ключом');
  });

  it('a person who gets no answer can make a key', async () => {
    const {
      alice, bob, pc, pass, look,
    } = world;
    await startV1();
    await alice.kill();
    await bob.kill();
    await pass(3600);
    await pc.open();
    await look(pc);
    await pass(60);
    expect(pc.win.hasAnySendableKey(BOB, ALICE)).toBe(false);
    expect(await pc.win.rotateChatKey(pc.peer.id)).toBe(true);
    expect(pc.win.hasAnySendableKey(BOB, ALICE)).toBe(true);
    await pc.api('sendMessage', { text: 'без ответа' });
    await alice.open();
    await look(alice);
    expect(alice.texts()).toContain('без ответа');
  });
});
