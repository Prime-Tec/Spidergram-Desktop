/**
 * Scheduled messages of encrypted chats, on the real runtime of two people. Telegram and the mailbox server are made up;
 * with `SPIDER_LATER_URL` the same tests talk to the real code of the server, started on this computer.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import { CONTEXT_MESSAGE } from '../core/codec';
import { packBody } from '../core/formats';
import { wireIdHex } from '../core/relayCodec';
import {
  LATER_CANCELLING, LATER_FAR, LATER_MISSED, LATER_ON_SERVER, LATER_TOO_LATE, LATER_WAITS,
} from '../engine/later';
import {
  chatWith, Mailbox, now, Phone, Telegram,
} from './laterTestWorld';
import { V2_TEXT_STANDBY_BLOCKED } from './spidergramRuntime';

const BASE_TIME = 1_800_000_000;
const ALICE = 910_001n;
const BOB = 910_002n;
const HOUR = 3600;
const REAL_URL = (globalThis as {
  process?: { env: Record<string, string | undefined> };
}).process?.env.SPIDER_LATER_URL;

async function createWorld() {
  const mailbox = new Mailbox(REAL_URL);
  const telegram = new Telegram();
  const alice = new Phone(ALICE, chatWith(BOB), telegram, mailbox);
  const bob = new Phone(BOB, chatWith(ALICE), telegram, mailbox);
  if (REAL_URL) await mailbox.askReal('{"op":"test_new"}');

  /** Time goes on for everybody. */
  const pass = async (seconds: number, isMailboxAsleep = false) => {
    const end = Date.now() + seconds * 1000;
    while (Date.now() < end) {
      const left = end - Date.now();
      await vi.advanceTimersByTimeAsync(Math.min(left, left > 200_000 ? 60_000 : 1_000));
      await mailbox.settle();
      telegram.tick();
      if (!isMailboxAsleep) await mailbox.tick();
      for (const { win } of [alice, bob]) win?.v2.noteServerTime(now());
    }
  };
  const poll = async (phone: Phone) => {
    await phone.win.relay.pollDialogForKeys(phone.uid, BigInt(phone.peer.id));
    await vi.advanceTimersByTimeAsync(100);
  };

  await alice.open();
  await bob.open();
  for (const [me, other] of [[alice, bob], [bob, alice]] as const) {
    await me.win.auto.enableChat(me.uid, other.uid, false);
    await me.win.v2.initFreshV2Chat(me.uid, other.uid, false);
  }
  await alice.win.v2.sendAnnounceV2(ALICE, BOB, false);
  await bob.win.v2.sendAnnounceV2(BOB, ALICE, false);
  await pass(5);
  if (!alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)) await alice.win.v2.rotateEpoch(ALICE, BOB, true);
  await pass(5);
  expect(alice.win.v2.hasSendableV2EpochSync(ALICE, BOB)).toBe(true);
  expect(bob.win.v2.hasSendableV2EpochSync(BOB, ALICE)).toBe(true);
  alice.chat.clear();
  bob.chat.clear();
  telegram.messages = [];
  telegram.asked = [];
  mailbox.asked = [];

  const close = async () => {
    for (const phone of telegram.phones) if (phone.win) await phone.kill();
  };
  return {
    mailbox, telegram, alice, bob, pass, poll, close,
  };
}

let world: Awaited<ReturnType<typeof createWorld>>;

// Some go through a month minute by minute
vi.setConfig({ testTimeout: REAL_URL ? 300_000 : 60_000, hookTimeout: 60_000 });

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

describe('scheduled messages through the mailbox server', () => {
  it('goes out on time without Telegram and without its author', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    alice.setOnline(false);
    bob.setOnline(false);
    await alice.schedule('без Telegram', now() + HOUR);
    expect(alice.listTexts()).toEqual(['без Telegram']);
    expect(alice.mark()).toBe(LATER_WAITS);
    await pass(3);
    expect(alice.mark()).toBe(LATER_ON_SERVER);
    expect((await alice.api('fetchScheduledHistory', {})).messages).toHaveLength(1);
    await alice.kill();
    await pass(HOUR - 60);
    await poll(bob);
    expect(bob.texts()).toEqual([]);
    await pass(120);
    await poll(bob);
    expect(bob.texts()).toEqual(['без Telegram']);

    await alice.open(false);
    await pass(10);
    expect(alice.listTexts()).toEqual([]);
    expect(alice.texts()).toEqual(['без Telegram']);
    expect(telegram.scheduled).toEqual([]);
    expect(await mailbox.waiting()).toBe(0);
  });

  it('both ways carry one message, and it is shown once', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    await alice.schedule('один раз', now() + HOUR);
    await pass(30);
    expect(alice.mark()).toBe(LATER_ON_SERVER);
    expect(Number.isInteger(alice.only().id)).toBe(true);
    expect(telegram.listed(ALICE)).toHaveLength(1);
    expect(await mailbox.waiting()).toBe(1);
    await pass(HOUR + 200);
    await poll(bob);
    await poll(alice);
    expect(bob.texts()).toEqual(['один раз']);
    expect(alice.texts()).toEqual(['один раз']);
    expect(alice.listTexts()).toEqual([]);
    expect(telegram.messages).toHaveLength(1);
  });

  it.each(['mailbox', 'telegram'])('an edit without Telegram: only the new text is shown, %s first', async (first) => {
    const {
      alice, bob, telegram, pass, poll,
    } = world;
    await alice.schedule('прежний', now() + HOUR);
    await pass(30);
    alice.setOnline(false);
    await alice.edit('новый');
    expect(alice.listTexts()).toEqual(['новый']);
    await pass(5);
    expect(alice.mark()).toBe(LATER_ON_SERVER);
    if (first === 'mailbox') {
      telegram.isHoldingBack = true;
      await pass(HOUR);
      await poll(bob);
      expect(bob.texts()).toEqual(['новый']);
      telegram.isHoldingBack = false;
      telegram.tick();
    } else {
      bob.win.relay.stop();
      await pass(HOUR);
      expect(bob.texts()).toEqual(['прежний']);
      await poll(bob);
    }
    await pass(1);
    expect(bob.texts()).toEqual(['новый']);
    const { messages } = await bob.api('fetchMessages', {});
    expect(messages).toEqual([]);

    // The author's app removes the older copy for everybody
    alice.setOnline(true);
    await alice.api('fetchMessages', {});
    await pass(5);
    expect(telegram.messages).toEqual([]);
    expect(alice.texts()).toEqual(['новый']);
  });

  it.each(['mailbox', 'telegram'])('a new key: sealed anew, shown once, %s first', async (first) => {
    const {
      alice, bob, telegram, pass, poll,
    } = world;
    await alice.schedule('новый ключ', now() + HOUR);
    await pass(30);
    const [{ text: before }] = telegram.listed(ALICE);
    await alice.win.v2.rotateEpoch(ALICE, BOB, true);
    alice.win.onWorkerUpdate({ '@type': 'updateConnectionState', connectionState: 'connectionStateReady' });
    await pass(90);
    const [{ text: after }] = telegram.listed(ALICE);
    expect(after).not.toBe(before);
    expect(alice.mark()).toBe(LATER_ON_SERVER);
    // Telegram has not taken the change
    telegram.listed(ALICE)[0].text = before;
    alice.setOnline(false);
    if (first === 'mailbox') telegram.isHoldingBack = true;
    else bob.win.relay.stop();
    await pass(HOUR);
    await poll(bob);
    telegram.isHoldingBack = false;
    telegram.tick();
    await pass(1);
    expect(bob.texts().filter((text) => !text?.startsWith('🔑'))).toEqual(['новый ключ']);
  });

  it('taken back without Telegram: nobody sees the copy that Telegram sends', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    await alice.schedule('отменённое', now() + HOUR);
    await pass(30);
    alice.setOnline(false);
    await alice.cancel();
    expect(alice.mark()).toBe(LATER_CANCELLING);
    await pass(5);
    expect(await mailbox.waiting()).toBe(0);
    expect(alice.listTexts()).toEqual(['отменённое']);
    await poll(bob);
    await pass(HOUR + 5);
    expect(telegram.messages).toHaveLength(1);
    expect(bob.texts()).toEqual([]);
    alice.setOnline(true);
    await alice.api('fetchMessages', {});
    await pass(200);
    expect(telegram.messages).toEqual([]);
    expect(alice.listTexts()).toEqual([]);
    expect(alice.texts()).toEqual([]);
  });

  it('taken back with Telegram: gone from everywhere', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    await alice.schedule('отменённое', now() + HOUR);
    await pass(30);
    await alice.cancel();
    await pass(5);
    expect(alice.listTexts()).toEqual([]);
    expect(telegram.scheduled).toEqual([]);
    expect(await mailbox.waiting()).toBe(0);
    await pass(HOUR + 100);
    await poll(bob);
    expect(bob.texts()).toEqual([]);
  });

  it('too late to take back: its author is told', async () => {
    const {
      alice, bob, mailbox, pass, poll,
    } = world;
    alice.setOnline(false);
    await alice.schedule('уже ушло', now() + 60);
    await pass(5);
    mailbox.isDown = true;
    await alice.cancel();
    await pass(60);
    mailbox.isDown = false;
    await pass(90);
    await poll(bob);
    expect(alice.toasts).toEqual([LATER_TOO_LATE]);
    expect(bob.texts()).toEqual(['уже ушло']);
  });

  it('changes made before Telegram has given a number wait for it', async () => {
    const {
      alice, bob, telegram, pass, poll,
    } = world;
    const at = now() + HOUR;
    alice.setOnline(false);
    await alice.schedule('первый', at);
    await pass(3);
    await alice.edit('второй');
    await alice.move(at + HOUR);
    await pass(3);
    expect(alice.mark()).toBe(LATER_ON_SERVER);
    alice.setOnline(true);
    await pass(30);
    const [copy, ...others] = telegram.listed(ALICE);
    expect(others).toEqual([]);
    expect(copy.date).toBe(at + HOUR);
    expect(alice.only().id).toBe(copy.id);
    expect(alice.listTexts()).toEqual(['второй']);
    await pass(2 * HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual(['второй']);
  });

  it('taken back before Telegram has given a number: Telegram does not keep it', async () => {
    const {
      alice, bob, telegram, mailbox, pass, poll,
    } = world;
    alice.setOnline(false);
    await alice.schedule('без номера', now() + HOUR);
    await pass(3);
    await alice.cancel();
    await pass(3);
    expect(await mailbox.waiting()).toBe(0);
    alice.setOnline(true);
    await pass(60);
    expect(telegram.scheduled).toEqual([]);
    expect(alice.listTexts()).toEqual([]);
    await pass(HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual([]);
  });

  it.each([true, false])('«send now», Telegram is there: %s', async (isOnline) => {
    const {
      alice, bob, telegram, mailbox, pass, poll,
    } = world;
    await alice.schedule('сейчас', now() + HOUR);
    await pass(30);
    alice.setOnline(isOnline);
    await alice.sendNow();
    await pass(10);
    await poll(bob);
    expect(bob.texts()).toEqual(['сейчас']);
    expect(await mailbox.waiting()).toBe(0);
    alice.setOnline(true);
    await pass(45);
    expect(telegram.scheduled).toEqual([]);
    await pass(HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual(['сейчас']);
    expect(alice.listTexts()).toEqual([]);
  });

  it('«send now» while a change is still on its way: Telegram is asked after the server has sent it', async () => {
    const {
      alice, bob, telegram, mailbox, pass, poll,
    } = world;
    await alice.schedule('было', now() + HOUR);
    await pass(30);
    let isPressed = false;
    mailbox.onAsk = async ({ op }) => {
      if (op !== 'hold' || isPressed) return;
      isPressed = true;
      await alice.sendNow();
    };
    const waitingThen: Promise<number>[] = [];
    telegram.onAsk = (method) => {
      if (method === 'sendScheduledMessages') waitingThen.push(mailbox.waiting());
    };
    await alice.edit('стало');
    await pass(30);
    expect(isPressed).toBe(true);
    expect(await Promise.all(waitingThen)).toEqual([0]);
    await poll(bob);
    expect(bob.texts()).toEqual(['стало']);
    expect(telegram.scheduled).toEqual([]);
  });

  it('moved to an earlier time without Telegram', async () => {
    const {
      alice, bob, telegram, pass, poll,
    } = world;
    await alice.schedule('раньше', now() + 5 * HOUR);
    await pass(30);
    alice.setOnline(false);
    await alice.move(now() + HOUR);
    await pass(HOUR + 60);
    await poll(bob);
    expect(bob.texts()).toEqual(['раньше']);
    alice.setOnline(true);
    await pass(100);
    expect(telegram.scheduled).toEqual([]);
    await pass(5 * HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual(['раньше']);
  });

  it('is kept here until 25 days are left', async () => {
    const { alice, mailbox, pass } = world;
    alice.setOnline(false);
    await alice.schedule('далеко', now() + 25 * 86400 + 2 * HOUR);
    await pass(5);
    expect(alice.mark()).toBe(LATER_FAR);
    expect(await mailbox.waiting()).toBe(0);
    await pass(3 * HOUR);
    expect(alice.mark()).toBe(LATER_ON_SERVER);
    expect(await mailbox.waiting()).toBe(1);
  });

  it('deleted in another app: the server forgets it too', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    await alice.schedule('удалено на телефоне', now() + HOUR);
    await pass(60);
    const [{ id }] = telegram.listed(ALICE);
    telegram.scheduled = [];
    telegram.tell(ALICE, { '@type': 'deleteScheduledMessages', chatId: alice.peer.id, ids: [id] });
    await pass(30);
    expect(await mailbox.waiting()).toBe(0);
    expect(alice.listTexts()).toEqual([]);
    await pass(HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual([]);
  });

  it('deleted in another app while this one was closed', async () => {
    const {
      alice, mailbox, telegram, pass,
    } = world;
    await alice.schedule('удалено на телефоне', now() + HOUR);
    await pass(60);
    await alice.kill();
    telegram.scheduled = [];
    await alice.open();
    await pass(60);
    expect(await mailbox.waiting()).toBe(0);
    expect(alice.listTexts()).toEqual([]);
  });

  it('sent from another app while this one was closed: it stays, and does not go out again', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    await alice.schedule('отправлено с телефона', now() + HOUR);
    await pass(60);
    await alice.kill();
    telegram.call(alice, 'sendScheduledMessages', { chat: alice.peer, ids: telegram.scheduled.map(({ id }) => id) });
    await alice.open();
    await pass(60);
    expect(await mailbox.waiting()).toBe(0);
    expect(telegram.messages).toHaveLength(1);
    const { messages } = await alice.api('fetchMessages', {});
    expect(messages[0].content.text.text).toBe('отправлено с телефона');
    await pass(HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual(['отправлено с телефона']);
  });

  it('after its time nothing is put anywhere again', async () => {
    const { alice, mailbox, pass } = world;
    alice.setOnline(false);
    await alice.schedule('давно прошло', now() + HOUR);
    await pass(5);
    await alice.kill();
    await pass(45 * 86400);
    mailbox.letters.clear();
    mailbox.asked = [];
    await alice.open(false);
    await pass(100);
    expect(mailbox.asked.filter(({ op }) => op === 'hold')).toEqual([]);
    expect(alice.listTexts()).toEqual([]);
  });

  it('nobody had got it in time: it stays in the list, and «send now» sends it once', async () => {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    alice.setOnline(false);
    mailbox.isDown = true;
    await alice.schedule('без связи', now() + 60);
    await pass(5);
    await alice.kill();
    await pass(HOUR);
    mailbox.isDown = false;
    await alice.open();
    await pass(120);
    await poll(bob);
    expect(bob.texts()).toEqual([]);
    expect(alice.mark()).toBe(LATER_MISSED);
    await alice.sendNow();
    await pass(10);
    await poll(bob);
    expect(bob.texts()).toEqual(['без связи']);
    expect(telegram.scheduled).toEqual([]);
    expect(alice.listTexts()).toEqual([]);
  });

  it('only the author of a message can replace it', async () => {
    const {
      alice, bob, pass,
    } = world;
    await bob.api('sendMessage', { text: 'моё' });
    await pass(1);
    expect(alice.texts()).toEqual(['моё']);
    const [theirs] = world.telegram.messages;
    const body = packBody('подмена', [], undefined, {
      later: { own: new Uint8Array(32), before: [wireIdHex(theirs.text)] },
    });
    const sealed = await alice.win.v2.sendMessage(ALICE, BOB, CONTEXT_MESSAGE, body, false, false);
    world.telegram.call(alice, 'sendMessage', { chat: alice.peer, text: sealed!.wire });
    await pass(1);
    expect(bob.texts().sort()).toEqual(['моё', 'подмена']);
  });

  it('formatted text goes nowhere in the clear', async () => {
    const { alice, telegram, mailbox, pass } = world;
    const richMessage = { blocks: [{ type: 'paragraph', text: { type: 'plain', text: 'секрет' } }] };
    await alice.schedule('обычный', now() + HOUR);
    await pass(30);
    await alice.edit('секрет', { richMessage });
    await pass(30);
    expect(JSON.stringify([telegram.asked.map(({ method, params }) => [method, { ...params, localMessage: undefined,
      message: undefined }]), mailbox.asked])).not.toContain('секрет');
    await expect(alice.edit('секрет', { attachment: { blobUrl: 'blob:x' } })).rejects.toThrow(/зашифровать/);
  });

  it('the other window shows the list and refuses to change it', async () => {
    const { mailbox, telegram, pass, alice } = world;
    await alice.schedule('главное окно', now() + HOUR);
    await pass(30);
    const second = new Phone(ALICE, alice.peer, telegram, mailbox, (alice as unknown as {
      lock: AccountLockProvider;
    }).lock);
    second.files = alice.files;
    second.archive = alice.archive;
    await second.open();
    await pass(1);
    const { messages } = await second.api('fetchScheduledHistory', {});
    messages.forEach((m: ApiMessage) => second.list.set(m.id, m));
    expect(second.mark()).toBe(LATER_ON_SERVER);
    await second.cancel();
    await second.sendNow();
    await second.move(now() + 60);
    expect(second.toasts).toEqual([V2_TEXT_STANDBY_BLOCKED, V2_TEXT_STANDBY_BLOCKED, V2_TEXT_STANDBY_BLOCKED]);
    await expect(second.edit('нет')).rejects.toThrow(V2_TEXT_STANDBY_BLOCKED);
    await pass(5);
    expect(await mailbox.waiting()).toBe(1);
    expect(telegram.listed(ALICE)).toHaveLength(1);
  });

  it('logout leaves nothing on the disk and says how many still wait', async () => {
    const { alice, mailbox, pass } = world;
    await alice.schedule('останется на сервере', now() + HOUR);
    await pass(30);
    expect(alice.win.getLaterCount()).toBe(1);
    expect(await alice.archive.getMeta(ALICE, 'later')).toBeTruthy();
    expect(await alice.archive.getMeta(ALICE, 'later')).not.toContain('"own"');
    expect((await alice.win.archive.exportRecords(ALICE)).length).toBe(0);
    await alice.win.forgetAccount(ALICE);
    await pass(5);
    expect(await alice.archive.getMeta(ALICE, 'later')).toBeFalsy();
    expect(await mailbox.waiting()).toBe(1);
  });
});

describe('the power goes off at any point', () => {
  type Act = 'nothing' | 'edit' | 'cancel' | 'now' | 'move';

  /** Runs the story and turns the computer off at the `cut`-th request to anybody; false if there are not so many. */
  async function tell(act: Act, cut: number, isOnline: boolean, shouldLoseAnswer: boolean): Promise<boolean> {
    const {
      alice, bob, mailbox, telegram, pass, poll,
    } = world;
    let left = cut;
    let isCut = false;
    const step = () => {
      if (isCut || --left > 0) return;
      isCut = true;
      if (!shouldLoseAnswer) throw new Error('power');
    };
    const turnOff = async () => {
      if (!isCut || !alice.win || mailbox.onAsk === undefined) return;
      mailbox.onAsk = undefined;
      telegram.onAsk = undefined;
      mailbox.shouldLoseAnswer = undefined;
      await alice.kill();
    };
    const isMine = ({ op }: Record<string, unknown>) => op === 'hold' || op === 'drop' || op === 'held';
    mailbox.onAsk = (request) => {
      if (isMine(request)) step();
    };
    mailbox.shouldLoseAnswer = (request) => isCut && isMine(request);
    telegram.onAsk = (method) => {
      if (method !== 'fetchMessages') step();
    };
    const at = now() + HOUR;
    alice.setOnline(isOnline);
    await alice.schedule('первый', at);
    await pass(2);
    await turnOff();
    if (!isCut) {
      if (act === 'edit') await alice.edit('второй');
      if (act === 'cancel') await alice.cancel();
      if (act === 'now') await alice.sendNow();
      if (act === 'move') await alice.move(at + HOUR);
      await pass(40);
      await turnOff();
    }
    const wasCut = isCut;
    mailbox.onAsk = undefined;
    telegram.onAsk = undefined;
    mailbox.shouldLoseAnswer = undefined;
    isCut = true;
    if (!alice.win) await alice.open();
    else alice.setOnline(true);
    await pass(120);
    await pass(3 * HOUR);
    await poll(bob);
    await poll(alice);

    const texts = bob.texts();
    const where = `${act}, cut ${cut}, online ${isOnline}, answer lost ${shouldLoseAnswer}`;
    if (act === 'cancel' && !wasCut) expect(texts, where).toEqual([]);
    else if (act === 'cancel') expect(texts.length, where).toBeLessThanOrEqual(1);
    else expect(texts, where).toHaveLength(1);
    if (act === 'edit' && !wasCut) expect(texts, where).toEqual(['второй']);
    expect(await mailbox.waiting(), where).toBe(0);
    expect(telegram.scheduled, where).toEqual([]);
    expect(alice.listTexts(), where).toEqual([]);
    return wasCut;
  }

  it.each(
    (['nothing', 'edit', 'cancel', 'now', 'move'] as const).flatMap((act) => (
      [true, false].flatMap((isOnline) => [true, false].map((isLost) => [act, isOnline, isLost] as const))
    )),
  )('%s, Telegram is there: %s, the last request has arrived: %s', async (act, isOnline, isLost) => {
    for (let cut = 1; await tell(act, cut, isOnline, isLost); cut++) {
      expect(cut).toBeLessThan(40);
      await world.close();
      world = await createWorld();
    }
  }, 60_000);
});
