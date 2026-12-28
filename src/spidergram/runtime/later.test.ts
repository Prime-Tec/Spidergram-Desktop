/**
 * Scheduled messages of encrypted chats, on the real runtime of two people. Telegram and the mailbox server are made up;
 * with `SPIDER_LATER_URL` the same tests talk to the real code of the server, started on this computer.
 */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import type { ApiChat, ApiMessage, ApiUpdate } from '../../api/types';
import type { SecureStoreBackend } from '../core/keys';
import type { RelayHttpClient } from '../engine/relay';

import { CONTEXT_MESSAGE, looksEncrypted } from '../core/codec';
import { packBody } from '../core/formats';
import { wireIdHex } from '../core/relayCodec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import {
  LATER_CANCELLING, LATER_FAR, LATER_MISSED, LATER_ON_SERVER, LATER_TOO_LATE, LATER_WAITS,
} from '../engine/later';
import { type AccountLockProvider, createMemoryAccountLockProvider } from '../v2';
import { SpidergramDesktopRuntime, V2_TEXT_STANDBY_BLOCKED } from './spidergramRuntime';

const BASE_TIME = 1_800_000_000;
const ALICE = 910_001n;
const BOB = 910_002n;
const HOUR = 3600;
const REAL_URL = (globalThis as {
  process?: { env: Record<string, string | undefined> };
}).process?.env.SPIDER_LATER_URL;

type Letter = {
  own: string; v: number; k: string; at: number; d: string; state: 'held' | 'sent' | 'gone'; seq?: number;
};

const now = () => Math.floor(Date.now() / 1000);

/** Ops send, poll, hold, drop and held, as `relay-yc/index.py` answers them. */
class Mailbox {
  boxes = new Map<string, string[]>();
  letters = new Map<string, Letter>();
  isDown = false;
  /** What was asked, in order. */
  asked: Record<string, unknown>[] = [];
  onAsk?: (request: Record<string, unknown>) => void;
  /** The request arrives, its answer does not. */
  shouldLoseAnswer?: (request: Record<string, unknown>) => boolean;
  private pending = 0;

  http: RelayHttpClient = {
    post: async (url, body) => {
      this.pending++;
      try {
        const request = JSON.parse(body) as Record<string, unknown>;
        if (this.isDown) throw new Error('no connection');
        this.asked.push(request);
        this.onAsk?.(request);
        const [status, answer] = REAL_URL ? await this.askReal(body) : this.answer(request);
        if (this.shouldLoseAnswer?.(request)) throw new Error('lost');
        return { status, body: JSON.stringify(answer), dateUnix: now() };
      } finally {
        this.pending--;
      }
    },
    putBytes: () => Promise.resolve(503),
    getBytes: () => Promise.resolve(new Uint8Array(0)),
  };

  async askReal(body: string): Promise<[number, unknown]> {
    const res = await fetch(REAL_URL!, { method: 'POST', body, headers: { 'X-Now': String(now()) } });
    return [res.status, await res.json()];
  }

  async settle() {
    while (this.pending > 0) {
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
    }
  }

  async tick() {
    if (REAL_URL) {
      await this.askReal('{"op":"test_tick"}');
      return;
    }
    for (const letter of this.letters.values()) if (letter.state === 'held' && letter.at <= now()) this.release(letter);
  }

  async waiting(): Promise<number> {
    if (REAL_URL) return ((await this.askReal('{"op":"test_waiting"}'))[1] as { n: number }).n;
    return Array.from(this.letters.values()).filter(({ state }) => state === 'held').length;
  }

  private put(k: string, d: string) {
    const box = this.boxes.get(k) ?? [];
    this.boxes.set(k, box);
    return box.push(d);
  }

  private release(letter: Letter) {
    letter.seq = this.put(letter.k, letter.d);
    letter.state = 'sent';
  }

  private stateOf({ state, v, at, seq }: Letter) {
    return state === 'held' ? { state, v, at } : state === 'sent' ? { state, v, seq } : { state };
  }

  private answer(r: any): [number, unknown] {
    switch (r.op) {
      case 'send':
        return [200, { seq: this.put(r.k, r.d) }];
      case 'poll':
        return [200, {
          more: false,
          boxes: r.boxes.map(({ k, after }: { k: string; after: number }) => {
            const box = this.boxes.get(k) ?? [];
            return { last: box.length, items: box.slice(after).map((d, i) => ({ s: after + i + 1, d })) };
          }),
        }];
      case 'hold': {
        const old = this.letters.get(r.own);
        if (old?.state === 'held' && old.at <= now()) this.release(old);
        if (old && old.state !== 'held') return [200, this.stateOf(old)];
        if (r.at > now() + 26 * 86400) return [400, { error: 'time' }];
        const isSame = old?.v === r.v && old?.d === r.d && old?.at === r.at;
        if (old && r.v <= old.v) return [200, { ...this.stateOf(old), ok: isSame }];
        const letter: Letter = { own: r.own, v: r.v, k: r.k, at: r.at, d: r.d, state: 'held' };
        this.letters.set(r.own, letter);
        if (letter.at <= now()) this.release(letter);
        return [200, { ...this.stateOf(letter), ok: true }];
      }
      case 'drop': {
        const old = this.letters.get(r.own);
        if (old?.state === 'held' && old.at <= now()) this.release(old);
        if (old?.state === 'sent') return [200, this.stateOf(old)];
        this.letters.set(r.own, { own: r.own, v: 0, k: '', at: 0, d: '', state: 'gone' });
        return [200, { state: 'gone' }];
      }
      case 'held':
        return [200, {
          held: r.own.map((own: string) => {
            const letter = this.letters.get(own);
            // eslint-disable-next-line no-null/no-null
            return letter ? this.stateOf(letter) : null;
          }),
        }];
      default:
        return [200, { ok: true }];
    }
  }
}

interface Copy {
  id: number;
  owner: bigint;
  peer: bigint;
  date: number;
  text: string;
  entities?: unknown;
  replyInfo?: ApiMessage['replyInfo'];
}

/** Telegram between two people: numbers, scheduled lists, what is sent at its time. */
class Telegram {
  private lastId = 100;
  private lastScheduledId = 5000;
  scheduled: Copy[] = [];
  /** The number of the same message is one for both sides here. */
  messages: Copy[] = [];
  phones: Phone[] = [];
  /** Everything that a client has asked. */
  asked: { owner: bigint; method: string; params: any }[] = [];
  onAsk?: (method: string) => void;
  isHoldingBack = false;

  tell(owner: bigint, update: ApiUpdate) {
    for (const phone of this.phones) if (phone.uid === owner && phone.isOnline) phone.receive(update);
  }

  private view(copy: Copy, viewer: bigint, isScheduled?: true): ApiMessage {
    return {
      id: copy.id,
      chatId: (copy.owner === viewer ? copy.peer : copy.owner).toString(),
      senderId: copy.owner.toString(),
      isOutgoing: copy.owner === viewer,
      date: copy.date,
      isScheduled,
      replyInfo: copy.replyInfo,
      content: { text: { text: copy.text } },
    };
  }

  private send(copy: Copy) {
    const message = { ...copy, id: ++this.lastId, date: now() };
    this.messages.push(message);
    for (const uid of [copy.peer, copy.owner]) {
      const view = this.view(message, uid);
      this.tell(uid, { '@type': 'newMessage', chatId: view.chatId, id: view.id, message: view });
    }
    return message.id;
  }

  private sendScheduled(copies: Copy[]) {
    for (const copy of copies) {
      this.scheduled.splice(this.scheduled.indexOf(copy), 1);
      const newId = this.send(copy);
      this.tell(copy.owner, {
        '@type': 'deleteScheduledMessages', chatId: copy.peer.toString(), ids: [copy.id], newIds: [newId],
      });
    }
  }

  tick() {
    if (!this.isHoldingBack) this.sendScheduled(this.scheduled.filter(({ date }) => date <= now()));
  }

  listed(owner: bigint) {
    return this.scheduled.filter((copy) => copy.owner === owner);
  }

  call(phone: Phone, method: string, params: any): unknown {
    const owner = phone.uid;
    this.asked.push({ owner, method, params });
    const peer = params?.chat && BigInt(params.chat.id);
    const chatId = params?.chat?.id as string;
    const checkIds = (ids: number[]) => ids.forEach((id) => {
      if (!Number.isInteger(id) || id <= 0) throw new Error(`Telegram was asked about ${id}`);
    });
    const find = (id: number) => this.scheduled.find((copy) => copy.owner === owner && copy.id === id);
    if (params?.richMessage) throw new Error('Telegram has got a formatted message in the clear');
    switch (method) {
      case 'sendMessage': {
        if (!looksEncrypted(params.text)) throw new Error('Telegram has got a text in the clear');
        const copy: Copy = {
          id: 0, owner, peer, text: params.text, entities: params.entities, date: params.scheduledAt ?? now(),
        };
        if (!params.scheduledAt) {
          this.send(copy);
          return undefined;
        }
        copy.id = ++this.lastScheduledId;
        this.scheduled.push(copy);
        phone.receive({
          '@type': 'updateScheduledMessageSendSucceeded',
          chatId,
          localId: params.localMessage.id,
          message: { ...params.localMessage, id: copy.id },
        });
        return undefined;
      }
      case 'editMessage': {
        checkIds([params.message.id]);
        if (!looksEncrypted(params.text)) throw new Error('Telegram has got a text in the clear');
        const copy = find(params.message.id);
        phone.receive({
          '@type': 'updateScheduledMessage',
          chatId,
          id: params.message.id,
          isFull: true,
          message: { ...params.message, content: { text: { text: params.text } } },
        });
        if (copy) Object.assign(copy, { text: params.text, date: params.message.date });
        return undefined;
      }
      case 'rescheduleMessage': {
        checkIds([params.message.id]);
        const copy = find(params.message.id);
        if (copy) copy.date = params.scheduledAt;
        return undefined;
      }
      case 'deleteScheduledMessages':
        checkIds(params.messageIds);
        this.scheduled = this.scheduled.filter((copy) => copy.owner !== owner || !params.messageIds.includes(copy.id));
        this.tell(owner, { '@type': 'deleteScheduledMessages', chatId, ids: params.messageIds });
        return undefined;
      case 'sendScheduledMessages':
        checkIds(params.ids);
        this.sendScheduled(params.ids.map(find).filter(Boolean));
        return undefined;
      case 'fetchScheduledHistory':
        return { messages: this.listed(owner).map((copy) => this.view(copy, owner, true)) };
      case 'fetchMessages':
        return { messages: this.messages.map((copy) => this.view(copy, owner)) };
      case 'deleteMessages':
        checkIds(params.messageIds);
        this.messages = this.messages.filter(({ id }) => !params.messageIds.includes(id));
        for (const uid of [ALICE, BOB]) this.tell(uid, { '@type': 'deleteMessages', ids: params.messageIds });
        return undefined;
      default:
        return undefined;
    }
  }
}

/** One window of the app of one person, with what is on its screen. */
class Phone {
  win!: SpidergramDesktopRuntime;
  isOnline = false;
  chat = new Map<number, ApiMessage>();
  list = new Map<number, ApiMessage>();
  toasts: string[] = [];
  files = new Map<string, string>();
  archive = new MemoryWalArchiveBackend();
  private queue: NoneToVoidFunction[] = [];

  constructor(
    readonly uid: bigint, readonly peer: ApiChat, private telegram: Telegram, private mailbox: Mailbox,
    private lock: AccountLockProvider = createMemoryAccountLockProvider(),
  ) {
    telegram.phones.push(this);
  }

  private store(): SecureStoreBackend {
    const { files } = this;
    return {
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
  }

  async open(isOnline = true) {
    const win = new SpidergramDesktopRuntime(this.lock, {
      store: this.store(), archiveBackend: this.archive, relayHttpClient: this.mailbox.http,
    });
    this.win = win;
    this.isOnline = isOnline;
    this.queue = [];
    this.chat.clear();
    this.list.clear();
    win.registerUpdateEmitter((update) => {
      if (win === this.win) this.apply(structuredClone(update));
    });
    win.registerRawApiCaller((method: string, params: unknown) => new Promise((resolve, reject) => {
      const go = () => {
        if (win !== this.win) return;
        this.telegram.onAsk?.(method);
        if (win !== this.win) return;
        try {
          resolve(structuredClone(this.telegram.call(this, method, structuredClone(params))));
        } catch (err) {
          reject(err);
          throw err;
        }
      };
      if (this.isOnline) go();
      else this.queue.push(go);
    }));
    win.setCurrentUser(this.uid.toString());
    win.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: isOnline ? 'connectionStateReady' : 'connectionStateConnecting',
    });
    await win.ensureLoaded();
    await win.v2.ensureAccountLoaded(this.uid);
    win.v2.noteServerTime(now());
    win.onWorkerUpdate({ '@type': 'updateChat', id: this.peer.id, chat: this.peer });
  }

  /** As if the power went off. */
  async kill() {
    const { win } = this;
    this.isOnline = false;
    this.win = undefined!;
    this.queue = [];
    win.relay.stop();
    await win.v2.shutdownAll();
  }

  setOnline(isOnline: boolean) {
    this.isOnline = isOnline;
    this.win.onWorkerUpdate({
      '@type': 'updateConnectionState',
      connectionState: isOnline ? 'connectionStateReady' : 'connectionStateConnecting',
    });
    if (isOnline) this.queue.splice(0).forEach((go) => go());
  }

  receive(original: ApiUpdate) {
    const update = structuredClone(original);
    if (this.win.onWorkerUpdate(update)) this.apply(update);
  }

  private apply(update: any) {
    const { id, message, chatId } = update;
    switch (update['@type'] as string) {
      case 'newMessage':
        this.chat.set(id, message);
        break;
      case 'updateMessage':
        if (this.chat.has(id)) this.chat.set(id, { ...this.chat.get(id), ...message });
        break;
      case 'deleteMessages':
        update.ids.forEach((x: number) => this.chat.delete(x));
        break;
      case 'newScheduledMessage':
        this.list.set(id, message);
        break;
      case 'updateScheduledMessage':
        if (this.list.has(id) || update.isFromNew) this.list.set(id, { ...this.list.get(id), ...message });
        break;
      case 'updateScheduledMessageSendSucceeded':
        this.list.delete(update.localId);
        this.list.set(message.id, message);
        break;
      case 'deleteScheduledMessages':
        update.ids.forEach((x: number) => this.list.delete(x));
        break;
      case 'error':
        this.toasts.push(update.error.message);
        break;
    }
    expect(chatId === undefined || typeof chatId === 'string').toBe(true);
  }

  /** As `callApi` of the connector. */
  async api(method: string, params: Record<string, unknown>): Promise<any> {
    const { win } = this;
    const pre = await win.beforeCallApi(method as 'sendMessage', [{ chat: this.peer, ...params }] as never);
    if (pre.handled) return pre.response;
    const args = pre.args as unknown[];
    const res = await new Promise((resolve) => {
      const go = () => resolve(structuredClone(this.telegram.call(this, method, structuredClone(args[0]))));
      if (this.isOnline) go();
      else this.queue.push(go);
    });
    await win.afterCallApi(method, args, res);
    return res;
  }

  texts() {
    return Array.from(this.chat.values()).map((m) => m.content.text?.text);
  }

  listTexts() {
    return Array.from(this.list.values()).map((m) => m.content.text?.text);
  }

  only() {
    const [message, ...others] = Array.from(this.list.values());
    expect(others).toEqual([]);
    return message;
  }

  mark() {
    const { id } = this.only();
    return this.win.getLaterMark(this.peer.id, id);
  }

  schedule(text: string, at: number) {
    return this.api('sendMessage', { text, scheduledAt: at, lastMessageId: 7 });
  }

  edit(text: string, extra = {}) {
    return this.api('editMessage', { message: this.only(), text, ...extra });
  }

  move(at: number) {
    return this.api('rescheduleMessage', { message: this.only(), scheduledAt: at });
  }

  cancel() {
    return this.api('deleteScheduledMessages', { messageIds: [this.only().id] });
  }

  sendNow() {
    return this.api('sendScheduledMessages', { ids: [this.only().id] });
  }
}

const chatWith = (id: bigint): ApiChat => ({
  id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate', accessHash: '1',
});

async function createWorld() {
  const mailbox = new Mailbox();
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
    await pass(100);
    expect(telegram.scheduled).toEqual([]);
    await pass(HOUR);
    await poll(bob);
    expect(bob.texts()).toEqual(['сейчас']);
    expect(alice.listTexts()).toEqual([]);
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
    expect(await alice.archive.getMeta(ALICE, 'later')).not.toContain('own');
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
