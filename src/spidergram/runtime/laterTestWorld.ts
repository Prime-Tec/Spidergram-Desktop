/** People and the things between them, for the tests of scheduled messages: a mailbox, Telegram, and the app of one person. */
import { expect } from 'vitest';

import type { ApiChat, ApiMessage, ApiUpdate } from '../../api/types';
import type { SecureStoreBackend } from '../core/keys';
import type { RelayHttpClient } from '../engine/relay';

import { looksEncrypted } from '../core/codec';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { type AccountLockProvider, createMemoryAccountLockProvider } from '../v2';
import { SpidergramDesktopRuntime } from './spidergramRuntime';

type Letter = {
  own: string; v: number; k: string; at: number; d: string; state: 'held' | 'sent' | 'gone'; seq?: number;
};

// The tests replace the other timers
const realSetImmediate = (globalThis as unknown as { setImmediate: (go: (value?: unknown) => void) => void })
  .setImmediate;

export const now = () => Math.floor(Date.now() / 1000);

/** Ops send, poll, hold, drop and held, as `relay-yc/index.py` answers them. */
export class Mailbox {
  boxes = new Map<string, string[]>();
  letters = new Map<string, Letter>();
  isDown = false;
  /** What was asked, in order. */
  asked: Record<string, unknown>[] = [];
  onAsk?: (request: Record<string, unknown>) => void | Promise<void>;
  /** The request arrives, its answer does not. */
  shouldLoseAnswer?: (request: Record<string, unknown>) => boolean;
  private pending = 0;

  /** With `url` the real code of the server answers. */
  constructor(readonly url?: string) {}

  http: RelayHttpClient = {
    post: async (url, body) => {
      this.pending++;
      try {
        const request = JSON.parse(body) as Record<string, unknown>;
        if (this.isDown) throw new Error('no connection');
        this.asked.push(request);
        await this.onAsk?.(request);
        const [status, answer] = this.url ? await this.askReal(body) : this.answer(request);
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
    const res = await fetch(this.url!, { method: 'POST', body, headers: { 'X-Now': String(now()) } });
    return [res.status, await res.json()];
  }

  async settle() {
    while (this.pending > 0) {
      await new Promise((resolve) => {
        realSetImmediate(resolve);
      });
    }
  }

  async tick() {
    if (this.url) {
      await this.askReal('{"op":"test_tick"}');
      return;
    }
    for (const letter of this.letters.values()) if (letter.state === 'held' && letter.at <= now()) this.release(letter);
  }

  async waiting(): Promise<number> {
    if (this.url) return ((await this.askReal('{"op":"test_waiting"}'))[1] as { n: number }).n;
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

export interface Copy {
  id: number;
  owner: bigint;
  peer: bigint;
  date: number;
  text: string;
  entities?: unknown;
  replyInfo?: ApiMessage['replyInfo'];
}

/** Telegram between two people: numbers, scheduled lists, what is sent at its time. */
export class Telegram {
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

  protected view(copy: Copy, viewer: bigint, isScheduled?: true): ApiMessage {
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

  protected send(copy: Copy) {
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
          const id = this.send(copy);
          return this.view({ ...copy, id, date: now() }, owner);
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
        for (const { uid } of this.phones) this.tell(uid, { '@type': 'deleteMessages', ids: params.messageIds });
        return undefined;
      default:
        return undefined;
    }
  }
}

/** One window of the app of one person, with what is on its screen. */
export class Phone {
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
    win.registerRawApiCaller(((method: string, params: unknown) => new Promise((resolve, reject) => {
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
    })) as never);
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

export const chatWith = (id: bigint): ApiChat => ({
  id: id.toString(), title: `User ${id}`, type: 'chatTypePrivate', accessHash: '1',
});
