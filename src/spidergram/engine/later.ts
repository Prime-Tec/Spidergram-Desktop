/**
 * Scheduled messages of encrypted chats (port of Android SpiderLater).
 *
 * Besides Telegram's own list such a message waits, sealed, on our mailbox server (ops hold, drop, held) and goes from
 * there into the chat's mailbox at its time, whether this computer is on or not and whether Telegram can be reached or
 * not. Both ways carry the same ciphertext.
 *
 * What the person does only changes what is wanted, and that is on the disk before anything goes to the network; `step`
 * compares it with what the server and Telegram have confirmed and does the next thing. So it may stop at any point and
 * goes on from there after a restart.
 *
 * On the server the item says «mailbox only» until Telegram has confirmed the same ciphertext for the same time: then
 * people wait for Telegram's copy as with any other message. A new text or a new key makes a new version, which names the
 * ones before it (`SpiderExtras.later`); of all of them people see one.
 *
 * Once the time has come nothing is put there again: the server is only asked what has become of it.
 *
 * Unlike on Android nothing else keeps a message that Telegram has not got yet, so it is sent to Telegram from here too.
 * Telegram cannot tell a repeated request from a new message here, so before a second attempt its list is searched.
 *
 * Files, polls, repeated messages and those for «when online» are left to Telegram alone. Only the window that owns the
 * account runs this; the others show what is on the disk.
 */
import { fromHex, toBase64, toHex } from '../core/bytes';
import { randomBytes } from '../core/crypto';
import { LATER_MAX_BEFORE, LATER_OWN_BYTES, type SpiderLaterTag } from '../core/formats';
import { wireIdHex } from '../core/relayCodec';

/** Older keys may be gone from the others' devices after 30 days; the server takes 26. */
const AHEAD = 25 * 86400;
const PER_CHAT = 100;
/** What is over is remembered for some time: Telegram's list may still bring it up. */
const REMEMBER = 2 * 86400;
export const WHEN_ONLINE = 0x7FFFFFFE;
/** The clocks of the server and of this computer may differ a little. */
const DUE = 2;
/** Telegram sends what is due sooner than this at once. */
const TELEGRAM_SOON = 20;
const LIST_EVERY_MS = 3600_000;
const LIST_SOON_MS = 5_000;
const TELEGRAM_AGAIN_MS = 60_000;
const TELEGRAM_FIRST_MS = 15_000;
const REFUSED_MS = 5 * 60_000;
const KEY_AGAIN_MS = 10 * 60_000;
/** Whoever wants the server to be first waits no longer than this. */
const SERVER_FIRST_MS = 6_000;
const MISSING_MS = 10_000;
/** After its time Telegram's copy is waited for this long. */
const TELEGRAM_COPY = 90;
const RELAY_ONLY = 1;

const NOT_CANCELLED = 0;
const CANCEL_ALL = 1;
/** It stays in Telegram's list and only leaves the server. */
const CANCEL_SERVER = 2;

export const LATER_ON_SERVER = 'на сервере';
export const LATER_WAITS = 'ждёт отправки на сервер';
export const LATER_OLD_THERE = 'на сервере прежний вариант';
export const LATER_FAR = 'на сервер – за 25 дней до срока';
export const LATER_REFUSED = 'сервер не принимает, уйдёт через Telegram';
export const LATER_NOWHERE = 'НЕ поставлено';
export const LATER_OLD_KEY = 'на сервере, старый ключ';
export const LATER_CANCELLING = 'отменяется…, ещё может уйти';
export const LATER_CANCELLING_TELEGRAM = 'в Telegram ещё не отменено';
export const LATER_GROUP_EXCLUDED_WARNING = 'Если до отправки кого-то исключат из чата, а ваше устройство не выйдет в сеть, исключённый сможет прочитать это сообщение';
export const LATER_TOO_LATE = 'Отложенное сообщение уже ушло, отменить его не успели. Его можно удалить в чате';
export const LATER_OLD_TEXT = 'Правка не успела: отложенное сообщение ушло с прежним текстом. '
  + 'Его можно изменить в чате';
export const LATER_NO_NUMBER = 'Telegram это сообщение ещё не принял. Попробуйте, когда он будет на связи';
/** Only here: on Android Telegram's own queue sends it late. */
export const LATER_CHECKING = 'проверяется, ушло ли';
export const LATER_MISSED = 'НЕ ушло: в срок не было связи';

/** What Telegram's `sendMessage` gets besides the ciphertext. The engine only keeps it. */
export interface LaterSendParams {
  replyInfo?: unknown;
  isSilent?: boolean;
  sendAs?: unknown;
  lastMessageId?: number;
}

export interface LaterChat {
  id: string;
  accessHash?: string;
  type?: string;
  title?: string;
  isForum?: boolean;
}

/** One message, by what its author wants. All of it is saved. */
export interface LaterEntry {
  dialogId: string;
  topicId: string;
  replyTo: number;
  replyWire?: string;
  chat?: LaterChat;
  /** What Telegram needs besides the ciphertext, for a message that was written on this computer. */
  send?: LaterSendParams;
  /** Hex of the secret that names it on the server. */
  own: string;
  at: number;
  wire?: string;
  /** Wire ids of the versions before this one, oldest first. */
  before: string[];
  /** The mailbox that belongs to the key of the wire. */
  box?: string;
  /** The body, base64. */
  plain?: string;
  media?: boolean;
  /** Sealed on this device: it looks after it. Others only do what the person asks for on them. */
  made?: boolean;
  /** Its number in Telegram's list of scheduled messages, 0 while that is not known. */
  mid: number;
  /** Its number in the list here before that, never a whole one. */
  local: number;
  /** A request that puts it into Telegram's list has been started at least once. */
  tried?: boolean;
  /** What Telegram has, undefined if it has not said so. */
  tgWire?: string;
  tgAt: number;
  /** The person has moved it and Telegram has not confirmed that. */
  moved?: boolean;
  /** The last number of a change used, and the request that went out with it. */
  v: number;
  askedV: number;
  askedKey?: string;
  askedItem?: string;
  askedWire?: string;
  askedAt: number;
  askedFlag: number;
  /** What the server has confirmed. */
  okV: number;
  okWire?: string;
  okAt: number;
  okFlag: number;
  /** Found in Telegram's list, put there by another device: the server is asked for the number first. */
  unknown?: boolean;
  /** Something the person has just done is not on the server yet. */
  asked?: boolean;
  now?: boolean;
  cancel: number;
  /** It is certain that the server will not send it, and that Telegram will not. */
  gone?: boolean;
  tgGone?: boolean;
  /** The others have been told not to show it. */
  told?: boolean;
  /** The server has sent it. */
  out?: boolean;
  /** It has left Telegram's list, and nobody here has seen whether it was sent or deleted. */
  isLost?: boolean;
  /** Its time has passed, and neither the server nor Telegram had got it. */
  missed?: boolean;
  /** It is over; only remembered until then. */
  done: number;
}

/** What is not saved. */
interface Live {
  error?: string;
  oldKey?: boolean;
  nextMs: number;
  tries: number;
  changedMs: number;
  telegramMs: number;
  sealMs: number;
  missingMs: number;
  numberMs: number;
  /** A request that puts it into Telegram's list is on its way. */
  isSending?: boolean;
  sentMs: number;
  sentWire?: string;
  sentAt: number;
  /** Telegram's number has come in answer to the request, so the screen has taken it over by itself. */
  isNumbered?: boolean;
  /** The latest messages of the chat have been read since it left Telegram's list. */
  isSought?: boolean;
  /** Telegram's list has been read after the last attempt, and it is not there. */
  isAbsent?: boolean;
  /** Something has changed since the current step began. */
  isKicked?: boolean;
  after: VoidFunction[];
  sealing: Promise<unknown>;
}

export interface LaterSealed {
  wire: string;
  box: string;
}

export interface LaterHost {
  /** Seconds, by the server's clock. */
  now(): number;
  isTelegramDown(): boolean;
  load(uid: bigint): Promise<string | undefined>;
  save(uid: bigint, text: string): Promise<void>;
  /** One request to the server; nothing without an answer. */
  ask(request: Record<string, unknown>): Promise<{ answer?: Record<string, unknown>; error?: string }>;
  /** The name of the mailbox that what is sealed now goes to. */
  boxOf(dialogId: bigint): string | undefined;
  sealItem(e: LaterEntry, box: string, wire: string, isRelayOnly: boolean): { k: string; d: string } | undefined;
  /** By the same rules as any new message; throws if it must not or cannot be sealed. */
  seal(e: LaterEntry, plain: string, isMedia: boolean, tag: SpiderLaterTag): Promise<LaterSealed>;
  /** These start a request to Telegram; what comes of it is told by its updates. */
  telegramSend(e: LaterEntry, wire: string): Promise<unknown>;
  telegramEdit(e: LaterEntry, wire: string): Promise<unknown>;
  telegramSendNow(e: LaterEntry): Promise<unknown>;
  telegramDelete(e: LaterEntry): Promise<unknown>;
  /** The numbers in Telegram's list after its messages have been opened, undefined without an answer. */
  telegramList(e: LaterEntry): Promise<number[] | undefined>;
  /** Reads the latest messages of the chat, so that `isShown` knows them. False without an answer. */
  seek(e: LaterEntry): Promise<boolean>;
  /** Telegram has brought it into the chat. */
  isShown(dialogId: bigint, wireId: string): boolean;
  /** The mailbox is looked at soon: it brings this device its own letters too. */
  fetchMine(dialogId: bigint): void;
  /** Telegram may bring these versions of my message although I do not want them any more: they go for everyone. */
  takeBack(dialogId: bigint, wireIds: string[]): void;
  /** It was too late, the message is out: Telegram's copy of it is welcome after all. */
  keep(dialogId: bigint, wireIds: string[]): void;
  tellTakenBack(dialogId: bigint, wireIds: string[]): void;
  forgetWires(wireIds: string[]): void;
  /** The list on the screen. */
  show(e: LaterEntry): void;
  unlist(e: LaterEntry, id: number): void;
  changed(): void;
  toast(text: string): void;
}

interface State {
  uid: bigint;
  isReadOnly: boolean;
  entries: Map<string, LaterEntry>;
}

/** The account has been closed, or another window owns it now. */
class Stopped extends Error {}

const idOf = (wire: string) => wireIdHex(wire);

export function laterVersions(e: LaterEntry): string[] {
  return e.wire ? [...e.before, idOf(e.wire)] : [...e.before];
}

export function laterId(e: LaterEntry): number {
  return e.mid || e.local;
}

function tagOf(e: LaterEntry): SpiderLaterTag {
  return { own: fromHex(e.own)!, before: laterVersions(e).slice(-LATER_MAX_BEFORE) };
}

export class SpiderLaterEngine {
  private state: State | undefined;
  private lives = new WeakMap<LaterEntry, Live>();
  /** dialogId -> when Telegram's list was last asked for. */
  private readonly listed = new Map<string, number>();
  private timer: ReturnType<typeof setTimeout> | undefined;
  private sessionSeq = 0;
  private runningSeq = 0;
  private isAgain = false;
  private localSeq = 0;

  constructor(private readonly host: LaterHost) {}

  // ---- what is kept ----

  /** Only the window that owns the account calls this. False if the archive cannot be opened. */
  async start(uid: bigint): Promise<boolean> {
    if (!await this.read(uid, false)) return false;
    if (!this.isActive()) return false;
    for (const e of this.all()) {
      if (e.done || e.cancel === CANCEL_SERVER) continue;
      // The numbers of the last run may be given to other messages in this one
      if (e.local) e.local = this.nextLocal(e.local);
      if (!e.mid) this.host.show(e);
    }
    this.plan(0);
    return true;
  }

  /** A number for the list on the screen, next to `last`. No message has such a one. */
  private nextLocal(last: number): number {
    return Math.floor(last) + 0.5 + (++this.localSeq) / 1_000_000;
  }

  /** For a window that does not own the account: what the owner has written. */
  async reload(uid: bigint): Promise<void> {
    if (this.state && !this.state.isReadOnly) return;
    if (!await this.read(uid, true)) return;
    this.host.changed();
  }

  private async read(uid: bigint, isReadOnly: boolean): Promise<boolean> {
    this.stop();
    const seq = this.sessionSeq;
    let text: string | undefined;
    try {
      text = await this.host.load(uid);
    } catch {
      return false; // Telegram alone has the scheduled messages, and nobody writes over what cannot be read
    }
    if (seq !== this.sessionSeq) return false;
    const entries = new Map<string, LaterEntry>();
    if (text) {
      for (const e of JSON.parse(text) as LaterEntry[]) entries.set(e.own, e);
    }
    this.lives = new WeakMap();
    this.state = { uid, isReadOnly, entries };
    return true;
  }

  stop(): void {
    this.sessionSeq++;
    clearTimeout(this.timer);
    this.timer = undefined;
    this.state = undefined;
    this.isAgain = false;
    this.listed.clear();
  }

  isActive(): boolean {
    return Boolean(this.state && !this.state.isReadOnly);
  }

  private all(): LaterEntry[] {
    return this.state ? Array.from(this.state.entries.values()) : [];
  }

  private live(e: LaterEntry): Live {
    let live = this.lives.get(e);
    if (!live) {
      live = {
        nextMs: 0, tries: 0, changedMs: 0, telegramMs: 0, sealMs: 0, missingMs: 0, numberMs: 0, sentMs: 0, sentAt: 0,
        after: [], sealing: Promise.resolve(),
      };
      this.lives.set(e, live);
    }
    return live;
  }

  /** False if it could not be written down: then nothing may rely on it. */
  private async save(): Promise<boolean> {
    const state = this.state;
    if (!state || state.isReadOnly) return false;
    try {
      await this.host.save(state.uid, JSON.stringify(Array.from(state.entries.values())));
      return this.state === state;
    } catch {
      return false;
    }
  }

  private changed(e?: LaterEntry): void {
    void this.save();
    this.host.changed();
    if (e) this.soon(e);
  }

  /** It is over. What it said and its secret are not kept any longer. */
  private async finish(e: LaterEntry): Promise<number> {
    e.done = Math.max(1, Math.max(e.at, this.host.now()) + REMEMBER);
    e.before = laterVersions(e);
    e.plain = undefined;
    e.wire = undefined;
    e.okWire = undefined;
    e.askedWire = undefined;
    e.askedItem = undefined;
    e.askedKey = undefined;
    e.send = undefined;
    await this.save();
    this.host.changed();
    return LIST_EVERY_MS;
  }

  private async remove(e: LaterEntry): Promise<number> {
    this.state?.entries.delete(e.own);
    await this.save();
    this.host.changed();
    return LIST_EVERY_MS;
  }

  /** The wires of messages whose time has not come; they are not part of the history. */
  waitingWires(uid: bigint): Set<string> {
    const out = new Set<string>();
    if (this.state?.uid !== uid) return out;
    for (const e of this.all()) {
      if (!e.done) laterVersions(e).forEach((id) => out.add(id));
    }
    return out;
  }

  /** How many wait on the server and will go out although the account is closed here. */
  waitingOnServer(uid: bigint): number {
    if (this.state?.uid !== uid) return 0;
    return this.all().filter((e) => !e.done && !e.gone && !e.missed && (e.v > 0 || e.unknown)).length;
  }

  /** The one that the screen knows by this number. */
  find(dialogId: bigint, id: number): LaterEntry | undefined {
    if (!id) return undefined;
    const d = dialogId.toString();
    return this.all().find((e) => (
      (e.mid === id || e.local === id) && e.dialogId === d && !e.done && e.cancel !== CANCEL_SERVER
    ));
  }

  /** Those of this chat that the list shows. */
  visible(dialogId: bigint): LaterEntry[] {
    const d = dialogId.toString();
    return this.all().filter((e) => e.dialogId === d && !e.done && e.cancel !== CANCEL_SERVER && !e.out);
  }

  /** Telegram's list may still have it for a moment after it was taken back or sent. */
  isOver(dialogId: bigint, mid: number): boolean {
    const d = dialogId.toString();
    return this.all().some((e) => (
      Boolean(e.done) && e.mid === mid && e.dialogId === d && (e.out || e.cancel === CANCEL_ALL)
    )) && !this.find(dialogId, mid);
  }

  /** What Telegram's list says about it is not what is wanted. */
  isAhead(e: LaterEntry): boolean {
    return Boolean(e.made && e.wire && e.cancel === NOT_CANCELLED && (e.tgWire !== idOf(e.wire) || e.tgAt !== e.at));
  }

  /** It can be changed or taken back here although Telegram has not given it a number. */
  canChange(dialogId: bigint, id: number): boolean {
    const e = this.find(dialogId, id);
    return Boolean(e?.made && e.cancel === NOT_CANCELLED && !e.now && (e.missed || e.at > this.host.now() + DUE));
  }

  mark(dialogId: bigint, id: number): string | undefined {
    const e = this.find(dialogId, id);
    if (!e) return undefined;
    if (e.cancel === CANCEL_ALL) return e.gone ? LATER_CANCELLING_TELEGRAM : LATER_CANCELLING;
    if (e.missed) return LATER_MISSED;
    if (!e.made && !e.asked) return undefined;
    const now = this.host.now();
    if (e.at - now > AHEAD) return LATER_FAR;
    const { error, oldKey } = this.live(e);
    if (e.okV > 0) {
      if (e.wire !== e.okWire || e.at !== e.okAt) return LATER_OLD_THERE;
      return oldKey ? LATER_OLD_KEY : LATER_ON_SERVER;
    }
    if (e.at < now - DUE) return LATER_CHECKING;
    if (error) return e.mid ? LATER_REFUSED : LATER_NOWHERE;
    return LATER_WAITS;
  }

  // ---- the person writes, changes, moves, takes back ----

  /** What a message will be on our server, or undefined if Telegram alone gets it. */
  begin(what: {
    dialogId: bigint;
    topicId: bigint;
    replyTo: number;
    replyWire?: string;
    at: number;
    repeat?: number;
    last: number;
    chat: LaterChat;
    send: LaterSendParams;
  }): LaterEntry | undefined {
    const d = what.dialogId.toString();
    if (!this.isActive() || what.repeat || what.at === WHEN_ONLINE || what.at <= this.host.now() + DUE
      || !this.host.boxOf(what.dialogId)
      || this.all().filter((e) => e.dialogId === d && !e.done).length >= PER_CHAT) {
      return undefined;
    }
    return {
      dialogId: d,
      topicId: what.topicId.toString(),
      replyTo: what.replyTo,
      replyWire: what.replyWire,
      chat: what.chat,
      send: what.send,
      own: toHex(randomBytes(LATER_OWN_BYTES)),
      at: what.at,
      before: [],
      mid: 0,
      local: this.nextLocal(what.last),
      tgAt: 0,
      v: 0,
      askedV: 0,
      askedAt: 0,
      askedFlag: 0,
      okV: 0,
      okAt: 0,
      okFlag: 0,
      cancel: NOT_CANCELLED,
      done: 0,
    };
  }

  /** Seals it. From here on it waits, unless it could not be written down (false): then Telegram alone gets the wire. */
  async place(e: LaterEntry, plain: string, isMedia: boolean): Promise<boolean> {
    const state = this.state;
    await this.reseal(e, () => ({ plain, isMedia }));
    if (!state || state !== this.state) return false;
    state.entries.set(e.own, e);
    if (!await this.save()) {
      state.entries.delete(e.own);
      return false;
    }
    this.host.changed();
    this.host.show(e);
    this.put(e);
    this.soon(e);
    return true;
  }

  /** One after another: each version names those before it. */
  private reseal(e: LaterEntry, what: () => { plain: string; isMedia: boolean } | undefined): Promise<boolean> {
    const state = this.state;
    const live = this.live(e);
    const job = live.sealing.then(async () => {
      if (!state || state !== this.state) return false;
      const body = what();
      if (!body) return false;
      const sealed = await this.host.seal(e, body.plain, body.isMedia, tagOf(e));
      if (state !== this.state || e.done || e.cancel !== NOT_CANCELLED) return false;
      e.before = laterVersions(e).slice(-LATER_MAX_BEFORE);
      e.wire = sealed.wire;
      e.box = sealed.box;
      e.plain = body.plain;
      e.media = body.isMedia;
      e.made = true;
      e.asked = true;
      live.oldKey = false;
      live.changedMs = Date.now();
      return true;
    });
    live.sealing = job.catch(() => undefined);
    return job;
  }

  /** The person has changed the text. False if it is too late; throws if it cannot be sealed. */
  async edit(e: LaterEntry, plain: string): Promise<boolean> {
    const state = this.state;
    if (!state || state.isReadOnly || e.cancel !== NOT_CANCELLED || e.at <= this.host.now() + DUE) return false;
    if (!await this.reseal(e, () => ({ plain, isMedia: false }))) return false;
    if (state !== this.state) return false;
    if (!await this.save()) return false;
    if (state !== this.state) return false;
    this.host.changed();
    this.host.show(e);
    this.live(e).telegramMs = 0;
    this.tellTelegram(e);
    this.soon(e);
    return true;
  }

  /** From now on it is something that only Telegram can carry. False if Telegram has not got it yet. */
  async giveToTelegram(e: LaterEntry): Promise<boolean> {
    if (!e.mid) {
      this.host.toast(LATER_NO_NUMBER);
      return false;
    }
    await this.leave(e);
    return true;
  }

  /** Another time. The server is asked first, Telegram then. False if Telegram has to move it by itself. */
  async move(e: LaterEntry, at: number, repeat?: number): Promise<boolean> {
    if (e.cancel !== NOT_CANCELLED) return true;
    if (repeat || at === WHEN_ONLINE) return !await this.giveToTelegram(e);
    const now = this.host.now();
    if (e.missed) {
      await this.renew(e, at, false);
      return true;
    }
    if (e.at <= now + DUE) return false;
    // Rotate `own` secret and cancel the old server letter when moving later or past AHEAD (B25 / G5)
    if ((at > e.at || at - now > AHEAD) && (e.v > 0 || e.unknown || e.asked)) {
      return await this.renew(e, at, false) || !e.mid;
    }
    e.at = at;
    e.moved = true;
    e.asked = true;
    this.live(e).changedMs = Date.now();
    await this.save();
    this.host.changed();
    this.host.show(e);
    this.first(e, () => {
      this.live(e).telegramMs = 0;
      this.tellTelegram(e);
    });
    return true;
  }

  /** «Отправить сейчас». The server sends it, then Telegram is asked. */
  async sendNow(e: LaterEntry): Promise<void> {
    if (e.cancel !== NOT_CANCELLED) return;
    if (e.missed) {
      await this.renew(e, this.host.now(), true);
      return;
    }
    if (e.at <= this.host.now() + DUE) return;
    e.now = true;
    e.asked = true;
    e.at = this.host.now();
    this.live(e).telegramMs = 0;
    await this.save();
    this.host.changed();
    this.first(e, () => {
      if (e.mid && !e.done && !this.host.isTelegramDown()) this.telegram(e, this.host.telegramSendNow(e));
    });
  }

  /** It stays in the list until it is certain that it will not go out. */
  async cancel(e: LaterEntry): Promise<void> {
    e.cancel = CANCEL_ALL;
    this.live(e).telegramMs = 0; // Telegram is asked at once, also if it has just been asked for a change
    await this.save();
    this.host.takeBack(BigInt(e.dialogId), laterVersions(e));
    this.host.changed();
    this.soon(e);
  }

  /** Only Telegram keeps it from now on. */
  private async leave(e: LaterEntry): Promise<void> {
    e.cancel = CANCEL_SERVER;
    await this.save();
    this.host.changed();
    this.soon(e);
  }

  /**
   * The same message under a new name: moved farther away than the server keeps anything, or its time has passed without
   * anybody having got it. False if it cannot be sealed anew now.
   */
  private async renew(e: LaterEntry, at: number, isNow: boolean): Promise<boolean> {
    if (!e.plain || !this.state) {
      if (e.mid) await this.leave(e);
      return false;
    }
    const n: LaterEntry = {
      ...e,
      own: toHex(randomBytes(LATER_OWN_BYTES)),
      at,
      wire: undefined,
      before: laterVersions(e),
      askedKey: undefined,
      askedItem: undefined,
      askedWire: undefined,
      okWire: undefined,
      v: 0,
      askedV: 0,
      askedAt: 0,
      askedFlag: 0,
      okV: 0,
      okAt: 0,
      okFlag: 0,
      moved: true,
      missed: undefined,
      unknown: undefined,
      now: isNow || undefined,
    };
    const plain = e.plain;
    const state = this.state;
    try {
      await this.reseal(n, () => ({ plain, isMedia: Boolean(e.media) }));
    } catch {
      if (e.mid) await this.leave(e);
      else this.host.toast(LATER_NO_NUMBER); // it stays as it is
      return false;
    }
    if (state !== this.state || e.done || e.cancel !== NOT_CANCELLED) return true;
    const live = this.live(n);
    const old = this.live(e);
    n.mid = e.mid; // Telegram may have said its number meanwhile
    n.tgWire = e.tgWire;
    n.tgAt = e.tgAt;
    n.tried = e.tried;
    live.isSending = old.isSending;
    live.sentMs = old.sentMs;
    live.isAbsent = old.isAbsent;
    live.changedMs = 0; // Telegram gets this version from here
    e.cancel = CANCEL_SERVER;
    state.entries.set(n.own, n);
    await this.save();
    this.host.changed();
    this.host.show(n);
    this.tellTelegram(n);
    this.soon(e);
    this.soon(n);
    return true;
  }

  /** `go` runs once the server has answered about this one, or cannot be reached. */
  private first(e: LaterEntry, go: VoidFunction): void {
    const { state } = this;
    let isGone = false;
    const once = () => {
      if (isGone || state !== this.state) return;
      isGone = true;
      if (e.mid && !this.host.isTelegramDown()) this.live(e).telegramMs = Date.now();
      go();
    };
    this.live(e).after.push(once);
    setTimeout(once, SERVER_FIRST_MS);
    this.soon(e);
  }

  private goAfter(e: LaterEntry): void {
    const live = this.live(e);
    if (live.isKicked) return; // the server has answered about what was there before
    live.after.splice(0).forEach((go) => go());
  }

  // ---- what Telegram gets and says ----

  /** A request to Telegram is not waited for: without a connection it does not end. Its list tells what has come of it. */
  private telegram(e: LaterEntry, request: Promise<unknown>): void {
    void request.catch(() => undefined).then(() => this.lookSoon(e));
  }

  /** Telegram has not got it. A second attempt is made only when its list is known not to have the first one. */
  private put(e: LaterEntry): void {
    const live = this.live(e);
    if (e.mid || !e.send || !e.wire || live.isSending || e.now || e.cancel !== NOT_CANCELLED || e.done
      || this.host.isTelegramDown() || e.at - this.host.now() < TELEGRAM_SOON) {
      return;
    }
    if (e.tried && !live.isAbsent) {
      if (Date.now() - live.sentMs > LIST_SOON_MS) this.lookSoon(e, 0);
      return;
    }
    const { local } = e;
    const { state } = this;
    live.isSending = true;
    live.isAbsent = false;
    void (async () => {
      e.tried = true;
      const isSaved = await this.save();
      if (isSaved && state === this.state && e.cancel === NOT_CANCELLED && !e.done && !e.now && e.wire) {
        live.sentWire = e.wire;
        live.sentAt = e.at;
        await this.host.telegramSend(e, e.wire);
      }
    })().catch(() => undefined).then(() => {
      if (state !== this.state) return;
      for (const one of this.all()) {
        if (one.local !== local) continue; // it may have a new name meanwhile
        const l = this.live(one);
        l.isSending = false;
        l.sentMs = Date.now();
        if (!one.mid) this.lookSoon(one);
        else if (!l.isNumbered) this.renumber(one);
        this.soon(one);
      }
    });
  }

  /** Telegram's copy gets this version and this time. */
  private tellTelegram(e: LaterEntry): void {
    const live = this.live(e);
    const nowMs = Date.now();
    if (!e.mid || !e.wire || !this.isAhead(e) || e.now || e.done || this.host.isTelegramDown()
      || nowMs - live.telegramMs < TELEGRAM_AGAIN_MS) {
      return;
    }
    live.telegramMs = nowMs;
    this.telegram(e, this.host.telegramEdit(e, e.wire));
  }

  /** The screen knows it by its number here, and the list has just told Telegram's. */
  private renumber(e: LaterEntry): void {
    if (!e.local || e.done || e.out) return;
    this.host.unlist(e, e.local);
    if (e.cancel !== CANCEL_SERVER) this.host.show(e);
  }

  /** Telegram has taken the message that has this number here. */
  onNumber(dialogId: bigint, local: number, mid: number): void {
    const e = this.find(dialogId, local)
      ?? this.all().find((x) => x.local === local && x.dialogId === dialogId.toString() && x.cancel === CANCEL_ALL);
    if (!e || !this.isActive()) return;
    const live = this.live(e);
    live.isNumbered = true;
    if (e.mid) return;
    e.mid = mid;
    live.numberMs = Date.now();
    if (live.sentWire) {
      e.tgWire = idOf(live.sentWire);
      e.tgAt = live.sentAt;
    }
    if (e.done) {
      if (e.tgAt > this.host.now() + DUE) this.telegram(e, this.host.telegramDelete(e));
    } else if (e.cancel === CANCEL_ALL) {
      e.tgGone = false;
    } else {
      live.changedMs = 0; // whatever has changed since then, Telegram gets it from here
      this.showLater(e);
    }
    this.changed(e);
  }

  /** Telegram does not take it: the person sees that and sends it again, so it must not go out from here as well. */
  onRefused(dialogId: bigint, local: number): void {
    const e = this.find(dialogId, local);
    if (!e || !this.isActive() || e.mid || e.cancel !== NOT_CANCELLED || e.at <= this.host.now() + DUE) return;
    if (this.host.isTelegramDown()) {
      this.showLater(e); // it was only the connection
      return;
    }
    e.send = undefined;
    void this.leave(e);
  }

  /** After what Telegram has just said is on the screen. */
  private showLater(e: LaterEntry): void {
    const { state } = this;
    setTimeout(() => {
      if (state === this.state && !e.done && !e.out && e.cancel === NOT_CANCELLED && this.isAhead(e)) this.host.show(e);
    }, 500);
  }

  /** Telegram's list has this ciphertext. `isOurs`: neither repeated nor «when online». */
  onListed(what: {
    dialogId: bigint; mid: number; date: number; wire: string; later: SpiderLaterTag; isOurs: boolean; chat?: LaterChat;
  }): void {
    const { state } = this;
    if (!state || state.isReadOnly) return;
    const {
      dialogId, mid, date, wire, later, isOurs, chat,
    } = what;
    const d = dialogId.toString();
    const own = toHex(later.own);
    const got = idOf(wire);
    const now = this.host.now();
    let e = state.entries.get(own);
    if (e && (e.done || e.cancel === CANCEL_SERVER)) {
      // Under a new name since before Telegram had said its number?
      e = this.all().find((n) => (
        n !== e && !n.done && n.dialogId === d && n.cancel !== CANCEL_SERVER
        && (!n.mid || n.mid === mid) && n.before.includes(got)
      )) ?? e;
    }
    if (!e) {
      if (!isOurs) return;
      // Another device of this person has put it there. From here it can be taken back or changed as well.
      for (const other of this.all()) {
        if (other.mid === mid && other.dialogId === d && !other.done) other.mid = 0; // it has a new name
      }
      e = {
        dialogId: d,
        topicId: '0',
        replyTo: 0,
        own,
        at: date,
        wire,
        before: later.before,
        mid,
        local: 0,
        tgWire: got,
        tgAt: date,
        v: 0,
        askedV: 0,
        askedAt: 0,
        askedFlag: 0,
        okV: 0,
        okAt: 0,
        okFlag: 0,
        unknown: true,
        cancel: NOT_CANCELLED,
        done: 0,
      };
      state.entries.set(own, e);
    } else if (e.done || e.cancel === CANCEL_SERVER) {
      if (e.done && (e.out || e.cancel === CANCEL_ALL) && date > now + DUE) {
        // It had got it after all, when it was gone or taken back already
        const live = this.live(e);
        e.mid = mid;
        if (Date.now() - live.telegramMs > TELEGRAM_AGAIN_MS) {
          live.telegramMs = Date.now();
          this.telegram(e, this.host.telegramDelete(e));
        }
      }
      return;
    } else {
      const live = this.live(e);
      live.missingMs = 0;
      live.isAbsent = false;
      if (e.mid !== mid) live.numberMs = Date.now();
      const isNew = !e.mid;
      e.mid = mid;
      if (isNew && !live.isSending) this.renumber(e);
      e.tgWire = got;
      e.tgAt = date;
      if (e.cancel === CANCEL_ALL) {
        e.tgGone = false;
      } else {
        if (e.wire && got !== idOf(e.wire) && later.before.includes(idOf(e.wire))) {
          // Changed on another device, which looks after it now
          e.wire = wire;
          e.before = later.before;
          e.plain = undefined;
          e.box = undefined;
          e.made = false;
          e.asked = false;
          e.unknown = true;
          e.at = date;
        }
        if (date === e.at) {
          e.moved = false;
        } else if (!e.moved && !e.now) {
          e.at = date; // moved on another device, or in another app
          e.asked = e.made;
        }
      }
    }
    if (chat) e.chat = chat;
    if (!isOurs && e.cancel === NOT_CANCELLED) {
      void this.leave(e); // made into a repeated one, or one for «when online»: only Telegram can do that
      return;
    }
    if (this.isAhead(e)) this.showLater(e);
    this.changed(e);
  }

  /** Telegram's list has been read; those that are in it have been told by `onListed`. */
  onList(dialogId: bigint, mids: readonly number[], startedMs?: number): void {
    if (!this.isActive()) return;
    const d = dialogId.toString();
    const nowMs = Date.now();
    for (const e of this.all()) {
      if (e.dialogId !== d || e.done) continue;
      const live = this.live(e);
      if (e.mid) {
        if (!mids.includes(e.mid) && (startedMs ?? nowMs) - Math.max(live.changedMs, live.numberMs) > MISSING_MS) {
          this.missing(e);
        }
      } else if (startedMs !== undefined && !live.isSending && live.sentMs < startedMs) {
        live.isAbsent = true;
        this.soon(e);
      }
    }
  }

  /** These have left Telegram's list. `sent`: they have become messages. */
  onUnlisted(dialogId: bigint, mids: readonly number[], isSent: boolean): void {
    if (!this.isActive() || isSent) return;
    const d = dialogId.toString();
    for (const e of this.all()) {
      if (!e.done && e.dialogId === d && e.mid && mids.includes(e.mid)) this.missing(e);
    }
  }

  private missing(e: LaterEntry): void {
    const live = this.live(e);
    if (e.cancel === CANCEL_ALL || e.out) {
      e.tgGone = true;
      void this.save();
    } else if (!live.missingMs) {
      live.missingMs = Date.now();
    }
    this.soon(e);
  }

  /** My own message is in the chat, Telegram has brought it. True if it was a scheduled one. */
  onWent(dialogId: bigint, wireId: string): boolean {
    if (!this.isActive()) return false;
    const d = dialogId.toString();
    const e = this.all().find((x) => x.dialogId === d && laterVersions(x).includes(wireId));
    if (e && !e.done) this.soon(e);
    return Boolean(e);
  }

  // ---- one step after another ----

  /** The connection has changed: nothing waits any longer. */
  poke(): void {
    if (!this.isActive()) return;
    for (const e of this.all()) {
      const live = this.live(e);
      if (live.error) continue;
      live.nextMs = 0;
      live.tries = 0;
    }
    this.plan(0);
  }

  /** Keys have changed: what waits under an older one is sealed again at once. */
  onKeys(): void {
    if (!this.isActive()) return;
    for (const e of this.all()) if (!e.done && e.made && this.isOldKey(e)) this.soon(e);
  }

  private isOldKey(e: LaterEntry): boolean {
    const box = this.host.boxOf(BigInt(e.dialogId));
    return Boolean(box && box !== e.box && e.plain);
  }

  private soon(e: LaterEntry): void {
    const live = this.live(e);
    live.nextMs = 0;
    live.isKicked = true;
    this.plan(0);
  }

  private plan(ms: number): void {
    if (!this.isActive()) return;
    if (this.runningSeq === this.sessionSeq) {
      this.isAgain = true;
      return;
    }
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      void this.run();
    }, ms);
  }

  private async run(): Promise<void> {
    if (this.runningSeq === this.sessionSeq || !this.isActive()) return;
    const seq = this.sessionSeq;
    this.runningSeq = seq;
    this.isAgain = false;
    let next = LIST_EVERY_MS;
    try {
      next = await this.round();
    } catch (err) {
      if (!(err instanceof Stopped)) next = 60_000;
    } finally {
      if (this.runningSeq === seq) this.runningSeq = 0;
    }
    if (this.sessionSeq === seq && (next !== Infinity || this.isAgain)) this.plan(this.isAgain ? 100 : next);
  }

  /** Every entry whose turn it is. Returns in how many milliseconds the next one comes, Infinity if there is none. */
  private async round(): Promise<number> {
    const { state } = this;
    let next = Infinity;
    const dialogs = new Map<string, LaterEntry>();
    for (const e of this.all()) {
      const live = this.live(e);
      if (live.nextMs <= Date.now()) {
        live.isKicked = false;
        let wait: number;
        try {
          wait = Math.max(100, await this.step(e));
        } catch (err) {
          if (err instanceof Stopped) throw err;
          wait = 60_000;
        }
        if (state !== this.state) throw new Stopped();
        if (live.isKicked) wait = 100; // changed while the server was being asked
        live.nextMs = Date.now() + wait;
      }
      next = Math.min(next, live.nextMs - Date.now());
      // The second: Telegram never said whether it has got it
      if (e.chat && (!e.done || (e.tried && !e.mid && e.at > this.host.now()))) dialogs.set(e.dialogId, e);
    }
    for (const e of dialogs.values()) next = Math.min(next, this.look(e));
    return Math.max(100, next);
  }

  /** Telegram's list is read in a moment. */
  private lookSoon(e: LaterEntry, ms = LIST_SOON_MS): void {
    this.listed.set(e.dialogId, Date.now() - LIST_EVERY_MS + ms);
    this.plan(ms);
  }

  /** It is read after a start and once an hour: it may have been changed in another app. Returns when next. */
  private look(e: LaterEntry): number {
    if (this.host.isTelegramDown()) return LIST_EVERY_MS;
    const nowMs = Date.now();
    const last = this.listed.get(e.dialogId);
    if (last !== undefined && nowMs - last < LIST_EVERY_MS) return LIST_EVERY_MS - (nowMs - last) + 100;
    this.listed.set(e.dialogId, nowMs);
    const { state } = this;
    void this.host.telegramList(e).catch(() => undefined).then((mids) => {
      if (state !== this.state) return;
      if (mids) this.onList(BigInt(e.dialogId), mids, nowMs);
      else this.lookSoon(e, 2 * LIST_SOON_MS);
    });
    return LIST_EVERY_MS;
  }

  private async ask(request: Record<string, unknown>): Promise<{ answer?: Record<string, unknown>; error?: string }> {
    const { state } = this;
    const res = await this.host.ask(request);
    if (state !== this.state) throw new Stopped();
    return res;
  }

  /** Does the next thing for this message. Returns in how many milliseconds to look at it again. */
  private async step(e: LaterEntry): Promise<number> {
    const now = this.host.now();
    const live = this.live(e);
    if (e.done) return now > e.done ? this.remove(e) : LIST_EVERY_MS;
    if (e.cancel !== NOT_CANCELLED) return this.stepCancel(e, now);
    if (live.missingMs) {
      if (this.newestShown(e) >= 0) {
        live.missingMs = 0;
        if (e.at > now + DUE) { // «отправить сейчас» on another device
          e.now = true;
          e.asked = true;
          e.at = now;
          await this.save();
        }
      } else if (e.at <= now + DUE) {
        live.missingMs = 0;
      } else if (Date.now() - live.missingMs < MISSING_MS) {
        return 2_000;
      } else if (!live.isSought) {
        const { state } = this;
        live.isSought = await this.host.seek(e);
        if (state !== this.state) throw new Stopped();
        return 2_000;
      } else {
        e.cancel = CANCEL_ALL;
        e.tgGone = true;
        e.isLost = true;
        await this.save();
        return 0;
      }
    }
    if (e.now && e.okAt !== e.at && now - e.at > 3600) {
      await this.leave(e); // Telegram has sent it long ago; the server shall not bring it at the time it knows
      return 100;
    }
    return e.at > now - DUE || (e.now && e.okAt !== e.at) ? this.stepWait(e, now) : this.stepDue(e, now);
  }

  private static untilDue(e: LaterEntry, now: number): number {
    return Math.min(LIST_EVERY_MS, Math.max(1, e.at - now + DUE + 1) * 1000);
  }

  private backOff(e: LaterEntry): number {
    return Math.min(60_000, 2_000 * 2 ** Math.min(5, this.live(e).tries++));
  }

  /** Its time has not come: the server and Telegram get what is wanted. */
  private async stepWait(e: LaterEntry, now: number): Promise<number> {
    const untilDue = SpiderLaterEngine.untilDue(e, now);
    if (!e.made && !e.asked) return untilDue;
    const { state: runState } = this;
    const live = this.live(e);
    if (e.made && !e.now) {
      await this.sealAgain(e, now);
      if (runState !== this.state) throw new Stopped();
    }
    this.put(e);
    const isDown = this.host.isTelegramDown();
    const isInTelegram = Boolean(e.mid) && idOf(e.wire!) === e.tgWire && (e.tgAt === e.at || Boolean(e.now && !isDown));
    if (!isInTelegram && Date.now() - live.changedMs > TELEGRAM_FIRST_MS) this.tellTelegram(e);
    const again = isInTelegram || isDown || !e.mid ? untilDue : Math.min(untilDue, TELEGRAM_FIRST_MS);
    if (e.at - now > AHEAD) return again;
    if (e.unknown) {
      const state = await this.held(e);
      if (state === undefined) return this.backOff(e);
      if (state && state.state !== 'held') {
        this.goAfter(e);
        return this.over(e, state, now);
      }
      e.unknown = false;
      e.v = Math.max(e.v, Number(state?.v) || 0);
    }
    const flag = isInTelegram ? 0 : RELAY_ONLY;
    if (e.okV > 0 && e.wire === e.okWire && e.okAt === e.at && e.okFlag === flag) {
      e.asked = false;
      return again;
    }
    // One that goes off at once may be out already: the same request once more tells which version that was
    if (!e.askedItem || e.wire !== e.askedWire || e.askedAt !== e.at || (e.askedFlag !== flag && !e.now)) {
      const box = e.box ?? this.host.boxOf(BigInt(e.dialogId));
      const item = box && this.host.sealItem(e, box, e.wire!, flag !== 0);
      if (!item) {
        this.fail(e, 'no_key');
        return KEY_AGAIN_MS;
      }
      e.v++;
      e.askedV = e.v;
      e.askedKey = item.k;
      e.askedItem = item.d;
      e.askedWire = e.wire;
      e.askedAt = e.at;
      e.askedFlag = flag;
      if (!await this.save()) return this.backOff(e);
    }
    const { answer, error } = await this.ask({
      // 1 means at once, whatever the clock of the server says
      op: 'hold', own: this.secret(e), v: e.askedV, k: e.askedKey, at: e.now ? 1 : e.askedAt, d: e.askedItem,
    });
    if (!answer) {
      if (!error || error === 'busy') return this.backOff(e);
      this.fail(e, error);
      this.goAfter(e);
      return REFUSED_MS;
    }
    live.tries = 0;
    if (answer.state === 'held') {
      if (!answer.ok) {
        // Another device has changed it meanwhile. What the person has just asked for here goes on top of that.
        e.v = Math.max(e.v, Number(answer.v) || 0);
        e.askedItem = undefined;
        if (!e.asked) e.made = false;
        await this.save();
        return 1_000;
      }
      e.okV = e.askedV;
      e.okWire = e.askedWire;
      e.okAt = e.askedAt;
      e.okFlag = e.askedFlag;
      live.error = undefined;
      if (e.wire === e.okWire && e.at === e.okAt) e.asked = false;
      await this.save();
      this.host.changed();
      this.goAfter(e);
      return e.now ? 5_000 : 100;
    }
    this.goAfter(e);
    return this.over(e, answer, now);
  }

  private secret(e: LaterEntry): string {
    return toBase64(fromHex(e.own)!);
  }

  private fail(e: LaterEntry, why: string): void {
    const live = this.live(e);
    if (live.error === why) return;
    live.error = why;
    this.host.changed();
  }

  /** The chat has a new key: whoever was removed must not read it, whoever has joined shall. */
  private async sealAgain(e: LaterEntry, now: number): Promise<void> {
    const live = this.live(e);
    if (!this.isOldKey(e) || e.at - now < 60 || Date.now() < live.sealMs) return;
    // Telegram would still send the old ciphertext, and older builds would show both
    if ((e.mid || e.tried) && this.host.isTelegramDown()) return;
    const isAsked = e.asked;
    try {
      const isDone = await this.reseal(e, () => (
        this.isOldKey(e) ? { plain: e.plain!, isMedia: Boolean(e.media) } : undefined
      ));
      if (!isDone) return;
      e.asked = isAsked; // the person has not asked for anything: a change made on another device wins
      live.changedMs = 0; // nobody else tells Telegram
    } catch {
      // The version with the old key stays, and its author sees that
      live.sealMs = Date.now() + KEY_AGAIN_MS;
      live.oldKey = true;
    }
    await this.save();
    this.host.changed();
  }

  /** What the server says about it: `null` if it knows nothing, undefined without an answer. */

  private async held(e: LaterEntry): Promise<Record<string, unknown> | null | undefined> {
    const { answer } = await this.ask({ op: 'held', own: [this.secret(e)] });
    const states = answer?.held;
    if (!Array.isArray(states) || states.length !== 1) return undefined;
    // eslint-disable-next-line no-null/no-null
    return (states[0] as Record<string, unknown> | null) ?? null;
  }

  /** Its place among the versions of the newest one that Telegram has brought into the chat, -1 if none. */
  private newestShown(e: LaterEntry): number {
    const all = laterVersions(e);
    for (let i = all.length - 1; i >= 0; i--) {
      if (this.host.isShown(BigInt(e.dialogId), all[i])) return i;
    }
    return -1;
  }

  /** Its time has come. Nothing is put on the server any more: a letter that it has sent long ago would go out twice. */
  private async stepDue(e: LaterEntry, now: number): Promise<number> {
    this.goAfter(e);
    const newest = this.newestShown(e);
    if (newest >= 0 && newest === e.before.length) return this.finish(e); // Telegram has brought the last version
    if (!e.made) {
      return now > e.at + TELEGRAM_COPY ? this.finish(e) : 10_000; // the mailbox brings it here like everybody else's
    }
    if (e.missed) return LIST_EVERY_MS;
    if (e.okV === 0) {
      if (e.v > 0 && !e.gone) {
        // It is not known whether the request came through. It must not come through now.
        const { answer } = await this.ask({ op: 'drop', own: this.secret(e) });
        if (!answer) return this.backOff(e);
        if (answer.state === 'sent') return this.over(e, answer, now);
        e.gone = true;
        await this.save();
      }
      if (e.mid) return this.remove(e); // it is Telegram's alone
      if (e.tried && (!this.live(e).isAbsent || now < e.at + TELEGRAM_COPY)) {
        // Telegram may have got it although it never said so
        if (!this.live(e).isAbsent && !this.live(e).isSending && !this.host.isTelegramDown()) this.lookSoon(e, 0);
        return 10_000;
      }
      e.missed = true;
      await this.save();
      this.host.changed();
      this.host.show(e);
      return LIST_EVERY_MS;
    }
    const state = await this.held(e);
    if (state === undefined) return this.backOff(e);
    this.live(e).tries = 0;
    if (!state) return this.went(e, e.okV, now); // so long ago that the server has forgotten it
    if (state.state === 'held') {
      if (Number(state.at) > now + DUE) {
        // It was moved to an earlier time, and the server has not heard of that. It is there for certain, so sending it
        // off cannot make a second one.
        e.now = true;
        e.asked = true;
        e.v = Math.max(e.v, Number(state.v) || 0);
        await this.save();
        return 100;
      }
      return now - e.at < 120 ? 10_000 : 60_000; // its timer comes once a minute
    }
    return this.over(e, state, now);
  }

  /** The server says that it has sent it, or that it was taken back (on another device). */
  private over(e: LaterEntry, answer: Record<string, unknown>, now: number): Promise<number> {
    if (answer.state === 'sent') return this.went(e, Number(answer.v) || 0, now);
    // Another device has taken it from the server, and deals with Telegram's copy itself: it may have meant to keep it
    return this.finish(e);
  }

  /** This version of it has gone out from the server. */
  private async went(e: LaterEntry, v: number, now: number): Promise<number> {
    const { host } = this;
    const dialogId = BigInt(e.dialogId);
    const live = this.live(e);
    const all = laterVersions(e);
    if (!e.out) {
      e.out = true;
      host.fetchMine(dialogId);
    }
    if (e.cancel === CANCEL_ALL) {
      // Too late to take it back. It is a message like any other now, and can be deleted in the chat.
      e.cancel = NOT_CANCELLED;
      host.keep(dialogId, all);
      host.toast(LATER_TOO_LATE);
    }
    await this.save();
    const wire = v === e.okV ? e.okWire : v === e.askedV ? e.askedWire : undefined;
    if (!wire) {
      host.unlist(e, laterId(e));
      return this.finish(e); // of another device: the mailbox brings it here
    }
    const sent = idOf(wire);
    const isDown = host.isTelegramDown();
    const place = all.indexOf(sent);
    const isShown = host.isShown(dialogId, sent);
    const isTelegramSending = e.tgAt <= now + DUE
      ? now - e.at < TELEGRAM_COPY
      : Date.now() - live.telegramMs < TELEGRAM_AGAIN_MS;
    if (!isShown && e.mid && !isDown && sent === e.tgWire && isTelegramSending) {
      return 3_000; // Telegram sends it as well, and is here
    }
    host.unlist(e, laterId(e));
    if (!isShown && e.mid && !e.tgGone && e.tgAt > now + DUE) {
      // It went out at another time than Telegram knows, whose copy goes now as well, or not at all if it is not the same
      if (isDown) return 30_000;
      if (Date.now() - live.telegramMs > TELEGRAM_AGAIN_MS) {
        live.telegramMs = Date.now();
        this.telegram(e, sent === e.tgWire ? host.telegramSendNow(e) : host.telegramDelete(e));
      }
      return 5_000;
    }
    if (e.tried && !e.mid) this.lookSoon(e);
    if (place > 0) {
      // Telegram may have an older version and send it: that one is not wanted
      const older = all.slice(0, place);
      host.takeBack(dialogId, older);
      host.forgetWires(older);
    }
    if (place >= 0 && place < all.length - 1) {
      host.toast(LATER_OLD_TEXT);
      if (!e.mid) host.forgetWires(all.slice(place + 1));
    }
    return this.finish(e);
  }

  /** It is not wanted any more. The person sees it until neither the server nor Telegram can send it. */
  private async stepCancel(e: LaterEntry, now: number): Promise<number> {
    const { host } = this;
    const live = this.live(e);
    const dialogId = BigInt(e.dialogId);
    let wait = LIST_EVERY_MS;
    if (!e.gone) {
      if (e.v === 0 && !e.unknown) {
        e.gone = true; // it never went there
      } else {
        const { answer } = await this.ask({ op: 'drop', own: this.secret(e) });
        if (!answer) {
          wait = this.backOff(e);
        } else if (answer.state === 'sent') {
          return e.cancel === CANCEL_SERVER ? this.finish(e) : this.went(e, Number(answer.v) || 0, now);
        } else {
          e.gone = true;
          live.tries = 0;
        }
      }
      if (e.gone) {
        await this.save();
        host.changed();
      }
    }
    this.goAfter(e);
    if (e.cancel === CANCEL_SERVER) return e.gone ? this.finish(e) : wait;
    if (!e.tgGone) {
      const isDown = host.isTelegramDown();
      if (!e.mid && !live.isSending && (!e.tried || live.isAbsent)) {
        e.tgGone = true; // Telegram has not got it
      } else if (isDown) {
        if (e.gone && !e.told) {
          e.told = true;
          await this.save();
          host.tellTakenBack(dialogId, laterVersions(e));
        }
      } else if (e.mid) {
        if (Date.now() - live.telegramMs > TELEGRAM_AGAIN_MS) {
          live.telegramMs = Date.now();
          this.telegram(e, host.telegramDelete(e));
        }
        wait = Math.min(wait, TELEGRAM_AGAIN_MS);
      } else {
        if (!live.isSending && Date.now() - live.sentMs > LIST_SOON_MS) this.lookSoon(e, 0);
        wait = Math.min(wait, LIST_SOON_MS);
      }
    }
    if (e.gone && !e.tgGone && now > e.at + TELEGRAM_COPY) {
      e.tgGone = true; // not in the list any more; if Telegram has sent it, it is deleted from the chat (`takeBack`)
    }
    if (!e.gone || !e.tgGone) return wait;
    host.unlist(e, laterId(e));
    // Its author could not open the message any more if it was sent after all
    if (!e.isLost) host.forgetWires(laterVersions(e));
    return this.finish(e);
  }
}
