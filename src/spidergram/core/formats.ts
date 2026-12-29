/**
 * Wire formats inside Spidergram encrypted messages:
 * Body, SpiderExtras (all tags), SpiderMedia.Descriptor, SpiderParts.Part,
 * SpiderNoCopy.Rule, SpiderStickers.Info, SpiderBoard (Poll, Tasks, Letter).
 * Ported verbatim from Android Spidergram commit 808ec7f3.
 */
import {
  asciiBytes, be32, BeReader, BeWriter, bytesEqual, concatBytes, fromHex, readBe64, sliceBytes, toHex,
} from './bytes';
import { sha256 } from './crypto';
import { encryptedFileLength, SPIDER_FILE_KEY_BYTES } from './file';
import { WIRE_ID_BYTES } from './relayCodec';
import {
  readTlAttributeVector, readTlEntityVector, type TlDocumentAttribute, type TlMessageEntity,
  TlReader, TlWriter, writeTlAttributeVector, writeTlEntityVector,
} from './tl';

// ---- Constants ----

export const REF_WIRE = 0x53505231;
export const REF_TIME = 0x53505232;
export const PART_SENT = 0x53505233;
export const EXTRAS_MAGIC = 0x53505258;

export const TAG_QUOTE = 1;
export const TAG_FORWARD = 2;
export const TAG_GROUP = 3;
export const TAG_REPLY_FROM = 4;
export const TAG_POLL = 5;
export const TAG_LIST = 6;
export const TAG_REPLY_ITEM = 7;
export const TAG_STICKER = 8;
export const TAG_NO_COPY = 9;
export const TAG_PART = 10;
export const TAG_RICH = 11;
export const TAG_EFFECT = 12;
export const TAG_CONFIRM_DEVICES = 13;
export const TAG_LATER = 14;

export const MEDIA_FORMAT = 1;
export const MEDIA_FORMAT_PACKED = 2;
export const MEDIA_KIND_PHOTO = 1;
export const MEDIA_KIND_DOCUMENT = 2;
export const MEDIA_KIND_GEO = 3;
export const MEDIA_KIND_VENUE = 4;
export const MEDIA_KIND_CONTACT = 5;
export const MEDIA_FLAG_SPOILER = 1;

export const BOARD_VERSION = 1;
export const BOARD_POLL = 1;
export const BOARD_LIST = 2;
export const BOARD_MAX_OPTIONS = 20;
export const BOARD_MAX_ITEMS = 60;
export const BOARD_MAX_TEXT = 1024;
const BOARD_ID_LABEL = asciiBytes('spidergram/board/1');
const PIECE_LABEL = asciiBytes('spidergram/piece');

export const LETTER_VOTE = 1;
export const LETTER_CLOSE = 2;
export const LETTER_ADD_OPTION = 3;
export const LETTER_DROP_OPTION = 4;
export const LETTER_MARKS = 5;
export const LETTER_APPEND = 6;
export const LETTER_EDITION = 7;

export const POLL_FLAG_PUBLIC = 1;
export const POLL_FLAG_MULTIPLE = 2;
export const POLL_FLAG_QUIZ = 4;
export const POLL_FLAG_OPEN = 8;
export const POLL_FLAG_ONCE = 16;
export const POLL_FLAG_SHUFFLE = 32;
export const POLL_FLAG_HIDE = 64;
export const POLL_FLAG_CLOSED = 128;

export const TASKS_FLAG_APPEND = 1;
export const TASKS_FLAG_COMPLETE = 2;

export const PARTS_MAX_COUNT = 10;
const PARTS_FORMAT = 1;
const PARTS_ID_BYTES = 16;
const PARTS_PACKED_BYTES = 3 + PARTS_ID_BYTES + 16;
const PARTS_MAX_TOTAL = (8n << 30n) * BigInt(PARTS_MAX_COUNT);

const STICKER_HASH_BYTES = 16;
const MAX_EXTRAS_TEXT = 8192;
const MAX_EXTRAS_NAME = 256;
const MAX_PREVIEW = 2048;
const MAX_ATTRIBUTES = 16;
const MAX_FILE_SIZE = 8n << 30n;

// ---- Helpers ----

function cut(s: string | undefined, max: number): string {
  if (!s) return '';
  return s.length > max ? s.slice(0, max) : s;
}

export function cleanEntities(entities: readonly TlMessageEntity[] | undefined, text: string): TlMessageEntity[] {
  if (!entities || entities.length === 0) return [];
  const out: TlMessageEntity[] = [];
  for (const e of entities) {
    if (e.offset >= 0 && e.length > 0 && e.offset + e.length <= text.length) {
      out.push(e);
    }
  }
  return out;
}

export interface SpiderTextWithEntities {
  text: string;
  entities: TlMessageEntity[];
}

function writeText(w: TlWriter, t: SpiderTextWithEntities | undefined): void {
  const text = cut(t?.text, BOARD_MAX_TEXT);
  const entities = cleanEntities(t?.entities, text);
  w.writeString(text);
  writeTlEntityVector(w, entities);
}

function readText(r: TlReader): SpiderTextWithEntities {
  const text = cut(r.readString(), BOARD_MAX_TEXT);
  const entities = cleanEntities(readTlEntityVector(r), text);
  return { text, entities };
}

function writeInts(w: TlWriter, list: readonly number[]): void {
  w.writeInt32(list.length);
  for (const v of list) {
    w.writeInt32(v);
  }
}

function readInts(r: TlReader, max: number): number[] {
  const n = r.readInt32();
  if (n < 0 || n > max) {
    throw new RangeError(`bad int list count ${n}`);
  }
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    out.push(r.readInt32());
  }
  return out;
}

function isValidOption(option: Uint8Array | undefined): boolean {
  return Boolean(option && option.length > 0 && option.length <= 100);
}

// ---- SpiderNoCopy.Rule ----

export interface SpiderNoCopyRule {
  on: boolean;
  changed: number;
}

export function packNoCopyRule(rule: SpiderNoCopyRule): Uint8Array {
  return new BeWriter(8).putInt32(rule.on ? 1 : 0).putInt32(rule.changed).array();
}

export function unpackNoCopyRule(bytes: Uint8Array | undefined): SpiderNoCopyRule | undefined {
  if (!bytes || bytes.length < 8) return undefined;
  const r = new BeReader(bytes);
  const on = (r.getInt32() & 1) !== 0;
  const changed = r.getInt32();
  return changed <= 0 ? undefined : { on, changed };
}

// ---- SpiderStickers.Info ----

export interface SpiderStickerInfo {
  hash: Uint8Array;
  dc: number;
  id: bigint;
  effect?: Uint8Array;
  effectSize?: number;
}

export function packStickerInfo(info: SpiderStickerInfo): Uint8Array {
  const hasEffect = Boolean(info.effect && info.effect.length === STICKER_HASH_BYTES);
  const w = new BeWriter(4 + STICKER_HASH_BYTES + 4 + 8 + (hasEffect ? STICKER_HASH_BYTES + 4 : 0));
  w.putInt32(hasEffect ? 1 : 0).putBytes(info.hash).putInt32(info.dc).putInt64(info.id);
  if (hasEffect && info.effect) {
    w.putBytes(info.effect).putInt32(info.effectSize ?? 0);
  }
  return w.array();
}

export function unpackStickerInfo(bytes: Uint8Array | undefined): SpiderStickerInfo | undefined {
  if (!bytes || bytes.length < 4 + STICKER_HASH_BYTES + 4 + 8) return undefined;
  const r = new BeReader(bytes);
  const flags = r.getInt32();
  const hash = r.take(STICKER_HASH_BYTES);
  const dc = r.getInt32();
  const id = r.getInt64();
  if ((flags & 1) !== 0) {
    if (r.remaining < STICKER_HASH_BYTES + 4) return undefined;
    const effect = r.take(STICKER_HASH_BYTES);
    const effectSize = Math.max(0, r.getInt32());
    return {
      hash, dc, id, effect, effectSize,
    };
  }
  return { hash, dc, id };
}

// ---- SpiderParts.Part ----

export interface SpiderPart {
  id: Uint8Array;
  index: number;
  count: number;
  offset: bigint;
  total: bigint;
  local?: string;
}

export function packPart(p: SpiderPart): Uint8Array {
  return new BeWriter(PARTS_PACKED_BYTES)
    .putByte(PARTS_FORMAT)
    .putByte(p.index)
    .putByte(p.count)
    .putBytes(p.id)
    .putInt64(p.offset)
    .putInt64(p.total)
    .array();
}

export function unpackPart(bytes: Uint8Array | undefined): SpiderPart | undefined {
  if (!bytes || bytes.length < PARTS_PACKED_BYTES || bytes[0] !== PARTS_FORMAT) return undefined;
  const r = new BeReader(bytes, 1);
  const index = r.getSignedByte();
  const count = r.getSignedByte();
  const id = r.take(PARTS_ID_BYTES);
  const offset = r.getInt64();
  const total = r.getInt64();
  if (count < 2 || count > PARTS_MAX_COUNT || index < 0 || index >= count
    || offset < 0n || total <= offset || total > PARTS_MAX_TOTAL) {
    return undefined;
  }
  return {
    id, index, count, offset, total,
  };
}

export function computePartLocalId(ownerUid: bigint, dialogId: bigint, senderId: bigint, partId: Uint8Array): string {
  const ids = new BeWriter(16).putInt64(dialogId).putInt64(senderId).array();
  const h = sha256(PIECE_LABEL, ids, partId);
  return `${ownerUid}_${toHex(sliceBytes(h, 0, PARTS_ID_BYTES))}`;
}

// ---- SpiderBoard: Poll, Tasks, Letter ----

export interface SpiderPollOption {
  option: Uint8Array;
  text: SpiderTextWithEntities;
  by?: bigint;
  date?: number;
}

export interface SpiderPoll {
  raw?: Uint8Array;
  nonce: bigint;
  flags: number;
  question: SpiderTextWithEntities;
  options: SpiderPollOption[];
  correct: Uint8Array[];
  solution: string;
  solutionEntities: TlMessageEntity[];
  closePeriod: number;
  closeDate: number;
  counts?: number[];
  total: number;
  caption: string;
  captionEntities: TlMessageEntity[];
}

export function packSpiderPoll(p: SpiderPoll): Uint8Array {
  if (p.raw) return p.raw;
  const w = new TlWriter();
  w.writeInt32(BOARD_VERSION);
  w.writeInt64(p.nonce);
  w.writeInt32(p.flags);
  writeText(w, p.question);
  w.writeInt32(p.options.length);
  for (const o of p.options) {
    w.writeByteArray(o.option);
    writeText(w, o.text);
  }
  w.writeInt32(p.correct.length);
  for (const c of p.correct) {
    w.writeByteArray(c);
  }
  writeText(w, { text: p.solution, entities: p.solutionEntities });
  w.writeInt32(p.closePeriod);
  w.writeInt32(p.closeDate);
  w.writeInt32(p.counts ? p.counts.length : 0);
  if (p.counts) {
    for (const c of p.counts) w.writeInt32(c);
  }
  w.writeInt32(p.total);
  writeText(w, { text: p.caption, entities: p.captionEntities });
  return w.toByteArray();
}

export function unpackSpiderPoll(bytes: Uint8Array | undefined): SpiderPoll | undefined {
  if (!bytes || bytes.length < 4) return undefined;
  try {
    const r = new TlReader(bytes);
    if (r.readInt32() !== BOARD_VERSION) return undefined;
    const nonce = r.readInt64();
    const flags = r.readInt32();
    const question = readText(r);
    const optCount = r.readInt32();
    if (optCount < 0 || optCount > BOARD_MAX_OPTIONS) return undefined;
    const options: SpiderPollOption[] = [];
    for (let i = 0; i < optCount; i++) {
      const option = r.readByteArray();
      const text = readText(r);
      if (!isValidOption(option) || options.some((o) => bytesEqual(o.option, option))) {
        return undefined;
      }
      options.push({ option, text });
    }
    const corrCount = r.readInt32();
    if (corrCount < 0 || corrCount > BOARD_MAX_OPTIONS) return undefined;
    const correct: Uint8Array[] = [];
    for (let i = 0; i < corrCount; i++) {
      correct.push(r.readByteArray());
    }
    const sol = readText(r);
    const closePeriod = Math.max(0, r.readInt32());
    const closeDate = Math.max(0, r.readInt32());
    const cntLen = r.readInt32();
    if (cntLen < 0 || cntLen > BOARD_MAX_OPTIONS) return undefined;
    const rawCounts: number[] = [];
    for (let i = 0; i < cntLen; i++) {
      rawCounts.push(Math.max(0, r.readInt32()));
    }
    const counts = cntLen === options.length && cntLen !== 0 ? rawCounts : undefined;
    const rawTotal = r.readInt32();
    const total = counts ? Math.max(0, rawTotal) : 0;
    const cap = readText(r);
    if ((options.length === 0 && (flags & POLL_FLAG_OPEN) === 0) || question.text.length === 0) {
      return undefined;
    }
    return {
      raw: bytes,
      nonce,
      flags,
      question,
      options,
      correct,
      solution: sol.text,
      solutionEntities: sol.entities,
      closePeriod,
      closeDate,
      counts,
      total,
      caption: cap.text,
      captionEntities: cap.entities,
    };
  } catch {
    return undefined;
  }
}

export interface SpiderTaskItem {
  id: number;
  title: SpiderTextWithEntities;
}

export interface SpiderTaskDone {
  id: number;
  by: bigint;
  date: number;
}

export interface SpiderTasks {
  raw?: Uint8Array;
  nonce: bigint;
  flags: number;
  title: SpiderTextWithEntities;
  items: SpiderTaskItem[];
  done: SpiderTaskDone[];
}

export function packSpiderTasks(t: SpiderTasks): Uint8Array {
  if (t.raw) return t.raw;
  const w = new TlWriter();
  w.writeInt32(BOARD_VERSION);
  w.writeInt64(t.nonce);
  w.writeInt32(t.flags);
  writeText(w, t.title);
  w.writeInt32(t.items.length);
  for (const item of t.items) {
    w.writeInt32(item.id);
    writeText(w, item.title);
  }
  w.writeInt32(t.done.length);
  for (const d of t.done) {
    w.writeInt32(d.id);
    w.writeInt64(d.by);
    w.writeInt32(d.date);
  }
  return w.toByteArray();
}

export function unpackSpiderTasks(bytes: Uint8Array | undefined): SpiderTasks | undefined {
  if (!bytes || bytes.length < 4) return undefined;
  try {
    const r = new TlReader(bytes);
    if (r.readInt32() !== BOARD_VERSION) return undefined;
    const nonce = r.readInt64();
    const flags = r.readInt32();
    const title = readText(r);
    const n = r.readInt32();
    if (n < 0 || n > BOARD_MAX_ITEMS) return undefined;
    const items: SpiderTaskItem[] = [];
    const ids = new Set<number>();
    for (let i = 0; i < n; i++) {
      const id = r.readInt32();
      const itemTitle = readText(r);
      if (ids.has(id)) return undefined;
      ids.add(id);
      items.push({ id, title: itemTitle });
    }
    const doneCount = r.readInt32();
    if (doneCount < 0 || doneCount > BOARD_MAX_ITEMS) return undefined;
    const done: SpiderTaskDone[] = [];
    for (let i = 0; i < doneCount; i++) {
      done.push({ id: r.readInt32(), by: r.readInt64(), date: r.readInt32() });
    }
    if (items.length === 0) return undefined;
    return {
      raw: bytes, nonce, flags, title, items, done,
    };
  } catch {
    return undefined;
  }
}

export function computeBoardId(wireChat: bigint, author: bigint, kind: number, content: Uint8Array): bigint {
  const head = new BeWriter(17).putInt64(wireChat).putInt64(author).putByte(kind).array();
  const h = sha256(BOARD_ID_LABEL, head, content);
  const id = readBe64(h, 0);
  return id === 0n ? 1n : id;
}

export interface SpiderBoardLetter {
  op: number;
  board: bigint;
  options: Uint8Array[];
  text?: SpiderTextWithEntities;
  done: number[];
  undone: number[];
  items: SpiderTaskItem[];
  tasks?: SpiderTasks;
  removed: number[];
}

export function packBoardLetter(l: SpiderBoardLetter): Uint8Array {
  const w = new TlWriter();
  if (l.op === LETTER_VOTE || l.op === LETTER_DROP_OPTION || l.op === LETTER_ADD_OPTION) {
    w.writeInt32(l.options.length);
    for (const o of l.options) w.writeByteArray(o);
    if (l.op === LETTER_ADD_OPTION) {
      writeText(w, l.text);
    }
  } else if (l.op === LETTER_MARKS) {
    writeInts(w, l.done);
    writeInts(w, l.undone);
  } else if (l.op === LETTER_APPEND) {
    w.writeInt32(l.items.length);
    for (const item of l.items) {
      w.writeInt32(item.id);
      writeText(w, item.title);
    }
  } else if (l.op === LETTER_EDITION && l.tasks) {
    w.writeByteArray(packSpiderTasks(l.tasks));
    writeInts(w, l.removed);
  }
  const value = w.toByteArray();
  return new BeWriter(10 + value.length)
    .putByte(BOARD_VERSION)
    .putByte(l.op)
    .putInt64(l.board)
    .putBytes(value)
    .array();
}

export function parseBoardLetter(envelope: Uint8Array | undefined): SpiderBoardLetter | undefined {
  if (!envelope || envelope.length < 10 || envelope[0] !== BOARD_VERSION) return undefined;
  const head = new BeReader(envelope);
  head.getByte();
  const op = head.getByte();
  const board = head.getInt64();
  const l: SpiderBoardLetter = {
    op, board, options: [], done: [], undone: [], items: [], removed: [],
  };
  try {
    const r = new TlReader(sliceBytes(envelope, 10, envelope.length - 10));
    if (op === LETTER_VOTE || op === LETTER_DROP_OPTION || op === LETTER_ADD_OPTION) {
      const n = r.readInt32();
      if (n < 0 || n > BOARD_MAX_OPTIONS) return undefined;
      for (let i = 0; i < n; i++) {
        const option = r.readByteArray();
        if (!isValidOption(option)) return undefined;
        l.options.push(option);
      }
      if (op === LETTER_ADD_OPTION) {
        l.text = readText(r);
      }
      if (op === LETTER_VOTE) return l;
      if (n === 1 && (op === LETTER_DROP_OPTION || Boolean(l.text?.text))) return l;
      return undefined;
    }
    if (op === LETTER_MARKS) {
      l.done = readInts(r, BOARD_MAX_ITEMS * 4);
      l.undone = readInts(r, BOARD_MAX_ITEMS * 4);
      return l;
    }
    if (op === LETTER_APPEND) {
      const n = r.readInt32();
      if (n < 0 || n > BOARD_MAX_ITEMS) return undefined;
      for (let i = 0; i < n; i++) {
        const id = r.readInt32();
        const title = readText(r);
        if (title.text) l.items.push({ id, title });
      }
      return l;
    }
    if (op === LETTER_EDITION) {
      const tasks = unpackSpiderTasks(r.readByteArray());
      l.removed = readInts(r, BOARD_MAX_ITEMS * 4);
      if (!tasks) return undefined;
      l.tasks = tasks;
      return l;
    }
    return op === LETTER_CLOSE ? l : undefined;
  } catch {
    return undefined;
  }
}

// ---- SpiderExtras ----

export interface SpiderQuote {
  text: string;
  entities: TlMessageEntity[];
  offset: number;
}

export const FORWARD_FLAG_USERNAME = 1;

export function isSpiderForwardUsername(name: string | undefined): boolean {
  return Boolean(name && /^[A-Za-z0-9_]{1,32}$/.test(name));
}

export interface SpiderForward {
  fromId: bigint;
  fromName: string;
  date: number;
  channelPost: number;
  postAuthor: string;
  target: bigint;
  savedPeer: bigint;
  savedId: number;
  /** Optional public username (without "@") for click-to-open resolution on unknown peers. */
  username?: string;
}

export interface SpiderReplyFrom {
  fromId: bigint;
  fromName: string;
  date: number;
  chatId: bigint;
  messageId: number;
}

/** What a message for later says about itself. */
export interface SpiderLaterTag {
  /** What its author's devices name it with on the server while it waits there. Once it has gone out it opens nothing. */
  own: Uint8Array;
  /** Wire ids (hex) of the versions that came before this one, oldest first: of all of them only this one is shown. */
  before: string[];
}

export const LATER_OWN_BYTES = 32;
/** Older versions named by one message (the newest are kept). */
export const LATER_MAX_BEFORE = 32;

export function packLaterTag(later: SpiderLaterTag): Uint8Array {
  const before = later.before.slice(-LATER_MAX_BEFORE).map((hex) => fromHex(hex)!);
  // The number in front is reserved for flags
  return concatBytes(be32(0), later.own, ...before);
}

export function unpackLaterTag(value: Uint8Array): SpiderLaterTag | undefined {
  const rest = value.length - 4 - LATER_OWN_BYTES;
  if (rest < 0 || rest % WIRE_ID_BYTES !== 0 || rest / WIRE_ID_BYTES > LATER_MAX_BEFORE) return undefined;
  const before: string[] = [];
  for (let at = 4 + LATER_OWN_BYTES; at < value.length; at += WIRE_ID_BYTES) {
    before.push(toHex(value.subarray(at, at + WIRE_ID_BYTES)));
  }
  return { own: value.slice(4, 4 + LATER_OWN_BYTES), before };
}

export interface SpiderExtras {
  quote?: SpiderQuote;
  forward?: SpiderForward;
  replyFrom?: SpiderReplyFrom;
  groupId?: bigint;
  poll?: SpiderPoll;
  todo?: SpiderTasks;
  replyOption?: Uint8Array;
  replyTask?: number;
  sticker?: SpiderStickerInfo;
  noCopy?: SpiderNoCopyRule;
  confirmDevices?: SpiderNoCopyRule;
  part?: SpiderPart;
  /** Raw TL-serialized TL_iv.RichMessage bytes (validated & decoded via GramJS in UI layer). */
  richRaw?: Uint8Array;
  effect?: bigint;
  /** It was written for a set time (`engine/later.ts`). */
  later?: SpiderLaterTag;
}

export function isExtrasEmpty(e: SpiderExtras | undefined): boolean {
  if (!e) return true;
  return !e.quote && !e.forward && !e.replyFrom
    && (!e.groupId || e.groupId === 0n)
    && !e.sticker && !e.noCopy && !e.confirmDevices && !e.part && !e.richRaw
    && (!e.effect || e.effect === 0n)
    && !e.poll && !e.todo && !e.later
    && !e.replyOption && !e.replyTask;
}

export function packExtras(e: SpiderExtras): Uint8Array {
  const out = new TlWriter();
  const put = (tag: number, inner: TlWriter) => {
    out.writeInt32(tag).writeByteArray(inner.toByteArray());
  };
  if (e.quote) {
    const v = new TlWriter();
    v.writeInt32(e.quote.offset);
    const text = cut(e.quote.text, MAX_EXTRAS_TEXT);
    v.writeString(text);
    writeTlEntityVector(v, cleanEntities(e.quote.entities, text));
    put(TAG_QUOTE, v);
  }
  if (e.forward) {
    const v = new TlWriter();
    const rawUsername = e.forward.username?.replace(/^@/, '') ?? '';
    const named = e.forward.fromId !== 0n && isSpiderForwardUsername(rawUsername);
    v.writeInt32(named ? FORWARD_FLAG_USERNAME : 0);
    v.writeInt64(e.forward.target);
    v.writeInt64(e.forward.fromId);
    v.writeString(cut(e.forward.fromName, MAX_EXTRAS_NAME));
    v.writeInt32(e.forward.date);
    v.writeInt32(e.forward.channelPost);
    v.writeString(cut(e.forward.postAuthor, MAX_EXTRAS_NAME));
    v.writeInt64(e.forward.savedPeer);
    v.writeInt32(e.forward.savedId);
    if (named) {
      v.writeString(rawUsername);
    }
    put(TAG_FORWARD, v);
  }
  if (e.groupId && e.groupId !== 0n) {
    const v = new TlWriter().writeInt64(e.groupId);
    put(TAG_GROUP, v);
  }
  if (e.replyFrom) {
    const v = new TlWriter();
    v.writeInt32(0);
    v.writeInt64(e.replyFrom.fromId);
    v.writeString(cut(e.replyFrom.fromName, MAX_EXTRAS_NAME));
    v.writeInt32(e.replyFrom.date);
    v.writeInt64(e.replyFrom.chatId);
    v.writeInt32(e.replyFrom.messageId);
    put(TAG_REPLY_FROM, v);
  }
  if (e.replyTask || (e.replyOption && e.replyOption.length > 0)) {
    const v = new TlWriter();
    v.writeInt32(e.replyTask ?? 0);
    v.writeByteArray(e.replyOption ?? new Uint8Array(0));
    put(TAG_REPLY_ITEM, v);
  }
  if (e.sticker) {
    out.writeInt32(TAG_STICKER).writeByteArray(packStickerInfo(e.sticker));
  }
  if (e.noCopy) {
    out.writeInt32(TAG_NO_COPY).writeByteArray(packNoCopyRule(e.noCopy));
  }
  if (e.confirmDevices) {
    out.writeInt32(TAG_CONFIRM_DEVICES).writeByteArray(packNoCopyRule(e.confirmDevices));
  }
  if (e.part) {
    out.writeInt32(TAG_PART).writeByteArray(packPart(e.part));
  }
  if (e.richRaw) {
    out.writeInt32(TAG_RICH).writeByteArray(e.richRaw);
  }
  if (e.effect && e.effect !== 0n) {
    const v = new TlWriter().writeInt64(e.effect);
    put(TAG_EFFECT, v);
  }
  if (e.poll) {
    out.writeInt32(TAG_POLL).writeByteArray(packSpiderPoll(e.poll));
  }
  if (e.todo) {
    out.writeInt32(TAG_LIST).writeByteArray(packSpiderTasks(e.todo));
  }
  if (e.later) {
    out.writeInt32(TAG_LATER).writeByteArray(packLaterTag(e.later));
  }
  return out.toByteArray();
}

export function unpackExtras(bytes: Uint8Array | undefined): SpiderExtras {
  const e: SpiderExtras = {};
  if (!bytes || bytes.length === 0) return e;
  try {
    const r = new TlReader(bytes);
    while (r.remaining >= 8) {
      const tag = r.readInt32();
      const value = r.readByteArray();
      try {
        if (tag === TAG_POLL) {
          e.poll = unpackSpiderPoll(value);
        } else if (tag === TAG_LIST) {
          e.todo = unpackSpiderTasks(value);
        } else if (tag === TAG_STICKER) {
          e.sticker = unpackStickerInfo(value);
        } else if (tag === TAG_NO_COPY) {
          e.noCopy = unpackNoCopyRule(value);
        } else if (tag === TAG_CONFIRM_DEVICES) {
          e.confirmDevices = unpackNoCopyRule(value);
        } else if (tag === TAG_PART) {
          e.part = unpackPart(value);
        } else if (tag === TAG_RICH) {
          if (value.length > 0) e.richRaw = value;
        } else if (tag === TAG_LATER) {
          e.later = unpackLaterTag(value);
        } else if (tag === TAG_QUOTE) {
          const v = new TlReader(value);
          const offset = Math.max(0, v.readInt32());
          const text = cut(v.readString(), MAX_EXTRAS_TEXT);
          const entities = cleanEntities(readTlEntityVector(v), text);
          if (text) e.quote = { offset, text, entities };
        } else if (tag === TAG_FORWARD) {
          const v = new TlReader(value);
          const flags = v.readInt32();
          const fwd: SpiderForward = {
            target: v.readInt64(),
            fromId: v.readInt64(),
            fromName: cut(v.readString(), MAX_EXTRAS_NAME),
            date: Math.max(0, v.readInt32()),
            channelPost: Math.max(0, v.readInt32()),
            postAuthor: cut(v.readString(), MAX_EXTRAS_NAME),
            savedPeer: v.remaining >= 12 ? v.readInt64() : 0n,
            savedId: v.remaining >= 4 ? Math.max(0, v.readInt32()) : 0,
          };
          if ((flags & FORWARD_FLAG_USERNAME) !== 0 && v.remaining > 0) {
            try {
              const uname = v.readString();
              if (isSpiderForwardUsername(uname)) {
                fwd.username = uname;
              }
            } catch {
              // Message remains readable without username
            }
          }
          e.forward = fwd;
        } else if (tag === TAG_GROUP) {
          e.groupId = new TlReader(value).readInt64();
        } else if (tag === TAG_REPLY_FROM) {
          const v = new TlReader(value);
          v.readInt32();
          e.replyFrom = {
            fromId: v.readInt64(),
            fromName: cut(v.readString(), MAX_EXTRAS_NAME),
            date: v.readInt32(),
            chatId: v.readInt64(),
            messageId: v.readInt32(),
          };
        } else if (tag === TAG_REPLY_ITEM) {
          const v = new TlReader(value);
          const task = v.readInt32();
          const opt = v.readByteArray();
          if (task !== 0) e.replyTask = task;
          if (opt.length > 0 && opt.length <= 100) e.replyOption = opt;
        } else if (tag === TAG_EFFECT) {
          e.effect = new TlReader(value).readInt64();
        }
      } catch {
        // Unknown or malformed single tag is ignored, matching Android SpiderExtras.unpack
      }
    }
  } catch {
    // Stop cleanly on trailing data
  }
  return e;
}

// ---- Spidergram.Body ----

export type SpiderRef =
  | { type: 'wire'; wireId: Uint8Array }
  | { type: 'time'; sender: bigint; date: number };

export interface SpiderBody {
  text: string;
  entities: TlMessageEntity[];
  ref?: SpiderRef;
  extras: SpiderExtras;
  sent?: number;
}

export function packBody(
  text: string,
  entities: readonly TlMessageEntity[] = [],
  ref?: SpiderRef,
  extras?: SpiderExtras,
): Uint8Array {
  const w = new TlWriter();
  w.writeString(text);
  writeTlEntityVector(w, cleanEntities(entities, text));
  if (ref) {
    if (ref.type === 'wire') {
      w.writeInt32(REF_WIRE).writeByteArray(ref.wireId);
    } else {
      w.writeInt32(REF_TIME).writeInt64(ref.sender).writeInt32(ref.date);
    }
  }
  if (extras && !isExtrasEmpty(extras)) {
    w.writeInt32(EXTRAS_MAGIC).writeByteArray(packExtras(extras));
  }
  return w.toByteArray();
}

export function unpackBody(bytes: Uint8Array): SpiderBody {
  const r = new TlReader(bytes);
  const text = r.readString();
  const entities = cleanEntities(readTlEntityVector(r), text);
  const body: SpiderBody = {
    text,
    entities,
    extras: {},
  };
  while (r.remaining >= 8) {
    const type = r.readInt32();
    if (type === REF_WIRE) {
      const wireId = r.readByteArray();
      if (wireId.length === WIRE_ID_BYTES) {
        body.ref = { type: 'wire', wireId };
      }
    } else if (type === REF_TIME) {
      const sender = r.readInt64();
      const date = r.readInt32();
      if (sender !== 0n && date > 0) {
        body.ref = { type: 'time', sender, date };
      }
    } else if (type === EXTRAS_MAGIC) {
      body.extras = unpackExtras(r.readByteArray());
    } else if (type === PART_SENT) {
      body.sent = r.readInt32();
      break;
    } else {
      break;
    }
  }
  return body;
}

// ---- SpiderMedia.Descriptor ----

export interface SpiderMediaDescriptor {
  kind: number;
  flags: number;
  fileKey?: Uint8Array;
  plainSize: bigint;
  cipherSize: bigint;
  realSize: bigint; // -1n if not compressed
  w: number;
  h: number;
  sizeType: string;
  mime: string;
  attributes: TlDocumentAttribute[];
  preview?: Uint8Array;
  lat: number;
  lon: number;
  accuracy: number;
  title: string;
  address: string;
  provider: string;
  venueId: string;
  venueType: string;
  phone: string;
  firstName: string;
  lastName: string;
  vcard: string;
  userId: bigint;
  caption: string;
  entities: TlMessageEntity[];
  ref?: SpiderRef;
  extras: SpiderExtras;
  sticker?: SpiderStickerInfo;
  part?: SpiderPart;
}

export function hasDescriptorFile(kind: number): boolean {
  return kind === MEDIA_KIND_PHOTO || kind === MEDIA_KIND_DOCUMENT;
}

export function packMediaDescriptor(d: SpiderMediaDescriptor): Uint8Array {
  const w = new TlWriter();
  const hasFile = hasDescriptorFile(d.kind);
  w.writeInt32(hasFile && d.realSize >= 0n ? MEDIA_FORMAT_PACKED : MEDIA_FORMAT);
  w.writeInt32(d.kind);
  w.writeInt32(d.flags);
  if (hasFile) {
    if (!d.fileKey || d.fileKey.length !== SPIDER_FILE_KEY_BYTES) {
      throw new Error('missing fileKey');
    }
    w.writeByteArray(d.fileKey);
    w.writeInt64(d.plainSize);
    w.writeInt64(d.cipherSize);
    if (d.realSize >= 0n) {
      w.writeInt64(d.realSize);
    }
    if (d.kind === MEDIA_KIND_PHOTO) {
      w.writeInt32(d.w).writeInt32(d.h).writeString(d.sizeType || 'y');
    } else {
      w.writeString(d.mime);
      writeTlAttributeVector(w, d.attributes);
    }
    w.writeByteArray(d.preview ?? new Uint8Array(0));
  } else if (d.kind === MEDIA_KIND_GEO || d.kind === MEDIA_KIND_VENUE) {
    w.writeDouble(d.lat).writeDouble(d.lon).writeInt32(d.accuracy);
    if (d.kind === MEDIA_KIND_VENUE) {
      w.writeString(d.title)
        .writeString(d.address)
        .writeString(d.provider)
        .writeString(d.venueId)
        .writeString(d.venueType);
    }
  } else if (d.kind === MEDIA_KIND_CONTACT) {
    w.writeString(d.phone)
      .writeString(d.firstName)
      .writeString(d.lastName)
      .writeString(d.vcard)
      .writeInt64(d.userId);
  }
  const allExtras: SpiderExtras = { ...d.extras };
  if (d.sticker) allExtras.sticker = d.sticker;
  if (d.part) allExtras.part = d.part;
  w.writeByteArray(packBody(d.caption, d.entities, d.ref, allExtras));
  return w.toByteArray();
}

export function unpackMediaDescriptor(bytes: Uint8Array): SpiderMediaDescriptor | undefined {
  try {
    const r = new TlReader(bytes);
    const format = r.readInt32();
    if (format !== MEDIA_FORMAT && format !== MEDIA_FORMAT_PACKED) return undefined;
    const kind = r.readInt32();
    const flags = r.readInt32();
    const d: SpiderMediaDescriptor = {
      kind,
      flags,
      plainSize: 0n,
      cipherSize: 0n,
      realSize: -1n,
      w: 0,
      h: 0,
      sizeType: 'y',
      mime: '',
      attributes: [],
      lat: 0,
      lon: 0,
      accuracy: 0,
      title: '',
      address: '',
      provider: '',
      venueId: '',
      venueType: '',
      phone: '',
      firstName: '',
      lastName: '',
      vcard: '',
      userId: 0n,
      caption: '',
      entities: [],
      extras: {},
    };
    if (hasDescriptorFile(kind)) {
      const fileKey = r.readByteArray();
      const plainSize = r.readInt64();
      const cipherSize = r.readInt64();
      if (fileKey.length !== SPIDER_FILE_KEY_BYTES || plainSize < 0n
        || plainSize > MAX_FILE_SIZE || cipherSize !== encryptedFileLength(plainSize)) {
        return undefined;
      }
      d.fileKey = fileKey;
      d.plainSize = plainSize;
      d.cipherSize = cipherSize;
      if (format === MEDIA_FORMAT_PACKED) {
        const realSize = r.readInt64();
        if (realSize < 0n || realSize > MAX_FILE_SIZE) return undefined;
        d.realSize = realSize;
      }
      if (kind === MEDIA_KIND_PHOTO) {
        d.w = r.readInt32();
        d.h = r.readInt32();
        d.sizeType = r.readString();
        if (d.w < 0 || d.h < 0 || d.w > 20000 || d.h > 20000
          || d.sizeType.length !== 1 || !'iyxwmsabcdj'.includes(d.sizeType)) {
          return undefined;
        }
        if (d.sizeType === 'i' || d.sizeType === 'j') {
          d.sizeType = 'y';
        }
        if (d.cipherSize > 0x7fffffffn) return undefined;
      } else {
        d.mime = r.readString();
        if (d.mime.length > 128 || !d.mime.includes('/')) return undefined;
        const attrs = readTlAttributeVector(r);
        if (attrs.length > MAX_ATTRIBUTES) return undefined;
        d.attributes = attrs;
      }
      const preview = r.readByteArray();
      if (preview.length > 0 && preview.length <= MAX_PREVIEW
        && (preview[0] === 1 || (kind === MEDIA_KIND_DOCUMENT && preview[0] === 2))) {
        d.preview = preview;
      }
    } else if (kind === MEDIA_KIND_GEO || kind === MEDIA_KIND_VENUE) {
      d.lat = r.readDouble();
      d.lon = r.readDouble();
      d.accuracy = r.readInt32();
      if (!(Math.abs(d.lat) <= 90) || !(Math.abs(d.lon) <= 180)) return undefined;
      if (kind === MEDIA_KIND_VENUE) {
        d.title = r.readString();
        d.address = r.readString();
        d.provider = r.readString();
        d.venueId = r.readString();
        d.venueType = r.readString();
      }
    } else if (kind === MEDIA_KIND_CONTACT) {
      d.phone = r.readString();
      d.firstName = r.readString();
      d.lastName = r.readString();
      d.vcard = r.readString();
      d.userId = r.readInt64();
    } else {
      return undefined;
    }

    const body = unpackBody(r.readByteArray());
    d.caption = body.text;
    d.entities = body.entities;
    d.ref = body.ref;
    d.extras = body.extras;
    if (kind === MEDIA_KIND_DOCUMENT && body.extras.sticker) {
      d.sticker = body.extras.sticker;
    }
    if (body.extras.part) {
      const p = body.extras.part;
      if (kind === MEDIA_KIND_DOCUMENT && d.realSize < 0n && d.plainSize > 0n && d.plainSize <= p.total - p.offset) {
        d.part = p;
        // Strip non-filename attributes and preview, matching SpiderParts.of()
        const filenameAttr = d.attributes.find((a) => a.type === 'filename');
        d.attributes = filenameAttr ? [filenameAttr] : [];
        d.mime = 'application/octet-stream';
        d.preview = undefined;
      }
    }
    return d;
  } catch {
    return undefined;
  }
}
