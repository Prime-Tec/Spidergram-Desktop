/**
 * Minimal Telegram TL binary reader/writer compatible with Android SerializedData (808ec7f3)
 * and GramJS BinaryReader/BinaryWriter. Pure TypeScript, zero external dependencies.
 */
import { sliceBytes, utf8Decode, utf8Encode } from './bytes';

export const TL_VECTOR_CONSTRUCTOR = 0x1cb5c415;

// MessageEntity constructor IDs (verified against Android TLRPC.java 808ec7f3 & telegram-tt api.tl)
export const TL_ENTITY_UNKNOWN = 0xbb92ba95 | 0;
export const TL_ENTITY_MENTION = 0xfa04579d | 0;
export const TL_ENTITY_HASHTAG = 0x6f635b0d | 0;
export const TL_ENTITY_BOT_COMMAND = 0x6cef8ac7 | 0;
export const TL_ENTITY_URL = 0x6ed02538 | 0;
export const TL_ENTITY_EMAIL = 0x64e475c2 | 0;
export const TL_ENTITY_BOLD = 0xbd610bc9 | 0;
export const TL_ENTITY_ITALIC = 0x826f8b60 | 0;
export const TL_ENTITY_CODE = 0x28a20571 | 0;
export const TL_ENTITY_PRE = 0x73924be0 | 0;
export const TL_ENTITY_TEXT_URL = 0x76a6d327 | 0;
export const TL_ENTITY_MENTION_NAME = 0xdc7b1140 | 0;
export const TL_ENTITY_PHONE = 0x9b69e34b | 0;
export const TL_ENTITY_CASHTAG = 0x4c4e743f | 0;
export const TL_ENTITY_UNDERLINE = 0x9c4e7e8b | 0;
export const TL_ENTITY_STRIKE = 0xbf0693d4 | 0;
export const TL_ENTITY_BLOCKQUOTE = 0xf1ccaaac | 0;
export const TL_ENTITY_BLOCKQUOTE_OLD = 0x020df5d0 | 0;
export const TL_ENTITY_BANK_CARD = 0x761e6af4 | 0;
export const TL_ENTITY_SPOILER = 0x32ca960f | 0;
export const TL_ENTITY_CUSTOM_EMOJI = 0xc8cf05f8 | 0;
export const TL_ENTITY_FORMATTED_DATE = 0x904ac7c7 | 0;
export const TL_ENTITY_TON_ADDRESS = 0xfdabbfcd | 0;
export const TL_ENTITY_DIFF_INSERT = 0x71777116 | 0;
export const TL_ENTITY_DIFF_REPLACE = 0xc6c1e5a7 | 0;
export const TL_ENTITY_DIFF_DELETE = 0x0652c1c5 | 0;

// DocumentAttribute constructor IDs
export const TL_ATTR_IMAGE_SIZE = 0x6c37c15c | 0;
export const TL_ATTR_ANIMATED = 0x11b58939 | 0;
export const TL_ATTR_STICKER = 0x6319d612 | 0;
export const TL_ATTR_VIDEO = 0x43c57c48 | 0;
export const TL_ATTR_AUDIO = 0x9852f9c6 | 0;
export const TL_ATTR_FILENAME = 0x15590068 | 0;
export const TL_ATTR_CUSTOM_EMOJI = 0xfd1498f9 | 0;

// InputStickerSet constructor IDs (nested inside TL_documentAttributeSticker)
export const TL_INPUT_STICKER_SET_EMPTY = 0xffb62b95 | 0;
export const TL_INPUT_STICKER_SET_ID = 0x9de7a269 | 0;
export const TL_INPUT_STICKER_SET_SHORT_NAME = 0x861cc8a0 | 0;
export const TL_INPUT_STICKER_SET_ANIMATED_EMOJI = 0x28703c8 | 0;
export const TL_INPUT_STICKER_SET_DICE = 0xe67f520e | 0;
export const TL_INPUT_STICKER_SET_EMOJI_GEN = 0x4c4d4ce | 0;
export const TL_INPUT_STICKER_SET_EMOJI_DEF_STATUS = 0x29d0f5ee | 0;
export const TL_INPUT_STICKER_SET_PREMIUM_GIFTS = 0xc88b3b02 | 0;
export const TL_INPUT_STICKER_SET_EMOJI_DEF_TOPICS = 0x49748553 | 0;
export const TL_INPUT_STICKER_SET_EMOJI_CHANNEL_DEF = 0x49748553 | 0;
export const TL_INPUT_STICKER_SET_TON_GIFTS = 0x1cf671a0 | 0;

// MaskCoords constructor ID
export const TL_MASK_COORDS = 0xaed6dbb2 | 0;

export class TlWriter {
  private buf: Uint8Array;
  private view: DataView;
  private pos = 0;

  constructor(initialCapacity = 256) {
    this.buf = new Uint8Array(initialCapacity);
    this.view = new DataView(this.buf.buffer);
  }

  private ensure(extra: number): void {
    if (this.pos + extra <= this.buf.length) {
      return;
    }
    let nextCap = this.buf.length * 2;
    while (nextCap < this.pos + extra) {
      nextCap *= 2;
    }
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.pos), 0);
    this.buf = next;
    this.view = new DataView(this.buf.buffer);
  }

  writeInt32(v: number): this {
    this.ensure(4);
    this.view.setInt32(this.pos, v | 0, true);
    this.pos += 4;
    return this;
  }

  writeInt64(v: bigint): this {
    this.ensure(8);
    this.view.setBigInt64(this.pos, BigInt.asIntN(64, v), true);
    this.pos += 8;
    return this;
  }

  writeDouble(v: number): this {
    this.ensure(8);
    this.view.setFloat64(this.pos, v, true);
    this.pos += 8;
    return this;
  }

  writeByteArray(bytes: Uint8Array): this {
    const len = bytes.length;
    const head = len <= 253 ? 1 : 4;
    const pad = (4 - ((head + len) % 4)) % 4;
    this.ensure(head + len + pad);
    if (len <= 253) {
      this.buf[this.pos++] = len;
    } else {
      this.buf[this.pos++] = 254;
      this.buf[this.pos++] = len & 0xff;
      this.buf[this.pos++] = (len >>> 8) & 0xff;
      this.buf[this.pos++] = (len >>> 16) & 0xff;
    }
    this.buf.set(bytes, this.pos);
    this.pos += len;
    for (let i = 0; i < pad; i++) {
      this.buf[this.pos++] = 0;
    }
    return this;
  }

  writeString(s: string): this {
    return this.writeByteArray(utf8Encode(s));
  }

  writeRaw(bytes: Uint8Array): this {
    this.ensure(bytes.length);
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
    return this;
  }

  toByteArray(): Uint8Array {
    return sliceBytes(this.buf, 0, this.pos);
  }
}

export class TlReader {
  private readonly buf: Uint8Array;
  private readonly view: DataView;
  private pos = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get position(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  readInt32(): number {
    if (this.pos + 4 > this.buf.length) {
      throw new RangeError('TL EOF int32');
    }
    const v = this.view.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }

  readInt64(): bigint {
    if (this.pos + 8 > this.buf.length) {
      throw new RangeError('TL EOF int64');
    }
    const v = this.view.getBigInt64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readDouble(): number {
    if (this.pos + 8 > this.buf.length) {
      throw new RangeError('TL EOF double');
    }
    const v = this.view.getFloat64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readByteArray(): Uint8Array {
    if (this.pos >= this.buf.length) {
      throw new RangeError('TL EOF bytes');
    }
    const first = this.buf[this.pos++];
    let len: number;
    let head: number;
    if (first < 254) {
      len = first;
      head = 1;
    } else if (first === 254) {
      if (this.pos + 3 > this.buf.length) {
        throw new RangeError('TL EOF bytes len');
      }
      len = this.buf[this.pos] | (this.buf[this.pos + 1] << 8) | (this.buf[this.pos + 2] << 16);
      this.pos += 3;
      head = 4;
    } else {
      throw new RangeError('TL bad bytes prefix 255');
    }
    const pad = (4 - ((head + len) % 4)) % 4;
    if (this.pos + len + pad > this.buf.length) {
      throw new RangeError('TL EOF bytes body');
    }
    const out = sliceBytes(this.buf, this.pos, len);
    this.pos += len + pad;
    return out;
  }

  readString(): string {
    return utf8Decode(this.readByteArray());
  }
}

export type TlMessageEntity =
  | { type: 'unknown' | 'mention' | 'hashtag' | 'botCommand' | 'url' | 'email' | 'bold' | 'italic' | 'code' | 'phone' | 'cashtag' | 'underline' | 'strike' | 'bankCard' | 'spoiler' | 'tonAddress' | 'diffInsert' | 'diffDelete'; offset: number; length: number }
  | { type: 'pre'; offset: number; length: number; language: string }
  | { type: 'textUrl'; offset: number; length: number; url: string }
  | { type: 'mentionName'; offset: number; length: number; userId: bigint }
  | { type: 'blockquote'; offset: number; length: number; collapsed?: boolean }
  | { type: 'customEmoji'; offset: number; length: number; documentId: bigint }
  | { type: 'formattedDate'; offset: number; length: number; date: number; flags: number }
  | { type: 'diffReplace'; offset: number; length: number; oldText: string };

const SIMPLE_ENTITY_CONSTRUCTORS: Record<string, number> = {
  unknown: TL_ENTITY_UNKNOWN,
  mention: TL_ENTITY_MENTION,
  hashtag: TL_ENTITY_HASHTAG,
  botCommand: TL_ENTITY_BOT_COMMAND,
  url: TL_ENTITY_URL,
  email: TL_ENTITY_EMAIL,
  bold: TL_ENTITY_BOLD,
  italic: TL_ENTITY_ITALIC,
  code: TL_ENTITY_CODE,
  phone: TL_ENTITY_PHONE,
  cashtag: TL_ENTITY_CASHTAG,
  underline: TL_ENTITY_UNDERLINE,
  strike: TL_ENTITY_STRIKE,
  bankCard: TL_ENTITY_BANK_CARD,
  spoiler: TL_ENTITY_SPOILER,
  tonAddress: TL_ENTITY_TON_ADDRESS,
  diffInsert: TL_ENTITY_DIFF_INSERT,
  diffDelete: TL_ENTITY_DIFF_DELETE,
};

const CONSTRUCTOR_TO_SIMPLE_ENTITY = new Map<number, TlMessageEntity['type']>(
  Object.entries(SIMPLE_ENTITY_CONSTRUCTORS).map(([k, v]) => [v, k as TlMessageEntity['type']]),
);

export function writeTlMessageEntity(w: TlWriter, e: TlMessageEntity): void {
  const simple = SIMPLE_ENTITY_CONSTRUCTORS[e.type];
  if (simple !== undefined) {
    w.writeInt32(simple).writeInt32(e.offset).writeInt32(e.length);
    return;
  }
  switch (e.type) {
    case 'pre':
      w.writeInt32(TL_ENTITY_PRE).writeInt32(e.offset).writeInt32(e.length).writeString(e.language);
      return;
    case 'textUrl':
      w.writeInt32(TL_ENTITY_TEXT_URL).writeInt32(e.offset).writeInt32(e.length).writeString(e.url);
      return;
    case 'mentionName':
      w.writeInt32(TL_ENTITY_MENTION_NAME).writeInt32(e.offset).writeInt32(e.length).writeInt64(e.userId);
      return;
    case 'blockquote':
      w.writeInt32(TL_ENTITY_BLOCKQUOTE).writeInt32(e.collapsed ? 1 : 0).writeInt32(e.offset).writeInt32(e.length);
      return;
    case 'customEmoji':
      w.writeInt32(TL_ENTITY_CUSTOM_EMOJI).writeInt32(e.offset).writeInt32(e.length).writeInt64(e.documentId);
      return;
    case 'formattedDate':
      w.writeInt32(TL_ENTITY_FORMATTED_DATE).writeInt32(e.flags).writeInt32(e.offset).writeInt32(e.length).writeInt32(e.date);
      return;
    case 'diffReplace':
      w.writeInt32(TL_ENTITY_DIFF_REPLACE).writeInt32(e.offset).writeInt32(e.length).writeString(e.oldText);
      return;
    default:
      throw new Error(`Unsupported entity type ${(e as { type: string }).type}`);
  }
}

export function readTlMessageEntity(r: TlReader): TlMessageEntity | undefined {
  const ctor = r.readInt32();
  const simple = CONSTRUCTOR_TO_SIMPLE_ENTITY.get(ctor);
  if (simple !== undefined) {
    const offset = r.readInt32();
    const length = r.readInt32();
    return { type: simple, offset, length } as TlMessageEntity;
  }
  if (ctor === TL_ENTITY_PRE) {
    return {
      type: 'pre', offset: r.readInt32(), length: r.readInt32(), language: r.readString(),
    };
  }
  if (ctor === TL_ENTITY_TEXT_URL) {
    return {
      type: 'textUrl', offset: r.readInt32(), length: r.readInt32(), url: r.readString(),
    };
  }
  if (ctor === TL_ENTITY_MENTION_NAME) {
    return {
      type: 'mentionName', offset: r.readInt32(), length: r.readInt32(), userId: r.readInt64(),
    };
  }
  if (ctor === TL_ENTITY_BLOCKQUOTE) {
    const flags = r.readInt32();
    return {
      type: 'blockquote', collapsed: (flags & 1) !== 0, offset: r.readInt32(), length: r.readInt32(),
    };
  }
  if (ctor === TL_ENTITY_BLOCKQUOTE_OLD) {
    return {
      type: 'blockquote', collapsed: false, offset: r.readInt32(), length: r.readInt32(),
    };
  }
  if (ctor === TL_ENTITY_CUSTOM_EMOJI) {
    return {
      type: 'customEmoji', offset: r.readInt32(), length: r.readInt32(), documentId: r.readInt64(),
    };
  }
  if (ctor === TL_ENTITY_FORMATTED_DATE) {
    const flags = r.readInt32();
    return {
      type: 'formattedDate', flags, offset: r.readInt32(), length: r.readInt32(), date: r.readInt32(),
    };
  }
  if (ctor === TL_ENTITY_DIFF_REPLACE) {
    return {
      type: 'diffReplace', offset: r.readInt32(), length: r.readInt32(), oldText: r.readString(),
    };
  }
  throw new Error(`Unknown MessageEntity constructor 0x${(ctor >>> 0).toString(16)}`);
}

export function writeTlEntityVector(w: TlWriter, entities: readonly TlMessageEntity[]): void {
  w.writeInt32(TL_VECTOR_CONSTRUCTOR).writeInt32(entities.length);
  for (const e of entities) {
    writeTlMessageEntity(w, e);
  }
}

export function readTlEntityVector(r: TlReader): TlMessageEntity[] {
  const magic = r.readInt32();
  if (magic !== TL_VECTOR_CONSTRUCTOR) {
    throw new Error(`Expected vector magic, got 0x${(magic >>> 0).toString(16)}`);
  }
  const count = r.readInt32();
  if (count < 0 || count > 4096) {
    throw new Error(`Bad entity vector count ${count}`);
  }
  const out: TlMessageEntity[] = [];
  for (let i = 0; i < count; i++) {
    const e = readTlMessageEntity(r);
    if (e) {
      out.push(e);
    }
  }
  return out;
}

export type TlInputStickerSet =
  | { type: 'empty' }
  | { type: 'id'; id: bigint; accessHash: bigint }
  | { type: 'shortName'; shortName: string }
  | { type: 'dice'; emoticon: string }
  | { type: 'other'; ctor: number };

export type TlDocumentAttribute =
  | { type: 'imageSize'; w: number; h: number }
  | { type: 'animated' }
  | { type: 'filename'; fileName: string }
  | {
    type: 'sticker';
    mask?: boolean;
    alt: string;
    stickerset: TlInputStickerSet;
    maskCoords?: { n: number; x: number; y: number; zoom: number };
  }
  | {
    type: 'video';
    roundMessage?: boolean;
    supportsStreaming?: boolean;
    nosound?: boolean;
    duration: number;
    w: number;
    h: number;
    preloadPrefixSize?: number;
    videoStartTs?: number;
    videoCodec?: string;
  }
  | {
    type: 'audio';
    voice?: boolean;
    duration: number;
    title?: string;
    performer?: string;
    waveform?: Uint8Array;
  };

function writeInputStickerSet(w: TlWriter, s: TlInputStickerSet): void {
  if (s.type === 'id') {
    w.writeInt32(TL_INPUT_STICKER_SET_ID).writeInt64(s.id).writeInt64(s.accessHash);
  } else if (s.type === 'shortName') {
    w.writeInt32(TL_INPUT_STICKER_SET_SHORT_NAME).writeString(s.shortName);
  } else if (s.type === 'dice') {
    w.writeInt32(TL_INPUT_STICKER_SET_DICE).writeString(s.emoticon);
  } else {
    w.writeInt32(TL_INPUT_STICKER_SET_EMPTY);
  }
}

function readInputStickerSet(r: TlReader): TlInputStickerSet {
  const ctor = r.readInt32();
  if (ctor === TL_INPUT_STICKER_SET_EMPTY) {
    return { type: 'empty' };
  }
  if (ctor === TL_INPUT_STICKER_SET_ID) {
    return { type: 'id', id: r.readInt64(), accessHash: r.readInt64() };
  }
  if (ctor === TL_INPUT_STICKER_SET_SHORT_NAME) {
    return { type: 'shortName', shortName: r.readString() };
  }
  if (ctor === TL_INPUT_STICKER_SET_DICE) {
    return { type: 'dice', emoticon: r.readString() };
  }
  return { type: 'other', ctor };
}

export function writeTlDocumentAttribute(w: TlWriter, a: TlDocumentAttribute): void {
  switch (a.type) {
    case 'imageSize':
      w.writeInt32(TL_ATTR_IMAGE_SIZE).writeInt32(a.w).writeInt32(a.h);
      return;
    case 'animated':
      w.writeInt32(TL_ATTR_ANIMATED);
      return;
    case 'filename':
      w.writeInt32(TL_ATTR_FILENAME).writeString(a.fileName);
      return;
    case 'sticker': {
      let flags = 0;
      if (a.mask) flags |= 2;
      if (a.maskCoords) flags |= 1;
      w.writeInt32(TL_ATTR_STICKER).writeInt32(flags).writeString(a.alt);
      writeInputStickerSet(w, a.stickerset);
      if (a.maskCoords) {
        w.writeInt32(TL_MASK_COORDS)
          .writeInt32(a.maskCoords.n)
          .writeDouble(a.maskCoords.x)
          .writeDouble(a.maskCoords.y)
          .writeDouble(a.maskCoords.zoom);
      }
      return;
    }
    case 'video': {
      let flags = 0;
      if (a.roundMessage) flags |= 1;
      if (a.supportsStreaming) flags |= 2;
      if (a.preloadPrefixSize !== undefined) flags |= 4;
      if (a.nosound) flags |= 8;
      if (a.videoStartTs !== undefined) flags |= 16;
      if (a.videoCodec !== undefined) flags |= 32;
      w.writeInt32(TL_ATTR_VIDEO)
        .writeInt32(flags)
        .writeDouble(a.duration)
        .writeInt32(a.w)
        .writeInt32(a.h);
      if (a.preloadPrefixSize !== undefined) w.writeInt32(a.preloadPrefixSize);
      if (a.videoStartTs !== undefined) w.writeDouble(a.videoStartTs);
      if (a.videoCodec !== undefined) w.writeString(a.videoCodec);
      return;
    }
    case 'audio': {
      let flags = 0;
      if (a.title !== undefined) flags |= 1;
      if (a.performer !== undefined) flags |= 2;
      if (a.waveform !== undefined) flags |= 4;
      if (a.voice) flags |= 1024;
      w.writeInt32(TL_ATTR_AUDIO).writeInt32(flags).writeInt32(a.duration);
      if (a.title !== undefined) w.writeString(a.title);
      if (a.performer !== undefined) w.writeString(a.performer);
      if (a.waveform !== undefined) w.writeByteArray(a.waveform);
      return;
    }
  }
}

export function readTlDocumentAttribute(r: TlReader): TlDocumentAttribute | undefined {
  const ctor = r.readInt32();
  if (ctor === TL_ATTR_IMAGE_SIZE) {
    return { type: 'imageSize', w: r.readInt32(), h: r.readInt32() };
  }
  if (ctor === TL_ATTR_ANIMATED) {
    return { type: 'animated' };
  }
  if (ctor === TL_ATTR_FILENAME) {
    return { type: 'filename', fileName: r.readString() };
  }
  if (ctor === TL_ATTR_STICKER) {
    const flags = r.readInt32();
    const alt = r.readString();
    const stickerset = readInputStickerSet(r);
    let maskCoords: { n: number; x: number; y: number; zoom: number } | undefined;
    if ((flags & 1) !== 0) {
      r.readInt32(); // TL_MASK_COORDS
      maskCoords = {
        n: r.readInt32(),
        x: r.readDouble(),
        y: r.readDouble(),
        zoom: r.readDouble(),
      };
    }
    return {
      type: 'sticker', mask: (flags & 2) !== 0, alt, stickerset, maskCoords,
    };
  }
  if (ctor === TL_ATTR_VIDEO) {
    const flags = r.readInt32();
    const duration = r.readDouble();
    const w = r.readInt32();
    const h = r.readInt32();
    const preloadPrefixSize = (flags & 4) !== 0 ? r.readInt32() : undefined;
    const videoStartTs = (flags & 16) !== 0 ? r.readDouble() : undefined;
    const videoCodec = (flags & 32) !== 0 ? r.readString() : undefined;
    return {
      type: 'video',
      roundMessage: (flags & 1) !== 0,
      supportsStreaming: false, // stripped per SpiderMedia.cleanAttributes
      nosound: (flags & 8) !== 0,
      duration,
      w,
      h,
      preloadPrefixSize: preloadPrefixSize ? 0 : undefined,
      videoStartTs,
      videoCodec,
    };
  }
  if (ctor === TL_ATTR_AUDIO) {
    const flags = r.readInt32();
    const duration = r.readInt32();
    const title = (flags & 1) !== 0 ? r.readString() : undefined;
    const performer = (flags & 2) !== 0 ? r.readString() : undefined;
    const waveform = (flags & 4) !== 0 ? r.readByteArray() : undefined;
    return {
      type: 'audio',
      voice: (flags & 1024) !== 0,
      duration,
      title,
      performer,
      waveform,
    };
  }
  if (ctor === TL_ATTR_CUSTOM_EMOJI) {
    r.readInt32(); // flags
    r.readString(); // alt
    readInputStickerSet(r);
    return undefined;
  }
  throw new Error(`Unknown DocumentAttribute constructor 0x${(ctor >>> 0).toString(16)}`);
}

export function writeTlAttributeVector(w: TlWriter, attrs: readonly TlDocumentAttribute[]): void {
  w.writeInt32(TL_VECTOR_CONSTRUCTOR).writeInt32(attrs.length);
  for (const a of attrs) {
    writeTlDocumentAttribute(w, a);
  }
}

export function readTlAttributeVector(r: TlReader): TlDocumentAttribute[] {
  const magic = r.readInt32();
  if (magic !== TL_VECTOR_CONSTRUCTOR) {
    throw new Error(`Expected vector magic, got 0x${(magic >>> 0).toString(16)}`);
  }
  const count = r.readInt32();
  if (count < 0 || count > 64) {
    throw new Error(`Bad attribute vector count ${count}`);
  }
  const out: TlDocumentAttribute[] = [];
  for (let i = 0; i < count; i++) {
    const a = readTlDocumentAttribute(r);
    if (a) {
      out.push(a);
    }
  }
  return out;
}
