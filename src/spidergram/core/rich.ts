/**
 * Pure TL codec for Telegram RichMessage (TL_iv.RichMessage) compatible with Android SpiderRich.java (808ec7f3).
 *
 * Zero GramJS runtime dependencies: keeps the main-thread bundle lightweight and works in Node/Vitest.
 * Strictly enforces the Android SpiderRich.fits allowlist: no external photos/videos/documents/maps/embeds/
 * TextImage or bot callback buttons may pass decoding or encoding, ensuring a decrypted message can never
 * make the desktop client contact Telegram servers for external media.
 */
import type {
  ApiInlineButtonAction,
  ApiInputRichMessage,
  ApiPageBlock,
  ApiPageListItem,
  ApiPageListOrderedItem,
  ApiPageTableCell,
  ApiPageTableRow,
  ApiRichButton,
  ApiRichButtonStyle,
  ApiRichMessage,
  ApiRichText,
} from '../../api/types';
import { TlReader, TlWriter } from './tl';

const TL_VECTOR = 0x1cb5c415 | 0;

const MAX_BLOCKS = 1000;
const MAX_DEPTH = 40;
const MAX_COLUMNS = 40;

// ---- TL constructor IDs (verified against api.tl & Android 808ec7f3 TL_iv.java) ----
const ID_RICH_MESSAGE = 0xbaf39d8b | 0;

// RichText
const ID_TEXT_EMPTY = 0xdc3d824f | 0;
const ID_TEXT_PLAIN = 0x744694e0 | 0;
const ID_TEXT_BOLD = 0x6724abc4 | 0;
const ID_TEXT_ITALIC = 0xd912a59c | 0;
const ID_TEXT_UNDERLINE = 0xc12622c4 | 0;
const ID_TEXT_STRIKE = 0x9bf8bb95 | 0;
const ID_TEXT_FIXED = 0x6c3f19b9 | 0;
const ID_TEXT_URL = 0x3c2884c1 | 0;
const ID_TEXT_EMAIL = 0xde5a0dd6 | 0;
const ID_TEXT_CONCAT = 0x7e6260d7 | 0;
const ID_TEXT_SUBSCRIPT = 0xed6a8504 | 0;
const ID_TEXT_SUPERSCRIPT = 0xc7fb5e01 | 0;
const ID_TEXT_MARKED = 0x034b8621 | 0;
const ID_TEXT_PHONE = 0x1ccb966a | 0;
const ID_TEXT_ANCHOR = 0x35553762 | 0;
const ID_TEXT_MATH = 0x9d2eac97 | 0;
const ID_TEXT_CUSTOM_EMOJI = 0xa26156c0 | 0;
const ID_TEXT_SPOILER = 0x4c2a5d62 | 0;
const ID_TEXT_MENTION = 0xcd24cf44 | 0;
const ID_TEXT_HASHTAG = 0x519524ea | 0;
const ID_TEXT_BOT_COMMAND = 0x02ff29d3 | 0;
const ID_TEXT_CASHTAG = 0x7b9e1801 | 0;
const ID_TEXT_AUTO_URL = 0xac6a83aa | 0;
const ID_TEXT_AUTO_EMAIL = 0xc556a45d | 0;
const ID_TEXT_AUTO_PHONE = 0x24c26789 | 0;
const ID_TEXT_BANK_CARD = 0xb956812d | 0;
const ID_TEXT_MENTION_NAME = 0x01a9fbfc | 0;
const ID_TEXT_DATE = 0xa5b45e2b | 0;
const ID_TEXT_DIFF = 0x9686cb50 | 0;
const ID_TEXT_BUTTON = 0xafc79cd6 | 0;
const ID_TEXT_TON_ADDRESS = 0x3cd2a36a | 0;

// PageBlock (text-only allowlist matching SpiderRich.fits)
const ID_BLOCK_TITLE = 0x70abc3fd | 0;
const ID_BLOCK_SUBTITLE = 0x8ffa9a1f | 0;
const ID_BLOCK_AUTHOR_DATE = 0xbaafe5e0 | 0;
const ID_BLOCK_HEADER = 0xbfd064ec | 0;
const ID_BLOCK_SUBHEADER = 0xf12bb6e1 | 0;
const ID_BLOCK_PARAGRAPH = 0x467a0766 | 0;
const ID_BLOCK_PREFORMATTED = 0xc070d93e | 0;
const ID_BLOCK_FOOTER = 0x48870999 | 0;
const ID_BLOCK_DIVIDER = 0xdb20b188 | 0;
const ID_BLOCK_ANCHOR = 0xce0d37b0 | 0;
const ID_BLOCK_LIST = 0xe4e88011 | 0;
const ID_BLOCK_BLOCKQUOTE = 0x66d1670b | 0;
const ID_BLOCK_PULLQUOTE = 0x4f4456d3 | 0;
const ID_BLOCK_KICKER = 0x1e148390 | 0;
const ID_BLOCK_TABLE = 0xbf4dea82 | 0;
const ID_BLOCK_ORDERED_LIST = 0x1fd6f6c1 | 0;
const ID_BLOCK_DETAILS = 0x76768bed | 0;
const ID_BLOCK_H1 = 0xbaff072f | 0;
const ID_BLOCK_H2 = 0x096b2aec | 0;
const ID_BLOCK_H3 = 0x67e731ad | 0;
const ID_BLOCK_H4 = 0xb532772b | 0;
const ID_BLOCK_H5 = 0xdbbe6c6a | 0;
const ID_BLOCK_H6 = 0x682a41a9 | 0;
const ID_BLOCK_MATH = 0x59080c20 | 0;
const ID_BLOCK_THINKING = 0x3c29a3e2 | 0;
const ID_BLOCK_BLOCKQUOTE_BLOCKS = 0x2613f896 | 0;
const ID_BLOCK_BUTTON_ROW = 0x6d640318 | 0;

// Helpers
const ID_PAGE_LIST_ITEM_TEXT = 0x2f58683c | 0;
const ID_PAGE_LIST_ITEM_BLOCKS = 0x63ca67aa | 0;
const ID_PAGE_LIST_ORDERED_TEXT = 0x15031189 | 0;
const ID_PAGE_LIST_ORDERED_BLOCKS = 0x8ff2d5f0 | 0;
const ID_PAGE_TABLE_ROW = 0xe0c0c5e5 | 0;
const ID_PAGE_TABLE_CELL = 0x34566b6a | 0;
const ID_PAGE_BUTTON = 0x692a5488 | 0;
const ID_RICH_BUTTON_STYLE = 0x03c610bd | 0;

// Safe InlineButtonType allowlist (URL, Copy, UserProfile only — never bot callbacks/webviews/buy)
const ID_BTN_URL = 0xeca4f8d4 | 0;
const ID_BTN_COPY = 0xb41d3272 | 0;
const ID_BTN_USER_PROFILE = 0x3fa33fcf | 0;

interface Counter {
  n: number;
}

function readVectorHeader(r: TlReader): number {
  const magic = r.readInt32();
  if (magic !== TL_VECTOR) throw new Error('Expected TL vector');
  const count = r.readInt32();
  if (count < 0 || count > MAX_BLOCKS) throw new Error('Invalid vector length');
  return count;
}

function readButtonActionSafe(r: TlReader): ApiInlineButtonAction {
  const ctor = r.readInt32();
  if (ctor === ID_BTN_URL) {
    return { type: 'url', url: r.readString() };
  }
  if (ctor === ID_BTN_COPY) {
    return { type: 'copy', copyText: r.readString() };
  }
  if (ctor === ID_BTN_USER_PROFILE) {
    return { type: 'userProfile', userId: r.readInt64().toString() };
  }
  throw new Error('Disallowed button action in SpiderRich');
}

function readButtonStyle(r: TlReader): ApiRichButtonStyle {
  const ctor = r.readInt32();
  if (ctor !== ID_RICH_BUTTON_STYLE) throw new Error('Expected RichButtonStyle');
  const flags = r.readInt32();
  return {
    type: (flags & 1) !== 0 ? 'primary' : (flags & 2) !== 0 ? 'destructive' : (flags & 4) !== 0 ? 'success' : undefined,
    isLink: (flags & 8) !== 0 || undefined,
  };
}

function readRichTextSafe(r: TlReader, depth: number, counter: Counter): ApiRichText {
  if (depth > MAX_DEPTH || ++counter.n > MAX_BLOCKS * 4) throw new Error('RichText limit');
  const ctor = r.readInt32();
  switch (ctor) {
    case ID_TEXT_EMPTY:
      return { type: 'empty' };
    case ID_TEXT_PLAIN:
      return { type: 'plain', text: r.readString() };
    case ID_TEXT_BOLD:
      return { type: 'bold', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_ITALIC:
      return { type: 'italic', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_UNDERLINE:
      return { type: 'underline', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_STRIKE:
      return { type: 'strike', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_FIXED:
      return { type: 'fixed', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_SUBSCRIPT:
      return { type: 'subscript', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_SUPERSCRIPT:
      return { type: 'superscript', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_MARKED:
      return { type: 'marked', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_SPOILER:
      return { type: 'spoiler', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_MENTION:
      return { type: 'mention', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_HASHTAG:
      return { type: 'hashtag', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_BOT_COMMAND:
      return { type: 'botCommand', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_CASHTAG:
      return { type: 'cashtag', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_AUTO_URL:
      return { type: 'autoUrl', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_AUTO_EMAIL:
      return { type: 'autoEmail', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_AUTO_PHONE:
      return { type: 'autoPhone', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_BANK_CARD:
      return { type: 'bankCard', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_TON_ADDRESS:
      return { type: 'tonAddress', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_TEXT_URL: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const url = r.readString();
      const webpageId = r.readInt64();
      return { type: 'url', text, url, webPageId: webpageId !== 0n ? webpageId.toString() : undefined };
    }
    case ID_TEXT_EMAIL: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const email = r.readString();
      return { type: 'email', text, email };
    }
    case ID_TEXT_PHONE: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const phone = r.readString();
      return { type: 'phone', text, phone };
    }
    case ID_TEXT_ANCHOR: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const name = r.readString();
      return { type: 'anchor', text, name };
    }
    case ID_TEXT_MATH:
      return { type: 'math', source: r.readString() };
    case ID_TEXT_CUSTOM_EMOJI: {
      const documentId = r.readInt64();
      const alt = r.readString();
      return { type: 'customEmoji', documentId: documentId.toString(), alt };
    }
    case ID_TEXT_MENTION_NAME: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const userId = r.readInt64();
      return { type: 'mentionName', text, userId: userId.toString() };
    }
    case ID_TEXT_DATE: {
      const flags = r.readInt32();
      const text = readRichTextSafe(r, depth + 1, counter);
      const date = r.readInt32();
      return {
        type: 'date',
        text,
        date,
        relative: (flags & 1) !== 0 || undefined,
        shortTime: (flags & 2) !== 0 || undefined,
        longTime: (flags & 4) !== 0 || undefined,
        shortDate: (flags & 8) !== 0 || undefined,
        longDate: (flags & 16) !== 0 || undefined,
        dayOfWeek: (flags & 32) !== 0 || undefined,
      };
    }
    case ID_TEXT_DIFF: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const oldText = readRichTextSafe(r, depth + 1, counter);
      // Render new text (matching Android SpiderRich fallback); Web A ApiRichText has no diff variant
      return text.type === 'empty' ? oldText : text;
    }
    case ID_TEXT_CONCAT: {
      const n = readVectorHeader(r);
      const texts: ApiRichText[] = [];
      for (let i = 0; i < n; i++) texts.push(readRichTextSafe(r, depth + 1, counter));
      return { type: 'concat', texts };
    }
    case ID_TEXT_BUTTON: {
      const flags = r.readInt32();
      const text = readRichTextSafe(r, depth + 1, counter);
      const action = readButtonActionSafe(r);
      const style = (flags & 1) !== 0 ? readButtonStyle(r) : undefined;
      return { type: 'button', text, action, style };
    }
    default:
      throw new Error(`Disallowed RichText ctor 0x${(ctor >>> 0).toString(16)}`);
  }
}

function readPageBlocksSafe(r: TlReader, depth: number, counter: Counter): ApiPageBlock[] {
  if (depth > MAX_DEPTH) throw new Error('RichMessage depth limit');
  const count = readVectorHeader(r);
  const out: ApiPageBlock[] = [];
  for (let i = 0; i < count; i++) {
    out.push(readPageBlockSafe(r, depth + 1, counter));
  }
  return out;
}

function readPageBlockSafe(r: TlReader, depth: number, counter: Counter): ApiPageBlock {
  if (depth > MAX_DEPTH || ++counter.n > MAX_BLOCKS) throw new Error('PageBlock limit');
  const ctor = r.readInt32();
  switch (ctor) {
    case ID_BLOCK_DIVIDER:
      return { type: 'divider' };
    case ID_BLOCK_ANCHOR:
      return { type: 'anchor', name: r.readString() };
    case ID_BLOCK_MATH:
      return { type: 'math', source: r.readString() };
    case ID_BLOCK_TITLE:
      return { type: 'title', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_SUBTITLE:
      return { type: 'subtitle', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_HEADER:
      return { type: 'header', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_SUBHEADER:
      return { type: 'subheader', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_PARAGRAPH:
      return { type: 'paragraph', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_FOOTER:
      return { type: 'footer', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_KICKER:
      return { type: 'kicker', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_H1:
      return { type: 'heading1', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_H2:
      return { type: 'heading2', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_H3:
      return { type: 'heading3', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_H4:
      return { type: 'heading4', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_H5:
      return { type: 'heading5', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_H6:
      return { type: 'heading6', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_THINKING:
      return { type: 'thinking', text: readRichTextSafe(r, depth + 1, counter) };
    case ID_BLOCK_PREFORMATTED: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const language = r.readString();
      return { type: 'preformatted', text, language };
    }
    case ID_BLOCK_AUTHOR_DATE: {
      const author = readRichTextSafe(r, depth + 1, counter);
      const publishedDate = r.readInt32();
      return { type: 'authorDate', author, publishedDate };
    }
    case ID_BLOCK_BLOCKQUOTE: {
      const flags = r.readInt32();
      const text = readRichTextSafe(r, depth + 1, counter);
      const caption = readRichTextSafe(r, depth + 1, counter);
      return { type: 'blockquote', text, caption, canCollapse: (flags & 1) !== 0 || undefined };
    }
    case ID_BLOCK_PULLQUOTE: {
      const text = readRichTextSafe(r, depth + 1, counter);
      const caption = readRichTextSafe(r, depth + 1, counter);
      return { type: 'pullquote', text, caption };
    }
    case ID_BLOCK_BLOCKQUOTE_BLOCKS: {
      const flags = r.readInt32();
      const blocks = readPageBlocksSafe(r, depth + 1, counter);
      const caption = readRichTextSafe(r, depth + 1, counter);
      return { type: 'blockquoteBlocks', blocks, caption, canCollapse: (flags & 1) !== 0 || undefined };
    }
    case ID_BLOCK_DETAILS: {
      const flags = r.readInt32();
      const blocks = readPageBlocksSafe(r, depth + 1, counter);
      const title = readRichTextSafe(r, depth + 1, counter);
      return { type: 'details', blocks, title, isOpen: (flags & 1) !== 0 || undefined };
    }
    case ID_BLOCK_LIST: {
      const n = readVectorHeader(r);
      const items: ApiPageListItem[] = [];
      for (let i = 0; i < n; i++) {
        if (++counter.n > MAX_BLOCKS) throw new Error('List limit');
        const ic = r.readInt32();
        const flags = r.readInt32();
        const isCheckbox = (flags & 1) !== 0 || undefined;
        const isChecked = (flags & 2) !== 0 || undefined;
        if (ic === ID_PAGE_LIST_ITEM_TEXT) {
          items.push({ type: 'text', text: readRichTextSafe(r, depth + 1, counter), isCheckbox, isChecked });
        } else if (ic === ID_PAGE_LIST_ITEM_BLOCKS) {
          items.push({ type: 'blocks', blocks: readPageBlocksSafe(r, depth + 1, counter), isCheckbox, isChecked });
        } else {
          throw new Error('Unknown PageListItem');
        }
      }
      return { type: 'list', items };
    }
    case ID_BLOCK_ORDERED_LIST: {
      const flags = r.readInt32();
      const n = readVectorHeader(r);
      const items: ApiPageListOrderedItem[] = [];
      for (let i = 0; i < n; i++) {
        if (++counter.n > MAX_BLOCKS) throw new Error('OrderedList limit');
        const ic = r.readInt32();
        const iflags = r.readInt32();
        const isCheckbox = (iflags & 1) !== 0 || undefined;
        const isChecked = (iflags & 2) !== 0 || undefined;
        const num = (iflags & 4) !== 0 ? r.readString() : undefined;
        if (ic === ID_PAGE_LIST_ORDERED_TEXT) {
          const text = readRichTextSafe(r, depth + 1, counter);
          const value = (iflags & 8) !== 0 ? r.readInt32() : undefined;
          const orderType = (iflags & 16) !== 0 ? r.readString() : undefined;
          items.push({ type: 'text', num, value, orderType, text, isCheckbox, isChecked });
        } else if (ic === ID_PAGE_LIST_ORDERED_BLOCKS) {
          const blocks = readPageBlocksSafe(r, depth + 1, counter);
          const value = (iflags & 8) !== 0 ? r.readInt32() : undefined;
          const orderType = (iflags & 16) !== 0 ? r.readString() : undefined;
          items.push({ type: 'blocks', num, value, orderType, blocks, isCheckbox, isChecked });
        } else {
          throw new Error('Unknown PageListOrderedItem');
        }
      }
      const start = (flags & 1) !== 0 ? r.readInt32() : undefined;
      const orderType = (flags & 2) !== 0 ? r.readString() : undefined;
      return {
        type: 'orderedList',
        items,
        start,
        orderType,
        isReversed: (flags & 4) !== 0 || undefined,
      };
    }
    case ID_BLOCK_TABLE: {
      const flags = r.readInt32();
      const title = readRichTextSafe(r, depth + 1, counter);
      const rn = readVectorHeader(r);
      const rows: ApiPageTableRow[] = [];
      for (let i = 0; i < rn; i++) {
        if (++counter.n > MAX_BLOCKS) throw new Error('Table limit');
        const rc = r.readInt32();
        if (rc !== ID_PAGE_TABLE_ROW) throw new Error('Expected PageTableRow');
        const cn = readVectorHeader(r);
        if (cn > MAX_COLUMNS) throw new Error('Table columns limit');
        const cells: ApiPageTableCell[] = [];
        for (let j = 0; j < cn; j++) {
          const cc = r.readInt32();
          if (cc !== ID_PAGE_TABLE_CELL) throw new Error('Expected PageTableCell');
          const cf = r.readInt32();
          const text = (cf & 128) !== 0 ? readRichTextSafe(r, depth + 1, counter) : undefined;
          const colspan = (cf & 2) !== 0 ? r.readInt32() : undefined;
          const rowspan = (cf & 4) !== 0 ? r.readInt32() : undefined;
          cells.push({
            text,
            colspan,
            rowspan,
            isHeader: (cf & 1) !== 0 || undefined,
            alignCenter: (cf & 8) !== 0 || undefined,
            alignRight: (cf & 16) !== 0 || undefined,
            verticalAlignMiddle: (cf & 32) !== 0 || undefined,
            verticalAlignBottom: (cf & 64) !== 0 || undefined,
          });
        }
        rows.push({ cells });
      }
      return {
        type: 'table',
        title,
        rows,
        isBordered: (flags & 1) !== 0 || undefined,
        isStriped: (flags & 2) !== 0 || undefined,
        isCompact: (flags & 4) !== 0 || undefined,
      };
    }
    case ID_BLOCK_BUTTON_ROW: {
      const flags = r.readInt32();
      const bn = readVectorHeader(r);
      const buttons: ApiRichButton[] = [];
      for (let i = 0; i < bn; i++) {
        const bc = r.readInt32();
        if (bc !== ID_PAGE_BUTTON) throw new Error('Expected PageButton');
        const bf = r.readInt32();
        const text = readRichTextSafe(r, depth + 1, counter);
        const action = readButtonActionSafe(r);
        const style = (bf & 1) !== 0 ? readButtonStyle(r) : undefined;
        buttons.push({ text, action, style });
      }
      return {
        type: 'buttonRow',
        buttons,
        align: (flags & 1) !== 0 ? 'left' : (flags & 2) !== 0 ? 'center' : (flags & 4) !== 0 ? 'right' : undefined,
      };
    }
    default:
      throw new Error(`Disallowed PageBlock ctor 0x${(ctor >>> 0).toString(16)}`);
  }
}

/**
 * Safely decodes SpiderExtras.richRaw (TL_iv.RichMessage) into Web A ApiRichMessage.
 * Rejects any message containing media/embeds/maps/bot buttons or exceeding SpiderRich limits.
 */
export function decodeRichMessageSafe(richRaw: Uint8Array | undefined): ApiRichMessage | undefined {
  if (!richRaw || richRaw.length < 16) return undefined;
  try {
    const r = new TlReader(richRaw);
    const ctor = r.readInt32();
    if (ctor !== ID_RICH_MESSAGE) return undefined;
    const flags = r.readInt32();
    const counter: Counter = { n: 0 };
    const blocks = readPageBlocksSafe(r, 0, counter);
    if (blocks.length === 0) return undefined;
    // photos & documents vectors MUST be empty (text-only rule)
    const photosCount = readVectorHeader(r);
    const docsCount = readVectorHeader(r);
    if (photosCount !== 0 || docsCount !== 0) return undefined;
    return {
      blocks,
      isRtl: (flags & 1) !== 0 ? true : undefined,
    };
  } catch {
    return undefined;
  }
}

// ---- Encoder (used by v2 to send encrypted RichMessages) ----

function writeButtonActionSafe(w: TlWriter, action: ApiInlineButtonAction): void {
  if (action.type === 'url') {
    w.writeInt32(ID_BTN_URL);
    w.writeString(action.url);
    return;
  }
  if (action.type === 'copy') {
    w.writeInt32(ID_BTN_COPY);
    w.writeString(action.copyText);
    return;
  }
  if (action.type === 'userProfile') {
    w.writeInt32(ID_BTN_USER_PROFILE);
    w.writeInt64(BigInt(action.userId));
    return;
  }
  throw new Error('Disallowed button action for encrypted RichMessage');
}

function writeButtonStyle(w: TlWriter, style: ApiRichButtonStyle): void {
  let flags = 0;
  if (style.type === 'primary') flags |= 1;
  if (style.type === 'destructive') flags |= 2;
  if (style.type === 'success') flags |= 4;
  if (style.isLink) flags |= 8;
  w.writeInt32(ID_RICH_BUTTON_STYLE);
  w.writeInt32(flags);
}

function writeRichTextSafe(w: TlWriter, t: ApiRichText, depth: number, counter: Counter): void {
  if (depth > MAX_DEPTH || ++counter.n > MAX_BLOCKS * 4) throw new Error('RichText limit');
  switch (t.type) {
    case 'empty':
      w.writeInt32(ID_TEXT_EMPTY);
      return;
    case 'plain':
      w.writeInt32(ID_TEXT_PLAIN);
      w.writeString(t.text);
      return;
    case 'bold':
      w.writeInt32(ID_TEXT_BOLD);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'italic':
      w.writeInt32(ID_TEXT_ITALIC);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'underline':
      w.writeInt32(ID_TEXT_UNDERLINE);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'strike':
      w.writeInt32(ID_TEXT_STRIKE);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'fixed':
      w.writeInt32(ID_TEXT_FIXED);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'subscript':
      w.writeInt32(ID_TEXT_SUBSCRIPT);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'superscript':
      w.writeInt32(ID_TEXT_SUPERSCRIPT);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'marked':
      w.writeInt32(ID_TEXT_MARKED);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'spoiler':
      w.writeInt32(ID_TEXT_SPOILER);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'mention':
      w.writeInt32(ID_TEXT_MENTION);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'hashtag':
      w.writeInt32(ID_TEXT_HASHTAG);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'botCommand':
      w.writeInt32(ID_TEXT_BOT_COMMAND);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'cashtag':
      w.writeInt32(ID_TEXT_CASHTAG);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'autoUrl':
      w.writeInt32(ID_TEXT_AUTO_URL);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'autoEmail':
      w.writeInt32(ID_TEXT_AUTO_EMAIL);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'autoPhone':
      w.writeInt32(ID_TEXT_AUTO_PHONE);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'bankCard':
      w.writeInt32(ID_TEXT_BANK_CARD);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'tonAddress':
      w.writeInt32(ID_TEXT_TON_ADDRESS);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      return;
    case 'url':
      w.writeInt32(ID_TEXT_URL);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      w.writeString(t.url);
      w.writeInt64(t.webPageId ? BigInt(t.webPageId) : 0n);
      return;
    case 'email':
      w.writeInt32(ID_TEXT_EMAIL);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      w.writeString(t.email);
      return;
    case 'phone':
      w.writeInt32(ID_TEXT_PHONE);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      w.writeString(t.phone);
      return;
    case 'anchor':
      w.writeInt32(ID_TEXT_ANCHOR);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      w.writeString(t.name);
      return;
    case 'math':
      w.writeInt32(ID_TEXT_MATH);
      w.writeString(t.source);
      return;
    case 'customEmoji':
      w.writeInt32(ID_TEXT_CUSTOM_EMOJI);
      w.writeInt64(BigInt(t.documentId));
      w.writeString(t.alt);
      return;
    case 'mentionName':
      w.writeInt32(ID_TEXT_MENTION_NAME);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      w.writeInt64(BigInt(t.userId));
      return;
    case 'date': {
      let flags = 0;
      if (t.relative) flags |= 1;
      if (t.shortTime) flags |= 2;
      if (t.longTime) flags |= 4;
      if (t.shortDate) flags |= 8;
      if (t.longDate) flags |= 16;
      if (t.dayOfWeek) flags |= 32;
      w.writeInt32(ID_TEXT_DATE);
      w.writeInt32(flags);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      w.writeInt32(t.date);
      return;
    }
    case 'concat':
      w.writeInt32(ID_TEXT_CONCAT);
      w.writeInt32(TL_VECTOR);
      w.writeInt32(t.texts.length);
      for (const child of t.texts) writeRichTextSafe(w, child, depth + 1, counter);
      return;
    case 'button': {
      w.writeInt32(ID_TEXT_BUTTON);
      w.writeInt32(t.style ? 1 : 0);
      writeRichTextSafe(w, t.text, depth + 1, counter);
      writeButtonActionSafe(w, t.action);
      if (t.style) writeButtonStyle(w, t.style);
      return;
    }
    default:
      throw new Error(`Disallowed RichText type ${t.type}`);
  }
}

function writePageBlocksSafe(w: TlWriter, blocks: readonly ApiPageBlock[], depth: number, counter: Counter): void {
  if (depth > MAX_DEPTH) throw new Error('Depth limit');
  w.writeInt32(TL_VECTOR);
  w.writeInt32(blocks.length);
  for (const b of blocks) writePageBlockSafe(w, b, depth + 1, counter);
}

function writePageBlockSafe(w: TlWriter, b: ApiPageBlock, depth: number, counter: Counter): void {
  if (depth > MAX_DEPTH || ++counter.n > MAX_BLOCKS) throw new Error('Block limit');
  switch (b.type) {
    case 'divider':
      w.writeInt32(ID_BLOCK_DIVIDER);
      return;
    case 'anchor':
      w.writeInt32(ID_BLOCK_ANCHOR);
      w.writeString(b.name);
      return;
    case 'math':
      w.writeInt32(ID_BLOCK_MATH);
      w.writeString(b.source);
      return;
    case 'title':
      w.writeInt32(ID_BLOCK_TITLE);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'subtitle':
      w.writeInt32(ID_BLOCK_SUBTITLE);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'header':
      w.writeInt32(ID_BLOCK_HEADER);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'subheader':
      w.writeInt32(ID_BLOCK_SUBHEADER);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'paragraph':
      w.writeInt32(ID_BLOCK_PARAGRAPH);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'footer':
      w.writeInt32(ID_BLOCK_FOOTER);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'kicker':
      w.writeInt32(ID_BLOCK_KICKER);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'heading1':
      w.writeInt32(ID_BLOCK_H1);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'heading2':
      w.writeInt32(ID_BLOCK_H2);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'heading3':
      w.writeInt32(ID_BLOCK_H3);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'heading4':
      w.writeInt32(ID_BLOCK_H4);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'heading5':
      w.writeInt32(ID_BLOCK_H5);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'heading6':
      w.writeInt32(ID_BLOCK_H6);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'thinking':
      w.writeInt32(ID_BLOCK_THINKING);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      return;
    case 'preformatted':
      w.writeInt32(ID_BLOCK_PREFORMATTED);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      w.writeString(b.language || '');
      return;
    case 'authorDate':
      w.writeInt32(ID_BLOCK_AUTHOR_DATE);
      writeRichTextSafe(w, b.author, depth + 1, counter);
      w.writeInt32(b.publishedDate);
      return;
    case 'blockquote':
      w.writeInt32(ID_BLOCK_BLOCKQUOTE);
      w.writeInt32(b.canCollapse ? 1 : 0);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      writeRichTextSafe(w, b.caption, depth + 1, counter);
      return;
    case 'pullquote':
      w.writeInt32(ID_BLOCK_PULLQUOTE);
      writeRichTextSafe(w, b.text, depth + 1, counter);
      writeRichTextSafe(w, b.caption, depth + 1, counter);
      return;
    case 'blockquoteBlocks':
      w.writeInt32(ID_BLOCK_BLOCKQUOTE_BLOCKS);
      w.writeInt32(b.canCollapse ? 1 : 0);
      writePageBlocksSafe(w, b.blocks, depth + 1, counter);
      writeRichTextSafe(w, b.caption, depth + 1, counter);
      return;
    case 'details':
      w.writeInt32(ID_BLOCK_DETAILS);
      w.writeInt32(b.isOpen ? 1 : 0);
      writePageBlocksSafe(w, b.blocks, depth + 1, counter);
      writeRichTextSafe(w, b.title, depth + 1, counter);
      return;
    case 'list':
      w.writeInt32(ID_BLOCK_LIST);
      w.writeInt32(TL_VECTOR);
      w.writeInt32(b.items.length);
      for (const it of b.items) {
        const flags = (it.isCheckbox ? 1 : 0) | (it.isChecked ? 2 : 0);
        if (it.type === 'text') {
          w.writeInt32(ID_PAGE_LIST_ITEM_TEXT);
          w.writeInt32(flags);
          writeRichTextSafe(w, it.text, depth + 1, counter);
        } else {
          w.writeInt32(ID_PAGE_LIST_ITEM_BLOCKS);
          w.writeInt32(flags);
          writePageBlocksSafe(w, it.blocks, depth + 1, counter);
        }
      }
      return;
    case 'orderedList': {
      let flags = 0;
      if (b.start !== undefined) flags |= 1;
      if (b.orderType !== undefined) flags |= 2;
      if (b.isReversed) flags |= 4;
      w.writeInt32(ID_BLOCK_ORDERED_LIST);
      w.writeInt32(flags);
      w.writeInt32(TL_VECTOR);
      w.writeInt32(b.items.length);
      for (const it of b.items) {
        let iflags = (it.isCheckbox ? 1 : 0) | (it.isChecked ? 2 : 0);
        if (it.num !== undefined) iflags |= 4;
        if (it.value !== undefined) iflags |= 8;
        if (it.orderType !== undefined) iflags |= 16;
        w.writeInt32(it.type === 'text' ? ID_PAGE_LIST_ORDERED_TEXT : ID_PAGE_LIST_ORDERED_BLOCKS);
        w.writeInt32(iflags);
        if (it.num !== undefined) w.writeString(it.num);
        if (it.type === 'text') {
          writeRichTextSafe(w, it.text, depth + 1, counter);
        } else {
          writePageBlocksSafe(w, it.blocks, depth + 1, counter);
        }
        if (it.value !== undefined) w.writeInt32(it.value);
        if (it.orderType !== undefined) w.writeString(it.orderType);
      }
      if (b.start !== undefined) w.writeInt32(b.start);
      if (b.orderType !== undefined) w.writeString(b.orderType);
      return;
    }
    case 'table': {
      let flags = 0;
      if (b.isBordered) flags |= 1;
      if (b.isStriped) flags |= 2;
      if (b.isCompact) flags |= 4;
      w.writeInt32(ID_BLOCK_TABLE);
      w.writeInt32(flags);
      writeRichTextSafe(w, b.title, depth + 1, counter);
      w.writeInt32(TL_VECTOR);
      w.writeInt32(b.rows.length);
      for (const row of b.rows) {
        if (row.cells.length > MAX_COLUMNS) throw new Error('Too many columns');
        w.writeInt32(ID_PAGE_TABLE_ROW);
        w.writeInt32(TL_VECTOR);
        w.writeInt32(row.cells.length);
        for (const cell of row.cells) {
          let cf = 0;
          if (cell.isHeader) cf |= 1;
          if (cell.colspan !== undefined) cf |= 2;
          if (cell.rowspan !== undefined) cf |= 4;
          if (cell.alignCenter) cf |= 8;
          if (cell.alignRight) cf |= 16;
          if (cell.verticalAlignMiddle) cf |= 32;
          if (cell.verticalAlignBottom) cf |= 64;
          if (cell.text) cf |= 128;
          w.writeInt32(ID_PAGE_TABLE_CELL);
          w.writeInt32(cf);
          if (cell.text) writeRichTextSafe(w, cell.text, depth + 1, counter);
          if (cell.colspan !== undefined) w.writeInt32(cell.colspan);
          if (cell.rowspan !== undefined) w.writeInt32(cell.rowspan);
        }
      }
      return;
    }
    case 'buttonRow': {
      let flags = 0;
      if (b.align === 'left') flags |= 1;
      else if (b.align === 'center') flags |= 2;
      else if (b.align === 'right') flags |= 4;
      w.writeInt32(ID_BLOCK_BUTTON_ROW);
      w.writeInt32(flags);
      w.writeInt32(TL_VECTOR);
      w.writeInt32(b.buttons.length);
      for (const btn of b.buttons) {
        w.writeInt32(ID_PAGE_BUTTON);
        w.writeInt32(btn.style ? 1 : 0);
        writeRichTextSafe(w, btn.text, depth + 1, counter);
        writeButtonActionSafe(w, btn.action);
        if (btn.style) writeButtonStyle(w, btn.style);
      }
      return;
    }
    default:
      throw new Error(`Disallowed PageBlock type for encrypted RichMessage: ${b.type}`);
  }
}

/** Encodes a text-only ApiInputRichMessage into TL_iv.RichMessage bytes for SpiderExtras.richRaw. */
export function encodeRichMessageSafe(input: ApiInputRichMessage): Uint8Array | undefined {
  if (!input.blocks || input.blocks.length === 0) return undefined;
  try {
    const w = new TlWriter();
    w.writeInt32(ID_RICH_MESSAGE);
    w.writeInt32(input.isRtl ? 1 : 0);
    writePageBlocksSafe(w, input.blocks, 0, { n: 0 });
    // Empty photos & documents vectors
    w.writeInt32(TL_VECTOR);
    w.writeInt32(0);
    w.writeInt32(TL_VECTOR);
    w.writeInt32(0);
    return w.toByteArray();
  } catch {
    return undefined;
  }
}

function richTextToPlain(t: ApiRichText | undefined): string {
  if (!t) return '';
  switch (t.type) {
    case 'empty':
      return '';
    case 'plain':
      return t.text;
    case 'math':
      return t.source;
    case 'customEmoji':
      return t.alt || '😀';
    case 'concat':
      return t.texts.map(richTextToPlain).join('');
    case 'button':
      return richTextToPlain(t.text);
    default:
      return 'text' in t ? richTextToPlain(t.text) : '';
  }
}

/** Produces a readable plain-text fallback for older clients that do not understand SpiderExtras.richRaw. */
export function richMessageToPlainFallback(blocks: readonly ApiPageBlock[]): string {
  const lines: string[] = [];
  for (const b of blocks) {
    switch (b.type) {
      case 'divider':
        lines.push('---');
        break;
      case 'math':
        lines.push(b.source);
        break;
      case 'list':
        for (const it of b.items) {
          const prefix = it.isCheckbox ? (it.isChecked ? '☑ ' : '☐ ') : '• ';
          lines.push(prefix + (it.type === 'text' ? richTextToPlain(it.text) : richMessageToPlainFallback(it.blocks)));
        }
        break;
      case 'orderedList':
        b.items.forEach((it, idx) => {
          const prefix = `${it.num ?? (b.start ?? 1) + idx}. `;
          lines.push(prefix + (it.type === 'text' ? richTextToPlain(it.text) : richMessageToPlainFallback(it.blocks)));
        });
        break;
      case 'table': {
        const title = richTextToPlain(b.title);
        if (title) lines.push(title);
        for (const row of b.rows) {
          lines.push(row.cells.map((c) => richTextToPlain(c.text)).join(' | '));
        }
        break;
      }
      case 'details':
        lines.push(richTextToPlain(b.title));
        lines.push(richMessageToPlainFallback(b.blocks));
        break;
      case 'blockquoteBlocks':
        lines.push(richMessageToPlainFallback(b.blocks));
        break;
      case 'authorDate':
        lines.push(richTextToPlain(b.author));
        break;
      case 'buttonRow':
        lines.push(b.buttons.map((btn) => richTextToPlain(btn.text)).join(' · '));
        break;
      default:
        if ('text' in b && b.text) {
          lines.push(richTextToPlain(b.text));
        }
        break;
    }
  }
  return lines.filter(Boolean).join('\n');
}
