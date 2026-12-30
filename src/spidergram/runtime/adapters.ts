/**
 * Adapters between Spidergram pure wire formats (core/tl.ts, core/formats.ts, engine/board.ts)
 * and Telegram Web A (telegram-tt) ApiMessage / MediaContent types.
 */
import type {
  ApiFormattedText,
  ApiMessageEntity,
  ApiMessageForwardInfo,
  ApiMessagePoll,
  ApiMediaTodo,
  ApiNewMediaTodo,
  ApiNewPoll,
  ApiPollAnswer,
  ApiPollResult,
  ApiReplyInfo,
  ApiThumbnail,
  MediaContent,
} from '../../api/types';
import { ApiMessageEntityTypes } from '../../api/types';
import { pathBytesToSvg } from '../../api/gramjs/apiBuilders/pathBytesToSvg';

import { concatBytes, fromHex, readBe64, toBase64, toHex } from '../core/bytes';
import { randomBytes } from '../core/crypto';
import { decodeRichMessageSafe } from '../core/rich';
export { decodeRichMessageSafe };

/** Encodes raw bytes as a latin1 binary string (matches Web A serializeBytes/deserializeBytes). */
export function serializeOptionBytes(value: Uint8Array): string {
  let result = '';
  for (let i = 0; i < value.length; i++) {
    result += String.fromCharCode(value[i]);
  }
  return result;
}

export function deserializeOptionBytes(value: string): Uint8Array {
  const out = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) {
    out[i] = value.charCodeAt(i) & 0xff;
  }
  return out;
}

const STRIPPED_JPEG_HEADER = fromHex(
  'ffd8ffe000104a46494600010100000100010000ffdb004300281c1e231e19282321232d2b28303c64413c37373c7b585d4964918099968f808c8aa0b4e6c3a0aadaad8a8cc8ffcbdaeef5ffffff9bc1fffffffaffe6fdfff8ffdb0043012b2d2d3c353c76414176f8a58ca5f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8ffc00011080000000003012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00',
)!;
const STRIPPED_JPEG_FOOTER = new Uint8Array([0xff, 0xd9]);

function expandStrippedPhotoToJpg(stripped: Uint8Array): Uint8Array {
  if (stripped.length < 3 || stripped[0] !== 1) return stripped;
  const header = new Uint8Array(STRIPPED_JPEG_HEADER);
  header[164] = stripped[1];
  header[166] = stripped[2];
  return concatBytes(header, stripped.subarray(3), STRIPPED_JPEG_FOOTER);
}
import {
  MEDIA_FLAG_SPOILER,
  MEDIA_KIND_CONTACT,
  MEDIA_KIND_DOCUMENT,
  MEDIA_KIND_GEO,
  MEDIA_KIND_PHOTO,
  MEDIA_KIND_VENUE,
  POLL_FLAG_CLOSED,
  POLL_FLAG_HIDE,
  POLL_FLAG_MULTIPLE,
  POLL_FLAG_ONCE,
  POLL_FLAG_OPEN,
  POLL_FLAG_PUBLIC,
  POLL_FLAG_QUIZ,
  POLL_FLAG_SHUFFLE,
  type SpiderForward,
  type SpiderMediaDescriptor,
  type SpiderPart,
  type SpiderPoll,
  type SpiderQuote,
  type SpiderTasks,
  TASKS_FLAG_APPEND,
  TASKS_FLAG_COMPLETE,
} from '../core/formats';
import type { TlDocumentAttribute, TlMessageEntity } from '../core/tl';
import type { BoardPollView, BoardTasksView } from '../engine/board';
import { spiderDialogIdToWebChatId, webChatIdToSpiderDialogId } from '../engine/peerId';

// ---- Entities conversion ----

const TL_TO_API_SIMPLE: Record<string, ApiMessageEntityTypes> = {
  unknown: ApiMessageEntityTypes.Unknown,
  mention: ApiMessageEntityTypes.Mention,
  hashtag: ApiMessageEntityTypes.Hashtag,
  botCommand: ApiMessageEntityTypes.BotCommand,
  url: ApiMessageEntityTypes.Url,
  email: ApiMessageEntityTypes.Email,
  bold: ApiMessageEntityTypes.Bold,
  italic: ApiMessageEntityTypes.Italic,
  code: ApiMessageEntityTypes.Code,
  phone: ApiMessageEntityTypes.Phone,
  cashtag: ApiMessageEntityTypes.Cashtag,
  underline: ApiMessageEntityTypes.Underline,
  strike: ApiMessageEntityTypes.Strike,
  bankCard: ApiMessageEntityTypes.Unknown,
  spoiler: ApiMessageEntityTypes.Spoiler,
  tonAddress: ApiMessageEntityTypes.TonAddress,
  diffInsert: ApiMessageEntityTypes.DiffInsert,
  diffDelete: ApiMessageEntityTypes.DiffDelete,
};

const API_TO_TL_SIMPLE: Record<string, TlMessageEntity['type']> = {
  [ApiMessageEntityTypes.Unknown]: 'unknown',
  [ApiMessageEntityTypes.Mention]: 'mention',
  [ApiMessageEntityTypes.Hashtag]: 'hashtag',
  [ApiMessageEntityTypes.BotCommand]: 'botCommand',
  [ApiMessageEntityTypes.Url]: 'url',
  [ApiMessageEntityTypes.Email]: 'email',
  [ApiMessageEntityTypes.Bold]: 'bold',
  [ApiMessageEntityTypes.Italic]: 'italic',
  [ApiMessageEntityTypes.Code]: 'code',
  [ApiMessageEntityTypes.Phone]: 'phone',
  [ApiMessageEntityTypes.Cashtag]: 'cashtag',
  [ApiMessageEntityTypes.Underline]: 'underline',
  [ApiMessageEntityTypes.Strike]: 'strike',
  [ApiMessageEntityTypes.Spoiler]: 'spoiler',
  [ApiMessageEntityTypes.TonAddress]: 'tonAddress',
  [ApiMessageEntityTypes.DiffInsert]: 'diffInsert',
  [ApiMessageEntityTypes.DiffDelete]: 'diffDelete',
};

export function tlEntitiesToApi(entities: readonly TlMessageEntity[]): ApiMessageEntity[] {
  const out: ApiMessageEntity[] = [];
  for (const e of entities) {
    const simple = TL_TO_API_SIMPLE[e.type];
    if (simple) {
      out.push({ type: simple, offset: e.offset, length: e.length } as ApiMessageEntity);
      continue;
    }
    switch (e.type) {
      case 'pre':
        out.push({
          type: ApiMessageEntityTypes.Pre, offset: e.offset, length: e.length, language: e.language,
        });
        break;
      case 'textUrl':
        out.push({
          type: ApiMessageEntityTypes.TextUrl, offset: e.offset, length: e.length, url: e.url,
        });
        break;
      case 'mentionName':
        out.push({
          type: ApiMessageEntityTypes.MentionName, offset: e.offset, length: e.length, userId: e.userId.toString(),
        });
        break;
      case 'blockquote':
        out.push({
          type: ApiMessageEntityTypes.Blockquote,
          offset: e.offset,
          length: e.length,
          canCollapse: e.collapsed || undefined,
        });
        break;
      case 'customEmoji':
        out.push({
          type: ApiMessageEntityTypes.CustomEmoji,
          offset: e.offset,
          length: e.length,
          documentId: e.documentId.toString(),
        });
        break;
      case 'formattedDate':
        out.push({
          type: ApiMessageEntityTypes.FormattedDate,
          offset: e.offset,
          length: e.length,
          date: e.date,
          relative: (e.flags & 1) !== 0 ? true : undefined,
          shortTime: (e.flags & 2) !== 0 ? true : undefined,
          longTime: (e.flags & 4) !== 0 ? true : undefined,
          shortDate: (e.flags & 8) !== 0 ? true : undefined,
          longDate: (e.flags & 16) !== 0 ? true : undefined,
          dayOfWeek: (e.flags & 32) !== 0 ? true : undefined,
        });
        break;
      case 'diffReplace':
        out.push({
          type: ApiMessageEntityTypes.DiffReplace,
          offset: e.offset,
          length: e.length,
          oldText: e.oldText,
        });
        break;
      default:
        break;
    }
  }
  return out;
}

export function apiEntitiesToTl(entities: readonly ApiMessageEntity[] | undefined): TlMessageEntity[] {
  if (!entities || entities.length === 0) return [];
  const out: TlMessageEntity[] = [];
  for (const e of entities) {
    const simple = API_TO_TL_SIMPLE[e.type];
    if (simple) {
      out.push({ type: simple, offset: e.offset, length: e.length } as TlMessageEntity);
      continue;
    }
    switch (e.type) {
      case ApiMessageEntityTypes.Pre:
        out.push({
          type: 'pre', offset: e.offset, length: e.length, language: e.language || '',
        });
        break;
      case ApiMessageEntityTypes.TextUrl:
        out.push({
          type: 'textUrl', offset: e.offset, length: e.length, url: e.url || '',
        });
        break;
      case ApiMessageEntityTypes.MentionName:
        try {
          out.push({
            type: 'mentionName', offset: e.offset, length: e.length, userId: BigInt(e.userId),
          });
        } catch {
          // Skip invalid userId
        }
        break;
      case ApiMessageEntityTypes.Blockquote:
        out.push({
          type: 'blockquote', offset: e.offset, length: e.length, collapsed: Boolean(e.canCollapse),
        });
        break;
      case ApiMessageEntityTypes.CustomEmoji:
        try {
          out.push({
            type: 'customEmoji', offset: e.offset, length: e.length, documentId: BigInt(e.documentId),
          });
        } catch {
          // Skip invalid documentId
        }
        break;
      case ApiMessageEntityTypes.FormattedDate: {
        let flags = 0;
        if (e.relative) flags |= 1;
        if (e.shortTime) flags |= 2;
        if (e.longTime) flags |= 4;
        if (e.shortDate) flags |= 8;
        if (e.longDate) flags |= 16;
        if (e.dayOfWeek) flags |= 32;
        out.push({
          type: 'formattedDate', offset: e.offset, length: e.length, date: e.date, flags,
        });
        break;
      }
      case ApiMessageEntityTypes.DiffReplace:
        out.push({
          type: 'diffReplace', offset: e.offset, length: e.length, oldText: e.oldText || '',
        });
        break;
      default:
        break;
    }
  }
  return out;
}

export function toApiFormattedText(text: string, entities?: readonly TlMessageEntity[]): ApiFormattedText {
  const apiEntities = entities && entities.length > 0 ? tlEntitiesToApi(entities) : undefined;
  return apiEntities && apiEntities.length > 0 ? { text, entities: apiEntities } : { text };
}

// ---- Polls & Checklists (SpiderBoard) ----

export function buildApiPollFromSpider(view: BoardPollView, isCreator: boolean): ApiMessagePoll {
  const { poll } = view;
  const answers: ApiPollAnswer[] = view.options.map((o) => ({
    option: serializeOptionBytes(o.option),
    text: toApiFormattedText(o.text.text, o.text.entities),
    addedByPeerId: o.by ? o.by.toString() : undefined,
    date: o.date || undefined,
  }));

  const correctSet = new Set(poll.correct.map((c) => toHex(c)));
  const mySet = new Set(view.myVotes);
  const resultByOption: Record<string, ApiPollResult> = {};
  for (let i = 0; i < view.options.length; i++) {
    const rawOpt = view.options[i].option;
    const hexKey = toHex(rawOpt);
    const optStr = answers[i].option;
    resultByOption[optStr] = {
      option: optStr,
      votersCount: view.counts.get(hexKey) ?? 0,
      isChosen: mySet.has(hexKey) ? true : undefined,
      isCorrect: correctSet.has(hexKey) ? true : undefined,
      recentVoterIds: view.voters.get(hexKey)?.slice(0, 3).map((u) => u.toString()),
    };
  }

  return {
    mediaType: 'poll',
    summary: {
      id: `spider:${view.boardId.toString()}`,
      hash: '0',
      isClosed: view.closed ? true : undefined,
      isPublic: (poll.flags & POLL_FLAG_PUBLIC) !== 0 ? true : undefined,
      isMultipleChoice: (poll.flags & POLL_FLAG_MULTIPLE) !== 0 ? true : undefined,
      isQuiz: (poll.flags & POLL_FLAG_QUIZ) !== 0 ? true : undefined,
      canAddAnswers: (poll.flags & POLL_FLAG_OPEN) !== 0 ? true : undefined,
      isRevoteDisabled: (poll.flags & POLL_FLAG_ONCE) !== 0 ? true : undefined,
      shouldShuffleAnswers: (poll.flags & POLL_FLAG_SHUFFLE) !== 0 ? true : undefined,
      shouldHideResultsUntilClose: (poll.flags & POLL_FLAG_HIDE) !== 0 ? true : undefined,
      isCreator: isCreator ? true : undefined,
      question: toApiFormattedText(poll.question.text, poll.question.entities),
      answers,
      closePeriod: poll.closePeriod || undefined,
      closeDate: poll.closeDate || undefined,
    },
    results: {
      resultByOption,
      totalVoters: view.totalVoters,
      solution: poll.solution || undefined,
      solutionEntities: poll.solutionEntities.length > 0 ? tlEntitiesToApi(poll.solutionEntities) : undefined,
    },
  };
}

export function buildSpiderPollFromNewPoll(newPoll: ApiNewPoll): { poll: SpiderPoll; fallbackText: string } {
  const { summary } = newPoll;
  let flags = 0;
  if (summary.isPublic) flags |= POLL_FLAG_PUBLIC;
  if (summary.isMultipleChoice) flags |= POLL_FLAG_MULTIPLE;
  if (summary.isQuiz) flags |= POLL_FLAG_QUIZ;
  if (summary.canAddAnswers) flags |= POLL_FLAG_OPEN;
  if (summary.isRevoteDisabled) flags |= POLL_FLAG_ONCE;
  if (summary.shouldShuffleAnswers) flags |= POLL_FLAG_SHUFFLE;
  if (summary.shouldHideResultsUntilClose) flags |= POLL_FLAG_HIDE;

  const options = summary.answers.map((a, idx) => {
    const rawOpt = a.option ? deserializeOptionBytes(a.option) : new Uint8Array([idx + 1]);
    return {
      option: rawOpt.length > 0 ? rawOpt : new Uint8Array([idx + 1]),
      text: {
        text: a.text.text,
        entities: apiEntitiesToTl(a.text.entities),
      },
    };
  });

  const correct: Uint8Array[] = (newPoll.correctAnswers || [])
    .map((idx) => options[idx]?.option)
    .filter((o): o is Uint8Array => Boolean(o));

  const nonce = BigInt.asIntN(64, readBe64(randomBytes(8), 0));
  const poll: SpiderPoll = {
    nonce: nonce === 0n ? 1n : nonce,
    flags,
    question: {
      text: summary.question.text,
      entities: apiEntitiesToTl(summary.question.entities),
    },
    options,
    correct,
    solution: newPoll.solution || '',
    solutionEntities: apiEntitiesToTl(newPoll.solutionEntities),
    closePeriod: summary.closePeriod || 0,
    closeDate: summary.closeDate || 0,
    total: 0,
    caption: '',
    captionEntities: [],
  };

  const lines = [`📊 ${summary.question.text}`];
  summary.answers.forEach((a, i) => lines.push(`${i + 1}. ${a.text.text}`));
  return { poll, fallbackText: lines.join('\n') };
}

export function buildSpiderTasksFromNewTodo(newTodo: ApiNewMediaTodo): { tasks: SpiderTasks; fallbackText: string } {
  const { todo } = newTodo;
  let flags = 0;
  if (todo.othersCanAppend) flags |= TASKS_FLAG_APPEND;
  if (todo.othersCanComplete) flags |= TASKS_FLAG_COMPLETE;

  const nonce = BigInt.asIntN(64, readBe64(randomBytes(8), 0));
  const tasks: SpiderTasks = {
    nonce: nonce === 0n ? 1n : nonce,
    flags,
    title: {
      text: todo.title.text,
      entities: apiEntitiesToTl(todo.title.entities),
    },
    items: todo.items.map((it, idx) => ({
      id: it.id || idx + 1,
      title: {
        text: it.title.text,
        entities: apiEntitiesToTl(it.title.entities),
      },
    })),
    done: [],
  };

  const lines = [`☑️ ${todo.title.text}`];
  todo.items.forEach((it) => lines.push(`• ${it.title.text}`));
  return { tasks, fallbackText: lines.join('\n') };
}

/** A poll that is sent on: the same questions, no votes. A quiz needs its right answer, Telegram tells it only after a vote. */
export function buildSpiderPollFromMessage(
  { summary, results, attachedMedia }: ApiMessagePoll, caption?: ApiFormattedText,
): { extras: { poll: SpiderPoll }; fallbackText: string } | undefined {
  if (attachedMedia || results.solutionMedia || summary.answers.some((a) => a.media)) return undefined;
  const byOption = Object.values(results.resultByOption ?? {});
  const correctAnswers = summary.answers
    .map((a, i) => (byOption.some((x) => x.isCorrect && x.option === a.option) ? i : -1))
    .filter((i) => i >= 0);
  if (summary.isQuiz && !summary.isClosed && correctAnswers.length === 0) return undefined;
  const { poll, fallbackText } = buildSpiderPollFromNewPoll({
    summary: summary.closePeriod ? { ...summary, closeDate: undefined } : summary,
    correctAnswers,
    solution: results.solution,
    solutionEntities: results.solutionEntities,
  });
  poll.caption = caption?.text ?? '';
  poll.captionEntities = apiEntitiesToTl(caption?.entities);
  if (summary.isClosed) {
    poll.flags |= POLL_FLAG_CLOSED;
    poll.closePeriod = 0;
    poll.closeDate = 0;
    poll.counts = summary.answers.map((a) => byOption.find((x) => x.option === a.option)?.votersCount ?? 0);
    poll.total = results.totalVoters ?? 0;
  }
  return { extras: { poll }, fallbackText };
}

/** A checklist that is sent on, with what is done in it. */
export function buildSpiderTasksFromMessage(
  { todo, completions }: ApiMediaTodo,
): { extras: { todo: SpiderTasks }; fallbackText: string } {
  const { tasks, fallbackText } = buildSpiderTasksFromNewTodo({ todo });
  tasks.done = (completions ?? []).map((c) => ({
    id: c.itemId, by: webChatIdToSpiderDialogId(c.completedBy), date: c.completedAt,
  }));
  return { extras: { todo: tasks }, fallbackText };
}

export function buildApiTodoFromSpider(view: BoardTasksView): ApiMediaTodo {
  const { tasks } = view;
  const completions = Array.from(view.completedBy.entries()).map(([itemId, info]) => ({
    itemId,
    completedBy: info.by.toString(),
    completedAt: info.date,
  }));
  return {
    mediaType: 'todo',
    todo: {
      title: toApiFormattedText(tasks.title.text, tasks.title.entities),
      items: view.items.map((it) => ({
        id: it.id,
        title: toApiFormattedText(it.title.text, it.title.entities),
      })),
      othersCanAppend: (tasks.flags & TASKS_FLAG_APPEND) !== 0 || undefined,
      othersCanComplete: (tasks.flags & TASKS_FLAG_COMPLETE) !== 0 || undefined,
    },
    completions: completions.length > 0 ? completions : undefined,
  };
}

// ---- Encrypted Media Descriptor -> Web A MediaContent ----

export interface SpiderEncryptedMediaMeta {
  /** URL key Web A mediaLoader requests (e.g. "document12345" or "photo12345") */
  readonly mediaUrl: string;
  /** Original Telegram document URL to fetch encrypted bytes from (if on Telegram) */
  readonly origTelegramUrl?: string;
  /** Relay object ID if attachment lives in Yandex Cloud backup storage */
  readonly relayObjectId?: Uint8Array;
  readonly relayObjectSize?: number;
  readonly fileKey: Uint8Array;
  readonly plainSize: number;
  readonly cipherSize: number;
  readonly realSize: number; // -1 if not compressed
  readonly mime: string;
  readonly fileName: string;
  readonly part?: SpiderPart;
  readonly partLocalId?: string;
  /** Archive record wireId hex (links decrypted file to encrypted IndexedDB archive media store). */
  wireHex?: string;
  /** The decrypted file must not be stored. */
  viewOnce?: boolean;
  readonly stickerHasEffect?: boolean;
}

function buildThumbnailFromPreview(preview: Uint8Array | undefined, w: number, h: number): ApiThumbnail | undefined {
  if (!preview || preview.length < 3) return undefined;
  try {
    if (preview[0] === 1) {
      return {
        dataUri: `data:image/jpeg;base64,${toBase64(expandStrippedPhotoToJpg(preview))}`,
        width: w || 40,
        height: h || 40,
      };
    }
    if (preview[0] === 2) {
      const svg = pathBytesToSvg(preview.subarray(1), w || 512, h || 512);
      return {
        dataUri: `data:image/svg+xml;utf8,${svg}`,
        width: w || 512,
        height: h || 512,
      };
    }
  } catch {
    // Ignore malformed preview
  }
  return undefined;
}

function findAttr<T extends TlDocumentAttribute['type']>(
  attrs: readonly TlDocumentAttribute[],
  type: T,
): Extract<TlDocumentAttribute, { type: T }> | undefined {
  return attrs.find((a) => a.type === type) as Extract<TlDocumentAttribute, { type: T }> | undefined;
}

export function buildMediaContentFromDescriptor(opts: {
  desc: SpiderMediaDescriptor;
  origDocId?: string;
  relayObjectId?: Uint8Array;
  relayObjectSize?: number;
  msgDate: number;
  partLocalId?: string;
}): { content: MediaContent; meta?: SpiderEncryptedMediaMeta } {
  const { desc, origDocId, relayObjectId, relayObjectSize, msgDate, partLocalId } = opts;
  const content: MediaContent = {};

  if (desc.caption) {
    content.text = toApiFormattedText(desc.caption, desc.entities);
  }

  if (desc.kind === MEDIA_KIND_GEO || desc.kind === MEDIA_KIND_VENUE) {
    content.location = desc.kind === MEDIA_KIND_VENUE
      ? {
        mediaType: 'venue',
        geo: {
          lat: desc.lat,
          long: desc.lon,
          accessHash: '0',
          accuracyRadius: desc.accuracy || undefined,
        },
        title: desc.title,
        address: desc.address,
        provider: desc.provider,
        venueId: desc.venueId,
        venueType: desc.venueType,
      }
      : {
        mediaType: 'geo',
        geo: {
          lat: desc.lat,
          long: desc.lon,
          accessHash: '0',
          accuracyRadius: desc.accuracy || undefined,
        },
      };
    return { content };
  }

  if (desc.kind === MEDIA_KIND_CONTACT) {
    content.contact = {
      mediaType: 'contact',
      phoneNumber: desc.phone,
      firstName: desc.firstName,
      lastName: desc.lastName,
      userId: desc.userId.toString(),
    };
    return { content };
  }

  const syntheticId = origDocId
    ? `spdr_${origDocId}`
    : (relayObjectId ? `spdr_r_${toHex(relayObjectId)}` : `spdr_tmp_${msgDate}`);
  const origTelegramUrl = origDocId ? `document${origDocId}` : undefined;
  const actualSize = Number(desc.realSize >= 0n ? desc.realSize : desc.plainSize);
  const isSpoiler = (desc.flags & MEDIA_FLAG_SPOILER) !== 0 || undefined;

  if (desc.kind === MEDIA_KIND_PHOTO) {
    const mediaUrl = `photo${syntheticId}`;
    const thumb = buildThumbnailFromPreview(desc.preview, desc.w, desc.h);
    content.photo = {
      mediaType: 'photo',
      id: syntheticId,
      date: msgDate,
      thumbnail: thumb,
      isSpoiler,
      sizes: [{
        type: 'y',
        width: desc.w || 800,
        height: desc.h || 600,
      }],
    };
    return {
      content,
      meta: desc.fileKey ? {
        mediaUrl,
        origTelegramUrl,
        relayObjectId,
        relayObjectSize,
        fileKey: desc.fileKey,
        plainSize: Number(desc.plainSize),
        cipherSize: Number(desc.cipherSize),
        realSize: Number(desc.realSize),
        mime: 'image/jpeg',
        fileName: `photo_${msgDate}.jpg`,
      } : undefined,
    };
  }

  if (desc.kind === MEDIA_KIND_DOCUMENT) {
    const fileNameAttr = findAttr(desc.attributes, 'filename');
    const videoAttr = findAttr(desc.attributes, 'video');
    const audioAttr = findAttr(desc.attributes, 'audio');
    const stickerAttr = findAttr(desc.attributes, 'sticker');
    const animAttr = findAttr(desc.attributes, 'animated');
    const imgSizeAttr = findAttr(desc.attributes, 'imageSize');

    const fileName = fileNameAttr?.fileName || `file_${msgDate}`;
    const mime = desc.mime || 'application/octet-stream';
    const w = videoAttr?.w || imgSizeAttr?.w || 512;
    const h = videoAttr?.h || imgSizeAttr?.h || 512;
    const thumb = buildThumbnailFromPreview(desc.preview, w, h);

    let mediaUrl = `document${syntheticId}`;

    if (stickerAttr && !desc.part) {
      mediaUrl = `sticker${syntheticId}`;
      const hasEffect = Boolean(desc.extras?.sticker?.effect && desc.extras.sticker.effect.length > 0);
      content.sticker = {
        mediaType: 'sticker',
        id: syntheticId,
        stickerSetInfo: { isMissing: true },
        emoji: stickerAttr.alt || undefined,
        isLottie: mime === 'application/x-tgsticker',
        isVideo: mime === 'video/webm',
        hasEffect: hasEffect || undefined,
        width: w,
        height: h,
        thumbnail: thumb,
      };
    } else if (audioAttr?.voice && !desc.part) {
      mediaUrl = `document${syntheticId}`;
      content.voice = {
        mediaType: 'voice',
        id: syntheticId,
        duration: audioAttr.duration,
        size: actualSize,
        waveform: audioAttr.waveform ? Array.from(audioAttr.waveform) : undefined,
      };
    } else if (audioAttr && !desc.part) {
      mediaUrl = `document${syntheticId}`;
      content.audio = {
        mediaType: 'audio',
        id: syntheticId,
        fileName,
        size: actualSize,
        mimeType: mime,
        duration: audioAttr.duration,
        title: audioAttr.title,
        performer: audioAttr.performer,
      };
    } else if (videoAttr && !desc.part) {
      mediaUrl = `document${syntheticId}`;
      content.video = {
        mediaType: 'video',
        id: syntheticId,
        fileName,
        size: actualSize,
        mimeType: mime,
        duration: Math.round(videoAttr.duration),
        width: videoAttr.w,
        height: videoAttr.h,
        isRound: videoAttr.roundMessage || undefined,
        isGif: Boolean(animAttr) || undefined,
        noSound: videoAttr.nosound || undefined,
        supportsStreaming: false, // Never stream raw ciphertext!
        isSpoiler,
        thumbnail: thumb,
      };
    } else {
      mediaUrl = `document${syntheticId}`;
      const displayName = desc.part
        ? `${fileName} [часть ${desc.part.index + 1}/${desc.part.count}]`
        : fileName;
      content.document = {
        mediaType: 'document',
        id: syntheticId,
        fileName: displayName,
        size: actualSize,
        mimeType: mime,
        thumbnail: thumb,
        mediaSize: imgSizeAttr ? { width: imgSizeAttr.w, height: imgSizeAttr.h } : undefined,
      };
    }

    return {
      content,
      meta: desc.fileKey ? {
        mediaUrl,
        origTelegramUrl,
        relayObjectId,
        relayObjectSize,
        fileKey: desc.fileKey,
        plainSize: Number(desc.plainSize),
        cipherSize: Number(desc.cipherSize),
        realSize: Number(desc.realSize),
        mime,
        fileName,
        part: desc.part,
        partLocalId,
        stickerHasEffect: Boolean(stickerAttr && desc.extras?.sticker?.effect && desc.extras.sticker.effect.length > 0),
      } : undefined,
    };
  }

  return { content };
}

// ---- Forwards & Quotes ----

export const ANONYMOUS_FORWARD_NAME = 'Автор скрыт';

export interface ForwardPeerResolver {
  resolvePeer: (dialogId: bigint, isChannelPost: boolean) => { webId: string; known: boolean };
}

export function buildForwardInfoFromSpider(
  fwd: SpiderForward,
  resolver?: ForwardPeerResolver,
): ApiMessageForwardInfo | undefined {
  if (fwd.fromId === 0n && !fwd.fromName) return undefined;
  const isChannelPost = fwd.channelPost > 0;
  const savedFromPeerId = fwd.savedPeer !== 0n
    ? (resolver ? resolver.resolvePeer(fwd.savedPeer, false).webId : fwd.savedPeer.toString())
    : undefined;
  const fromMessageId = fwd.savedId || (isChannelPost ? fwd.channelPost : undefined);

  if (fwd.fromId === 0n) {
    return {
      date: fwd.date,
      isChannelPost,
      channelPostId: isChannelPost ? fwd.channelPost : undefined,
      hiddenUserName: fwd.fromName,
      fromMessageId,
      postAuthorTitle: fwd.postAuthor || undefined,
      savedFromPeerId,
    };
  }

  const resolved = resolver
    ? resolver.resolvePeer(fwd.fromId, isChannelPost)
    : {
      webId: fwd.fromId < 0n && isChannelPost
        ? spiderDialogIdToWebChatId(fwd.fromId, true)
        : fwd.fromId.toString(),
      known: false,
    };

  if (resolved.known) {
    return {
      date: fwd.date,
      isChannelPost,
      channelPostId: isChannelPost ? fwd.channelPost : undefined,
      fromId: resolved.webId,
      fromChatId: resolved.webId,
      fromMessageId,
      postAuthorTitle: fwd.postAuthor || undefined,
      savedFromPeerId,
    };
  }

  return {
    date: fwd.date,
    isChannelPost,
    channelPostId: isChannelPost ? fwd.channelPost : undefined,
    fromId: resolved.webId,
    hiddenUserName: fwd.fromName || ANONYMOUS_FORWARD_NAME,
    fromMessageId,
    postAuthorTitle: fwd.postAuthor || undefined,
    savedFromPeerId,
  };
}

export function applyQuoteToReplyInfo(replyInfo: ApiReplyInfo | undefined, quote: SpiderQuote): ApiReplyInfo | undefined {
  if (!replyInfo || replyInfo.type !== 'message') return replyInfo;
  return {
    ...replyInfo,
    quoteText: toApiFormattedText(quote.text, quote.entities),
    quoteOffset: quote.offset || undefined,
  };
}
