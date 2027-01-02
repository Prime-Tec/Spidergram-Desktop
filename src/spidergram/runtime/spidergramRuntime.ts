/**
 * Spidergram Desktop main-thread runtime coordinator.
 *
 * Lives strictly in the main window (never inside the GramJS Web Worker), where:
 *  - Windows DPAPI (tauri/src/dpapi.rs) protects all chat keys & device identities on disk;
 *  - Direct HTTPS (tauri/src/relay.rs) reaches Yandex Cloud backup channel without VPN/CORS;
 *  - SetWindowDisplayAffinity (tauri/src/protection.rs) enforces SpiderNoCopy screenshot protection.
 *
 * Hooks into src/api/gramjs/worker/connector.ts at 4 minimal call sites (beforeCallApi,
 * afterCallApi, onWorkerUpdate, emitUpdate).
 */
import type {
  ApiAttachment,
  ApiAudio,
  ApiChat,
  ApiChatFolder,
  ApiFormattedText,
  ApiInputReplyInfo,
  ApiMessage,
  ApiMessageEntity,
  ApiMessagePoll,
  ApiMessageReplyInfo,
  ApiOnProgress,
  ApiPeer,
  ApiPhoto,
  ApiReaction,
  ApiReactionCount,
  ApiSticker,
  ApiUpdate,
  ApiUser,
  ApiUserFullInfo,
  ApiVideo,
} from '../../api/types';
import { ApiMediaFormat, ApiMessageEntityTypes, MAIN_THREAD_ID } from '../../api/types';
import type { MethodArgs, Methods } from '../../api/gramjs/methods/types';

import {
  ARCHIVE_FLAG_ADMIN_TRANSFERRED,
  ARCHIVE_FLAG_CHANNEL_KNOWN,
  ARCHIVE_FLAG_FORWARDED,
  ARCHIVE_FLAG_IS_CHANNEL,
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_LEGACY_FORMAT,
  ARCHIVE_FLAG_OUT,
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_FLAG_UNTRUSTED_LOCK,
  ARCHIVE_LOCK_FORWARDED,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import {
  fromBase64, fromHex, readBe64, toBase64, toHex,
} from '../core/bytes';
import {
  CAPS_NO_COPY,
  CAPS_PACK,
  CAPS_PARTS,
  CAPS_V2,
  DESKTOP_CAPS_LEVEL,
  SpiderCapsStore,
} from '../core/caps';
import {
  CONTEXT_DRAFT,
  CONTEXT_FORWARD,
  CONTEXT_MESSAGE,
  envelopeKind,
  looksEncrypted,
  openEnvelope,
  openEnvelopeAny,
  parseEnvelope,
  sealEnvelope,
  SPIDER_CONTROL,
  SPIDER_VERSION,
  unwrapBytes,
  wireChatId,
} from '../core/codec';
import {
  bundleCode,
  bundleFullCode,
  TYPE_ANNOUNCE,
  TYPE_KEYS,
  type DeviceBundle,
  TYPE_VOUCH,
} from '../core/control';
import { HISTORY_KIND_ADMIN_GROUP } from '../core/historyTransfer';
import { randomBytes } from '../core/crypto';
import { completeSpiderEntities } from '../core/entities';
import {
  type BackupChatSetting,
  type BackupPartSource,
  type BackupVerifiedDevice,
  bytesPartSource,
  CHAT_FLAG_ALWAYS_ENCRYPT,
  CHAT_FLAG_CONFIRM_DEVICES,
  CHAT_FLAG_MAX_PROTECTION,
  CHAT_FLAG_NO_KB_LEARN,
  CHAT_FLAG_NO_SCREENSHOTS,
  CHAT_OV_SHIFT_ALWAYS_ENCRYPT,
  CHAT_OV_SHIFT_CONFIRM_DEVICES,
  CHAT_OV_SHIFT_MAX_PROTECTION,
  CHAT_OV_SHIFT_NO_KB_LEARN,
  CHAT_OV_SHIFT_NO_SCREENSHOTS,
  extractChatOverride,
  MEDIA_MUSIC,
  MEDIA_PHOTOS,
  MEDIA_ROUNDS,
  MEDIA_STICKERS_GIFS,
  MEDIA_VIDEOS,
  MEDIA_VOICES,
  packChatOverrideBits,
} from '../core/backupCodec';
import {
  decryptFileBytes,
  encryptFileBytes,
  encryptedFileLength,
  largestFileForCipherLimit,
  packFileBytes,
} from '../core/file';
import {
  isSpiderForwardUsername,
  LETTER_ADD_OPTION,
  LETTER_APPEND,
  LETTER_CLOSE,
  LETTER_EDITION,
  LETTER_MARKS,
  LETTER_VOTE,
  MEDIA_KIND_CONTACT,
  MEDIA_KIND_DOCUMENT,
  MEDIA_KIND_PHOTO,
  PARTS_MAX_COUNT,
  packBoardLetter,
  packBody,
  packMediaDescriptor,
  type SpiderExtras,
  type SpiderForward,
  type SpiderLaterTag,
  type SpiderMediaDescriptor,
  type SpiderPart,
  unpackBody,
  unpackMediaDescriptor,
} from '../core/formats';
import { encodeRichMessageSafe, richMessageToPlainFallback } from '../core/rich';
import {
  exportSpiderKey,
  type SecureStoreBackend,
  SPIDER_KEY_KEEP_SECONDS,
  type SpiderChatKey,
  spiderKeyFingerprint,
  SpiderKeyStore,
} from '../core/keys';
import {
  packRelayReactions,
  RELAY_FLAG_CONTENT,
  RELAY_FLAG_OBJECT,
  RELAY_FLAG_RELAY_ONLY,
  RELAY_TYPE_BOARD,
  RELAY_TYPE_CONTROL,
  RELAY_TYPE_DELETE,
  RELAY_TYPE_EDIT,
  RELAY_TYPE_MESSAGE,
  type RelayReaction,
  unpackRelayReactions,
  wireIdBytes,
  wireIdHex,
} from '../core/relayCodec';
import {
  extractSpiderStickerEffect,
  packEffectGzip,
  packSpiderStickerContainer,
  stickerContentHash,
  unpackTgsIfGzip,
} from '../core/stickers';
import type { TlDocumentAttribute } from '../core/tl';
import {
  checkDesktopUpdate,
  createDpapiSecureStore,
  deleteDiskBackupFile,
  type DesktopUpdateCheckResult,
  getDefaultBackupDir,
  getDesktopUpdaterInfo,
  type GithubReleaseInfo,
  installDesktopUpdate,
  isTauriRuntime,
  openDiskBackupWriter,
  setWindowScreenProtection,
  type UpdateProgress,
} from '../desktop/bridge';
import {
  computeMessageAbout,
  type CustomEmojiSpan,
  DEVICE_STATE_PENDING,
  DEVICE_STATE_REJECTED,
  type DeviceInfoView,
  extractTgWebAppDataFromUrl,
  GHOST_ONLINE,
  GHOST_READ,
  GHOST_STORIES,
  GHOST_TYPING,
  type GhostUiState,
  isSpiderLocalFolderId,
  isSupportedSpiderDialog,
  isWebChannelChatId,
  type LocalFolderRecord,
  type MessageAbout,
  NOTE_KIND_EFFECT,
  NOTE_KIND_EMOJI,
  NOTE_KIND_REACTION,
  NOTE_KIND_WALLPAPER,
  packEffectNote,
  packEmojiNote,
  packWallpaperNote,
  reactionToTagKey,
  type RelayBoxTarget,
  type RelayDeliveredMessage,
  type RelayItemFate,
  type RelayHttpClient,
  type RelayStatus,
  type BackupCreateResult,
  type BackupEstimate,
  BACKUP_FILE_EXTENSION,
  type BackupHostCallbacks,
  type BackupRestoreResult,
  type BackupSettings,
  CHAT_FLAG_NO_COPY_ME,
  CHAT_FLAG_NO_COPY_THEM,
  CHAT_FLAG_SEND,
  type ArchiveBackend,
  SpiderArchiveStore,
  SpiderAutoEngine,
  SpiderAvatarsManager,
  SpiderBackupManager,
  SpiderBoardsManager,
  SpiderCircleEngine,
  spiderDialogIdToWebChatId,
  SpiderFoldersManager,
  SpiderGhostEngine,
  SpiderGifsManager,
  LATER_GROUP_EXCLUDED_WARNING,
  LATER_OLD_TEXT,
  type LaterChat,
  type LaterEntry,
  type LaterHost,
  laterId,
  SpiderLaterEngine,
  SpiderUnwantedStore,
  WHEN_ONLINE,
  type SpiderLookData,
  SpiderMusicManager,
  NOTIFY_NAME_AND_TEXT,
  NOTIFY_NAME_ONLY,
  NOTIFY_NOTHING,
  type EffectiveSecurityConfig,
  type SecurityChatOverride,
  type SecurityGlobalConfig,
  SpiderNoCopyManager,
  SpiderPartsAssembler,
  SpiderRelayEngine,
  SpiderSecurityPrefsStore,
  SpiderTagsManager,
  SpiderThemesManager,
  tagKeyToReaction,
  unpackEffectNote,
  unpackEmojiNote,
  unpackWallpaperNote,
  WALLPAPER_FOR_BOTH,
  WALLPAPER_TAKEN_OFF,
  webChatIdToSpiderDialogId,
} from '../engine';
import {
  ANONYMOUS_FORWARD_NAME,
  apiEntitiesToTl,
  applyQuoteToReplyInfo,
  buildApiPollFromSpider,
  buildApiTodoFromSpider,
  buildForwardInfoFromSpider,
  buildMediaContentFromDescriptor,
  buildSpiderPollFromMessage,
  buildSpiderPollFromNewPoll,
  buildSpiderTasksFromMessage,
  buildSpiderTasksFromNewTodo,
  decodeRichMessageSafe,
  deserializeOptionBytes,
  type SpiderEncryptedMediaMeta,
  toApiFormattedText,
} from './adapters';
import {
  type AccountLockProvider,
  peekServiceEpochId,
  SpiderV2Manager,
  TYPE_ANNOUNCE_V2,
  TYPE_KEYS_V2,
  TYPE_MEMBERS_V2,
  TYPE_VOUCH_V2,
  type V2ArchiveWriteContext,
  type V2BatchRecvItem,
  type V2DecryptedPendingItem,
  type V2HistoryPageResult,
  V2_MEMBER_CHECK,
  type V2RecvResult,
  type V2ServerAnswer,
  type V2UpgradeStatus,
  v2FullSafetyCode24,
  v2SafetyCode16,
  VERSION_MSG_V2,
} from '../v2';

function isV2ControlType(ctrlType: number): boolean {
  return ctrlType === TYPE_ANNOUNCE_V2
    || ctrlType === TYPE_MEMBERS_V2
    || ctrlType === TYPE_KEYS_V2
    || ctrlType === TYPE_VOUCH_V2;
}

/** What the calls about scheduled messages have in common. */
interface ScheduledCallParams {
  chat: ApiChat;
  message?: ApiMessage;
  scheduledAt?: number;
  scheduleRepeatPeriod?: number;
  ids?: number[];
  messageIds?: number[];
}

/** What Telegram has told about its list of scheduled messages. */
interface EarlierControl {
  msg: ApiMessage;
  rawText: string;
  senderUid: bigint;
}

interface ScheduledChange {
  chatId: string;
  /** These are in it. */
  messages?: ApiMessage[];
  /** These have left it. */
  ids?: number[];
  isSent?: boolean;
}

const TEXT_SCHEDULED_NEEDS_TELEGRAM = 'Spidergram: такие отложенные сообщения требуют подключения к Telegram';
const LATER_STORE_NAME = 'later';
const TEXT_REPLACED = '🔒 Прежний вариант отложенного сообщения';

function copyMessage(msg: ApiMessage): ApiMessage {
  return { ...msg, content: { ...msg.content } };
}

/** Telegram numbers the scheduled messages of a chat apart from its other messages. */
function messageKey(msg: Pick<ApiMessage, 'chatId' | 'id' | 'isScheduled'>): string {
  return msg.isScheduled && Number.isInteger(msg.id) ? `${msg.chatId}:s${msg.id}` : `${msg.chatId}:${msg.id}`;
}

function isChatMessageNumber(msg: Pick<ApiMessage, 'id' | 'isScheduled'>): boolean {
  return Number.isInteger(msg.id) && msg.id > 0 && !msg.isScheduled;
}

export interface SpiderPeerLookup {
  /** The account that is signed in, as every window of the app knows it. */
  getCurrentUserId?: () => string | undefined;
  getIsConnected?: () => boolean;
  getMessage?: (chatId: string, id: number) => ApiMessage | undefined;
  getLastMessageId?: (chatId: string) => number | undefined;
  getUser: (id: string) => ApiUser | undefined;
  getUserFullInfo: (id: string) => ApiUserFullInfo | undefined;
  getChat: (id: string) => ApiChat | undefined;
}

const FORWARD_FULL_USER_TIMEOUT_MS = 2_000;
const ACCOUNT_TIMEOUT_MS = 10_000;

export interface SpiderMessageMeta {
  encrypted: boolean;
  relayOnly: boolean;
  wireId?: string;
  isControl?: boolean;
  controlLabel?: string;
  boardId?: bigint;
  boardKind?: 'poll' | 'todo';
  /** Release B: false for legacy-v1 downgrade, unverified author, admin-transferred unsigned, or unreadable v2. */
  trustedLock?: boolean;
  /** Release B: "старый формат" badge on legacy v1 messages in v2 chats. */
  legacyFormat?: boolean;
  /** Release B: "автор не подтверждён" badge on signature/sender failure. */
  authorUnverified?: boolean;
  /** Release B: "передано админом" badge on admin 30d transferred history records. */
  adminTransferred?: boolean;
  /** Release B4: send-time encryption intent on optimistic unsent local messages. */
  pendingSendEncrypted?: boolean;
  /** View-once media flag so reading/opening consumes its one-time v2 key. */
  viewOnce?: boolean;
  later?: SpiderLaterTag;
  /** Saved TAG_FORWARD origin for click-to-open username resolution. */
  forwardOrigin?: {
    fromId: bigint;
    username?: string;
    fromName?: string;
    channelPost?: number;
    isChannelPost?: boolean;
  };
}

export type SpiderOpenlyReason =
  | 'inline'
  | 'poll'
  | 'board_long'
  | 'todo'
  | 'live_location'
  | 'media'
  | 'rich'
  | 'quick_reply'
  | 'ephemeral';

export interface SpiderOpenlyPromptRequest {
  id: string;
  chatId: string;
  reason: SpiderOpenlyReason;
  text: string;
}

export type SpiderOpenlyPromptHandler = (req: SpiderOpenlyPromptRequest) => Promise<boolean>;

function looksLikePhoneTitle(value: string): boolean {
  const trimmed = value.trim();
  return Boolean(trimmed) && /^\+?\d[\d\s\-()]{5,}$/.test(trimmed);
}

/** A poll or a checklist to be sent anew in an encrypted chat; undefined if it does not fit there. */
function packForwardedBoard(msg: ApiMessage, polls?: Record<string, ApiMessagePoll>) {
  try {
    const poll = msg.content.pollId ? polls?.[msg.content.pollId] : undefined;
    const caption = msg.content.text;
    const board = poll ? buildSpiderPollFromMessage(poll, caption)
      : msg.content.todo ? buildSpiderTasksFromMessage(msg.content.todo) : undefined;
    if (!board) return undefined;
    packBody(board.fallbackText, [], undefined, board.extras);
    return board;
  } catch {
    return undefined;
  }
}

function isUnencryptableForwardContent(msg: ApiMessage, polls?: Record<string, ApiMessagePoll>): boolean {
  if (msg.content.pollId || msg.content.todo) return !packForwardedBoard(msg, polls);
  return Boolean(
    msg.content.widget || msg.content.location || msg.content.game
    || msg.content.invoice || msg.content.storyData || msg.content.giveaway || msg.content.giveawayResults
    || msg.content.paidMedia || msg.content.dice,
  );
}

export interface SpiderUpdateUiState {
  currentVersion: string;
  isPortable: boolean;
  canSelfUpdate: boolean;
  checking: boolean;
  installing: boolean;
  hasUpdate: boolean;
  dismissed: boolean;
  release?: GithubReleaseInfo;
  assetName?: 'Spidergram-Setup.exe' | 'Spidergram-portable.exe';
  progress?: UpdateProgress;
  error?: string;
  checkedOnce: boolean;
}

export interface SpiderChatUiState {
  supported: boolean;
  isPrivateChat: boolean;
  hasKey: boolean;
  isSendingEncrypted: boolean;
  isTopicPlain: boolean;
  isNoCopyProtected: boolean;
  noCopyByMe: boolean;
  noCopyByThem: boolean;
  peerSupportsNoCopy: boolean;
  myCode: string;
  myFullCode: string;
  keyFingerprint?: string;
  keyExport?: string;
  devices: DeviceInfoView[];
  pendingCount: number;
  historyOffers: DeviceInfoView[];
  peerOutdatedConfirmWarning: boolean;
  peerLegacyV1NeedsUpdate: boolean;
  confirmNewDevicesActive: boolean;
  confirmByPeer: boolean;
  relayStatus: RelayStatus;
  telegramConnected: boolean;
  capsLevel: number;
  /** Release B v2 protocol status for "Защита чата" screen */
  isV2: boolean;
  upgradeStatus: V2UpgradeStatus;
  showCodeFormatNotice: boolean;
  isStandbyWindow: boolean;
  standbyText: string;
  hasSendableKey: boolean;
  waitsForKey: boolean;
  /** Screenshots have to be blocked in the open chat, and Windows has refused. */
  isScreenExposed: boolean;
  canSendAdminHistory30d: boolean;
  scheduledTooFarWarning?: string;
  scheduledGroupWarning?: string;
}

type RawApiCaller = <T extends keyof Methods>(fnName: T, ...args: MethodArgs<T>) => Promise<unknown>;
type UpdateEmitter = (update: ApiUpdate) => void;
type UiListener = () => void;

export const V2_TEXT_UNAVAILABLE = '🔒 Сообщение недоступно на этом устройстве';
export const V2_TEXT_WAITING_KEY = '🔒 Ожидание ключа шифрования…';
export const V2_TEXT_AUTHOR_UNVERIFIED = '⚠ Автор не подтверждён';
export const V2_TEXT_KEYS_PENDING = 'Spidergram: обновляем ключ чата, сообщение отправится автоматически через пару секунд';
export const V2_TEXT_MEMBER_CHECK = 'Spidergram: проверяем, кто сейчас в группе. Сообщение отправится само, как только Telegram ответит';
export const V2_TEXT_SCHEDULED_TOO_FAR = 'Spidergram: отложенное сообщение дольше 25 дней может не открыться у получателей';
const ASK_MEMBERS_AGAIN_MS = 20_000;
/** Frequent changes in the main window are joined into one reread. */
const STANDBY_RELOAD_DELAY_MS = 50;
/** Methods that would send the text or other content of a chat to the server unencrypted. */
const PLAINTEXT_CHECKED_METHODS = new Set<keyof Methods>([
  'fetchWebPagePreview', 'fetchWebPage', 'fetchInlineBotResults', 'sendInlineBotResult', 'fetchPreparedInlineMessage',
  'sendEphemeralMessage', 'sendEphemeralMessageLocal', 'sendQuickReply',
  'composeMessageWithAI', 'composeRichMessageWithAI',
  'uploadRichMedia', 'translateText', 'translateRichMessage', 'fetchMessageSummary', 'transcribeAudio',
  'togglePeerTranslations', 'toggleAutoTranslation', 'searchMessagesInChat', 'forwardMessages', 'forwardApiMessages',
  'forwardMessagesLocal', 'sendPollVote', 'appendPollAnswer', 'closePoll', 'toggleTodoCompleted', 'appendTodoList',
  'editTodo', 'saveDraft', 'editMessage', 'loadPollOptionResults', 'createTopic',
]);
/** What the user sends: if that is refused, the app says so. */
const SENDING_METHODS = new Set<keyof Methods>([
  'sendMessage', 'sendApiMessage', 'editMessage', 'sendEphemeralMessage', 'sendEphemeralMessageLocal',
  'sendInlineBotResult', 'sendQuickReply', 'uploadRichMedia', 'forwardMessages', 'forwardApiMessages',
  'forwardMessagesLocal', 'sendPollVote', 'appendPollAnswer', 'closePoll', 'toggleTodoCompleted', 'appendTodoList',
  'editTodo', 'rescheduleMessage', 'sendScheduledMessages',
]);
/** The same for previews, drafts and the like, which are only left out. */
const ASSISTING_METHODS = new Set<keyof Methods>([
  'fetchWebPagePreview', 'fetchWebPage', 'fetchInlineBotResults', 'fetchPreparedInlineMessage',
  'composeMessageWithAI', 'composeRichMessageWithAI', 'translateText', 'translateRichMessage', 'fetchMessageSummary',
  'transcribeAudio', 'togglePeerTranslations', 'toggleAutoTranslation', 'searchMessagesInChat', 'saveDraft',
  'createTopic',
]);
const CLEARED_ENCRYPTED_SEND_FIELDS = {
  poll: undefined,
  todo: undefined,
  richMessage: undefined,
  contact: undefined,
  sticker: undefined,
  gif: undefined,
  audio: undefined,
  story: undefined,
  dice: undefined,
  suggestedPostInfo: undefined,
  suggestedMedia: undefined,
  webPageUrl: undefined,
  webPageMediaSize: undefined,
  attachments: undefined,
  effectId: undefined,
  noWebPage: true,
} as const;
export const V2_TEXT_STANDBY_BLOCKED = 'Spidergram: ключ активен в другом окне приложения';
const TEXT_ACCOUNT_LOADING = 'Spidergram: аккаунт ещё загружается, поэтому ничего не отправлено. '
  + 'Попробуйте ещё раз через несколько секунд';
const TEXT_KEY_NOT_READY = 'Spidergram: ключ чата ещё обновляется, поэтому ничего не отправлено. '
  + 'Попробуйте ещё раз через несколько секунд';
const TEXT_NEW_TOPIC = 'Новая тема';
/** A burst of refusals, as for an album, is shown once. */
const REFUSAL_SHOWN_MS = 3000;
export const V2_TEXT_ACCOUNT_UNREADABLE = 'Spidergram: не удалось прочитать данные защиты этого аккаунта';
export const V2_SCHEDULED_WARN_SECONDS = 25 * 86400;

export class SpiderBlockedSendError extends Error {
  readonly code: string;
  /** The message waits for the key and is sent later by itself. */
  readonly isQueued: boolean;

  constructor(code: string, message: string, isQueued = false) {
    super(message);
    this.name = 'SpiderBlockedSendError';
    this.code = code;
    this.isQueued = isQueued;
  }
}

/** What the user has written for this call, as a message. */
function getTypedMessage(fnName: keyof Methods, params: unknown): MethodArgs<'sendMessageLocal'>[0] | undefined {
  switch (fnName) {
    case 'sendMessage':
    case 'sendApiMessage':
      return params as MethodArgs<'sendMessage'>[0];
    case 'sendEphemeralMessage':
    case 'sendEphemeralMessageLocal': {
      const {
        chat, text, entities, richMessage, replyInfo, attachment, sticker, gif,
      } = params as MethodArgs<'sendEphemeralMessage'>[0];
      return { chat, text, entities, richMessage, replyInfo, attachment, sticker, gif };
    }
    case 'editMessage': {
      const {
        chat, message, text, entities, richMessage, attachment, isAppliedLocally,
      } = params as MethodArgs<'editMessage'>[0];
      if (isAppliedLocally) return undefined;
      return {
        chat, text, entities, richMessage, attachment, lastMessageId: message.id,
        scheduledAt: message.isScheduled ? message.date : undefined,
      };
    }
    case 'appendTodoList': {
      const { chat, message, items } = params as MethodArgs<'appendTodoList'>[0];
      return { chat, text: items.map(({ title }) => title.text).join('\n'), lastMessageId: message.id };
    }
    case 'editTodo': {
      const { chat, message, todo: { todo: { title, items } } } = params as MethodArgs<'editTodo'>[0];
      const text = [title, ...items.map((item) => item.title)].map((line) => line.text).join('\n');
      return { chat, text, lastMessageId: message.id };
    }
    default:
      return undefined;
  }
}

const CONTROL_LABELS: Record<number, string> = {
  [TYPE_ANNOUNCE]: '🔑 Запрос ключей Spidergram',
  [TYPE_KEYS]: '🔑 Обмен ключами Spidergram',
  [TYPE_VOUCH]: '🔑 Подтверждение устройства Spidergram',
  [TYPE_ANNOUNCE_V2]: '🔑 Запрос ключей Spidergram',
  [TYPE_MEMBERS_V2]: '🔑 Обновление участников Spidergram',
  [TYPE_KEYS_V2]: '🔑 Обмен ключами Spidergram',
  [TYPE_VOUCH_V2]: '🔑 Подтверждение устройства Spidergram',
};

const LEGACY_V1_PEER_UPDATE_LABEL = '🔒 Собеседник использует старую версию Spidergram. Чтобы включить шифрование, ему нужно обновить приложение.';

const QUOTE_MIN_CHARS = 46;
const JOIN_AGAIN_MS = 3000;
const ASK_FOR_KEY_AFTER_MS = 5000;
const MAX_MISSED_KEYS = 32;
const MAX_UNREAD_MESSAGES = 300;
const MAX_CONTROLS_BEFORE_JOIN = 100;
/** Older messages do not mean that somebody would answer a key request. */
const RECENT_TRAFFIC_SECONDS = 3 * 86400;
const NO_COPY_ON_TEXT = '🚫 Spidergram: копировать и пересылать сообщения этого чата теперь нельзя';
const NO_COPY_OFF_TEXT = '✅ Spidergram: копировать и пересылать сообщения этого чата снова можно';
const DEFAULT_PART_CIPHER_LIMIT = 2000n * 1024n * 1024n;
const GROUP_ADMINS_TTL_MS = 5 * 60 * 1000;
const GROUP_ADMINS_RETRY_COOLDOWN_MS = 30 * 1000;

export class SpidergramDesktopRuntime {
  readonly store: SecureStoreBackend;
  readonly keyStore: SpiderKeyStore;
  readonly capsStore: SpiderCapsStore;
  readonly archive: SpiderArchiveStore;
  readonly backup: SpiderBackupManager;
  readonly boards = new SpiderBoardsManager();
  readonly noCopy: SpiderNoCopyManager;
  readonly securityPrefs: SpiderSecurityPrefsStore;
  readonly ghost: SpiderGhostEngine;
  readonly tags: SpiderTagsManager;
  readonly folders: SpiderFoldersManager;
  readonly gifs: SpiderGifsManager;
  readonly circle: SpiderCircleEngine;
  readonly avatars = new SpiderAvatarsManager<ApiUser, ApiPhoto>();
  readonly music: SpiderMusicManager;
  readonly themes: SpiderThemesManager;
  readonly parts = new SpiderPartsAssembler();
  readonly auto: SpiderAutoEngine;
  readonly relay: SpiderRelayEngine;
  readonly v2: SpiderV2Manager;

  private rawCallApi: RawApiCaller | undefined;
  private emitUpdate: UpdateEmitter | undefined;
  private readonly uiListeners = new Set<UiListener>();

  private currentUserId = 0n;
  private currentUserDisplayName = '';
  private isCurrentUserPremium = false;
  private serverFolderCount = 0;
  private openWebChatId = '';
  private openThreadId = 0n;
  private editingMessageRef: { chatId: string; messageId: number; isScheduled?: boolean } | undefined;
  /** Cached Telegram/live reaction counts per "webChatId:msgId" so offline relay reactions merge instead of wiping. */
  private readonly messageReactionsCache = new Map<string, ApiReactionCount[]>();
  private telegramConnected = false;
  private initialized = false;
  private initPromise: Promise<void> | undefined;

  /** Release B4: send-time encryption intent per "webChatId:localOrMsgId" (never false on missing/expired keys). */
  private readonly outgoingIntentByMsgKey = new Map<string, boolean>();
  /** Sends that wait for a key, see onSendableEpochReady. They belong to the account: signing out begins a new map. */
  private pendingV2SendsByDialog = new Map<bigint, Array<{ args: MethodArgs<'sendMessage'>; retries: number }>>();
  /** Map wireHex -> { chatId, msgId } for live UI update when UNKNOWN_EPOCH pending wires decrypt. */
  private readonly pendingUnknownMsgByWire = new Map<string, {
    chatId: string;
    msgId: number;
    isScheduled?: boolean;
    isOutgoing: boolean;
    replyInfo?: ApiMessageReplyInfo;
    /** Original content, which links the message to its Telegram file. */
    content: ApiMessage['content'];
    viewOnce: boolean;
  }>();
  /** Cached set of dialogIds where current user is known to be a group admin/creator. */
  private readonly knownAdminDialogs = new Set<bigint>();
  /** Fresh Telegram group admin lists keyed by "ownerUid:dialogId" with fetch timestamp. */
  private readonly groupAdminsCache = new Map<string, { admins: Set<bigint>; fetchedAtMs: number }>();
  private readonly groupAdminsRefreshInFlight = new Set<string>();
  /** "ownerUid:dialogId" -> who was seen writing with Spidergram there, while this device does not take part. */
  private readonly spiderSenders = new Map<string, Set<bigint>>();
  /** "ownerUid:dialogId" -> date of the latest message of Spidergram there. */
  private readonly spiderTraffic = new Map<string, number>();
  /** Key exchange of chats where this device does not take part: read when it joins, answered by nobody until then. */
  private readonly controlsBeforeJoin = new Map<string, Map<string, EarlierControl>>();
  /** "ownerUid:dialogId" -> opening and joining run one after another, so that only one of them sends the introduction. */
  private readonly openingSteps = new Map<string, Promise<unknown>>();
  private readonly joining = new Set<string>();
  private isScreenExposed = false;
  private readonly joinAgain = new Set<string>();
  /** "ownerUid:dialogId" -> key id -> date of a message under it. */
  private readonly missedKeys = new Map<string, Map<number, number>>();
  /** Messages that have come before their key, as they were received. */
  private readonly unreadByKey = new Map<string, { ownerUid: bigint; keyId: number; msg: ApiMessage }>();
  private readonly askingForKey = new Set<string>();
  private readonly groupAdminsRefreshCooldownMs = new Map<string, number>();
  /** Last >25d scheduled warning message shown per chat. */
  private readonly scheduledWarningByChat = new Map<string, string>();
  /** Last admin history import notice for UI toast. */
  private lastAdminHistoryNotice = '';
  /** In-memory one-time plaintext consents for non-encryptable kinds. Never persisted. */
  private readonly openlyAgreed = new Map<string, { chatId: string; fnName: string }>();
  private openlyPromptHandler: SpiderOpenlyPromptHandler | undefined;
  private openlyUiMountedCount = 0;
  private readonly openlyPromptQueue: Array<{
    req: SpiderOpenlyPromptRequest;
    resolve: (accepted: boolean) => void;
  }> = [];

  /** Map "webChatId:msgId" -> SpiderMessageMeta */
  private readonly msgMeta = new Map<string, SpiderMessageMeta>();
  /** Map mediaUrl (e.g. "photo...", "document...", "sticker...") -> encryption metadata */
  private readonly mediaMeta = new Map<string, SpiderEncryptedMediaMeta>();
  /** Map messageKey -> last decrypted/sealed MediaDescriptor so caption edits preserve fileKey */
  private readonly mediaDescriptorByMsgKey = new Map<string, SpiderMediaDescriptor>();
  /** Map webChatId -> cached ApiPeer (accessHash etc.) for sending control messages & relay lookups */
  private readonly knownPeers = new Map<string, ApiPeer>();
  /** Map userId -> cached ApiUser for forward author name & accessHash lookups */
  private readonly knownUsers = new Map<string, ApiUser>();
  /** Map userId -> complete UserFull forward-link privacy status */
  private readonly knownUserFullInfo = new Map<string, { privateForwardName?: string }>();
  /** Optional fallback lookup into Web A global store (populated from IndexedDB cache on cold start) */
  private peerLookup: SpiderPeerLookup | undefined;
  private accountWaiters: NoneToVoidFunction[] = [];
  /** The account that was signed out here while the app may still name it. */
  private signedOutUserId: string | undefined;
  private refusalShownAt = 0;
  /** Only the window with the connection to Telegram gets its updates. */
  private hasOwnUpdates = false;
  /** Map webChatId -> isChannel */
  private readonly dialogToWebChat = new Map<string, string>();
  /** Map "ownerUid:wireId" -> Telegram message id (for deduplication with relay) */
  private readonly telegramWireToMsgId = new Map<string, { chatId: string; msgId: number }>();
  /** Map "webChatId:msgId" -> wireId hex (for edit/delete/reaction/read over relay) */
  private readonly msgToWireId = new Map<string, string>();
  /** Map boardId.toString() -> { chatId, msgId } for live UI refresh when relay board letters arrive */
  private readonly boardToMessage = new Map<string, { chatId: string; msgId: number; isCreator: boolean; kind: 'poll' | 'todo' }>();
  /** Map webChatId -> known Telegram messages [{ id, date }] sorted by date for chronological relay placement */
  private readonly chatAnchors = new Map<string, Array<{ id: number; date: number }>>();
  /** Map "ownerUid:wireId" -> assigned Web A message ID (fractional anchorId + k/1e6 for relay messages) */
  private readonly relayWireToUiId = new Map<string, number>();
  /** "ownerUid:wireId" already shown from the backup channel (prevents duplicates on re-read) */
  private readonly shownRelayWires = new Set<string>();
  /** "ownerUid:wireId" currently being processed from the backup channel */
  private readonly inFlightRelayWires = new Map<string, Promise<void>>();
  private relayFractionalSeq = 1;
  /** Decrypted blob URLs cache */
  private readonly decryptedMediaCache = new Map<string, { blob: Blob; mimeType: string }>();
  private backupInitialTimer: ReturnType<typeof setTimeout> | undefined;
  private backupSchedulerTimer: ReturnType<typeof setInterval> | undefined;
  private readonly backfillTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly forgottenAccounts = new Set<string>();
  private readonly pendingBackupDeliveries = new Map<number, {
    resolve: (serverId: number | undefined) => void;
    timer: ReturnType<typeof setTimeout>;
  }>();
  private readonly importedHistoryMsgIds = new Set<string>();
  private readonly probedSavedBackupAccounts = new Set<string>();
  /** Plain messages indexed by "chatId:msgId" and by note tagHex/nameHex for live SpiderNotes updates */
  private readonly plainMessages = new Map<string, ApiMessage>();
  private readonly noteKeyToMsgKeys = new Map<string, Set<string>>();
  /** Pending SpiderNotes for outgoing ordinary messages awaiting server id/date in updateMessageSendSucceeded */
  private readonly pendingOutgoingNotes = new Map<string, { emojis?: CustomEmojiSpan[]; effectId?: bigint; text: string }>();
  /** Supergroups known to be migrating from an encrypted basic group: block plaintext until migration settles. */
  private readonly encryptedSupergroupTargets = new Set<string>();
  private readonly pendingSupergroupMigrations = new Map<string, Promise<void>>();
  /** When the server was asked who is in a group: `owner:dialog` or `owner:dialog:user`. */
  private readonly membersAskedAtMs = new Map<string, number>();
  /** Latest seen Telegram message ID per group member (for InputPeerUserFromMessage fallback). */
  private readonly groupUserLastMsgId = new Map<string, number>();
  /** Consecutive unresolved min-user peer lookups before falling back to group admins check. */
  private readonly unresolvedPeerTries = new Map<string, number>();
  /** Known Telegram Premium users (SpiderLook never overrides real Telegram Premium) */
  private readonly premiumUsers = new Set<string>();
  /** Ciphertext size threshold above which files split into SpiderParts (overridable in tests) */
  private partCipherLimitBytes: bigint = DEFAULT_PART_CIPHER_LIMIT;
  /** Desktop in-app self-updater state */
  private updateState: SpiderUpdateUiState = {
    currentVersion: '0.2.0',
    isPortable: true,
    canSelfUpdate: false,
    checking: false,
    installing: false,
    hasUpdate: false,
    dismissed: false,
    checkedOnce: false,
  };
  private startupUpdateScheduled = false;
  /** Stores that decide whether and with which key a message may be sent. */
  private readonly plaintextRuleStores: ReadonlyArray<Pick<SpiderKeyStore, 'isSaved' | 'whenSaved' | 'isReadable'>>;
  private readonly backfillRunning = new Set<string>();
  private readonly syncChannels = new Map<string, BroadcastChannel>();
  private readonly syncSenderId = `rt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
  private readonly pendingBroadcasts = new Map<string, { archiveChanged: boolean }>();
  private readonly standbyReloadState = new Map<string, { running: boolean; rerun: boolean; reloadArchive: boolean }>();
  private readonly leaderServicesActivated = new Set<string>();
  private readonly later: SpiderLaterEngine;
  private readonly unwanted: SpiderUnwantedStore;
  /** Keys of messages that a newer version has replaced. */
  private readonly hiddenMessages = new Set<string>();

  setPartCipherLimitForTests(bytes: bigint): void {
    this.partCipherLimitBytes = bytes > 0n ? bytes : DEFAULT_PART_CIPHER_LIMIT;
  }

  setForgetDrainTimeoutForTest(ms: number): void {
    this.v2.setForgetDrainTimeoutForTest(ms);
    this.archive.setForgetDrainTimeoutForTest(ms);
    this.keyStore.setForgetDrainTimeoutForTest(ms);
    this.capsStore.setForgetDrainTimeoutForTest(ms);
    this.auto.setForgetDrainTimeoutForTest(ms);
    this.noCopy.setForgetDrainTimeoutForTest(ms);
    this.securityPrefs.setForgetDrainTimeoutForTest(ms);
    this.ghost.setForgetDrainTimeoutForTest(ms);
    this.tags.setForgetDrainTimeoutForTest(ms);
    this.folders.setForgetDrainTimeoutForTest(ms);
    this.gifs.setForgetDrainTimeoutForTest(ms);
    this.music.setForgetDrainTimeoutForTest(ms);
  }

  constructor(
    lockProvider?: AccountLockProvider,
    deps?: { store?: SecureStoreBackend; archiveBackend?: ArchiveBackend; relayHttpClient?: RelayHttpClient },
  ) {
    this.store = deps?.store ?? createDpapiSecureStore();
    this.keyStore = new SpiderKeyStore(this.store);
    this.capsStore = new SpiderCapsStore(this.store);
    this.archive = new SpiderArchiveStore(this.store, deps?.archiveBackend);
    this.later = new SpiderLaterEngine(this.createLaterHost());
    this.archive.setWaitingWires((ownerUid) => this.later.waitingWires(ownerUid));
    this.unwanted = new SpiderUnwantedStore(this.archive, (ownerUid) => this.v2.isLeader(ownerUid));
    this.backup = new SpiderBackupManager(this.store, this.archive);
    this.noCopy = new SpiderNoCopyManager(this.store);
    this.securityPrefs = new SpiderSecurityPrefsStore(this.store);
    this.ghost = new SpiderGhostEngine(this.store);
    this.tags = new SpiderTagsManager(this.store);
    this.folders = new SpiderFoldersManager(this.store);
    this.gifs = new SpiderGifsManager(this.store);
    this.circle = new SpiderCircleEngine(this.store, () => this.notifyUi());
    this.music = new SpiderMusicManager(this.store);
    this.themes = new SpiderThemesManager(this.store);
    this.keyStore.setPruneGuard(
      (ownerUid, dialogId) => this.archive.isDialogBackfillCompleteSync(ownerUid, dialogId),
    );
    const onLocalStoreMutated = (ownerUid: bigint) => {
      if (this.v2.isLeader(ownerUid)) this.broadcastStateSync(ownerUid);
    };
    this.keyStore.setOnMutated(onLocalStoreMutated);
    this.noCopy.setOnMutated(onLocalStoreMutated);
    this.securityPrefs.setOnMutated(onLocalStoreMutated);

    this.auto = new SpiderAutoEngine(this.store, this.keyStore, this.capsStore, {
      sendControlMessage: (ownerUid, dialogId, wire) => this.sendControlWire(ownerUid, dialogId, wire),
      getGroupAdmins: async (_ownerUid, dialogId) => this.fetchGroupAdmins(dialogId),
      onStateChanged: (ownerUid, dialogId) => {
        this.later.onKeys();
        if (this.auto.isAutoEnabled(ownerUid, dialogId) && !this.joining.has(`${ownerUid}:${dialogId}`)) {
          void this.readControlsBeforeJoin(ownerUid, dialogId);
        }
        if (ownerUid && dialogId) void this.relay.replayHeldItemsForChat(ownerUid, dialogId).catch(() => undefined);
        this.notifyUi();
      },
      onNewKeyReceived: (ownerUid, dialogId, key) => {
        void this.v2.noteV1ChatKey(ownerUid, dialogId, key.keyId, key.aeadKey);
        void this.relay.sendHelloIfNeeded(key);
        this.readMessagesUnder(ownerUid, key.keyId);
        this.scheduleArchiveBackfill(ownerUid);
        this.notifyUi();
      },
      holdControl: (ownerUid, dialogId, held) => this.v2.holdControl(ownerUid, dialogId, held),
      lookAgain: (ownerUid, dialogId) => {
        void this.v2.lookAgain(ownerUid, dialogId).catch(() => undefined);
      },
    }, undefined, this.securityPrefs);
    this.auto.setOnMutated(onLocalStoreMutated);

    this.relay = new SpiderRelayEngine(this.store, this.keyStore, this.auto, this.capsStore, {
      onRelayMessage: (msg) => this.handleRelayMessage(msg),
      onRelayEdit: (ownerUid, dialogId, replyWireHex, newWire, item) => (
        this.handleRelayEdit(ownerUid, dialogId, replyWireHex, newWire, item.userId, Number(item.date))
      ),
      onRelayDelete: (ownerUid, dialogId, wireIds, senderUid, isContent) => {
        this.handleRelayDelete(ownerUid, dialogId, wireIds, senderUid, isContent);
      },
      onRelayReaction: (ownerUid, dialogId, replyWireHex, senderUid, reactions) => (
        this.handleRelayReaction(ownerUid, dialogId, replyWireHex, senderUid, reactions)
      ),
      onRelayBoard: (ownerUid, dialogId, senderUid, date, envelope) => {
        this.handleRelayBoard(ownerUid, dialogId, senderUid, date, envelope);
      },
      onRelayLive: (ev) => {
        const webChatId = this.resolveWebChatId(ev.ownerUid, ev.dialogId);
        if (!webChatId || !this.emitUpdate) return;
        this.emitUpdate({
          '@type': 'updateChatTypingStatus',
          id: webChatId,
          peerId: ev.live.userId.toString(),
          threadId: ev.live.topicId > 0n ? Number(ev.live.topicId) : undefined,
          typingStatus: ev.live.action > 0
            ? {
              type: 'typing',
              timestamp: Math.floor(Date.now() / 1000) + 6,
            }
            : undefined,
        });
      },
      onStatusChanged: () => this.notifyUi(),
    }, deps?.relayHttpClient);

    this.v2 = new SpiderV2Manager(
      this.archive,
      this.store,
      this.keyStore,
      this.auto,
      this.securityPrefs,
      {
        sendControlTelegram: (ownerUid, dialogId, wire) => this.sendV2ControlTelegram(ownerUid, dialogId, wire),
        postControlRelay: (ownerUid, dialogId, wire, extraRelayKeys) => (
          this.relay.postV2Control(ownerUid, dialogId, wire, extraRelayKeys)
        ),
        postControlRelayDurable: (ownerUid, dialogId, wire, extraRelayKeys, excludeEpochHex) => (
          this.relay.postV2ControlDurable(ownerUid, dialogId, wire, extraRelayKeys, excludeEpochHex)
        ),
        pollDialogRelayForKeys: (ownerUid, dialogId) => this.relay.pollDialogForKeys(ownerUid, dialogId),
        wakeRelay: () => this.relay.wake(),
        ensureDialogPeerResolved: (ownerUid, dialogId) => this.ensureDialogPeerResolvedForV2(ownerUid, dialogId),
        fetchDialogHistoryPage: (ownerUid, dialogId, params) => this.fetchDialogHistoryPageForV2(ownerUid, dialogId, params),
        isGroupAdmin: (ownerUid, dialogId, userId) => this.isKnownGroupAdmin(ownerUid, dialogId, userId),
        areGroupAdminsKnown: (ownerUid, dialogId) => this.areGroupAdminsKnown(ownerUid, dialogId),
        refreshGroupAdmins: (ownerUid, dialogId) => this.refreshGroupAdmins(ownerUid, dialogId),
        askMembers: (ownerUid, dialogId, about) => this.askMembers(ownerUid, dialogId, about),
        isDialogWaiting: (ownerUid, dialogId) => ownerUid === this.currentUserId && (
          Boolean(this.pendingV2SendsByDialog.get(dialogId)?.length)
          || Boolean(this.openWebChatId && safeToSpiderDialogId(this.openWebChatId) === dialogId)
        ),
        isTelegramConnected: () => this.telegramConnected,
        onSendableEpochReady: (ownerUid, dialogId) => {
          this.later.onKeys();
          this.broadcastStateSync(ownerUid);
          void this.retryPendingV2Sends(ownerUid, dialogId);
          this.notifyUi();
        },
        onV2StateChanged: (ownerUid, dialogId) => {
          this.broadcastStateSync(ownerUid);
          if (dialogId !== 0n) {
            void this.relay.replayHeldItemsForChat(ownerUid, dialogId).catch(() => undefined);
          }
          this.notifyUi();
        },
        onPendingMessagesDecrypted: (ownerUid, dialogId, items) => {
          this.handlePendingV2MessagesDecrypted(ownerUid, dialogId, items);
          if (items.length > 0 && this.v2.isLeader(ownerUid)) {
            this.broadcastStateSync(ownerUid, { archiveChanged: true });
          }
        },
        reloadAccountState: async (ownerUid) => {
          await this.keyStore.reload({ ownerUid });
          await this.noCopy.reload({ ownerUid });
          await this.unwanted.load(ownerUid);
          await this.backup.loadAccount(ownerUid).catch(() => undefined);
          await this.relay.reload({ ownerUid }).catch(() => undefined);
          await this.ghost.reload({ ownerUid }).catch(() => undefined);
          await this.tags.reload({ ownerUid }).catch(() => undefined);
          await this.folders.reload({ ownerUid }).catch(() => undefined);
          await this.gifs.reload({ ownerUid }).catch(() => undefined);
          await this.music.reload({ ownerUid }).catch(() => undefined);
          await this.circle.reload({ ownerUid }).catch(() => undefined);
          if (!this.v2.isLeader(ownerUid)) await this.later.reload(ownerUid);
        },
        migrateAccountState: async (ownerUid) => {
          await this.noCopy.migrateAccount(ownerUid).catch(() => undefined);
          await this.relay.migrateAccount(ownerUid).catch(() => undefined);
          await this.ghost.migrateAccount(ownerUid).catch(() => undefined);
          await this.tags.migrateAccount(ownerUid).catch(() => undefined);
          await this.folders.migrateAccount(ownerUid).catch(() => undefined);
          await this.gifs.migrateAccount(ownerUid).catch(() => undefined);
          await this.music.migrateAccount(ownerUid).catch(() => undefined);
          await this.circle.migrateAccount(ownerUid).catch(() => undefined);
        },
        onLeadershipChanged: (ownerUid, isLeader) => {
          if (isLeader) {
            this.broadcastStateSync(ownerUid);
            void this.activateLeaderServicesForAccount(ownerUid);
            this.joinOpenChat();
          } else {
            this.deactivateLeaderServicesForAccount(ownerUid);
          }
          this.notifyUi();
        },
        onShutdown: () => {
          this.closeSyncChannels();
          this.leaderServicesActivated.clear();
        },
      },
      lockProvider,
    );

    const canWriteAccount = (ownerUid: bigint) => this.v2.canWriteStores(ownerUid);
    this.keyStore.setWriteGuard(canWriteAccount);
    this.capsStore.setWriteGuard(canWriteAccount);
    this.securityPrefs.setWriteGuard(canWriteAccount);
    this.auto.setWriteGuard(canWriteAccount);
    this.noCopy.setWriteGuard(canWriteAccount);
    this.relay.setWriteGuard(canWriteAccount);
    this.backup.setWriteGuard(canWriteAccount);
    this.ghost.setWriteGuard(canWriteAccount);
    this.tags.setWriteGuard(canWriteAccount);
    this.folders.setWriteGuard(canWriteAccount);
    this.gifs.setWriteGuard(canWriteAccount);
    this.music.setWriteGuard(canWriteAccount);
    this.circle.setWriteGuard(canWriteAccount);

    this.auto.setV2ChatGuard((ownerUid, dialogId) => this.v2.isV2ChatSync(ownerUid, dialogId));

    this.relay.setV2Bridge({
      listV2Dialogs: (ownerUid) => this.v2.listV2DialogsSync(ownerUid),
      relayBoxesForDialog: (ownerUid, dialogId) => this.v2.relayBoxesForDialogSync(ownerUid, dialogId),
      activeSendRelayBox: (ownerUid, dialogId) => this.v2.activeSendRelayBoxSync(ownerUid, dialogId),
      getPinnedEd25519: (ownerUid, dialogId, userId, deviceId) => (
        this.v2.getPinnedEd25519Sync(ownerUid, dialogId, userId, deviceId)
      ),
      isV2Chat: (ownerUid, dialogId) => (
        this.v2.isV2ChatSync(ownerUid, dialogId) || this.v2.hasLiveV2EpochsSync(ownerUid, dialogId)
      ),
      getDeviceTrustState: (ownerUid, dialogId, userId, deviceId) => (
        this.v2.getDeviceTrustStateSync(ownerUid, dialogId, userId, deviceId)
      ),
      getOwnIdentityForRelay: (ownerUid) => {
        const ds = this.v2.deviceStateSync(ownerUid);
        if (ds && ds.ed25519Priv.length === 32) {
          return { userId: ownerUid, deviceId: ds.deviceId, ed25519Priv: ds.ed25519Priv };
        }
        return undefined;
      },
      onControlV2: async (ownerUid, dialogId, senderId, wire, date, sourceRelayKey) => {
        await this.v2.onControlV2(ownerUid, dialogId, senderId, wire, date, true, sourceRelayKey);
      },
      onServerTime: (serverSec) => this.v2.noteServerTime(serverSec),
      onPollFinished: (ownerUid, cleanComplete) => this.v2.onRelayPollFinished(ownerUid, cleanComplete),
      onPeerCaps: (ownerUid, dialogId, userId, deviceId, capsLevel) => {
        void this.v2.notePeerCapsLevel(ownerUid, dialogId, userId, deviceId, capsLevel);
      },
      onV2ControlDelivered: (ownerUid, dialogId, wire) => (
        this.v2.onRelayControlDelivered(ownerUid, dialogId, wire)
      ),
    });

    this.plaintextRuleStores = [this.keyStore, this.auto, this.securityPrefs];
    this.v2.attachSystemLifecycleListeners();

    this.circle.setTransport({
      resolveBotAndGetInitData: async (botUsername, startParam) => {
        if (!this.rawCallApi || !this.telegramConnected) return undefined;
        try {
          const resolved = await this.rawCallApi('getChatByUsername', botUsername) as {
            user?: ApiUser;
            chat?: ApiChat;
          } | undefined;
          const bot = resolved?.user;
          if (!bot || !bot.id) return undefined;
          const webView = await this.rawCallApi('requestMainWebView', {
            peer: bot,
            bot,
            startParam,
          }) as { url?: string } | undefined;
          return extractTgWebAppDataFromUrl(webView?.url);
        } catch {
          return undefined;
        }
      },
      onPeerLookUpdated: (uid, look) => this.applyLookToUser(uid, look),
      onNotesUpdated: (keys) => this.refreshMessagesForNoteKeys(keys),
    });

    this.avatars.setFetcher(async (user) => {
      if (!this.rawCallApi || !this.telegramConnected) return undefined;
      try {
        const res = await this.rawCallApi('fetchFullUser', {
          id: user.id,
          accessHash: user.accessHash,
        }) as { fullInfo?: { profilePhoto?: ApiPhoto } } | undefined;
        return res?.fullInfo?.profilePhoto;
      } catch {
        return undefined;
      }
    });

    if (typeof window !== 'undefined') {
      window.addEventListener('focus', () => {
        this.relay.setContext({ windowFocused: true });
      });
      window.addEventListener('blur', () => {
        this.relay.setContext({ windowFocused: false });
      });
    }
  }

  registerRawApiCaller(caller: RawApiCaller): void {
    this.rawCallApi = caller;
  }

  registerUpdateEmitter(emitter: UpdateEmitter): void {
    this.emitUpdate = emitter;
  }

  registerPeerLookup(lookup: SpiderPeerLookup | undefined): void {
    this.peerLookup = lookup;
  }

  /** Takes the account from the app, which may know it before `updateCurrentUser` comes. */
  adoptAccount(): void {
    if (!this.peerLookup) return;
    if (!this.hasOwnUpdates) this.telegramConnected = Boolean(this.peerLookup.getIsConnected?.());
    const userId = this.peerLookup.getCurrentUserId?.();
    if (!userId) {
      this.signedOutUserId = undefined;
    } else if (userId !== this.signedOutUserId) {
      this.setCurrentUser(userId);
    }
  }

  /** Right after a login the account is named a little later. */
  private async waitForAccount(): Promise<void> {
    this.adoptAccount();
    if (this.currentUserId !== 0n || this.peerLookup?.getCurrentUserId?.()) return;
    await new Promise<void>((resolve) => {
      const timeout = setTimeout(resolve, ACCOUNT_TIMEOUT_MS);
      this.accountWaiters.push(() => {
        clearTimeout(timeout);
        resolve();
      });
    });
  }

  subscribeUi(listener: UiListener): () => void {
    this.uiListeners.add(listener);
    return () => {
      this.uiListeners.delete(listener);
    };
  }

  private notifyUi(): void {
    for (const cb of this.uiListeners) {
      try {
        cb();
      } catch {
        // Ignore listener error
      }
    }
  }

  private async ensureStoresLoaded(): Promise<void> {
    if (this.initialized) return;
    if (!this.initPromise) {
      this.initPromise = (async () => {
        await Promise.all([
          this.keyStore.load().catch(() => undefined),
          this.capsStore.load().catch(() => undefined),
          this.auto.load().catch(() => undefined),
          this.relay.load().catch(() => undefined),
          this.noCopy.load().catch(() => undefined),
          this.securityPrefs.load().catch(() => undefined),
          this.ghost.load().catch(() => undefined),
          this.tags.load().catch(() => undefined),
          this.folders.load().catch(() => undefined),
          this.gifs.load().catch(() => undefined),
          this.circle.load().catch(() => undefined),
          this.music.load().catch(() => undefined),
          this.themes.load().catch(() => undefined),
        ]);
        this.initialized = true;
        this.scheduleStartupUpdateCheck();
        this.notifyUi();
      })().catch((err) => {
        this.initPromise = undefined;
        throw err;
      });
    }
    await this.initPromise;
  }

  async ensureLoaded(): Promise<void> {
    await this.ensureStoresLoaded();
    const uid = this.currentUserId;
    if (uid !== 0n && !this.forgottenAccounts.has(uid.toString())) {
      await this.v2.ensureAccountLoaded(uid).catch(() => undefined);
    }
  }

  private scheduleStartupUpdateCheck(): void {
    if (this.startupUpdateScheduled || !isTauriRuntime()) return;
    this.startupUpdateScheduled = true;
    void getDesktopUpdaterInfo().then((info) => {
      this.updateState = {
        ...this.updateState,
        currentVersion: info.version,
        isPortable: info.isPortable,
        canSelfUpdate: info.canSelfUpdate,
      };
      this.notifyUi();
    }).catch(() => undefined);
    setTimeout(() => {
      void this.checkUpdates(true);
    }, 4500);
  }

  getUpdateUiState(): SpiderUpdateUiState {
    return this.updateState;
  }

  dismissUpdateBanner(): void {
    this.updateState = { ...this.updateState, dismissed: true };
    this.notifyUi();
  }

  async checkUpdates(silent = false): Promise<DesktopUpdateCheckResult> {
    if (this.updateState.checking) {
      return {
        currentVersion: this.updateState.currentVersion,
        isPortable: this.updateState.isPortable,
        canSelfUpdate: this.updateState.canSelfUpdate,
        hasUpdate: this.updateState.hasUpdate,
        release: this.updateState.release,
        assetName: this.updateState.assetName,
        error: this.updateState.error,
      };
    }
    this.updateState = {
      ...this.updateState,
      checking: true,
      error: silent ? this.updateState.error : undefined,
    };
    this.notifyUi();
    try {
      const res = await checkDesktopUpdate();
      this.updateState = {
        ...this.updateState,
        currentVersion: res.currentVersion,
        isPortable: res.isPortable,
        canSelfUpdate: res.canSelfUpdate,
        checking: false,
        hasUpdate: res.hasUpdate,
        release: res.release,
        assetName: res.assetName,
        error: silent ? undefined : res.error,
        checkedOnce: true,
        dismissed: res.hasUpdate && res.release?.tagName !== this.updateState.release?.tagName
          ? false
          : this.updateState.dismissed,
      };
      this.notifyUi();
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось проверить обновления';
      this.updateState = {
        ...this.updateState,
        checking: false,
        error: silent ? undefined : msg,
        checkedOnce: true,
      };
      this.notifyUi();
      return {
        currentVersion: this.updateState.currentVersion,
        isPortable: this.updateState.isPortable,
        canSelfUpdate: this.updateState.canSelfUpdate,
        hasUpdate: false,
        error: msg,
      };
    }
  }

  async installAvailableUpdate(): Promise<void> {
    const { release, assetName, installing } = this.updateState;
    if (installing || !release || !assetName) return;
    this.updateState = {
      ...this.updateState,
      installing: true,
      error: undefined,
      progress: { stage: 'checksum', downloaded: 0, total: 0, percent: 0 },
    };
    this.notifyUi();
    try {
      await installDesktopUpdate(release.tagName, assetName, (progress) => {
        this.updateState = { ...this.updateState, progress };
        this.notifyUi();
      });
    } catch (err) {
      this.updateState = {
        ...this.updateState,
        installing: false,
        progress: undefined,
        error: err instanceof Error ? err.message : 'Ошибка установки обновления',
      };
      this.notifyUi();
    }
  }

  /** Fast check for SignOutDialog: checks v1 keys, v2 dialogs, and archive row count without decrypting blobs. */
  async hasLocalDataForAccount(ownerUid: bigint): Promise<boolean> {
    if (ownerUid === 0n) return false;
    if (this.keyStore.hasAnyKeys(ownerUid)) return true;
    if (this.v2.listV2DialogsSync(ownerUid).length > 0) return true;
    return (await this.archive.countRecordsFast(ownerUid)) > 0;
  }

  /** Registers a headless/custom confirmation handler for one-time plaintext offers. */
  setOpenlyPromptHandler(handler: SpiderOpenlyPromptHandler | undefined): void {
    this.openlyPromptHandler = handler;
  }

  /** Called by SpiderOpenlyModal while mounted so runtime knows a UI confirmation dialog is active. */
  registerOpenlyUiMount(): () => void {
    this.openlyUiMountedCount++;
    return () => {
      this.openlyUiMountedCount = Math.max(0, this.openlyUiMountedCount - 1);
      if (this.openlyUiMountedCount === 0 && !this.openlyPromptHandler) {
        while (this.openlyPromptQueue.length > 0) {
          this.openlyPromptQueue.shift()?.resolve(false);
        }
        this.notifyUi();
      }
    };
  }

  /** Current pending one-time plaintext confirmation request for the UI modal, if any. */
  getOpenlyPrompt(): SpiderOpenlyPromptRequest | undefined {
    return this.openlyPromptQueue[0]?.req;
  }

  /** Resolves the active UI confirmation dialog (true = send once openly, false = cancel). */
  resolveOpenlyPrompt(accepted: boolean): void {
    const active = this.openlyPromptQueue.shift();
    if (active) {
      active.resolve(accepted);
      this.notifyUi();
    }
  }

  private spendOpenlyConsent(token: string, chatId: string, fnName: string): boolean {
    const entry = this.openlyAgreed.get(token);
    if (!entry || entry.chatId !== chatId || entry.fnName !== fnName) return false;
    this.openlyAgreed.delete(token);
    return true;
  }

  private async ensureChatReadyForOpenlyOffer(
    webChatId: string,
    threadId = 0n,
  ): Promise<{ ok: true } | { ok: false; error: SpiderBlockedSendError }> {
    const ownerUid = this.currentUserId;
    if (ownerUid === 0n) {
      return { ok: false, error: new SpiderBlockedSendError('no_key', 'Spidergram: аккаунт не активен') };
    }
    if (!this.v2.isLeader(ownerUid)) {
      return { ok: false, error: new SpiderBlockedSendError('standby', this.standbyText(ownerUid)) };
    }
    if (!this.telegramConnected) {
      return { ok: false, error: new SpiderBlockedSendError('offline', 'Spidergram: нет подключения к Telegram') };
    }
    const dialogId = safeToSpiderDialogId(webChatId);
    if (dialogId === 0n) {
      return { ok: false, error: new SpiderBlockedSendError('no_key', 'Spidergram: неизвестный чат') };
    }
    try {
      await this.resolveSendMode(ownerUid, webChatId, dialogId, threadId);
      return { ok: true };
    } catch (err) {
      if (err instanceof SpiderBlockedSendError) {
        return { ok: false, error: err };
      }
      return {
        ok: false,
        error: new SpiderBlockedSendError('no_key', err instanceof Error ? err.message : 'Spidergram: нет ключа чата'),
      };
    }
  }

  private async requestOpenlyConsent(opts: {
    fnName: string;
    chatId: string;
    reason: SpiderOpenlyReason;
    text: string;
    fallbackError: SpiderBlockedSendError;
    skipReadyCheck?: boolean;
    threadId?: bigint;
  }): Promise<'accepted' | 'cancelled'> {
    if (!opts.skipReadyCheck) {
      const ready = await this.ensureChatReadyForOpenlyOffer(opts.chatId, opts.threadId ?? 0n);
      if (!ready.ok) throw ready.error;
    } else {
      if (this.currentUserId === 0n || !this.v2.isLeader(this.currentUserId)) {
        throw new SpiderBlockedSendError('standby', this.standbyText(this.currentUserId));
      }
      if (!this.telegramConnected) {
        throw new SpiderBlockedSendError('offline', 'Spidergram: нет подключения к Telegram');
      }
    }
    if (!this.openlyPromptHandler && this.openlyUiMountedCount === 0) {
      throw opts.fallbackError;
    }
    const id = toHex(randomBytes(16));
    const req: SpiderOpenlyPromptRequest = {
      id,
      chatId: opts.chatId,
      reason: opts.reason,
      text: opts.text,
    };
    let accepted = false;
    if (this.openlyPromptHandler) {
      accepted = Boolean(await this.openlyPromptHandler(req).catch(() => false));
    } else {
      accepted = await new Promise<boolean>((resolve) => {
        this.openlyPromptQueue.push({ req, resolve });
        this.notifyUi();
      });
    }
    if (!accepted) return 'cancelled';
    this.openlyAgreed.set(id, { chatId: opts.chatId, fnName: opts.fnName });
    if (!this.spendOpenlyConsent(id, opts.chatId, opts.fnName)) {
      throw opts.fallbackError;
    }
    return 'accepted';
  }

  private async sanitizePlainOpenlyReply<T extends { chat?: ApiChat; replyInfo?: ApiInputReplyInfo }>(
    params: T,
  ): Promise<T> {
    const replyInfo = params.replyInfo;
    if (params.chat && replyInfo?.type === 'message'
      && (replyInfo.quoteText || replyInfo.quoteRich || replyInfo.todoItemId !== undefined || replyInfo.pollOption !== undefined)) {
      const refChat = replyInfo.replyToPeerId || params.chat.id;
      const refMeta = replyInfo.replyToMsgId !== undefined
        ? this.msgMeta.get(`${refChat}:${replyInfo.replyToMsgId}`)
        : undefined;
      const unknownInEncChat = !refMeta && this.shouldBlockPlaintext(refChat);
      if (unknownInEncChat || await this.quotesEncryptedMessageAsync(this.currentUserId, params.chat.id, replyInfo)) {
        return {
          ...params,
          replyInfo: this.stripSensitiveReplyFields(replyInfo),
        };
      }
    }
    return params;
  }

  /** Resolves unknown forwarded author username ONLY on user click, verifying exact fromId match. */
  async resolveForwardOriginOnClick(
    chatId: string,
    msgId: number,
    isScheduled?: boolean,
  ): Promise<{ ok: true; peerId: string; channelPostId?: number } | { ok: false }> {
    if (this.currentUserId === 0n) return { ok: false };
    const meta = this.msgMeta.get(messageKey({ chatId, id: msgId, isScheduled }))?.forwardOrigin;
    if (!meta || meta.fromId === 0n) return { ok: false };
    const channelPostId = meta.channelPost && meta.channelPost > 0 ? meta.channelPost : undefined;

    // 1. Already known locally
    const local = this.resolveForwardPeer(this.currentUserId, meta.fromId, Boolean(meta.isChannelPost));
    if (local.known) {
      return { ok: true, peerId: local.webId, channelPostId };
    }

    // 2. Not known locally: resolve by public username ONLY now, on click, and verify exact fromId match
    if (!isSpiderForwardUsername(meta.username)) return { ok: false };
    if (!this.rawCallApi || !this.telegramConnected) return { ok: false };
    try {
      const resolved = await this.rawCallApi('getChatByUsername', meta.username as never) as {
        chat?: ApiChat;
        user?: ApiUser;
      } | undefined;
      const peerObj = resolved?.chat ?? resolved?.user;
      if (!peerObj?.id) return { ok: false };
      const resolvedDialogId = safeToSpiderDialogId(peerObj.id);
      if (resolvedDialogId !== meta.fromId) {
        return { ok: false };
      }
      if (resolved?.user) {
        this.processUserObject(resolved.user);
        this.emitUpdate?.({
          '@type': 'updateEntities',
          users: { [resolved.user.id]: resolved.user },
        } as ApiUpdate);
      }
      if (resolved?.chat) {
        this.putKnownPeer(resolved.chat.id, resolved.chat);
        this.dialogToWebChat.set(`${this.currentUserId}:${meta.fromId}`, resolved.chat.id);
        this.emitUpdate?.({
          '@type': 'updateChat',
          id: resolved.chat.id,
          chat: resolved.chat,
        });
      }
      return { ok: true, peerId: peerObj.id, channelPostId };
    } catch {
      return { ok: false };
    }
  }

  /** True if the user has valid (non-invalidated) plaintext-wait consent for this chat. */
  isPlainWaitConsented(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    return this.auto.hasAgreedPlain(
      ownerUid,
      dialogId,
      (seq) => this.v2.isPlainConsentInvalidatedSync(ownerUid, dialogId, seq),
    );
  }

  /** True if this chat has any encryption enabled, legacy key, or v2 state. */
  isEncryptedOrWaitingDialog(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n || !isSupportedSpiderDialog(ownerUid, dialogId)) return false;
    return this.auto.isAutoEnabled(ownerUid, dialogId)
      || this.keyStore.keysForChat(ownerUid, dialogId).length > 0
      || this.v2.isV2ChatSync(ownerUid, dialogId)
      || this.v2.hasLiveV2EpochsSync(ownerUid, dialogId);
  }

  /** True if this chat currently has a ready sendable key (v2 sendable epoch or v1 sending key). */
  hasAnySendableKey(ownerUid: bigint, dialogId: bigint, topicId = 0n): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const alwaysEnc = this.securityPrefs.effective(ownerUid, dialogId).alwaysEncrypt;
    if (!alwaysEnc && topicId > 0n && this.keyStore.isTopicPlain(ownerUid, dialogId, topicId)) {
      return false;
    }
    if (!alwaysEnc && this.keyStore.isSendExplicitlyDisabled(ownerUid, dialogId)) {
      return false;
    }
    if (this.v2.isV2ChatSync(ownerUid, dialogId)) {
      return this.v2.hasSendableV2EpochSync(ownerUid, dialogId);
    }
    if (this.v2.hasSendableV2EpochSync(ownerUid, dialogId)) {
      return true;
    }
    return Boolean(this.keyStore.currentForSending(ownerUid, dialogId, topicId, alwaysEnc));
  }

  /**
   * Strict explicit-only plaintext law (Release B):
   * Plaintext is permitted ONLY when v2 has finished loading AND the chat is NOT encrypted/waiting,
   * OR when the user explicitly chose plain (plain forum topic, explicit send pause when alwaysEncrypt
   * is off, or non-invalidated wait-consent in the leader window when no key exists).
   * Before v2 loads ("unknown") or when missing/expired/dirty keys exist, plaintext is NEVER allowed!
   */
  isExplicitlyPlain(ownerUid: bigint, dialogId: bigint, topicId = 0n): boolean {
    if (ownerUid === 0n || dialogId === 0n || !isSupportedSpiderDialog(ownerUid, dialogId)) return true;
    const v2Loaded = this.v2.isAccountLoadedSync(ownerUid);
    const v2UnreadableFallback = !v2Loaded
      && this.v2.isAccountUnreadableSync(ownerUid)
      && this.plaintextRuleStores.every((store) => store.isReadable(ownerUid) && store.isSaved(ownerUid));
    if (!this.initialized || (!v2Loaded && !v2UnreadableFallback)) return false;
    if (this.plaintextRuleStores.some((store) => !store.isSaved(ownerUid))) return false;
    if (dialogId < 0n && this.encryptedSupergroupTargets.has(`${ownerUid}:${dialogId}`)) return false;
    if (!this.isEncryptedOrWaitingDialog(ownerUid, dialogId)) {
      return !this.auto.waitsForKey(
        ownerUid,
        dialogId,
        false,
        (seq) => this.v2.isPlainConsentInvalidatedSync(ownerUid, dialogId, seq),
      );
    }
    const alwaysEnc = this.securityPrefs.effective(ownerUid, dialogId).alwaysEncrypt;
    if (alwaysEnc) return false;
    if (topicId > 0n && this.keyStore.isTopicPlain(ownerUid, dialogId, topicId)) return true;
    if (this.keyStore.isSendExplicitlyDisabled(ownerUid, dialogId)) return true;
    if (!this.hasAnySendableKey(ownerUid, dialogId, topicId)
      && !this.v2.hasLiveV2EpochsSync(ownerUid, dialogId)
      && this.keyStore.keysForChat(ownerUid, dialogId).length === 0
      && this.isPlainWaitConsented(ownerUid, dialogId)) {
      return true;
    }
    return false;
  }

  /** True if plaintext must never leave the device for this chat/thread (fail-closed before v2 loads!). */
  shouldBlockPlaintext(webChatId: string | undefined, threadId?: number | string | bigint): boolean {
    if (!webChatId || this.currentUserId === 0n) return false;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (dialogId === 0n || !isSupportedSpiderDialog(this.currentUserId, dialogId)) return false;
    const tid = typeof threadId === 'bigint'
      ? threadId
      : (threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n);
    return !this.isExplicitlyPlain(this.currentUserId, dialogId, tid);
  }

  /** Effective v1 sending key honoring A5 alwaysEncrypt & v2 upgrade (returns undefined once chat is on v2!). */
  getEffectiveSendingKey(ownerUid: bigint, dialogId: bigint, topicId = 0n): SpiderChatKey | undefined {
    if (this.v2.isV2ChatSync(ownerUid, dialogId)) return undefined;
    const alwaysEnc = this.securityPrefs.effective(ownerUid, dialogId).alwaysEncrypt;
    return this.keyStore.currentForSending(ownerUid, dialogId, topicId, alwaysEnc);
  }

  /** B4: records outgoing encryption intent for an optimistic unsent message (NEVER records false on missing/expired keys). */
  recordOutgoingIntent(webChatId: string, msgId: number, dialogId: bigint, topicId = 0n): boolean {
    const uid = this.currentUserId;
    if (uid === 0n || dialogId === 0n) return false;
    const enc = this.shouldBlockPlaintext(webChatId, topicId);
    const key = `${webChatId}:${msgId}`;
    this.outgoingIntentByMsgKey.set(key, enc);
    if (this.outgoingIntentByMsgKey.size > 512) {
      const oldest = this.outgoingIntentByMsgKey.keys().next().value;
      if (oldest !== undefined) this.outgoingIntentByMsgKey.delete(oldest);
    }
    if (enc) {
      const prev = this.msgMeta.get(key);
      this.msgMeta.set(key, {
        ...(prev || { encrypted: true, relayOnly: false }),
        encrypted: true,
        trustedLock: true,
        pendingSendEncrypted: true,
      });
    }
    return enc;
  }

  /** Computes A5 notification display policy for a chat message (name+text [default], name only, nothing). */
  getNotificationPrivacy(
    webChatId: string | undefined,
    msg: Partial<ApiMessage> | undefined,
  ): {
    mode: number;
    isEncrypted: boolean;
    hideIdentity: boolean;
    hideBody: boolean;
    replacementTitle?: string;
    replacementBody?: string;
  } {
    const hasKnownMeta = Boolean(webChatId && msg?.id !== undefined
      && this.msgMeta.has(messageKey({ chatId: webChatId, id: msg.id, isScheduled: msg.isScheduled })));
    const chatEncOrWaiting = Boolean(webChatId && this.shouldBlockPlaintext(webChatId));
    const encrypted = this.isMessageEncrypted(webChatId, msg) || (!hasKnownMeta && chatEncOrWaiting);
    if (!encrypted || !webChatId || this.currentUserId === 0n) {
      return {
        mode: NOTIFY_NAME_AND_TEXT,
        isEncrypted: encrypted,
        hideIdentity: false,
        hideBody: false,
      };
    }
    const dialogId = safeToSpiderDialogId(webChatId);
    const mode = dialogId !== 0n
      ? this.securityPrefs.effective(this.currentUserId, dialogId).notifyMode
      : NOTIFY_NAME_AND_TEXT;
    if (mode === NOTIFY_NOTHING) {
      return {
        mode,
        isEncrypted: true,
        hideIdentity: true,
        hideBody: true,
        replacementTitle: 'Spidergram',
        replacementBody: 'Новое сообщение',
      };
    }
    if (mode === NOTIFY_NAME_ONLY) {
      return {
        mode,
        isEncrypted: true,
        hideIdentity: false,
        hideBody: true,
        replacementBody: '🔒 Шифрованное сообщение',
      };
    }
    return {
      mode: NOTIFY_NAME_AND_TEXT,
      isEncrypted: true,
      hideIdentity: false,
      hideBody: false,
    };
  }

  /** Tracks the message currently being edited in the composer so encrypted edits stay protected even if lock is open (B21). */
  setEditingMessage(webChatId: string | undefined, messageId?: number, isScheduled?: boolean): void {
    if (!webChatId || messageId === undefined) {
      this.editingMessageRef = undefined;
      return;
    }
    this.editingMessageRef = { chatId: webChatId, messageId, isScheduled };
  }

  isEditingEncryptedMessage(webChatId?: string): boolean {
    const ref = this.editingMessageRef;
    if (!ref) return false;
    if (webChatId && ref.chatId !== webChatId) return false;
    const dialogId = safeToSpiderDialogId(ref.chatId);
    const key = messageKey({ chatId: ref.chatId, id: ref.messageId, isScheduled: ref.isScheduled });
    return this.isMessageEncrypted(ref.chatId, { id: ref.messageId, isScheduled: ref.isScheduled })
      || isRelayUiMessageId(ref.messageId)
      || this.msgToWireId.has(key)
      || Boolean(ref.isScheduled && dialogId !== 0n && this.later.find(dialogId, ref.messageId));
  }

  /** Returns the group scheduled-message warning text for encrypted/waiting groups (B25 / K18 / A27). */
  getScheduledGroupWarning(webChatId?: string): string | undefined {
    const targetChat = webChatId ?? this.openWebChatId;
    if (!targetChat || this.currentUserId === 0n) return undefined;
    const dialogId = safeToSpiderDialogId(targetChat);
    if (dialogId >= 0n) return undefined;
    if (!this.shouldBlockPlaintext(targetChat) && !this.isEncryptedOrWaitingDialog(this.currentUserId, dialogId)) {
      return undefined;
    }
    return LATER_GROUP_EXCLUDED_WARNING;
  }

  isOpenChatEncryptedOrWaiting(): boolean {
    if (this.currentUserId !== 0n && (!this.initialized || !this.v2.isAccountLoadedSync(this.currentUserId))) {
      return true;
    }
    if (this.isEditingEncryptedMessage(this.openWebChatId)) {
      return true;
    }
    return this.shouldBlockPlaintext(this.openWebChatId, this.openThreadId);
  }

  /** Rereads the account in a window that does not own it. When the disk cannot be read, plaintext stays blocked. */
  async reloadSharedStoresFromDisk(ownerUid: bigint, opts?: { includeArchive?: boolean }): Promise<void> {
    if (ownerUid === 0n || this.v2.isLeader(ownerUid)) return;
    if (opts?.includeArchive) await this.archive.reloadAccount(ownerUid, true);
    await this.v2.refreshStandbyState(ownerUid);
    this.notifyUi();
  }

  /** The owner window may have enabled encryption since the last sync, so a sibling window looks at the disk first. */
  private async refreshBeforePlaintextCheck(): Promise<void> {
    const ownerUid = this.currentUserId;
    // Before the first load everything is blocked anyway, and waiting for it would hold up the interface
    if (!this.v2.isStandbyOrAcquiringSync(ownerUid)) {
      if (this.v2.isLeader(ownerUid)) await this.waitForSavedState(ownerUid);
      return;
    }
    try {
      await this.v2.ensureAccountLoaded(ownerUid);
      await this.reloadSharedStoresFromDisk(ownerUid);
    } catch {
      // `shouldBlockPlaintext` blocks while the state is unknown
    }
  }

  /** A key or a rule that is still being saved could disappear after a restart, so sending waits for it. */
  private async waitForSavedState(ownerUid: bigint): Promise<void> {
    await Promise.allSettled(this.plaintextRuleStores.map((store) => store.whenSaved(ownerUid)));
  }

  private scheduleCoalescedStandbyReload(ownerUid: bigint, archiveChanged: boolean): void {
    const key = ownerUid.toString();
    let st = this.standbyReloadState.get(key);
    if (!st) {
      st = { running: false, rerun: false, reloadArchive: false };
      this.standbyReloadState.set(key, st);
    }
    if (archiveChanged) st.reloadArchive = true;
    if (st.running) {
      st.rerun = true;
      return;
    }
    st.running = true;
    void (async () => {
      try {
        do {
          await new Promise((resolve) => {
            setTimeout(resolve, STANDBY_RELOAD_DELAY_MS);
          });
          st.rerun = false;
          const needArchive = st.reloadArchive;
          st.reloadArchive = false;
          if (this.v2.isLeader(ownerUid)) break;
          await this.reloadSharedStoresFromDisk(ownerUid, { includeArchive: needArchive }).catch(() => undefined);
          if (needArchive) await this.showArchivedPendingMessages(ownerUid);
        } while (st.rerun && !this.v2.isLeader(ownerUid));
      } finally {
        st.running = false;
      }
    })();
  }

  private ensureStateSyncChannel(ownerUid: bigint): BroadcastChannel | undefined {
    if (ownerUid === 0n || typeof BroadcastChannel === 'undefined') return undefined;
    const key = ownerUid.toString();
    let ch = this.syncChannels.get(key);
    if (ch) return ch;
    try {
      ch = new BroadcastChannel(`spidergram-state-sync-${key}`);
      (ch as unknown as { unref?: () => void }).unref?.();
      ch.onmessage = (ev) => {
        if (ev.data?.sender === this.syncSenderId) return;
        const isLeader = this.v2.isLeader(ownerUid);
        switch (ev.data?.type) {
          case 'state_changed':
            if (!isLeader) this.scheduleCoalescedStandbyReload(ownerUid, Boolean(ev.data.archiveChanged));
            break;
          case 'incoming':
            if (isLeader) void this.processSiblingMessage(ownerUid, ev.data.message as ApiMessage);
            break;
          case 'scheduled':
            if (isLeader) this.noteScheduled(ownerUid, ev.data.change as ScheduledChange);
            break;
          case 'archived':
            if (!isLeader) void this.showArchivedPendingMessages(ownerUid);
            break;
          case 'account_logout':
            void this.archive.closeLocalHandle(ownerUid);
            void this.forgetAccount(ownerUid, true).catch(() => undefined);
            break;
        }
      };
      this.syncChannels.set(key, ch);
      return ch;
    } catch {
      return undefined;
    }
  }

  private broadcastStateSync(ownerUid: bigint, opts?: { archiveChanged?: boolean }): void {
    if (ownerUid === 0n) return;
    const key = ownerUid.toString();
    const existing = this.pendingBroadcasts.get(key);
    if (existing) {
      if (opts?.archiveChanged) existing.archiveChanged = true;
      return;
    }
    const entry = { archiveChanged: Boolean(opts?.archiveChanged) };
    this.pendingBroadcasts.set(key, entry);
    queueMicrotask(() => {
      this.pendingBroadcasts.delete(key);
      const ch = this.ensureStateSyncChannel(ownerUid);
      if (!ch) return;
      try {
        ch.postMessage({
          type: 'state_changed',
          sender: this.syncSenderId,
          archiveChanged: entry.archiveChanged,
        });
      } catch {
        // Ignore closed channel
      }
    });
  }

  private postToSiblings(ownerUid: bigint, data: Record<string, unknown>): void {
    try {
      this.ensureStateSyncChannel(ownerUid)?.postMessage({ ...data, sender: this.syncSenderId });
    } catch {
      // Ignore closed channel
    }
  }

  /**
   * Telegram delivers updates to one window, which is not always the one that owns the account.
   * Keys, rules and archive records may be saved only by the owner, so it gets a copy of the original message.
   */
  private async passToLeader(ownerUid: bigint, msg: ApiMessage): Promise<void> {
    const message: ApiMessage = { ...msg, content: { ...msg.content } };
    await this.v2.ensureAccountLoaded(ownerUid);
    if (this.v2.isLeader(ownerUid)) {
      await this.processSiblingMessage(ownerUid, message);
    } else {
      this.postToSiblings(ownerUid, { type: 'incoming', message });
    }
  }

  private async processSiblingMessage(ownerUid: bigint, msg: ApiMessage): Promise<void> {
    if (ownerUid !== this.currentUserId) return;
    this.handleMessageActionForV2(msg);
    const writes: Promise<void>[] = [];
    this.decryptApiMessageInPlace(msg, undefined, writes);
    await Promise.allSettled(writes);
    if (writes.length > 0) this.postToSiblings(ownerUid, { type: 'archived' });
  }

  private async showArchivedPendingMessages(ownerUid: bigint): Promise<void> {
    for (const wireHex of Array.from(this.pendingUnknownMsgByWire.keys())) {
      const rec = await this.archive.get(ownerUid, wireHex).catch(() => undefined);
      const result = rec && this.v2.peekArchiveSync(ownerUid, rec.dialogId, rec.wireId);
      if (!result) continue;
      this.handlePendingV2MessagesDecrypted(ownerUid, rec.dialogId, [{
        dialogId: rec.dialogId,
        msgId: rec.msgId,
        wireHex,
        senderId: rec.senderId,
        date: rec.date,
        viewOnce: false,
        result,
      }]);
    }
  }

  private closeSyncChannels(ownerUid?: bigint): void {
    if (ownerUid !== undefined) {
      const key = ownerUid.toString();
      this.pendingBroadcasts.delete(key);
      this.standbyReloadState.delete(key);
      const ch = this.syncChannels.get(key);
      if (ch) {
        try { ch.close(); } catch { /* ignore */ }
        this.syncChannels.delete(key);
      }
      return;
    }
    this.pendingBroadcasts.clear();
    this.standbyReloadState.clear();
    for (const ch of this.syncChannels.values()) {
      try { ch.close(); } catch { /* ignore */ }
    }
    this.syncChannels.clear();
  }

  isMessageEncrypted(webChatId: string | undefined, msg: Partial<ApiMessage> | undefined): boolean {
    if (!webChatId || !msg) return false;
    if (msg.id !== undefined
      && this.msgMeta.get(messageKey({ chatId: webChatId, id: msg.id, isScheduled: msg.isScheduled }))?.encrypted) {
      return true;
    }
    const text = msg.content?.text?.text;
    return Boolean(text && looksEncrypted(text));
  }

  isControlNotification(webChatId: string | undefined, msg: Partial<ApiMessage> | undefined): boolean {
    if (!webChatId || !msg) return false;
    if (msg.id !== undefined && this.msgMeta.get(`${webChatId}:${msg.id}`)?.isControl) return true;
    const text = msg.content?.text?.text;
    if (text && looksEncrypted(text) && envelopeKind(text) === SPIDER_CONTROL) return true;
    return false;
  }

  sanitizeNotificationText(text: string): string {
    if (!text) return text;
    if (looksEncrypted(text)) {
      return envelopeKind(text) === SPIDER_CONTROL
        ? '🔑 Служебное сообщение Spidergram'
        : '🔒 Зашифрованное сообщение';
    }
    return text;
  }

  getCurrentUserId(): bigint {
    return this.currentUserId;
  }

  private async activateLeaderServicesForAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n || ownerUid !== this.currentUserId || !this.v2.isLeader(ownerUid)) return;
    const key = ownerUid.toString();
    if (!this.leaderServicesActivated.has(key)) {
      this.leaderServicesActivated.add(key);
      try {
        await this.startLeaderServices(ownerUid);
      } catch {
        this.leaderServicesActivated.delete(key);
      }
    }
    if (this.telegramConnected && ownerUid === this.currentUserId) {
      void this.v2.onTelegramConnected(ownerUid);
    }
  }

  private async startLeaderServices(ownerUid: bigint): Promise<void> {
    const uidStr = ownerUid.toString();
    await this.ensureStoresLoaded();
    if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(uidStr) || !this.v2.isLeader(ownerUid)) return;
    await Promise.all([
      this.auto.ensureIdentity(ownerUid),
      this.circle.ensureIdentity(ownerUid),
      this.archive.loadAccount(ownerUid),
      this.backup.loadAccount(ownerUid),
    ]);
    if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(uidStr) || !this.v2.isLeader(ownerUid)) return;
    if (isTauriRuntime()) {
      const curBk = this.backup.getSettings(ownerUid);
      if (!curBk.folderName) {
        const defDir = await getDefaultBackupDir();
        if (defDir && ownerUid === this.currentUserId && !this.forgottenAccounts.has(uidStr)) {
          curBk.folderName = defDir;
          await this.backup.saveSettings(ownerUid, curBk);
        }
      }
    }
    if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(uidStr) || !this.v2.isLeader(ownerUid)) return;
    this.startBackupScheduler(ownerUid);
    this.relay.setContext({ ownerUid, telegramConnected: this.telegramConnected });
    await this.later.start(ownerUid);
    if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(uidStr) || !this.v2.isLeader(ownerUid)) return;
    await this.relay.reload({ ownerUid }).catch(() => undefined);
    if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(uidStr) || !this.v2.isLeader(ownerUid)) return;
    this.relay.start();
    void this.relay.replayAllHeldItems(ownerUid).catch(() => undefined);
    this.circle.startPolling(ownerUid, false);
    this.scheduleArchiveBackfill(ownerUid);
    void this.probeSavedMessagesForBackup(ownerUid);
    void this.checkSavedMessagesHistoryTransfers(ownerUid);
    if (this.telegramConnected) {
      void this.flushPendingTelegramDeletes(ownerUid).catch(() => undefined);
    }
  }

  private async enqueuePendingTelegramDelete(
    ownerUid: bigint,
    chat: ApiChat,
    messageIds: number[],
    shouldDeleteForAll: boolean,
  ): Promise<void> {
    if (ownerUid === 0n || messageIds.length === 0) return;
    const store = this.v2.storeFor(ownerUid);
    if (!store) return;
    let list: Array<{
      id: string;
      chatId: string;
      accessHash?: string;
      type?: ApiChat['type'];
      messageIds: number[];
      shouldDeleteForAll: boolean;
      createdAt: number;
    }> = [];
    try {
      const raw = store.getMeta('pending_tg_deletes');
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) list = parsed;
      }
    } catch {
      list = [];
    }
    const nowSec = this.v2.serverNowSeconds();
    list = list.filter((x) => nowSec - (x.createdAt || 0) <= 30 * 86400);
    list.push({
      id: `${nowSec}:${Math.random().toString(36).slice(2, 10)}`,
      chatId: chat.id,
      accessHash: chat.accessHash,
      type: chat.type,
      messageIds: [...messageIds],
      shouldDeleteForAll,
      createdAt: nowSec,
    });
    if (list.length > 256) list = list.slice(-256);
    await store.putMeta('pending_tg_deletes', JSON.stringify(list));
  }

  private async flushPendingTelegramDeletes(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n || !this.telegramConnected || !this.rawCallApi || !this.v2.isLeader(ownerUid)) return;
    const store = this.v2.storeFor(ownerUid);
    if (!store) return;
    const raw = store.getMeta('pending_tg_deletes');
    if (!raw) return;
    let list: Array<{
      id: string;
      chatId: string;
      accessHash?: string;
      type?: ApiChat['type'];
      messageIds: number[];
      shouldDeleteForAll: boolean;
      createdAt: number;
    }> = [];
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) list = parsed;
    } catch {
      await store.deleteMeta('pending_tg_deletes');
      return;
    }
    if (list.length === 0) return;
    const nowSec = this.v2.serverNowSeconds();
    const sentIds = new Set<string>();
    for (const item of list) {
      if (!this.telegramConnected || ownerUid !== this.currentUserId || !this.v2.isLeader(ownerUid)) break;
      if (nowSec - (item.createdAt || 0) > 30 * 86400) {
        sentIds.add(item.id);
        continue;
      }
      const peer = (this.knownPeers.get(item.chatId) as ApiChat | undefined) ?? ({
        id: item.chatId,
        accessHash: item.accessHash,
        type: item.type ?? (isWebChannelChatId(item.chatId) ? 'chatTypeSuperGroup' : 'chatTypePrivate'),
      } as ApiChat);
      try {
        const isDone = await this.rawCallApi('deleteMessages', {
          chat: peer,
          messageIds: item.messageIds,
          shouldDeleteForAll: item.shouldDeleteForAll,
        } as MethodArgs<'deleteMessages'>[0]);
        if (isDone) sentIds.add(item.id);
      } catch {
        // Keep for next reconnect
      }
    }
    if (sentIds.size > 0) {
      let current: typeof list = [];
      try {
        const latest = store.getMeta('pending_tg_deletes');
        if (latest) {
          const parsed = JSON.parse(latest);
          if (Array.isArray(parsed)) current = parsed;
        }
      } catch {
        current = [];
      }
      const remaining = current.filter((x) => !sentIds.has(x.id));
      if (remaining.length > 0) {
        await store.putMeta('pending_tg_deletes', JSON.stringify(remaining));
      } else {
        await store.deleteMeta('pending_tg_deletes');
      }
    }
  }

  private deactivateLeaderServicesForAccount(ownerUid: bigint): void {
    if (!this.leaderServicesActivated.delete(ownerUid.toString()) || ownerUid !== this.currentUserId) return;
    this.stopBackupScheduler();
    this.later.stop();
    this.relay.stop();
    this.circle.stopPolling();
  }

  setCurrentUser(userIdStr: string | undefined): void {
    if (!userIdStr) return;
    let next: bigint;
    try {
      next = BigInt(userIdStr);
    } catch {
      return;
    }
    if (next <= 0n || next === this.currentUserId) return;
    this.forgottenAccounts.delete(next.toString());
    this.archive.allowAccount(next);
    this.v2.allowAccount(next);
    this.keyStore.allowAccount(next);
    this.capsStore.allowAccount(next);
    this.auto.allowAccount(next);
    this.noCopy.allowAccount(next);
    this.securityPrefs.allowAccount(next);
    this.relay.allowAccount(next);
    this.backup.allowAccount(next);
    this.ghost.allowAccount(next);
    this.ghost.setActiveAccount(next);
    this.tags.allowAccount(next);
    this.folders.allowAccount(next);
    this.gifs.allowAccount(next);
    this.music.allowAccount(next);
    this.circle.allowAccount(next);
    this.circle.setActiveAccount(next);
    this.currentUserId = next;
    this.accountWaiters.splice(0).forEach((resolve) => resolve());
    this.later.stop();
    this.leaderServicesActivated.clear();
    this.ensureStateSyncChannel(next);
    void this.ensureStoresLoaded().then(async () => {
      if (this.currentUserId !== next || this.forgottenAccounts.has(next.toString())) return;
      // Updates do not wait for the keys to be loaded
      for (const { keyId } of Array.from(this.unreadByKey.values())) {
        if (this.keyStore.byKeyId(next, keyId)) this.readMessagesUnder(next, keyId);
      }
      await this.v2.ensureAccountLoaded(next);
      if (this.currentUserId !== next || this.forgottenAccounts.has(next.toString())) return;
      if (this.v2.isLeader(next)) {
        await this.activateLeaderServicesForAccount(next);
      } else {
        await this.backup.loadAccount(next);
      }
    }).catch(() => undefined).finally(() => this.notifyUi());
  }

  private startBackupScheduler(ownerUid: bigint): void {
    this.stopBackupScheduler();
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return;
    this.backupInitialTimer = setTimeout(() => {
      this.backupInitialTimer = undefined;
      void this.checkScheduledBackup();
    }, 15_000);
    this.backupSchedulerTimer = setInterval(() => {
      void this.checkScheduledBackup();
    }, 15 * 60 * 1000);
  }

  private stopBackupScheduler(): void {
    if (this.backupInitialTimer !== undefined) {
      clearTimeout(this.backupInitialTimer);
      this.backupInitialTimer = undefined;
    }
    if (this.backupSchedulerTimer !== undefined) {
      clearInterval(this.backupSchedulerTimer);
      this.backupSchedulerTimer = undefined;
    }
  }

  async checkScheduledBackup(): Promise<BackupCreateResult | undefined> {
    const uid = this.currentUserId;
    if (uid === 0n || this.forgottenAccounts.has(uid.toString())) return undefined;
    await this.ensureLoaded();
    if (this.currentUserId !== uid || this.forgottenAccounts.has(uid.toString())) return undefined;
    if (!this.backup.isDueForScheduledBackup(uid)) return undefined;
    const s = this.backup.getSettings(uid);
    if (s.destination === 'saved_messages' && (!this.telegramConnected || !this.rawCallApi)) {
      return undefined;
    }
    return this.createBackupNow(false);
  }

  /** Wipes all local Spidergram secrets and the per-account encrypted archive on logout. */
  async forgetAccount(ownerUid?: bigint, isFromSibling?: boolean): Promise<void> {
    const uid = ownerUid ?? this.currentUserId;
    if (uid === 0n) return;
    const uidStr = uid.toString();

    // Mark the account logged out and stop all queues/timers synchronously before awaiting any storage wipe.
    this.forgottenAccounts.add(uidStr);
    if (uid === this.currentUserId) {
      this.currentUserId = 0n;
      this.signedOutUserId = uidStr;
      this.pendingV2SendsByDialog = new Map();
    }
    this.archive.markAccountForgotten(uid);
    this.stopBackupScheduler();
    const backfillTimer = this.backfillTimers.get(uidStr);
    if (backfillTimer !== undefined) {
      clearTimeout(backfillTimer);
      this.backfillTimers.delete(uidStr);
    }
    for (const pending of this.pendingBackupDeliveries.values()) {
      clearTimeout(pending.timer);
      pending.resolve(undefined);
    }
    this.pendingBackupDeliveries.clear();
    this.openlyAgreed.clear();
    while (this.openlyPromptQueue.length > 0) {
      this.openlyPromptQueue.shift()?.resolve(false);
    }
    this.probedSavedBackupAccounts.delete(uidStr);
    this.backfillRunning.delete(uidStr);
    this.leaderServicesActivated.delete(uidStr);
    this.later.stop();
    this.unwanted.clear();
    this.relay.stop();
    this.circle.stopPolling();
    this.avatars.clear();
    // Notify sibling windows to close their DB handles immediately before deleteDatabase runs
    if (!isFromSibling) this.postToSiblings(uid, { type: 'account_logout' });
    this.closeSyncChannels(uid);

    const errors: Error[] = [];
    // Drain and wipe v2 runtime & pre-keys BEFORE archive.forgetAccount deletes the IndexedDB database,
    // while wiping the other independent account stores concurrently so logout never waits on long tasks.
    const v2ThenArchive = async () => {
      await this.v2.forgetAccount(uid).catch((err: Error) => errors.push(err));
      await this.archive.forgetAccount(uid).catch((err: Error) => errors.push(err));
    };
    await Promise.all([
      v2ThenArchive(),
      this.keyStore.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.capsStore.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.relay.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.backup.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.auto.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.noCopy.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.securityPrefs.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.ghost.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.tags.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.folders.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.gifs.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.music.forgetAccount(uid).catch((err: Error) => errors.push(err)),
      this.circle.forgetAccount(uid).catch((err: Error) => errors.push(err)),
    ]);

    this.outgoingIntentByMsgKey.clear();
    this.pendingUnknownMsgByWire.clear();
    this.knownAdminDialogs.clear();
    this.groupAdminsCache.clear();
    this.spiderSenders.clear();
    this.spiderTraffic.clear();
    this.controlsBeforeJoin.clear();
    this.missedKeys.clear();
    this.unreadByKey.clear();
    this.groupAdminsRefreshInFlight.clear();
    this.groupAdminsRefreshCooldownMs.clear();
    this.scheduledWarningByChat.clear();
    this.decryptedMediaCache.clear();
    this.msgMeta.clear();
    this.hiddenMessages.clear();
    this.mediaMeta.clear();
    this.mediaDescriptorByMsgKey.clear();
    this.msgToWireId.clear();
    this.telegramWireToMsgId.clear();
    this.relayWireToUiId.clear();
    this.shownRelayWires.clear();
    this.inFlightRelayWires.clear();
    this.knownUsers.clear();
    this.knownUserFullInfo.clear();
    this.encryptedSupergroupTargets.clear();
    this.pendingSupergroupMigrations.clear();
    this.membersAskedAtMs.clear();
    this.groupUserLastMsgId.clear();
    this.unresolvedPeerTries.clear();
    this.plainMessages.clear();
    this.noteKeyToMsgKeys.clear();
    this.pendingOutgoingNotes.clear();
    this.dialogToWebChat.clear();
    this.knownPeers.clear();
    this.editingMessageRef = undefined;
    this.messageReactionsCache.clear();
    this.notifyUi();
    if (errors.length > 0) throw errors[0];
  }

  /** Wipes EVERY account present in local Spidergram storage (used by "Sign out of all accounts", B18). */
  async forgetAllAccounts(): Promise<void> {
    const uids = new Set<bigint>();
    if (this.currentUserId > 0n) uids.add(this.currentUserId);
    const allSlots = await this.store.listPrefix?.('').catch(() => []) ?? [];
    for (const slot of allSlots) {
      const m = /(?:^|_)(\d{4,20})(?:_\d+)?$/.exec(slot);
      if (m) {
        try {
          const uid = BigInt(m[1]);
          if (uid > 0n) uids.add(uid);
        } catch {
          // Ignore non-numeric suffix
        }
      }
    }
    const errors: Error[] = [];
    for (const uid of uids) {
      await this.forgetAccount(uid).catch((err: Error) => errors.push(err));
    }
    if (errors.length > 0) throw errors[0];
  }

  /** Paced 90-day archive backfill over Telegram history (resumes across restarts). */
  scheduleArchiveBackfill(ownerUid: bigint): void {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(uidStr) || this.currentUserId !== ownerUid
      || this.backfillRunning.has(uidStr)) return;
    this.backfillRunning.add(uidStr);
    const timer = setTimeout(() => {
      this.backfillTimers.delete(uidStr);
      if (this.currentUserId !== ownerUid || this.forgottenAccounts.has(uidStr)) {
        this.backfillRunning.delete(uidStr);
        return;
      }
      void this.runArchiveBackfillLoop(ownerUid);
    }, 5000);
    this.backfillTimers.set(uidStr, timer);
  }

  private async runArchiveBackfillLoop(ownerUid: bigint): Promise<void> {
    const uidStr = ownerUid.toString();
    try {
      if (this.archive.hasKeyError(ownerUid)) return;
      const cutoff = Math.floor(Date.now() / 1000) - 90 * 24 * 3600;
      const dialogIds = this.keyStore.listChats(ownerUid);
      let skippedUnloaded = false;
      for (const dialogId of dialogIds) {
        if (this.currentUserId !== ownerUid || !this.telegramConnected || !this.rawCallApi) {
          return;
        }
        if (this.archive.hasKeyError(ownerUid)) return;
        const st = await this.archive.getBackfillState(ownerUid, dialogId);
        if (st?.done) continue;
        const webChatId = this.dialogToWebChat.get(`${ownerUid}:${dialogId}`);
        const peer = webChatId ? (this.knownPeers.get(webChatId) as ApiChat | undefined) : undefined;
        if (!peer) {
          // Peer not loaded yet — never mark done; retry when chat list finishes loading
          skippedUnloaded = true;
          continue;
        }

        let offsetId = st?.minMid ?? 0;
        let done = false;
        while (!done && this.currentUserId === ownerUid && this.telegramConnected && this.rawCallApi) {
          try {
            const res = await this.rawCallApi('fetchMessages', {
              chat: peer,
              threadId: MAIN_THREAD_ID,
              offsetId,
              limit: 50,
              throwOnError: true,
            } as MethodArgs<'fetchMessages'>[0]) as { messages?: ApiMessage[] } | undefined;
            if (!res || !Array.isArray(res.messages)) {
              return; // Disconnect / invalid response — pause without marking backfill done
            }
            const msgs = res.messages;
            let nextMin = offsetId;
            let reachedCutoff = false;
            const pendingWrites: Promise<void>[] = [];
            for (const m of msgs) {
              this.decryptApiMessageInPlace(m, undefined, pendingWrites);
              if (m.id > 0 && (nextMin === 0 || m.id < nextMin)) nextMin = m.id;
              if (m.date > 0 && m.date < cutoff) reachedCutoff = true;
            }
            // Wait until every decrypted message from this page has been flushed to IndexedDB
            if (pendingWrites.length > 0) {
              await Promise.all(pendingWrites);
            }
            if (this.archive.hasKeyError(ownerUid) || !(await this.archive.flush(ownerUid))) return;
            // Only mark done on empty page, 90-day cutoff, or stalled cursor — never on partial page < 50
            if (msgs.length === 0 || reachedCutoff || nextMin === offsetId) {
              done = true;
            }
            offsetId = nextMin;
            await this.archive.setBackfillState(ownerUid, {
              dialogId: dialogId.toString(),
              minMid: offsetId,
              done,
              updatedAt: Math.floor(Date.now() / 1000),
            });
            if (!done) {
              await new Promise((r) => setTimeout(r, 1200));
            }
          } catch {
            return; // Pause until next session / reconnect without losing cursor
          }
        }
      }
      // Check if every known chat with keys is truly done (and no unloaded peers or key errors)
      let allDone = !skippedUnloaded && !this.archive.hasKeyError(ownerUid);
      if (allDone) {
        for (const dialogId of dialogIds) {
          const st = await this.archive.getBackfillState(ownerUid, dialogId);
          if (!st?.done) {
            allDone = false;
            break;
          }
        }
      }
      if (dialogIds.length > 0) {
        await this.archive.setBackfillComplete(ownerUid, allDone);
      }
    } finally {
      this.backfillRunning.delete(uidStr);
    }
  }

  // ---- A4 Encrypted Backup API (UI & scheduler) ----

  private makeBackupHost(): BackupHostCallbacks {
    const guessMime = (name: string, cat: number): string => {
      const lower = name.toLowerCase();
      if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
      if (lower.endsWith('.png')) return 'image/png';
      if (lower.endsWith('.webp')) return 'image/webp';
      if (lower.endsWith('.ogg') || lower.endsWith('.oga')) return 'audio/ogg';
      if (lower.endsWith('.mp3')) return 'audio/mpeg';
      if (lower.endsWith('.mp4')) return 'video/mp4';
      if (lower.endsWith('.pdf')) return 'application/pdf';
      if (cat === MEDIA_PHOTOS) return 'image/jpeg';
      if (cat === MEDIA_VIDEOS || cat === MEDIA_ROUNDS) return 'video/mp4';
      if (cat === MEDIA_VOICES) return 'audio/ogg';
      if (cat === MEDIA_MUSIC) return 'audio/mpeg';
      if (cat === MEDIA_STICKERS_GIFS) return 'image/webp';
      return 'application/octet-stream';
    };

    const host: BackupHostCallbacks = {
      collectChatSettings: (ownerUid, excluded) => {
        const settings: BackupChatSetting[] = [];
        // 1. Global A5 defaults (dialogId === 0n)
        const gc = this.securityPrefs.getGlobal(ownerUid);
        let gFlags = 0;
        if (gc.alwaysEncrypt) gFlags |= CHAT_FLAG_ALWAYS_ENCRYPT;
        if (gc.noScreenshots) gFlags |= CHAT_FLAG_NO_SCREENSHOTS;
        if (gc.maxProtection) gFlags |= CHAT_FLAG_MAX_PROTECTION;
        if (gc.confirmNewDevices) gFlags |= CHAT_FLAG_CONFIRM_DEVICES;
        settings.push({
          dialogId: 0n,
          flags: gFlags,
          notifyMode: gc.notifyMode,
          plainTopics: [],
        });

        // 2. Per-chat settings (v1 keys + v2 chats + auto-enabled chats + explicit A5 overrides)
        const dialogs = new Set<bigint>([
          ...this.keyStore.listChats(ownerUid),
          ...this.v2.listV2DialogsSync(ownerUid),
          ...this.auto.listEnabledDialogs(ownerUid),
          ...this.securityPrefs.listOverriddenDialogs(ownerUid),
        ]);
        for (const did of dialogs) {
          if (did === 0n || excluded.has(did)) continue;
          let flags = 0;
          const sendEnabled = !this.keyStore.isSendExplicitlyDisabled(ownerUid, did);
          if (sendEnabled) flags |= CHAT_FLAG_SEND;
          if (did > 0n) {
            if (this.noCopy.byMe(ownerUid, did)) flags |= CHAT_FLAG_NO_COPY_ME;
            if (this.noCopy.byThem(ownerUid, did)) flags |= CHAT_FLAG_NO_COPY_THEM;
          }
          const ov = this.securityPrefs.getChatOverride(ownerUid, did);
          flags |= packChatOverrideBits(
            ov.alwaysEncrypt,
            ov.noScreenshots,
            0, // noKeyboardLearning is Android-only
            ov.maxProtection,
            ov.confirmNewDevices,
          );
          settings.push({
            dialogId: did,
            flags,
            notifyMode: ov.notifyMode,
            plainTopics: this.keyStore.plainTopicsOf(ownerUid, did),
          });
        }
        return settings;
      },
      collectVerifiedDevices: (ownerUid, excluded) => {
        const out: BackupVerifiedDevice[] = [];
        const seen = new Set<string>();
        const allDialogs = new Set<bigint>([
          ...this.keyStore.listChats(ownerUid),
          ...this.v2.listV2DialogsSync(ownerUid),
        ]);
        for (const did of allDialogs) {
          if (excluded.has(did)) continue;
          for (const v2d of this.v2.listVerifiedDevicesForBackupSync(ownerUid, did)) {
            const key = `${did}:${v2d.userId}:${v2d.deviceId}`;
            if (seen.has(key)) continue;
            seen.add(key);
            out.push({
              dialogId: did,
              userId: v2d.userId,
              deviceId: v2d.deviceId,
              verified: true,
              ed25519Public: v2d.ed25519Public,
              label: v2d.code,
            });
          }
          for (const dv of this.auto.listDevices(ownerUid, did)) {
            if (!dv.verified) continue;
            const key = `${did}:${dv.userId}:${dv.deviceId}`;
            if (seen.has(key)) continue;
            const pub = this.auto.getDeviceEd25519Public(dv.deviceKey);
            if (!pub) continue;
            seen.add(key);
            out.push({
              dialogId: did,
              userId: dv.userId,
              deviceId: dv.deviceId,
              verified: true,
              ed25519Public: pub,
              label: dv.code,
            });
          }
        }
        return out;
      },
      resolveLocalMedia: async (ownerUid, rec, category) => {
        const hex = Array.from(rec.wireId).map((b) => b.toString(16).padStart(2, '0')).join('');
        // 1. Check encrypted persistent IndexedDB archive media store (survives restarts!)
        const persisted = await this.archive.getMediaFile(ownerUid, hex);
        if (persisted && persisted.data.length > 0) {
          return persisted.data;
        }
        // 2. If relay-only file missing locally, download & decrypt on-the-fly from Yandex Cloud relay!
        if (rec.relayObjectId && rec.relayObjectId.length === 16) {
          const desc = unpackMediaDescriptor(rec.body);
          if (desc && desc.fileKey && desc.fileKey.length === 32) {
            try {
              const sizeNum = Number(rec.relayObjectSize && rec.relayObjectSize > 0n
                ? rec.relayObjectSize
                : desc.cipherSize);
              const cipherBytes = await this.relay.downloadAttachment(rec.relayObjectId, sizeNum);
              const plainBytes = decryptFileBytes(
                cipherBytes,
                desc.fileKey,
                Number(desc.plainSize),
                Number(desc.realSize),
              );
              const fnAttr = desc.attributes.find((a) => a.type === 'filename');
              const name = fnAttr?.fileName || (category === MEDIA_PHOTOS ? 'photo.jpg' : 'file');
              await this.archive.putMediaFile(ownerUid, hex, name, desc.mime || guessMime(name, category), plainBytes);
              return plainBytes;
            } catch {
              return undefined;
            }
          }
        }
        return undefined;
      },
      applyRestoredChatSettings: async (ownerUid, settings) => {
        for (const cs of settings) {
          if (cs.dialogId === 0n) {
            const nm = cs.notifyMode >= NOTIFY_NAME_AND_TEXT && cs.notifyMode <= NOTIFY_NOTHING
              ? cs.notifyMode
              : NOTIFY_NAME_AND_TEXT;
            await this.securityPrefs.setGlobal(ownerUid, {
              alwaysEncrypt: (cs.flags & CHAT_FLAG_ALWAYS_ENCRYPT) !== 0,
              noScreenshots: (cs.flags & CHAT_FLAG_NO_SCREENSHOTS) !== 0,
              maxProtection: (cs.flags & CHAT_FLAG_MAX_PROTECTION) !== 0,
              confirmNewDevices: (cs.flags & CHAT_FLAG_CONFIRM_DEVICES) !== 0,
              notifyMode: nm,
            });
            continue;
          }
          if (cs.dialogId > 0n) {
            const byMe = (cs.flags & CHAT_FLAG_NO_COPY_ME) !== 0;
            const byThem = (cs.flags & CHAT_FLAG_NO_COPY_THEM) !== 0;
            if (byMe || byThem) {
              await this.noCopy.restoreFromBackup(ownerUid, cs.dialogId, byMe, byThem);
            }
          }
          const curOv = this.securityPrefs.getChatOverride(ownerUid, cs.dialogId);
          await this.securityPrefs.setChatOverride(ownerUid, cs.dialogId, {
            ...curOv,
            alwaysEncrypt: extractChatOverride(cs.flags, CHAT_OV_SHIFT_ALWAYS_ENCRYPT),
            noScreenshots: extractChatOverride(cs.flags, CHAT_OV_SHIFT_NO_SCREENSHOTS),
            maxProtection: extractChatOverride(cs.flags, CHAT_OV_SHIFT_MAX_PROTECTION),
            confirmNewDevices: extractChatOverride(cs.flags, CHAT_OV_SHIFT_CONFIRM_DEVICES),
            notifyMode: cs.notifyMode >= 0 && cs.notifyMode <= NOTIFY_NOTHING ? cs.notifyMode : curOv.notifyMode,
          });
          await this.keyStore.setSendEnabled(ownerUid, cs.dialogId, (cs.flags & CHAT_FLAG_SEND) !== 0);
          for (const tid of cs.plainTopics) {
            if (tid > 0n) {
              await this.keyStore.setTopicPlain(ownerUid, cs.dialogId, tid, true);
            }
          }
        }
        this.refreshWindowScreenProtection();
      },
      applyRestoredVerifiedDevices: async (ownerUid, devices) => {
        for (const vd of devices) {
          if (vd.verified && vd.ed25519Public.length > 0) {
            await this.auto.restoreVerifiedDevice(ownerUid, vd.dialogId, vd.userId, vd.deviceId, vd.ed25519Public);
            await this.v2.restoreVerifiedDevice(ownerUid, vd.dialogId, vd.userId, vd.deviceId, vd.ed25519Public);
          }
        }
      },
      storeRestoredFile: async (ownerUid, blob) => {
        const hex = Array.from(blob.id).map((b) => b.toString(16).padStart(2, '0')).join('');
        await this.archive.putMediaFile(ownerUid, hex, blob.name, guessMime(blob.name, blob.category), blob.data);
      },
      deliverToSavedMessages: async (ownerUid, fileName, bytes) => {
        if (!this.rawCallApi || !this.telegramConnected) return undefined;
        const selfId = ownerUid.toString();
        const selfChat = (this.knownPeers.get(selfId) || { id: selfId, type: 'chatTypePrivate' }) as ApiChat;
        const blob = new Blob([bytes.slice().buffer], { type: 'application/octet-stream' });
        const blobUrl = URL.createObjectURL(blob);
        try {
          const attachment: ApiAttachment = {
            blobUrl,
            filename: fileName,
            mimeType: 'application/octet-stream',
            size: bytes.length,
            shouldSendAsFile: true,
            uniqueId: `spbk_${Date.now()}_${fileName}`,
          };
          const res = await this.rawCallApi('sendMessage', {
            chat: selfChat,
            attachment,
            isSilent: true,
            shouldKeepDraft: true,
          } as MethodArgs<'sendMessage'>[0]) as { id?: number } | undefined;
          const rawId = res?.id;
          if (!rawId || rawId <= 0) return undefined;
          if (Number.isInteger(rawId)) return rawId;
          // Web A returns a fractional pending localId until updateMessageSendSucceeded delivers the real server msgId!
          return await new Promise<number | undefined>((resolve) => {
            const timer = setTimeout(() => {
              this.pendingBackupDeliveries.delete(rawId);
              resolve(undefined);
            }, 120_000);
            this.pendingBackupDeliveries.set(rawId, { resolve, timer });
          });
        } finally {
          URL.revokeObjectURL(blobUrl);
        }
      },
      deleteOldSavedMessages: async (ownerUid, msgIds) => {
        if (!this.rawCallApi || !this.telegramConnected || msgIds.length === 0) return;
        const selfId = ownerUid.toString();
        const selfChat = (this.knownPeers.get(selfId) || { id: selfId, type: 'chatTypePrivate' }) as ApiChat;
        await this.rawCallApi('deleteMessages', {
          chat: selfChat,
          messageIds: msgIds,
          shouldDeleteForAll: true,
        } as MethodArgs<'deleteMessages'>[0]).catch(() => undefined);
      },
    };
    if (isTauriRuntime()) {
      host.openFolderPartSink = async (_ownerUid, folderPath, fileName) => (
        openDiskBackupWriter(folderPath, fileName)
      );
      host.deleteOldFolderFiles = async (_ownerUid, folderPath, fileNames) => {
        for (const fn of fileNames) {
          await deleteDiskBackupFile(folderPath, fn);
        }
      };
    }
    return host;
  }

  getBackupSettings(): BackupSettings {
    return this.backup.getSettings(this.currentUserId);
  }

  async updateBackupSettings(next: BackupSettings): Promise<void> {
    await this.backup.saveSettings(this.currentUserId, next);
    this.notifyUi();
  }

  async dismissRestorePrompt(): Promise<void> {
    await this.backup.dismissRestorePrompt(this.currentUserId);
    this.notifyUi();
  }

  async estimateBackup(): Promise<BackupEstimate> {
    return this.backup.estimateBackup(this.currentUserId);
  }

  private standbyText(ownerUid: bigint): string {
    return this.v2.isAccountUnreadableSync(ownerUid) ? V2_TEXT_ACCOUNT_UNREADABLE : V2_TEXT_STANDBY_BLOCKED;
  }

  /** Waits for the account to be opened; false in a window that may not change it. */
  private async ownsAccount(ownerUid: bigint): Promise<boolean> {
    await this.v2.ensureAccountLoaded(ownerUid);
    return this.v2.isLeader(ownerUid);
  }

  async createBackupNow(manual = true): Promise<BackupCreateResult> {
    await this.ensureLoaded();
    if (!await this.ownsAccount(this.currentUserId)) {
      return {
        ok: false,
        recordsCount: 0,
        filesCount: 0,
        totalBytes: 0,
        partsCount: 0,
        parts: [],
        error: this.standbyText(this.currentUserId),
      };
    }
    const res = await this.backup.createBackup(this.currentUserId, this.makeBackupHost(), { manual });
    this.notifyUi();
    return res;
  }

  async restoreBackupSources(
    partSources: readonly BackupPartSource[],
    recoveryCode: string,
  ): Promise<BackupRestoreResult> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    if (!await this.ownsAccount(uid)) {
      return {
        ok: false,
        errorMessage: this.standbyText(uid),
        recordsImported: 0,
        settingsRestored: 0,
        verifiedDevicesRestored: 0,
        filesRestored: 0,
        relayRecords: [],
      };
    }
    const res = await this.backup.restoreFromSources(uid, partSources, recoveryCode, this.makeBackupHost());
    if (res.ok && res.relayRecords.length > 0) {
      await this.placeRestoredRelayRecords(uid, res.relayRecords);
    }
    if (res.ok) this.broadcastStateSync(uid, { archiveChanged: true });
    this.notifyUi();
    return res;
  }

  async restoreBackupParts(partFiles: readonly Uint8Array[], recoveryCode: string): Promise<BackupRestoreResult> {
    return this.restoreBackupSources(partFiles.map(bytesPartSource), recoveryCode);
  }

  private reportArchiveError(ownerUid: bigint, context: string, err: unknown): void {
    this.archive.reportWriteError(ownerUid, err);
    // eslint-disable-next-line no-console
    console.error(`[Spidergram] archive ${context} failed:`, err);
  }

  private buildRestoredReplyInfo(topicId: bigint, replyToMsgId: number): ApiMessageReplyInfo | undefined {
    const cleanReply = Number.isInteger(replyToMsgId) && replyToMsgId > 0 ? replyToMsgId : 0;
    if (topicId > 1n) {
      const top = Number(topicId);
      return {
        type: 'message',
        isForumTopic: true,
        replyToTopId: top,
        replyToMsgId: cleanReply > 0 ? cleanReply : top,
      };
    }
    if (cleanReply > 0) {
      return { type: 'message', replyToMsgId: cleanReply };
    }
    return undefined;
  }

  private extractTopicIdFromReplyInfo(replyInfo?: ApiMessage['replyInfo']): bigint {
    if (!replyInfo || replyInfo.type !== 'message') return 0n;
    if (replyInfo.replyToTopId && replyInfo.replyToTopId > 0) {
      return BigInt(replyInfo.replyToTopId);
    }
    if (replyInfo.isForumTopic && replyInfo.replyToMsgId && replyInfo.replyToMsgId > 0) {
      return BigInt(replyInfo.replyToMsgId);
    }
    return 0n;
  }

  private async placeRestoredRelayRecords(uid: bigint, records: readonly SpiderArchiveRecord[]): Promise<void> {
    for (const rec of records) {
      const webChatId = this.resolveWebChatId(uid, rec.dialogId);
      const wireHex = Array.from(rec.wireId).map((b) => b.toString(16).padStart(2, '0')).join('');
      if (await this.archive.isRelayPlaced(uid, wireHex)) continue;
      const uiId = this.allocateChronologicalRelayId(uid, webChatId, wireHex, rec.date);
      const isMedia = (rec.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0;
      const isOut = (rec.flags & ARCHIVE_FLAG_OUT) !== 0 || rec.senderId === uid;
      const senderStr = (rec.senderId > 0n ? rec.senderId : uid).toString();
      const restoredReplyInfo = this.buildRestoredReplyInfo(rec.topicId, rec.replyToMsgId);
      const adminTransferred = (rec.flags & ARCHIVE_FLAG_ADMIN_TRANSFERRED) !== 0;
      const untrustedFromArchive = (rec.flags & ARCHIVE_FLAG_UNTRUSTED_LOCK) !== 0;
      const legacyFormat = (rec.flags & ARCHIVE_FLAG_LEGACY_FORMAT) !== 0;
      const trustedLock = !adminTransferred && !untrustedFromArchive && !legacyFormat;
      const trustExtras = { trustedLock, adminTransferred, legacyFormat };

      if (isMedia) {
        const desc = unpackMediaDescriptor(rec.body);
        const hasPersisted = await this.archive.hasMediaFile(uid, wireHex);
        if (desc && (hasPersisted || (rec.relayObjectId && rec.relayObjectId.length === 16))) {
          const { content, meta: mediaMeta } = buildMediaContentFromDescriptor({
            desc,
            origDocId: `restored_${wireHex}`,
            relayObjectId: rec.relayObjectId,
            relayObjectSize: rec.relayObjectSize ? Number(rec.relayObjectSize) : undefined,
            msgDate: rec.date,
          });
          if (content.text) {
            const completed = completeSpiderEntities(desc.caption, desc.entities);
            content.text = toApiFormattedText(desc.caption, completed);
          }
          if (mediaMeta) {
            mediaMeta.wireHex = wireHex;
            this.mediaMeta.set(mediaMeta.mediaUrl, mediaMeta);
          }
          this.msgMeta.set(`${webChatId}:${uiId}`, {
            encrypted: true,
            relayOnly: true,
            wireId: wireHex,
            ...trustExtras,
          });
          this.msgToWireId.set(`${webChatId}:${uiId}`, wireHex);
          this.emitUpdate?.({
            '@type': 'newMessage',
            chatId: webChatId,
            id: uiId,
            message: {
              id: uiId,
              chatId: webChatId,
              date: rec.date,
              editDate: rec.editDate > 0 ? rec.editDate : undefined,
              isEdited: rec.editDate > 0 ? true : undefined,
              isOutgoing: isOut,
              senderId: senderStr,
              content,
              replyInfo: restoredReplyInfo,
            },
          });
        } else {
          const cap = desc?.caption || '';
          const fallbackText = cap ? `📎 Файл не сохранялся в копии\n${cap}` : '📎 Файл не сохранялся в копии';
          this.emitSyntheticTextMessage(webChatId, uiId, rec.date, fallbackText, undefined, isOut, wireHex, true, restoredReplyInfo, senderStr, rec.editDate, trustExtras);
        }
      } else {
        const body = unpackBody(rec.body);
        const formatted = toApiFormattedText(body.text, completeSpiderEntities(body.text, body.entities));
        this.emitSyntheticTextMessage(
          webChatId,
          uiId,
          rec.date,
          formatted.text,
          formatted.entities,
          isOut,
          wireHex,
          true,
          restoredReplyInfo,
          senderStr,
          rec.editDate,
          trustExtras,
        );
      }
      await this.archive.markRelayPlaced(uid, wireHex);
    }
  }

  /** Probes Saved Messages on fresh install (empty archive) for an existing .spiderbackup file. */
  async probeSavedMessagesForBackup(ownerUid: bigint = this.currentUserId): Promise<boolean> {
    if (ownerUid === 0n || !this.rawCallApi || !this.telegramConnected) return false;
    const uidStr = ownerUid.toString();
    if (this.probedSavedBackupAccounts.has(uidStr)) return false;
    const s = this.backup.getSettings(ownerUid);
    if (s.restorePromptDismissed || s.lastBackupAt > 0 || this.archive.countSync(ownerUid) > 0) {
      return false;
    }
    this.probedSavedBackupAccounts.add(uidStr);
    try {
      const selfChat = (this.knownPeers.get(uidStr) || { id: uidStr, type: 'chatTypePrivate' }) as ApiChat;
      const res = await this.rawCallApi('searchMessagesInChat', {
        peer: selfChat,
        type: 'documents',
        query: BACKUP_FILE_EXTENSION,
        limit: 5,
      } as MethodArgs<'searchMessagesInChat'>[0]) as { messages?: ApiMessage[] } | undefined;
      const found = Boolean(res?.messages?.some((m) => m.content?.document?.fileName?.endsWith(BACKUP_FILE_EXTENSION)));
      if (found) {
        const cur = this.backup.getSettings(ownerUid);
        if (!cur.restorePromptDismissed && this.archive.countSync(ownerUid) === 0) {
          cur.backupFoundInSavedMessages = true;
          await this.backup.saveSettings(ownerUid, cur);
          this.notifyUi();
        }
      }
      return found;
    } catch {
      return false;
    }
  }

  /** Scans Saved Messages for .spiderhistory packets sent by another own device and imports them. */
  async checkSavedMessagesHistoryTransfers(ownerUid: bigint = this.currentUserId): Promise<void> {
    if (ownerUid === 0n || !this.rawCallApi || !this.telegramConnected) return;
    const uidStr = ownerUid.toString();
    try {
      const selfChat = (this.knownPeers.get(uidStr) || { id: uidStr, type: 'chatTypePrivate' }) as ApiChat;
      const res = await this.rawCallApi('searchMessagesInChat', {
        peer: selfChat,
        type: 'documents',
        query: '.spiderhistory',
        limit: 10,
      } as MethodArgs<'searchMessagesInChat'>[0]) as { messages?: ApiMessage[] } | undefined;
      if (!res?.messages) return;
      for (const m of res.messages) {
        await this.tryImportHistoryDocumentMessage(ownerUid, m);
      }
    } catch {
      // Best-effort startup scan
    }
  }

  private async tryImportHistoryDocumentMessage(ownerUid: bigint, msg: ApiMessage): Promise<void> {
    if (ownerUid === 0n || !this.rawCallApi || !msg.id || msg.id <= 0) return;
    const doc = msg.content?.document;
    if (!doc?.id || !doc.fileName?.endsWith('.spiderhistory')) return;
    if (!await this.ownsAccount(ownerUid)) return;
    const key = `${ownerUid}:${msg.id}`;
    if (this.importedHistoryMsgIds.has(key)) return;
    this.importedHistoryMsgIds.add(key);
    try {
      const dl = await this.rawCallApi('downloadMedia', {
        url: `document${doc.id}`,
        mediaFormat: ApiMediaFormat.BlobUrl,
      }) as { dataBlob?: Blob | string } | undefined;
      if (!dl?.dataBlob) {
        this.importedHistoryMsgIds.delete(key);
        return;
      }
      let packet: Uint8Array;
      if (dl.dataBlob instanceof Blob) {
        packet = new Uint8Array(await dl.dataBlob.arrayBuffer());
      } else {
        const resp = await fetch(dl.dataBlob);
        packet = new Uint8Array(await resp.arrayBuffer());
      }
      await this.importHistoryTransferPacket(packet, msg.chatId, resolveSenderUid(msg, ownerUid, safeToSpiderDialogId(msg.chatId)));
    } catch {
      this.importedHistoryMsgIds.delete(key);
    }
  }

  /** Called by UI when user switches open chat or forum topic. */
  setOpenChat(webChatId: string | undefined, threadId?: number | string): void {
    const nextChat = webChatId || '';
    if (this.editingMessageRef && this.editingMessageRef.chatId !== nextChat) {
      this.editingMessageRef = undefined;
    }
    this.openWebChatId = nextChat;
    this.openThreadId = threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n;
    const dialogId = webChatId ? safeToSpiderDialogId(webChatId) : 0n;
    if (webChatId && dialogId !== 0n && this.currentUserId !== 0n) {
      this.dialogToWebChat.set(`${this.currentUserId}:${dialogId}`, webChatId);
      const ownerUid = this.currentUserId;
      void this.afterOpeningSteps(ownerUid, dialogId, () => this.v2.onChatOpened(ownerUid, dialogId)).catch(() => undefined);
      this.joinOpenChat();
    }
    this.relay.setContext({
      ownerUid: this.currentUserId,
      openDialogId: dialogId,
      telegramConnected: this.telegramConnected,
    });
    this.refreshWindowScreenProtection();
    this.notifyUi();
  }

  /** Somebody writes with Spidergram here: this device joins when the chat is open (as Android does). */
  private noteSpiderSender(
    msg: ApiMessage, ownerUid: bigint, dialogId: bigint, senderUid: bigint, rawText: string, kind: number,
  ): void {
    if (kind === SPIDER_CONTROL) {
      // One that was forwarded from another chat does not turn encryption on here
      const raw = unwrapBytes(rawText);
      if (!raw || raw.length < 10 || readBe64(raw, 2) !== wireChatId(ownerUid, dialogId)) return;
    } else if (kind === SPIDER_VERSION || kind === VERSION_MSG_V2) {
      if (msg.forwardInfo) return;
      const env = kind === SPIDER_VERSION ? parseEnvelope(rawText) : undefined;
      const key = env && this.keyStore.byKeyId(ownerUid, env.keyId);
      if (key && key.dialogId !== dialogId) return;
    } else {
      return;
    }
    const ck = `${ownerUid}:${dialogId}`;
    const now = this.v2.serverNowSeconds();
    const date = msg.date || now;
    this.spiderTraffic.set(ck, Math.max(date, this.spiderTraffic.get(ck) ?? 0));
    if (senderUid <= 0n || senderUid === ownerUid || this.auto.isAutoEnabled(ownerUid, dialogId)) return;
    if (date <= now - Number(SPIDER_KEY_KEEP_SECONDS)) return;
    const senders = this.spiderSenders.get(ck) ?? new Set<bigint>();
    if (senders.has(senderUid)) return;
    this.spiderSenders.set(ck, senders);
    senders.add(senderUid);
    if (msg.chatId === this.openWebChatId) this.joinOpenChat();
  }

  private joinOpenChat(isRetry?: true): void {
    const ownerUid = this.currentUserId;
    const dialogId = this.openWebChatId ? safeToSpiderDialogId(this.openWebChatId) : 0n;
    if (ownerUid === 0n || dialogId === 0n) return;
    const ck = `${ownerUid}:${dialogId}`;
    if (this.joining.has(ck)) {
      this.joinAgain.add(ck);
      return;
    }
    this.askForMissedKeySoon(ownerUid, dialogId);
    this.joining.add(ck);
    void this.afterOpeningSteps(ownerUid, dialogId, () => this.maybeJoin(ownerUid, dialogId)).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[Spidergram] could not join the chat:', err);
      return true;
    }).then((isUndecided) => {
      // What comes in the next seconds does not ask Telegram for the admins again
      setTimeout(() => {
        this.joining.delete(ck);
        if (this.joinAgain.delete(ck)) this.joinOpenChat();
        else if (isUndecided && !isRetry) this.joinOpenChat(true);
      }, JOIN_AGAIN_MS);
    });
  }

  private afterOpeningSteps<R>(ownerUid: bigint, dialogId: bigint, step: () => Promise<R>): Promise<R> {
    const ck = `${ownerUid}:${dialogId}`;
    const result = (this.openingSteps.get(ck) ?? Promise.resolve()).then(step);
    const settled = result.catch(() => undefined).finally(() => {
      if (this.openingSteps.get(ck) === settled) this.openingSteps.delete(ck);
    });
    this.openingSteps.set(ck, settled);
    return result;
  }

  private readMessagesUnder(ownerUid: bigint, keyId: number): void {
    for (const [id, unread] of this.unreadByKey) {
      if (unread.ownerUid !== ownerUid || unread.keyId !== keyId || this.currentUserId !== ownerUid) continue;
      this.unreadByKey.delete(id);
      const { msg } = unread;
      if (!this.decryptApiMessageInPlace(msg)) continue;
      this.emitUpdate?.({
        '@type': 'updateMessage', chatId: msg.chatId, id: msg.id, message: msg,
      });
    }
  }

  private noteMissedKey(msg: ApiMessage, ownerUid: bigint, dialogId: bigint, keyId: number): void {
    const date = msg.date || 0;
    if (!this.auto.missesKeyOf(ownerUid, dialogId, BigInt(date))) return;
    const ck = `${ownerUid}:${dialogId}`;
    const missed = this.missedKeys.get(ck) ?? new Map<number, number>();
    this.missedKeys.set(ck, missed);
    missed.set(keyId, date);
    if (missed.size > MAX_MISSED_KEYS) missed.delete(missed.keys().next().value!);
    if (msg.chatId === this.openWebChatId) this.askForMissedKeySoon(ownerUid, dialogId);
  }

  /** The key may be on its way: asks only if it has not come in some seconds. */
  private askForMissedKeySoon(ownerUid: bigint, dialogId: bigint): void {
    const ck = `${ownerUid}:${dialogId}`;
    if (this.askingForKey.has(ck) || !this.missedKeys.has(ck)) return;
    this.askingForKey.add(ck);
    setTimeout(() => {
      this.askingForKey.delete(ck);
      const missed = this.missedKeys.get(ck);
      if (!missed || this.currentUserId !== ownerUid) return;
      for (const [keyId, date] of missed) {
        const isStillMissed = !this.keyStore.byKeyId(ownerUid, keyId) && !this.keyStore.isPruned(ownerUid, keyId)
          && this.auto.missesKeyOf(ownerUid, dialogId, BigInt(date));
        if (!isStillMissed) missed.delete(keyId);
      }
      if (missed.size > 0) void this.auto.announceIfNeeded(ownerUid, dialogId).catch(() => undefined);
      else this.missedKeys.delete(ck);
    }, ASK_FOR_KEY_AFTER_MS);
  }

  /**
   * In a group only if an admin uses encryption there. Never where the user has turned it off.
   * True if Telegram did not say who is an admin.
   */
  private async maybeJoin(ownerUid: bigint, dialogId: bigint): Promise<boolean> {
    await this.ensureLoaded();
    if (!isSupportedSpiderDialog(ownerUid, dialogId) || !await this.ownsAccount(ownerUid)) return false;
    const ck = `${ownerUid}:${dialogId}`;
    if (this.auto.isAutoEnabled(ownerUid, dialogId)) {
      await this.readControlsBeforeJoin(ownerUid, dialogId);
      if (!this.v2.isV2ChatSync(ownerUid, dialogId) && this.keyStore.keysForChat(ownerUid, dialogId).length === 0) {
        await this.auto.announceIfNeeded(ownerUid, dialogId);
      }
      return false;
    }
    const mayJoin = () => this.currentUserId === ownerUid && this.v2.isLeader(ownerUid)
      && !this.auto.isAutoEnabled(ownerUid, dialogId) && !this.auto.isOptedOut(ownerUid, dialogId);
    if (!mayJoin() || !this.spiderSenders.has(ck)) return false;
    const admins = dialogId > 0n ? new Set([dialogId]) : await this.fetchGroupAdmins(dialogId);
    if (!admins) return true;
    if (!Array.from(this.spiderSenders.get(ck) ?? []).some((uid) => admins.has(uid)) || !mayJoin()) return false;

    const isV2 = this.v2.isV2ChatSync(ownerUid, dialogId);
    if (!isV2 && this.auto.isLegacyV1StaticKemErased(ownerUid)) {
      const confirmNew = this.securityPrefs.effective(ownerUid, dialogId).confirmNewDevices;
      await this.v2.initFreshV2Chat(ownerUid, dialogId, confirmNew);
    }
    // The history comes first: after the announcement a new key is already on its way
    await this.auto.enableChat(ownerUid, dialogId, false, () => this.readControlsBeforeJoin(ownerUid, dialogId));
    const hasKey = this.v2.isV2ChatSync(ownerUid, dialogId)
      ? this.v2.hasLiveV2EpochsSync(ownerUid, dialogId)
      : this.keyStore.keysForChat(ownerUid, dialogId).length > 0;
    await this.v2.sendAnnounceV2(ownerUid, dialogId, !hasKey);
    this.spiderSenders.delete(ck);
    this.notifyUi();
    return false;
  }

  /** Whether others encrypt here already, so that their key is to be asked for and a new one would compete with it. */
  private isEncryptedByOthers(ownerUid: bigint, dialogId: bigint): boolean {
    const latest = this.spiderTraffic.get(`${ownerUid}:${dialogId}`) ?? 0;
    return latest > this.v2.serverNowSeconds() - RECENT_TRAFFIC_SECONDS
      || this.auto.listDevices(ownerUid, dialogId)
        .some(({ isSelf, state }) => !isSelf && state !== DEVICE_STATE_REJECTED);
  }

  private keepControlBeforeJoin(ownerUid: bigint, dialogId: bigint, control: EarlierControl): void {
    const ck = `${ownerUid}:${dialogId}`;
    const controls = this.controlsBeforeJoin.get(ck) ?? new Map<string, EarlierControl>();
    this.controlsBeforeJoin.set(ck, controls);
    controls.set(control.rawText, control);
    if (controls.size > MAX_CONTROLS_BEFORE_JOIN) controls.delete(controls.keys().next().value!);
  }

  /** The mailbox has only chats with a key of this device, so what it brings never waits for joining. */
  private async takeControl(
    msg: ApiMessage, ownerUid: bigint, dialogId: bigint, senderUid: bigint, rawText: string,
    relayInfo?: { relayOnly: boolean },
  ): Promise<void> {
    if (!relayInfo && !this.isEncryptedOrWaitingDialog(ownerUid, dialogId)) {
      this.keepControlBeforeJoin(ownerUid, dialogId, { msg, rawText, senderUid });
      return;
    }
    await this.readControl(msg, ownerUid, dialogId, senderUid, rawText, relayInfo?.relayOnly).catch(() => undefined);
  }

  private async readControl(
    msg: ApiMessage, ownerUid: bigint, dialogId: bigint, senderUid: bigint, rawText: string, isRelayOnly = false,
  ): Promise<void> {
    if (isV2ControlType(unwrapBytes(rawText)?.[1] ?? 0)) {
      await this.v2.onControlV2(ownerUid, dialogId, senderUid, rawText, msg.date || 0, false);
      return;
    }
    const res = await this.auto.onControlMessageDetailed(
      ownerUid,
      dialogId,
      senderUid,
      rawText,
      BigInt(msg.date || 0),
      BigInt(msg.editDate || 0),
    );
    if (res.initFreshV2AfterLegacyAnnounce && !this.auto.isOptedOut(ownerUid, dialogId) && !this.v2.isV2ChatSync(ownerUid, dialogId)) {
      const confirmNew = this.securityPrefs.effective(ownerUid, dialogId).confirmNewDevices;
      await this.v2.initFreshV2Chat(ownerUid, dialogId, confirmNew);
      await this.v2.sendAnnounceV2(ownerUid, dialogId, true);
    }
    if (!res.legacyV1NeedsUpdate) return;
    msg.content = { text: { text: LEGACY_V1_PEER_UPDATE_LABEL } };
    this.msgMeta.set(messageKey(msg), {
      encrypted: true,
      relayOnly: isRelayOnly,
      isControl: true,
      controlLabel: LEGACY_V1_PEER_UPDATE_LABEL,
    });
    this.emitUpdate?.({
      '@type': 'updateMessage',
      chatId: msg.chatId,
      id: msg.id,
      message: { content: msg.content },
    });
    this.notifyUi();
  }

  private async readControlsBeforeJoin(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const ck = `${ownerUid}:${dialogId}`;
    const controls = Array.from(this.controlsBeforeJoin.get(ck)?.values() ?? []);
    this.controlsBeforeJoin.delete(ck);
    controls.sort((a, b) => a.msg.date - b.msg.date || a.msg.id - b.msg.id);
    for (const { msg, rawText, senderUid } of controls) {
      await this.readControl(msg, ownerUid, dialogId, senderUid, rawText).catch(() => undefined);
    }
  }

  /** Re-applies SetWindowDisplayAffinity for the currently open chat (always resets to false outside protected chats). */
  refreshWindowScreenProtection(): void {
    const uid = this.currentUserId;
    const dialogId = this.openWebChatId ? safeToSpiderDialogId(this.openWebChatId) : 0n;
    const hasEnc = uid !== 0n && dialogId !== 0n
      && (this.auto.isAutoEnabled(uid, dialogId)
        || this.keyStore.keysForChat(uid, dialogId).length > 0
        || this.v2.isV2ChatSync(uid, dialogId)
        || this.v2.hasLiveV2EpochsSync(uid, dialogId));
    const noShots = hasEnc && this.securityPrefs.effective(uid, dialogId).noScreenshots;
    const noCopyProt = uid !== 0n && dialogId > 0n && this.noCopy.isProtected(uid, dialogId);
    const isProtected = Boolean(noShots || noCopyProt);
    void setWindowScreenProtection(isProtected).then((isDone) => {
      const isExposed = isProtected && !isDone;
      if (isExposed === this.isScreenExposed) return;
      this.isScreenExposed = isExposed;
      this.notifyUi();
    });
  }

  // ---- A5 / A6 Security settings helpers for UI ----

  getSecurityGlobal(): SecurityGlobalConfig {
    return this.securityPrefs.getGlobal(this.currentUserId);
  }

  async setSecurityGlobal(next: SecurityGlobalConfig): Promise<void> {
    await this.ensureLoaded();
    if (this.currentUserId === 0n) return;
    if (!await this.ownsAccount(this.currentUserId)) return;
    await this.securityPrefs.setGlobal(this.currentUserId, next);
    await this.securityPrefs.touchMyConfirmTimestamp(this.currentUserId, 0n);
    await this.auto.onConfirmDevicesSettingChanged(this.currentUserId, 0n);
    this.refreshWindowScreenProtection();
    this.notifyUi();
  }

  getSecurityChatOverride(webChatId: string): SecurityChatOverride {
    const dialogId = safeToSpiderDialogId(webChatId);
    return this.securityPrefs.getChatOverride(this.currentUserId, dialogId);
  }

  async setSecurityChatOverride(webChatId: string, next: SecurityChatOverride): Promise<void> {
    await this.ensureLoaded();
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return;
    if (!await this.ownsAccount(this.currentUserId)) return;
    await this.securityPrefs.setChatOverride(this.currentUserId, dialogId, next);
    if (dialogId > 0n) {
      await this.securityPrefs.touchMyConfirmTimestamp(this.currentUserId, dialogId);
      await this.auto.onConfirmDevicesSettingChanged(this.currentUserId, dialogId);
    }
    this.refreshWindowScreenProtection();
    this.notifyUi();
  }

  getSecurityEffective(webChatId: string): EffectiveSecurityConfig {
    const dialogId = safeToSpiderDialogId(webChatId);
    return this.securityPrefs.effective(this.currentUserId, dialogId);
  }

  /** Authoritative device list for UI screens & pending badges (v2 engine for v2 chats, auto engine for v1). */
  private listDevicesForChat(ownerUid: bigint, dialogId: bigint): DeviceInfoView[] {
    if (ownerUid === 0n || dialogId === 0n) return [];
    if (this.v2.isV2ChatSync(ownerUid, dialogId) || this.v2.hasLiveV2EpochsSync(ownerUid, dialogId)) {
      return this.v2.listDeviceViewsSync(ownerUid, dialogId);
    }
    return this.auto.listDevices(ownerUid, dialogId);
  }

  listEnabledWebChats(): Array<{ webChatId: string; dialogId: bigint; isPrivate: boolean; pending: number; noCopyByMe: boolean; noCopyByThem: boolean }> {
    const uid = this.currentUserId;
    if (uid === 0n) return [];
    const dialogs = new Set<bigint>();
    for (const did of this.auto.listEnabledDialogs(uid)) dialogs.add(did);
    for (const did of this.v2.listV2DialogsSync(uid)) dialogs.add(did);
    const out: Array<{ webChatId: string; dialogId: bigint; isPrivate: boolean; pending: number; noCopyByMe: boolean; noCopyByThem: boolean }> = [];
    for (const did of dialogs) {
      const mapped = this.dialogToWebChat.get(`${uid}:${did}`) ?? spiderDialogIdToWebChatId(did, false);
      const pending = this.listDevicesForChat(uid, did).filter((d) => d.state === DEVICE_STATE_PENDING).length;
      out.push({
        webChatId: mapped,
        dialogId: did,
        isPrivate: did > 0n,
        pending,
        noCopyByMe: did > 0n && this.noCopy.byMe(uid, did),
        noCopyByThem: did > 0n && this.noCopy.byThem(uid, did),
      });
    }
    return out;
  }

  getSecurityStatusSummary(): {
    headline: string;
    needsAttention: boolean;
    pendingTotal: number;
    hasBackup: boolean;
    hasRecoveryCode: boolean;
    lastBackupAt: number;
    lastBackupError: string;
    archiveError: string;
    backupFoundInSavedMessages: boolean;
    myFullCode: string;
    showCodeFormatNotice: boolean;
    isStandbyWindow: boolean;
    standbyText: string;
  } {
    const uid = this.currentUserId;
    const chats = this.listEnabledWebChats();
    const pendingTotal = chats.reduce((acc, c) => acc + c.pending, 0);
    const id = uid !== 0n ? this.auto.getIdentity(uid) : undefined;
    const myFullCode = (uid !== 0n ? this.v2.myFullCodeSync(uid) : undefined)
      ?? (id ? bundleFullCode(id.bundle) : '—');
    const bSet = uid !== 0n ? this.backup.getSettings(uid) : undefined;
    const hasCode = Boolean(uid !== 0n && this.backup.hasRecoveryCode(uid) && bSet?.recoveryCodeConfirmed);
    const lastBackupAt = bSet?.lastBackupAt ?? 0;
    const lastBackupError = bSet?.lastError ?? '';
    const archiveError = uid !== 0n ? (this.archive.keyErrorMessage(uid) ?? '') : '';
    const backupFoundInSavedMessages = Boolean(
      uid !== 0n && bSet?.backupFoundInSavedMessages && this.archive.countSync(uid) === 0,
    );
    const hasBackup = lastBackupAt > 0;

    let headline = 'Всё в порядке';
    let needsAttention = false;
    if (archiveError) {
      headline = 'Ошибка хранилища архива';
      needsAttention = true;
    } else if (pendingTotal > 0) {
      headline = `Ждут подтверждения: ${pendingTotal}`;
      needsAttention = true;
    } else if (backupFoundInSavedMessages) {
      headline = 'В Избранном найдена резервная копия';
      needsAttention = true;
    } else if (!hasCode || !hasBackup) {
      headline = 'Сделайте первую копию';
      needsAttention = true;
    } else if (lastBackupError) {
      headline = 'Последняя копия не сохранилась';
      needsAttention = true;
    } else if (uid !== 0n && this.backup.needsQuietAttention(uid)) {
      headline = 'Копия старше 30 дней';
      needsAttention = true;
    }
    return {
      isStandbyWindow: uid !== 0n && this.v2.isStandbyOrAcquiringSync(uid),
      standbyText: this.standbyText(uid),
      headline,
      needsAttention,
      pendingTotal,
      hasBackup,
      hasRecoveryCode: hasCode,
      lastBackupAt,
      lastBackupError,
      archiveError,
      backupFoundInSavedMessages,
      myFullCode,
      showCodeFormatNotice: uid !== 0n && this.v2.hasCodeFormatNoticeSync(uid),
    };
  }

  getMessageMeta(webChatId: string, msgId: number, isScheduled?: boolean): SpiderMessageMeta | undefined {
    return this.msgMeta.get(messageKey({ chatId: webChatId, id: msgId, isScheduled }));
  }

  /** What the mailbox server knows of a scheduled message, in words. */
  getLaterMark(webChatId: string, msgId: number): string | undefined {
    return this.later.mark(safeToSpiderDialogId(webChatId), msgId);
  }

  /** Telegram has not given it a number, but it can be changed or taken back. */
  canChangeLater(webChatId: string, msgId: number): boolean {
    return this.later.canChange(safeToSpiderDialogId(webChatId), msgId);
  }

  getLaterCount(): number {
    return this.later.waitingOnServer(this.currentUserId);
  }

  isChatNoCopyProtected(webChatId: string): boolean {
    if (this.currentUserId === 0n) return false;
    const dialogId = safeToSpiderDialogId(webChatId);
    return dialogId > 0n && this.noCopy.isProtected(this.currentUserId, dialogId);
  }

  getChatUiState(webChatId: string, threadId?: number | string): SpiderChatUiState {
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    const topicId = threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n;
    const supported = uid !== 0n && dialogId !== 0n && isSupportedSpiderDialog(uid, dialogId);
    const keys = uid !== 0n && dialogId !== 0n ? this.keyStore.keysForChat(uid, dialogId) : [];
    const isV2 = uid !== 0n && dialogId !== 0n && this.v2.isV2ChatSync(uid, dialogId);
    const hasV2Epochs = uid !== 0n && dialogId !== 0n && this.v2.hasLiveV2EpochsSync(uid, dialogId);
    const hasSendableKey = uid !== 0n && dialogId !== 0n && this.hasAnySendableKey(uid, dialogId, topicId);
    const v2Ds = uid !== 0n ? this.v2.deviceStateSync(uid) : undefined;
    const id = uid !== 0n ? this.auto.getIdentity(uid) : undefined;
    const devices = uid !== 0n && dialogId !== 0n ? this.listDevicesForChat(uid, dialogId) : [];
    const upgradeStatus: V2UpgradeStatus = uid !== 0n && dialogId !== 0n
      ? this.v2.upgradeStatusSync(uid, dialogId)
      : {
        onV2: false,
        v2ReadySince: 0,
        daysUntilV2: 0,
        activeEpochCreated: 0,
        waitingPeers: [],
        showCodeFormatNotice: false,
      };
    const waitsForKey = uid !== 0n && dialogId !== 0n && !hasSendableKey && this.shouldBlockPlaintext(webChatId, topicId);
    const myCode = v2Ds?.ed25519Pub?.length === 32
      ? v2SafetyCode16(v2Ds.ed25519Pub)
      : (id ? bundleCode(id.bundle) : '—');
    const myFullCode = (uid !== 0n ? this.v2.myFullCodeSync(uid) : undefined)
      ?? (id ? bundleFullCode(id.bundle) : '—');
    const isStandbyWindow = uid !== 0n && this.v2.isStandbyOrAcquiringSync(uid);
    const canSendAdminHistory30d = uid !== 0n && dialogId < 0n && this.isKnownGroupAdmin(uid, dialogId, uid);

    return {
      supported,
      isPrivateChat: dialogId > 0n,
      hasKey: keys.length > 0 || hasV2Epochs || isV2,
      isSendingEncrypted: hasSendableKey,
      isTopicPlain: topicId !== 0n && uid !== 0n && dialogId !== 0n
        ? this.keyStore.isTopicPlain(uid, dialogId, topicId)
        : false,
      isNoCopyProtected: uid !== 0n && dialogId > 0n && this.noCopy.isProtected(uid, dialogId),
      noCopyByMe: uid !== 0n && dialogId > 0n && this.noCopy.byMe(uid, dialogId),
      noCopyByThem: uid !== 0n && dialogId > 0n && this.noCopy.byThem(uid, dialogId),
      peerSupportsNoCopy: uid !== 0n && dialogId > 0n
        ? this.auto.everybodyHasCap(uid, dialogId, CAPS_NO_COPY)
        : false,
      myCode,
      myFullCode,
      keyFingerprint: keys[0] ? spiderKeyFingerprint(keys[0]) : undefined,
      keyExport: keys[0] ? exportSpiderKey(keys[0]) : undefined,
      devices,
      pendingCount: devices.filter((d) => d.state === 1).length,
      historyOffers: uid !== 0n && dialogId > 0n ? this.auto.pendingHistoryOffers(uid, dialogId) : [],
      peerOutdatedConfirmWarning: uid !== 0n && dialogId > 0n && this.auto.hasPeerOutdatedConfirmWarning(uid, dialogId),
      peerLegacyV1NeedsUpdate: uid !== 0n && dialogId !== 0n
        && this.auto.hasPeerLegacyV1Incompatible(uid, dialogId)
        && !this.v2.hasSendableV2EpochSync(uid, dialogId),
      confirmNewDevicesActive: uid !== 0n && dialogId > 0n && this.securityPrefs.effectiveConfirmNewDevices(uid, dialogId),
      confirmByPeer: uid !== 0n && dialogId > 0n
        && this.securityPrefs.effective(uid, dialogId).peerConfirmNewDevices
        && !this.securityPrefs.myConfirmNewDevices(uid, dialogId),
      relayStatus: this.relay.getStatus(),
      telegramConnected: this.telegramConnected,
      capsLevel: DESKTOP_CAPS_LEVEL,
      isV2,
      upgradeStatus,
      showCodeFormatNotice: upgradeStatus.showCodeFormatNotice || (uid !== 0n && this.v2.hasCodeFormatNoticeSync(uid)),
      isStandbyWindow,
      standbyText: this.standbyText(uid),
      hasSendableKey,
      waitsForKey,
      isScreenExposed: this.isScreenExposed && webChatId === this.openWebChatId,
      canSendAdminHistory30d,
      scheduledTooFarWarning: this.scheduledWarningByChat.get(webChatId),
      scheduledGroupWarning: this.getScheduledGroupWarning(webChatId),
    };
  }

  getLastAdminHistoryNotice(): string {
    return this.lastAdminHistoryNotice;
  }

  clearLastAdminHistoryNotice(): void {
    this.lastAdminHistoryNotice = '';
    this.notifyUi();
  }

  /** Builds an encrypted own-device archive transfer packet (SPHT) for a chat (or all chats if webChatId empty). */
  async buildOwnHistoryTransfer(webChatId: string, targetDeviceKey: string): Promise<Uint8Array> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    if (uid === 0n) throw new Error('not logged in');
    const dialogId = webChatId ? safeToSpiderDialogId(webChatId) : 0n;
    const records = await this.archive.exportRecords(uid, dialogId !== 0n ? { dialogId } : undefined);
    const [uStr, dStr] = targetDeviceKey.split(':');
    let v2Target: DeviceBundle | undefined;
    try {
      const tUid = BigInt(uStr || '0');
      const tDid = BigInt(dStr || '0');
      if (tUid > 0n && tDid > 0n) {
        v2Target = this.v2.findEncryptionTargetAcrossChatsSync(uid, tUid, tDid, dialogId);
      }
    } catch {
      // Ignore malformed device key
    }
    const packet = await this.auto.sealOwnHistoryTransfer(uid, dialogId, targetDeviceKey, records, v2Target);
    this.notifyUi();
    return packet;
  }

  /** Sends an encrypted own-device archive transfer packet via Saved Messages (.spiderhistory). */
  async sendOwnHistoryTransfer(webChatId: string, targetDeviceKey: string): Promise<boolean> {
    const packet = await this.buildOwnHistoryTransfer(webChatId, targetDeviceKey);
    if (!this.rawCallApi) return false;
    const uid = this.currentUserId;
    const dialogId = webChatId ? safeToSpiderDialogId(webChatId) : 0n;
    const selfChatId = uid.toString();
    const selfPeer = this.knownPeers.get(selfChatId) ?? { id: selfChatId, accessHash: '0' } as ApiPeer;
    const safeTarget = targetDeviceKey.replace(':', '_');
    const name = `spidergram-history-${dialogId}-${safeTarget}.spiderhistory`;
    const copy = new Uint8Array(packet.length);
    copy.set(packet);
    const blob = new Blob([copy], { type: 'application/octet-stream' });
    const blobUrl = URL.createObjectURL(blob);
    try {
      await this.rawCallApi('sendMessage', {
        chat: selfPeer,
        text: '',
        attachment: {
          blobUrl,
          filename: name,
          mimeType: 'application/octet-stream',
          size: packet.length,
        },
        shouldKeepDraft: true,
      } as Parameters<Methods['sendMessage']>[0]);
      return true;
    } catch {
      return false;
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  }

  /** Verifies and atomically imports an incoming own-device or admin 30d SPHT archive transfer packet. */
  async importOwnHistoryTransfer(packet: Uint8Array): Promise<number> {
    return this.importHistoryTransferPacket(packet);
  }

  async importHistoryTransferPacket(packet: Uint8Array, sourceWebChatId?: string, senderUidHint?: bigint): Promise<number> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    if (uid === 0n) return -1;
    if (!await this.ownsAccount(uid)) return -1;
    const opened = this.auto.openAnyHistoryTransfer(
      uid,
      packet,
      (senderBundle, legacyIdentity) => this.v2.openHistoryTransferSync(uid, packet, senderBundle, legacyIdentity),
      (histDialogId, sUid, sDid) => this.v2.findPinnedBundleForHistorySync(uid, histDialogId, sUid, sDid),
    );
    if (!opened) return -1;

    if (opened.kind === HISTORY_KIND_ADMIN_GROUP) {
      const targetDialogId = opened.dialogId !== 0n
        ? opened.dialogId
        : (sourceWebChatId ? safeToSpiderDialogId(sourceWebChatId) : 0n);
      if (targetDialogId >= 0n) return -1;
      const expectedSender = senderUidHint && senderUidHint > 0n ? senderUidHint : opened.senderUid;
      if (expectedSender !== opened.senderUid) return -1;
      const admins = await this.fetchGroupAdmins(targetDialogId);
      const isAdmin = admins ? admins.has(opened.senderUid) : this.isKnownGroupAdmin(uid, targetDialogId, opened.senderUid);
      if (!isAdmin) return -1;

      const cutoff = this.v2.serverNowSeconds() - 31 * 86400;
      const verifiedRecords: SpiderArchiveRecord[] = [];
      for (const rec of opened.records) {
        if (rec.dialogId !== targetDialogId) continue;
        if (rec.date > 0 && rec.date < cutoff) continue;
        const isMedia = (rec.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0;
        const auth = this.v2.verifyImportedAuthSync(uid, rec.dialogId, rec.senderId, rec.body, isMedia, rec.v2Auth);
        let flags = rec.flags | ARCHIVE_FLAG_ADMIN_TRANSFERRED;
        if (auth.status !== 'VERIFIED_PINNED') {
          flags |= ARCHIVE_FLAG_UNTRUSTED_LOCK;
        }
        verifiedRecords.push({ ...rec, flags });
      }
      if (verifiedRecords.length === 0) return 0;
      const imported = await this.archive.importRecordsAtomic(uid, verifiedRecords);
      this.broadcastStateSync(uid, { archiveChanged: true });
      this.lastAdminHistoryNotice = `Получена история чата за 30 дней (${imported} сообщ.)`;
      this.notifyUi();
      return imported;
    }

    if (opened.senderUid !== uid) return -1;
    const imported = await this.archive.importRecordsAtomic(uid, opened.records);
    this.broadcastStateSync(uid, { archiveChanged: true });
    this.notifyUi();
    return imported;
  }

  /** Admin action: seals and sends up to 30 days of non-view-once group history to a verified device. */
  async sendAdminGroupHistory30d(
    webChatId: string,
    targetDeviceKey: string,
    targetLabel?: string,
  ): Promise<{ ok: boolean; reason?: 'empty' | 'not_admin' | 'failed'; message: string }> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId >= 0n) {
      return { ok: false, reason: 'failed', message: 'Не удалось подготовить историю за 30 дней' };
    }
    const admins = await this.fetchGroupAdmins(dialogId);
    const isAdmin = admins ? admins.has(uid) : this.isKnownGroupAdmin(uid, dialogId, uid);
    if (!isAdmin) {
      return { ok: false, reason: 'not_admin', message: 'Не удалось подготовить историю за 30 дней' };
    }

    const cutoff = this.v2.serverNowSeconds() - 30 * 86400;
    const allRecs = await this.archive.exportRecords(uid, { dialogId });
    const recent = allRecs.filter((r) => r.date >= cutoff);
    if (recent.length === 0) {
      return { ok: false, reason: 'empty', message: 'За последние 30 дней нет сохранённых сообщений для передачи' };
    }

    const parts = targetDeviceKey.split(':');
    let targetUid = 0n;
    let targetDid = 0n;
    try {
      targetUid = BigInt(parts[0] || '0');
      targetDid = BigInt(parts[1] || '0');
    } catch {
      return { ok: false, reason: 'failed', message: 'Не удалось подготовить историю за 30 дней' };
    }
    const v2Target = this.v2.encryptionTargetForDeviceSync(uid, dialogId, targetUid, targetDid);
    const packet = await this.auto.sealAdminGroupHistory30d(uid, dialogId, targetDeviceKey, recent, v2Target);
    if (!packet || !this.rawCallApi) {
      return { ok: false, reason: 'failed', message: 'Не удалось подготовить историю за 30 дней' };
    }

    const peer = (this.knownPeers.get(webChatId) || { id: webChatId }) as ApiChat;
    const safeTarget = targetDeviceKey.replace(':', '_');
    const name = `spidergram-admin-history-${dialogId}-${safeTarget}.spiderhistory`;
    const copy = new Uint8Array(packet.length);
    copy.set(packet);
    const blob = new Blob([copy], { type: 'application/octet-stream' });
    const blobUrl = URL.createObjectURL(blob);
    try {
      await this.rawCallApi('sendMessage', {
        chat: peer,
        text: '',
        attachment: {
          blobUrl,
          filename: name,
          mimeType: 'application/octet-stream',
          size: packet.length,
          shouldSendAsFile: true,
        },
        isSilent: true,
        shouldKeepDraft: true,
      } as MethodArgs<'sendMessage'>[0]);
      const targetCode = v2Target
        ? v2SafetyCode16(v2Target.ed25519)
        : (this.listDevicesForChat(uid, dialogId).find((d) => d.deviceKey === targetDeviceKey)?.code || targetDeviceKey);
      const myName = this.currentUserDisplayName || 'Администратор';
      const label = targetLabel || `Устройство ${targetCode}`;
      const visibleLine = `🔑 Spidergram: ${myName} передал(а) историю за 30 дней для ${label} (${targetCode})`;
      await this.rawCallApi('sendMessage', {
        chat: peer,
        text: visibleLine,
        noWebPage: true,
        isSilent: true,
        shouldKeepDraft: true,
      } as MethodArgs<'sendMessage'>[0]).catch(() => undefined);
      return { ok: true, message: 'История за 30 дней отправлена в чат для этого устройства' };
    } catch {
      return { ok: false, reason: 'failed', message: 'Не удалось подготовить историю за 30 дней' };
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  }

  async dismissHistoryOffer(webChatId: string, targetDeviceKey: string): Promise<void> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId <= 0n) return;
    if (!await this.ownsAccount(uid)) return;
    await this.auto.dismissHistoryOffer(uid, dialogId, targetDeviceKey);
    this.notifyUi();
  }

  // ---- User actions from SpiderEncryptionModal / Lock Button ----

  async toggleChatEncryption(
    webChatId: string,
    threadId?: number | string,
    peer?: ApiPeer,
  ): Promise<{ ok: boolean; blockedByAlwaysEncrypt?: boolean; message?: string }> {
    await this.ensureLoaded();
    if (peer) this.putKnownPeer(webChatId, peer);
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n || !isSupportedSpiderDialog(uid, dialogId)) {
      return { ok: false };
    }
    if (!await this.ownsAccount(uid)) {
      return { ok: false, message: this.standbyText(uid) };
    }
    this.dialogToWebChat.set(`${uid}:${dialogId}`, webChatId);

    const topicId = threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n;
    const keys = this.keyStore.keysForChat(uid, dialogId);
    const isV2 = this.v2.isV2ChatSync(uid, dialogId);
    const hasAnyEnc = keys.length > 0 || isV2 || this.v2.hasLiveV2EpochsSync(uid, dialogId);
    const needFreshV2 = !isV2 && !this.v2.hasLiveV2EpochsSync(uid, dialogId)
      && this.auto.isLegacyV1StaticKemErased(uid)
      && (!hasAnyEnc || !this.hasAnySendableKey(uid, dialogId));
    const alwaysEnc = this.securityPrefs.effective(uid, dialogId).alwaysEncrypt;

    if (!hasAnyEnc || needFreshV2) {
      if (this.auto.isLegacyV1StaticKemErased(uid)) {
        const confirmNew = this.securityPrefs.effective(uid, dialogId).confirmNewDevices;
        await this.v2.initFreshV2Chat(uid, dialogId, confirmNew);
        await this.auto.enableChat(uid, dialogId, false);
        await this.keyStore.setSendEnabledForV2(uid, dialogId, true);
        await this.v2.sendAnnounceV2(uid, dialogId, true);
      } else if (this.auto.isAutoEnabled(uid, dialogId) && this.isEncryptedByOthers(uid, dialogId)) {
        await this.auto.announceIfNeeded(uid, dialogId);
      } else {
        await this.auto.enableChat(
          uid, dialogId, !this.isEncryptedByOthers(uid, dialogId), () => this.readControlsBeforeJoin(uid, dialogId),
        );
        await this.noteNewestKey(uid, dialogId);
        await this.v2.sendAnnounceV2(uid, dialogId, false);
      }
    } else if (topicId !== 0n) {
      const currentlyPlain = this.keyStore.isTopicPlain(uid, dialogId, topicId);
      if (!currentlyPlain && alwaysEnc) {
        return { ok: false, blockedByAlwaysEncrypt: true, message: 'Этот чат всегда шифруется' };
      }
      await this.keyStore.setTopicPlain(uid, dialogId, topicId, !currentlyPlain);
    } else {
      const sending = this.hasAnySendableKey(uid, dialogId);
      if (sending && alwaysEnc) {
        return { ok: false, blockedByAlwaysEncrypt: true, message: 'Этот чат всегда шифруется' };
      }
      if (isV2) {
        await this.keyStore.setSendEnabledForV2(uid, dialogId, !sending);
      } else {
        await this.keyStore.setSendEnabled(uid, dialogId, !sending);
      }
    }
    this.refreshWindowScreenProtection();
    this.notifyUi();
    return { ok: true };
  }

  private async noteNewestKey(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const [key] = this.keyStore.keysForChat(ownerUid, dialogId);
    if (!key) return;
    await this.v2.noteV1ChatKey(ownerUid, dialogId, key.keyId, key.aeadKey);
    void this.relay.sendHelloIfNeeded(key);
  }

  async agreePlainWait(webChatId: string): Promise<void> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n) return;
    if (!await this.ownsAccount(uid)) return;
    if (this.securityPrefs.effective(uid, dialogId).alwaysEncrypt) return;
    const seq = this.v2.currentEpochSeqForPlainConsentSync(uid, dialogId);
    await this.auto.agreePlain(uid, dialogId, seq);
    this.notifyUi();
  }

  async disableSilentDevice(webChatId: string, userId: bigint, deviceId: bigint): Promise<boolean> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n) return false;
    if (!await this.ownsAccount(uid)) return false;
    const dk = `${userId}:${deviceId}`;
    await this.auto.disableSilentDevice(uid, dialogId, dk);
    const ok = await this.v2.disableSilentDevice(uid, dialogId, userId, deviceId);
    this.notifyUi();
    return ok;
  }

  async forgetChatKeys(webChatId: string): Promise<void> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n) return;
    if (!await this.ownsAccount(uid)) return;
    await this.v2.forgetChatKeys(uid, dialogId);
    await this.keyStore.removeChat(uid, dialogId);
    this.notifyUi();
  }

  async importManualKey(webChatId: string, exportedText: string): Promise<boolean> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n) return false;
    if (!await this.ownsAccount(uid)) return false;
    try {
      const key = await this.keyStore.importKey(uid, dialogId, exportedText);
      await this.v2.noteV1ChatKey(uid, dialogId, key.keyId, key.aeadKey);
      this.dialogToWebChat.set(`${uid}:${dialogId}`, webChatId);
      void this.relay.sendHelloIfNeeded(key);
      this.readMessagesUnder(uid, key.keyId);
      this.notifyUi();
      return true;
    } catch {
      return false;
    }
  }

  async approveDevice(webChatId: string, dk: string): Promise<boolean> {
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return false;
    if (!await this.ownsAccount(this.currentUserId)) return false;
    const isV2 = this.v2.isV2ChatSync(this.currentUserId, dialogId);
    let ok = false;
    const [uStr, dStr] = dk.split(':');
    try {
      const targetUid = BigInt(uStr || '0');
      const targetDid = BigInt(dStr || '0');
      const ed = this.v2.getPinnedEd25519Sync(this.currentUserId, dialogId, targetUid, targetDid)
        ?? this.auto.getDeviceEd25519Public(dk);
      if (targetUid > 0n && targetDid > 0n && ed) {
        const v2Ok = await this.v2.approveDevice(this.currentUserId, dialogId, targetUid, targetDid, ed);
        if (isV2 && !v2Ok) {
          this.notifyUi();
          return false;
        }
        ok = v2Ok;
      }
    } catch {
      if (isV2) return false;
    }
    const autoOk = await this.auto.approveDevice(this.currentUserId, dialogId, dk, { isV2Chat: isV2 });
    if (ok || autoOk) {
      await this.relay.replayHeldItemsForChat(this.currentUserId, dialogId).catch(() => undefined);
    }
    this.notifyUi();
    return isV2 ? ok : (autoOk || ok);
  }

  async rejectDevice(webChatId: string, dk: string): Promise<boolean> {
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return false;
    if (!await this.ownsAccount(this.currentUserId)) return false;
    const isV2 = this.v2.isV2ChatSync(this.currentUserId, dialogId);
    let ok = false;
    const [uStr, dStr] = dk.split(':');
    try {
      const targetUid = BigInt(uStr || '0');
      const targetDid = BigInt(dStr || '0');
      const ed = this.v2.getPinnedEd25519Sync(this.currentUserId, dialogId, targetUid, targetDid)
        ?? this.auto.getDeviceEd25519Public(dk);
      if (targetUid > 0n && targetDid > 0n && ed) {
        const v2Ok = await this.v2.rejectDevice(this.currentUserId, dialogId, targetUid, targetDid, ed, true);
        if (isV2 && !v2Ok) {
          this.notifyUi();
          return false;
        }
        ok = v2Ok;
      }
    } catch {
      if (isV2) return false;
    }
    const autoOk = await this.auto.rejectDevice(this.currentUserId, dialogId, dk, { isV2Chat: isV2 });
    if (ok || autoOk) {
      await this.relay.replayHeldItemsForChat(this.currentUserId, dialogId).catch(() => undefined);
    }
    this.notifyUi();
    return isV2 ? ok : (autoOk || ok);
  }

  async rotateChatKey(webChatId: string): Promise<boolean> {
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return false;
    if (!await this.ownsAccount(this.currentUserId)) return false;
    if (this.v2.isV2ChatSync(this.currentUserId, dialogId)) {
      const ok = await this.v2.rotateEpoch(this.currentUserId, dialogId, true);
      this.notifyUi();
      return ok;
    }
    if (!this.auto.isAutoEnabled(this.currentUserId, dialogId)) {
      await this.auto.enableChat(this.currentUserId, dialogId, false);
    }
    const res = await this.auto.rotateKey(this.currentUserId, dialogId);
    if (res) await this.noteNewestKey(this.currentUserId, dialogId);
    return Boolean(res);
  }

  /** Toggles our own SpiderNoCopy switch in a private encrypted chat (matches Android SpiderNoCopy.toggle). */
  async toggleNoCopy(webChatId: string, peer?: ApiPeer): Promise<{ ok: boolean; message: string }> {
    await this.ensureLoaded();
    if (peer) this.putKnownPeer(webChatId, peer);
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId <= 0n) {
      return { ok: false, message: 'Запрет копирования доступен только в личных чатах.' };
    }
    if (!await this.ownsAccount(uid)) {
      return { ok: false, message: this.standbyText(uid) };
    }
    const currentlyByMe = this.noCopy.byMe(uid, dialogId);
    const nextOn = !currentlyByMe;
    const hasKey = this.hasAnySendableKey(uid, dialogId);
    if (nextOn && !hasKey) {
      return { ok: false, message: 'Сначала включите шифрование Spidergram в этом чате.' };
    }

    await this.noCopy.setMyRule(uid, dialogId, nextOn);
    const isProt = this.noCopy.isProtected(uid, dialogId);
    this.emitUpdate?.({
      '@type': 'updateChat',
      id: webChatId,
      chat: { isProtected: isProt },
    });
    this.refreshWindowScreenProtection();
    this.notifyUi();

    // Send encrypted notice message (our rule is automatically attached via extras.noCopy)
    if (hasKey) {
      const chatObj = (peer || this.knownPeers.get(webChatId) || { id: webChatId }) as ApiChat;
      const noticeText = nextOn ? NO_COPY_ON_TEXT : NO_COPY_OFF_TEXT;
      const pre = await this.interceptSendMessage([{ chat: chatObj, text: noticeText, shouldKeepDraft: true }]);
      if (!pre.handled && this.rawCallApi) {
        try {
          await this.rawCallApi('sendMessage', ...pre.args);
          pre.afterSend?.();
        } catch {
          // Rule is already persisted locally and will ride on the next message
        }
      }
    }

    if (!nextOn && this.noCopy.byThem(uid, dialogId)) {
      return { ok: true, message: 'Ваш запрет снят, но у собеседника запрет всё ещё включён.' };
    }
    return {
      ok: true,
      message: nextOn
        ? 'Запрет копирования, пересылки и снимков экрана включён.'
        : 'Запрет копирования и пересылки снят.',
    };
  }

  getGhostUiState(): GhostUiState {
    const openDialogId = this.openWebChatId ? safeToSpiderDialogId(this.openWebChatId) : 0n;
    return this.ghost.getUiState(this.currentUserId, openDialogId);
  }

  getOpenWebChatId(): string {
    return this.openWebChatId;
  }

  async toggleGhostMode(): Promise<boolean> {
    await this.ensureLoaded();
    const enabled = await this.ghost.toggle();
    if (enabled && this.ghost.shouldHideGlobal(GHOST_ONLINE) && this.rawCallApi && this.telegramConnected) {
      void this.rawCallApi('updateIsOnline', false).catch(() => undefined);
    }
    this.notifyUi();
    return enabled;
  }

  async setGhostPart(flag: number, on: boolean): Promise<void> {
    await this.ensureLoaded();
    await this.ghost.setPart(flag, on);
    if (on && flag === GHOST_ONLINE && this.ghost.isEnabled() && this.rawCallApi && this.telegramConnected) {
      void this.rawCallApi('updateIsOnline', false).catch(() => undefined);
    }
    this.notifyUi();
  }

  async setGhostTellOnAnswer(next: boolean): Promise<void> {
    await this.ensureLoaded();
    await this.ghost.setTellOnAnswer(next);
    this.notifyUi();
  }

  async toggleCurrentChatGhostBypass(): Promise<void> {
    await this.ensureLoaded();
    if (!this.openWebChatId || this.currentUserId === 0n) return;
    const dialogId = safeToSpiderDialogId(this.openWebChatId);
    if (dialogId === 0n) return;
    const currentlyOpen = this.ghost.isChatOpen(this.currentUserId, dialogId);
    await this.ghost.setChatOpen(this.currentUserId, dialogId, !currentlyOpen);
    if (!currentlyOpen) {
      await this.flushHeldReadForChat(this.openWebChatId, this.openThreadId);
    }
    this.notifyUi();
  }

  async flushHeldReadForChat(webChatId: string, threadId = 0n): Promise<void> {
    if (this.currentUserId === 0n || !this.rawCallApi) return;
    const dialogId = safeToSpiderDialogId(webChatId);
    const heldMaxId = await this.ghost.consumeHeldRead(this.currentUserId, dialogId, threadId);
    if (!heldMaxId) return;
    const peer = this.knownPeers.get(webChatId) as ApiChat | undefined;
    if (!peer) return;
    try {
      await this.rawCallApi('markMessageListRead', {
        chat: peer,
        threadId: threadId > 0n ? Number(threadId) : -1,
        maxId: heldMaxId,
      } as MethodArgs<'markMessageListRead'>[0]);
    } catch {
      // Ignore network errors when flushing read
    }
  }

  async setOwnSpiderLook(partial: Partial<SpiderLookData>): Promise<boolean> {
    await this.ensureLoaded();
    if (this.currentUserId === 0n) return false;
    const prev = this.circle.getLook(this.currentUserId) ?? {
      at: BigInt(Math.floor(Date.now() / 1000)),
      status: 0n,
      until: 0,
      nameColor: -1,
      nameIcon: 0n,
      profileColor: -1,
      profileIcon: 0n,
    };
    const next: SpiderLookData = {
      ...prev,
      ...partial,
      at: BigInt(Math.floor(Date.now() / 1000)),
    };
    const published = await this.circle.setOwnLook(this.currentUserId, next);
    this.notifyUi();
    return published;
  }

  async pingRelay(): Promise<boolean> {
    const ok = await this.relay.ping();
    if (ok) void this.relay.pollTick();
    this.notifyUi();
    return ok;
  }

  // ---- Hook 1: beforeCallApi ----

  async beforeCallApi<T extends keyof Methods>(
    fnName: T,
    args: MethodArgs<T>,
  ): Promise<{ handled: true; response: unknown } | { handled: false; args: MethodArgs<T>; afterSend?: (res: unknown) => void }> {
    try {
      return await this.interceptCallApi(fnName, args);
    } catch (err) {
      const isRefusal = err instanceof SpiderBlockedSendError
        || (err instanceof Error && err.message.startsWith('Spidergram') && SENDING_METHODS.has(fnName));
      if (isRefusal && !(err instanceof SpiderBlockedSendError && err.isQueued)) {
        await this.keepRefused(fnName, args, err.message);
      }
      throw err;
    }
  }

  /** Says why nothing was sent, and leaves what was written in the chat as a message that has failed. */
  private async keepRefused<T extends keyof Methods>(fnName: T, args: MethodArgs<T>, reason: string): Promise<void> {
    if (Date.now() - this.refusalShownAt > REFUSAL_SHOWN_MS) {
      this.refusalShownAt = Date.now();
      this.toast(reason);
    }
    const typed = getTypedMessage(fnName, args[0]);
    if (!typed?.chat) return;
    await this.rawCallApi?.('sendMessageLocal', {
      ...typed,
      lastMessageId: typed.lastMessageId ?? this.peerLookup?.getLastMessageId?.(typed.chat.id),
      failReason: reason,
    }).catch(() => undefined);
  }

  /** The rules of a chat belong to an account, so what the user writes waits until the account is known. */
  private needsAccount(fnName: keyof Methods, params: unknown): boolean {
    if (!SENDING_METHODS.has(fnName) && !ASSISTING_METHODS.has(fnName)) return false;
    if (fnName === 'saveDraft') return Boolean((params as MethodArgs<'saveDraft'>[0]).draft);
    if (fnName === 'searchMessagesInChat') return Boolean((params as MethodArgs<'searchMessagesInChat'>[0]).query);
    // Only a topic that is made for a message is named after its text
    if (fnName === 'createTopic') return Boolean((params as MethodArgs<'createTopic'>[0]).isTitleMissing);
    return true;
  }

  private async interceptCallApi<T extends keyof Methods>(
    fnName: T,
    args: MethodArgs<T>,
  ): ReturnType<typeof this.beforeCallApi<T>> {
    this.adoptAccount();
    await this.ensureStoresLoaded();
    if (!this.needsAccount(fnName, args[0])) return this.applyChatRules(fnName, args);

    if (this.currentUserId === 0n) await this.waitForAccount();
    const ownerUid = this.currentUserId;
    if (ownerUid === 0n) return this.refuseWithoutAccount(fnName);
    const result = await this.applyChatRules(fnName, args);
    // The rules that were just applied belong to an account that has been signed out meanwhile
    if (!result.handled && ownerUid !== this.currentUserId) return this.refuseWithoutAccount(fnName);
    return result;
  }

  private refuseWithoutAccount(fnName: keyof Methods): { handled: true; response: unknown } {
    if (SENDING_METHODS.has(fnName)) throw new SpiderBlockedSendError('no_account', TEXT_ACCOUNT_LOADING);
    const isComposing = fnName === 'composeMessageWithAI' || fnName === 'composeRichMessageWithAI';
    return { handled: true, response: isComposing ? { error: 'generic' } : undefined };
  }

  private async applyChatRules<T extends keyof Methods>(
    fnName: T,
    args: MethodArgs<T>,
  ): ReturnType<typeof this.beforeCallApi<T>> {
    if (PLAINTEXT_CHECKED_METHODS.has(fnName)) await this.refreshBeforePlaintextCheck();

    // ---- v2.2 Ghost Mode gate (SpiderGhost) ----
    if (fnName === 'updateIsOnline') {
      const [isOnline] = args as unknown as [boolean];
      if (isOnline && this.ghost.shouldHideGlobal(GHOST_ONLINE)) {
        return { handled: true, response: undefined };
      }
    }

    if (fnName === 'viewStory' || fnName === 'markStoryRead') {
      if (this.ghost.shouldHideGlobal(GHOST_STORIES)) {
        return { handled: true, response: undefined };
      }
    }

    if (fnName === 'markMessageListRead') {
      const [params] = args as unknown as [{ chat?: ApiChat; threadId?: number | string; maxId?: number }];
      if (params?.chat) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const isChannel = params.chat.type === 'chatTypeChannel';
        const isSelf = dialogId === this.currentUserId;
        if (this.ghost.shouldHideForChat(this.currentUserId, dialogId, GHOST_READ, { isChannel, isSelf })) {
          const tid = params.threadId && Number(params.threadId) > 0 ? BigInt(Number(params.threadId)) : 0n;
          if (params.maxId && params.maxId > 0) {
            await this.ghost.holdRead(this.currentUserId, dialogId, params.maxId, tid);
          }
          this.emitUpdate?.({
            '@type': 'updateThreadReadState',
            chatId: params.chat.id,
            threadId: params.threadId ?? -1,
            readState: {
              unreadCount: 0,
              lastReadInboxMessageId: params.maxId,
            },
          });
          return { handled: true, response: undefined };
        }
      }
    }

    if (fnName === 'markMessagesRead') {
      const [params] = args as unknown as [{ chat?: ApiChat; messageIds?: number[] }];
      if (params?.chat) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        // Consume v2 one-time keys for any view-once messages being marked read!
        if (this.currentUserId !== 0n && dialogId !== 0n && params.messageIds?.length) {
          for (const mid of params.messageIds) {
            if (this.msgMeta.get(`${params.chat.id}:${mid}`)?.viewOnce) {
              void this.v2.consumeViewOnce(this.currentUserId, dialogId, mid);
            }
          }
        }
        const isChannel = params.chat.type === 'chatTypeChannel';
        const isSelf = dialogId === this.currentUserId;
        if (this.ghost.shouldHideForChat(this.currentUserId, dialogId, GHOST_READ, { isChannel, isSelf })) {
          const maxId = params.messageIds?.length ? Math.max(...params.messageIds) : 0;
          if (maxId > 0) {
            await this.ghost.holdRead(this.currentUserId, dialogId, maxId);
          }
          return { handled: true, response: undefined };
        }
      }
    }

    if (fnName === 'sendMessage' || fnName === 'sendApiMessage') {
      const [params] = args as unknown as [{ chat?: ApiChat; replyInfo?: { type: string; replyToTopId?: number } }];
      if (params?.chat && this.ghost.isEnabled() && this.ghost.getTellOnAnswer()) {
        const tid = params.replyInfo?.type === 'message' && params.replyInfo.replyToTopId
          ? BigInt(params.replyInfo.replyToTopId)
          : 0n;
        void this.flushHeldReadForChat(params.chat.id, tid);
      }
      return this.interceptSendMessage(args as MethodArgs<'sendMessage'>) as Promise<
        { handled: true; response: unknown } | { handled: false; args: MethodArgs<T>; afterSend?: (res: unknown) => void }
      >;
    }

    if (fnName === 'rescheduleMessage' || fnName === 'sendScheduledMessages' || fnName === 'deleteScheduledMessages'
      || fnName === 'fetchScheduledHistory') {
      const result = await this.interceptScheduled(fnName, args as unknown as [ScheduledCallParams]);
      if (result) return result as { handled: true; response: unknown } | { handled: false; args: MethodArgs<T> };
    }

    if (fnName === 'editMessage') {
      return this.interceptEditMessage(args as MethodArgs<'editMessage'>) as Promise<
        { handled: true; response: unknown } | { handled: false; args: MethodArgs<T>; afterSend?: (res: unknown) => void }
      >;
    }

    if (fnName === 'downloadMedia') {
      return this.interceptDownloadMedia(args as MethodArgs<'downloadMedia'>) as Promise<
        { handled: true; response: unknown } | { handled: false; args: MethodArgs<T> }
      >;
    }

    // ---- Security leak guards (parity with Android Spidergram.beforeWire & SpiderForward) ----

    // 1. Link preview leaks full typed text to Telegram
    if (fnName === 'fetchWebPagePreview' || fnName === 'fetchWebPage') {
      const [params] = args as unknown as [{ chat?: ApiChat }];
      if ((params?.chat && this.shouldBlockPlaintext(params.chat.id)) || this.isOpenChatEncryptedOrWaiting()) {
        return { handled: true, response: undefined };
      }
    }

    // 2. Inline bots leak query & send unencrypted results
    if (fnName === 'fetchInlineBotResults') {
      const [params] = args as unknown as [{ chat?: ApiChat }];
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        return { handled: true, response: undefined };
      }
    }
    if (fnName === 'sendInlineBotResult') {
      const [params] = args as unknown as [{ chat?: ApiChat; replyInfo?: ApiInputReplyInfo }];
      const tid = params?.replyInfo?.type === 'message' && params.replyInfo.replyToTopId ? BigInt(params.replyInfo.replyToTopId) : 0n;
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id, tid)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'inline',
          text: 'Ответ встроенного бота нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'inline' : 'standby',
            'Spidergram: встроенные боты не работают в зашифрованном чате',
          ),
          threadId: tid,
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        const cleanParams = await this.sanitizePlainOpenlyReply(params);
        return { handled: false, args: [cleanParams, ...args.slice(1)] as unknown as MethodArgs<T> };
      }
    }
    if (fnName === 'fetchPreparedInlineMessage') {
      if (this.isOpenChatEncryptedOrWaiting()) {
        return { handled: true, response: undefined };
      }
    }

    // In an encrypted chat a topic that is made for a message gets a general name
    if (fnName === 'createTopic') {
      const [params] = args as MethodArgs<'createTopic'>;
      if (params.isTitleMissing && this.shouldBlockPlaintext(params.chat.id)) {
        if (!this.v2.isLeader(this.currentUserId)) return { handled: true, response: undefined };
        return { handled: false, args: [{ ...params, title: TEXT_NEW_TOPIC }] as unknown as MethodArgs<T> };
      }
    }

    // 3. Ephemeral messages, quick replies, AI compose, rich media upload
    if (fnName === 'sendEphemeralMessage' || fnName === 'sendEphemeralMessageLocal') {
      const [params] = args as unknown as [{ chat?: ApiChat; replyInfo?: ApiInputReplyInfo; topMsgId?: number }];
      const tidNum = params?.replyInfo?.type === 'message' ? params.replyInfo.replyToTopId : params?.topMsgId;
      const tid = tidNum && tidNum > 0 ? BigInt(tidNum) : 0n;
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id, tid)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'ephemeral',
          text: 'Этот вид сообщения нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'ephemeral' : 'standby',
            'Spidergram: этот тип сообщений не поддерживается в зашифрованном чате',
          ),
          threadId: tid,
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        const cleanParams = await this.sanitizePlainOpenlyReply(params);
        return { handled: false, args: [cleanParams, ...args.slice(1)] as unknown as MethodArgs<T> };
      }
    }
    if (fnName === 'sendQuickReply') {
      const [params] = args as unknown as [{ chat?: ApiChat }];
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'quick_reply',
          text: 'Быстрый ответ нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'quick_reply' : 'standby',
            'Spidergram: быстрые ответы не поддерживаются в зашифрованном чате',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }
    if (fnName === 'composeMessageWithAI' || fnName === 'composeRichMessageWithAI') {
      if (this.isOpenChatEncryptedOrWaiting()) {
        return { handled: true, response: { error: 'generic' } };
      }
    }
    if (fnName === 'uploadRichMedia') {
      const [params] = args as unknown as [{ chat?: ApiChat }];
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'media',
          text: 'Это вложение нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'media' : 'standby',
            'Spidergram: загрузка незашифрованных медиа запрещена в зашифрованном чате',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    // 4. Server translation, summary, transcription, server search in encrypted chats
    if (fnName === 'translateText') {
      const [params] = args as unknown as [{ chat?: ApiChat; messageIds?: number[]; text?: unknown[] }];
      if (params && 'chat' in params && params.chat) {
        if (this.shouldBlockPlaintext(params.chat.id)
          || this.isEditingEncryptedMessage(params.chat.id)
          || params.messageIds?.some((id) => this.msgMeta.get(`${params.chat!.id}:${id}`)?.encrypted)) {
          return { handled: true, response: undefined };
        }
      } else if (this.isOpenChatEncryptedOrWaiting()) {
        return { handled: true, response: undefined };
      }
    }
    if (fnName === 'translateRichMessage' || fnName === 'fetchMessageSummary'
      || fnName === 'transcribeAudio' || fnName === 'togglePeerTranslations' || fnName === 'toggleAutoTranslation') {
      const [params] = args as unknown as [{ chat?: ApiChat; messageId?: number; messageIds?: number[]; id?: number }];
      if (params?.chat) {
        const hasEncMsg = (params.messageId !== undefined && this.msgMeta.get(`${params.chat.id}:${params.messageId}`)?.encrypted)
          || (params.id !== undefined && this.msgMeta.get(`${params.chat.id}:${params.id}`)?.encrypted)
          || Boolean(params.messageIds?.some((mid) => this.msgMeta.get(`${params.chat!.id}:${mid}`)?.encrypted));
        if (this.shouldBlockPlaintext(params.chat.id) || this.isEditingEncryptedMessage(params.chat.id) || hasEncMsg) {
          return { handled: true, response: undefined };
        }
      } else if (this.isEditingEncryptedMessage(this.openWebChatId)) {
        return { handled: true, response: undefined };
      }
    }
    if (fnName === 'searchMessagesInChat') {
      const [params] = args as unknown as [{ peer?: ApiPeer; query?: string; threadId?: number | string }];
      if (params?.peer && params.query && params.query.trim().length > 0
        && this.shouldBlockPlaintext(params.peer.id, params.threadId)) {
        return { handled: true, response: undefined };
      }
    }

    // 5. Forwarding (SpiderNoCopy + SpiderForward: never leak encrypted messages or forward plaintext into encrypted chat)
    if (fnName === 'forwardMessages' || fnName === 'forwardApiMessages' || fnName === 'forwardMessagesLocal') {
      const [params] = args as unknown as [{
        fromChat?: ApiChat;
        toChat?: ApiChat;
        toThreadId?: number | string;
        messages?: ApiMessage[];
        isSilent?: boolean;
        scheduledAt?: number;
        noAuthors?: boolean;
        noCaptions?: boolean;
        privateForwardName?: string;
        polls?: Record<string, ApiMessagePoll>;
      }];
      if (params?.fromChat && this.isChatNoCopyProtected(params.fromChat.id)) {
        // Honor SpiderNoCopy: forbid forwarding from protected private chats
        return { handled: true, response: undefined };
      }
      const hasEncryptedSource = params?.fromChat && params?.messages
        ? (await Promise.all(
          params.messages.map((m) => this.isMessageEncryptedOnDisk(this.currentUserId, params.fromChat!.id, m)),
        )).some((r) => r.encrypted)
        : false;
      const targetBlocksPlaintext = Boolean(
        params?.toChat && this.shouldBlockPlaintext(params.toChat.id, params.toThreadId),
      );
      if (hasEncryptedSource || targetBlocksPlaintext) {
        if (fnName === 'forwardMessagesLocal') {
          return { handled: true, response: undefined };
        }
        await this.interceptForwardMessages(params);
        return { handled: true, response: undefined };
      }
    }

    if (fnName === 'sendPollVote') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number; options: string[] }];
      const board = params?.chat ? await this.resolveBoardMeta(params.chat.id, params.messageId) : undefined;
      if (board?.boardId && board.boardKind === 'poll') {
        await this.sendEncryptedPollVote(params.chat.id, params.messageId, board.boardId, params.options);
        return { handled: true, response: undefined };
      }
      if (board?.isEncrypted) {
        throw new SpiderBlockedSendError(
          this.v2.isLeader(this.currentUserId) ? 'no_key' : 'standby',
          'Spidergram: голосование в незашифрованном опросе запрещено в зашифрованном чате',
        );
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'poll',
          text: 'Голос в этом опросе нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'poll' : 'standby',
            'Spidergram: голосование в незашифрованном опросе запрещено в зашифрованном чате',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    if (fnName === 'appendPollAnswer') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number; text: string }];
      const board = params?.chat ? await this.resolveBoardMeta(params.chat.id, params.messageId) : undefined;
      if (board?.boardId && board.boardKind === 'poll') {
        await this.sendEncryptedPollAddOption(params.chat.id, board.boardId, params.text);
        return { handled: true, response: undefined };
      }
      if (board?.isEncrypted) {
        throw new SpiderBlockedSendError(
          this.v2.isLeader(this.currentUserId) ? 'no_key' : 'standby',
          'Spidergram: добавление варианта опроса запрещено без шифрования',
        );
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'poll',
          text: 'Новый вариант для этого опроса нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'poll' : 'standby',
            'Spidergram: добавление варианта опроса запрещено без шифрования',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    if (fnName === 'closePoll') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number }];
      const board = params?.chat ? await this.resolveBoardMeta(params.chat.id, params.messageId) : undefined;
      if (board?.boardId && board.boardKind === 'poll') {
        await this.sendEncryptedPollClose(params.chat.id, board.boardId);
        return { handled: true, response: undefined };
      }
      if (board?.isEncrypted) {
        throw new SpiderBlockedSendError(
          this.v2.isLeader(this.currentUserId) ? 'no_key' : 'standby',
          'Spidergram: закрытие незашифрованного опроса запрещено в зашифрованном чате',
        );
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'poll',
          text: 'Закрытие этого опроса нельзя зашифровать. Выполнить открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'poll' : 'standby',
            'Spidergram: закрытие незашифрованного опроса запрещено в зашифрованном чате',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    if (fnName === 'loadPollOptionResults') {
      const [params] = args as unknown as [{ chat?: ApiChat; messageId?: number }];
      if (params?.chat) {
        const board = params.messageId !== undefined
          ? await this.resolveBoardMeta(params.chat.id, params.messageId)
          : undefined;
        if (this.shouldBlockPlaintext(params.chat.id) || board?.isEncrypted) {
          return { handled: true, response: undefined };
        }
      }
    }

    if (fnName === 'toggleTodoCompleted') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number; completedIds: number[]; incompletedIds: number[] }];
      const board = params?.chat ? await this.resolveBoardMeta(params.chat.id, params.messageId) : undefined;
      if (board?.boardId && board.boardKind === 'todo') {
        await this.sendEncryptedTodoMarks(params.chat.id, params.messageId, board.boardId, params.completedIds, params.incompletedIds);
        return { handled: true, response: undefined };
      }
      if (board?.isEncrypted) {
        throw new SpiderBlockedSendError(
          this.v2.isLeader(this.currentUserId) ? 'no_key' : 'standby',
          'Spidergram: изменение незашифрованного списка задач запрещено в зашифрованном чате',
        );
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'todo',
          text: 'Изменение этого списка задач нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'todo' : 'standby',
            'Spidergram: изменение незашифрованного списка задач запрещено в зашифрованном чате',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    if (fnName === 'appendTodoList') {
      const [params] = args as unknown as [{ chat: ApiChat; message: ApiMessage; items: Array<{ id: number; title: ApiFormattedText }> }];
      const board = params?.chat && params?.message
        ? await this.resolveBoardMeta(params.chat.id, params.message.id)
        : undefined;
      if (board?.boardId && board.boardKind === 'todo') {
        await this.sendEncryptedTodoAppend(params.chat.id, board.boardId, params.items);
        return { handled: true, response: undefined };
      }
      if (board?.isEncrypted) {
        throw new SpiderBlockedSendError(
          this.v2.isLeader(this.currentUserId) ? 'no_key' : 'standby',
          'Spidergram: добавление задач запрещено без шифрования',
        );
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'todo',
          text: 'Добавление пункта в этот список задач нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'todo' : 'standby',
            'Spidergram: добавление задач запрещено без шифрования',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    if (fnName === 'editTodo') {
      const [params] = args as unknown as [{ chat: ApiChat; message: ApiMessage; todo: { todo: { title: ApiFormattedText; items: Array<{ id: number; title: ApiFormattedText }>; othersCanAppend?: boolean; othersCanComplete?: boolean } } }];
      const board = params?.chat && params?.message
        ? await this.resolveBoardMeta(params.chat.id, params.message.id)
        : undefined;
      if (board?.boardId && board.boardKind === 'todo') {
        await this.sendEncryptedTodoEdit(params.chat.id, board.boardId, params.todo);
        return { handled: true, response: undefined };
      }
      if (board?.isEncrypted) {
        throw new SpiderBlockedSendError(
          this.v2.isLeader(this.currentUserId) ? 'no_key' : 'standby',
          'Spidergram: редактирование списка задач запрещено без шифрования',
        );
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        const res = await this.requestOpenlyConsent({
          fnName,
          chatId: params.chat.id,
          reason: 'todo',
          text: 'Изменение этого списка задач нельзя зашифровать. Отправить его открыто?',
          fallbackError: new SpiderBlockedSendError(
            this.v2.isLeader(this.currentUserId) ? 'todo' : 'standby',
            'Spidergram: редактирование списка задач запрещено без шифрования',
          ),
        });
        if (res === 'cancelled') return { handled: true, response: undefined };
        return { handled: false, args };
      }
    }

    if (fnName === 'pinMessage') {
      const [params] = args as unknown as [{ chat?: ApiChat; messageId?: number }];
      if (params?.chat && params.messageId !== undefined && isRelayUiMessageId(params.messageId)) {
        this.toast('Spidergram: сообщение из запасного канала нельзя закрепить до доставки в Telegram');
        return { handled: true, response: undefined };
      }
    }

    if (fnName === 'deleteMessages') {
      const [params] = args as unknown as [{ chat: ApiChat; messageIds: number[]; shouldDeleteForAll?: boolean }];
      if (params?.chat && params.messageIds?.length) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const forAll = isWebChannelChatId(params.chat.id) || Boolean(params.shouldDeleteForAll);
        const relayIds = params.messageIds.filter((id) => isRelayUiMessageId(id));
        const tgIds = params.messageIds.filter((id) => !isRelayUiMessageId(id));

        // Resolve wireIds for ALL deleted encrypted messages BEFORE removing them from archive
        const tgWireById = new Map<number, string>();
        for (const id of tgIds) {
          const hex = await this.resolveWireHexForMsg(params.chat.id, dialogId, id);
          if (hex) tgWireById.set(id, hex);
        }
        const relayWireHexes: string[] = [];
        for (const lid of relayIds) {
          const hex = this.msgToWireId.get(`${params.chat.id}:${lid}`);
          if (hex) relayWireHexes.push(hex);
        }

        const allWireHexes = [...relayWireHexes, ...tgWireById.values()];
        if (this.currentUserId !== 0n && tgIds.length > 0) {
          void this.archive.deleteByMsgIds(this.currentUserId, dialogId !== 0n ? dialogId : undefined, tgIds);
        }
        if (this.currentUserId !== 0n && allWireHexes.length > 0) {
          void this.archive.deleteByWireHexes(this.currentUserId, allWireHexes);
        }

        const target = dialogId !== 0n ? this.relay.activeSendTarget(this.currentUserId, dialogId) : undefined;
        const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
        const wireBytes = allWireHexes
          .map((hex) => fromHex(hex))
          .filter((b): b is Uint8Array => Boolean(b && b.length === 16));

        const handledLocallyIds = [...relayIds];
        let remainingTgIds = tgIds;
        if (!this.telegramConnected && tgIds.length > 0) {
          // B11: Persist offline Telegram deletion on disk with the exact shouldDeleteForAll choice
          await this.enqueuePendingTelegramDelete(this.currentUserId, params.chat, tgIds, Boolean(params.shouldDeleteForAll));
          for (const id of tgIds) handledLocallyIds.push(id);
          remainingTgIds = [];
        }

        // Only broadcast RELAY_TYPE_DELETE when deleting for everyone (never on local-only delete!)
        if (forAll && target && deviceId && wireBytes.length > 0) {
          const flat = new Uint8Array(wireBytes.length * 16);
          wireBytes.forEach((b, i) => flat.set(b, i * 16));
          const sendPromise = this.relay.sendItem(target, {
            type: RELAY_TYPE_DELETE,
            flags: 0,
            userId: this.currentUserId,
            deviceId,
            date: BigInt(this.v2.serverNowSeconds()),
            topicId: 0n,
            replyTo: 0,
            envelope: flat,
          });
          if (relayIds.length > 0 || !this.telegramConnected) {
            await sendPromise.catch(() => undefined);
          } else {
            void sendPromise.catch(() => undefined);
          }
        }

        if (handledLocallyIds.length > 0) {
          this.emitUpdate?.({
            '@type': 'deleteMessages',
            chatId: params.chat.id,
            ids: handledLocallyIds,
          });
          if (remainingTgIds.length === 0) {
            return { handled: true, response: undefined };
          }
          const nextArgs = [{ ...params, messageIds: remainingTgIds }] as unknown as MethodArgs<T>;
          return { handled: false, args: nextArgs };
        }
      }
    }

    if (fnName === 'deleteHistory') {
      const [params] = args as unknown as [{ chat?: ApiChat }];
      if (params?.chat && this.currentUserId !== 0n) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        if (dialogId !== 0n) {
          void this.archive.deleteDialog(this.currentUserId, dialogId);
        }
      }
    }

    if (fnName === 'deleteParticipantHistory') {
      const [params] = args as unknown as [{ chat?: ApiChat; peer?: ApiPeer }];
      if (params?.chat && params?.peer && this.currentUserId !== 0n) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const senderId = safeToSpiderDialogId(params.peer.id);
        if (dialogId !== 0n && senderId !== 0n) {
          void this.archive.deleteBySender(this.currentUserId, dialogId, senderId);
        }
      }
    }

    if (fnName === 'sendReaction') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number; reactions?: ApiReaction[] }];
      if (params?.chat && isRelayUiMessageId(params.messageId)) {
        await this.sendRelayReactionsForMessage(params.chat.id, params.messageId, params.reactions ?? []);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.currentUserId !== 0n) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const wireHex = await this.resolveWireHexForMsg(params.chat.id, dialogId, params.messageId);
        const target = wireHex && dialogId !== 0n
          ? this.relay.activeSendTarget(this.currentUserId, dialogId)
          : undefined;
        if (wireHex && target) {
          const rxList = params.reactions ?? [];
          const mapped: RelayReaction[] = rxList.map((r) => (
            r.type === 'custom' && 'documentId' in r && r.documentId
              ? { document: BigInt(r.documentId) }
              : { emoji: r.type === 'emoji' ? (r.emoticon || '👍') : '👍', document: 0n }
          ));
          const rw = fromHex(wireHex);
          if (rw && rw.length === 16) {
            if (!this.telegramConnected) {
              await this.relay.sendReactions(target, 0n, rw, mapped);
              this.emitUpdate?.({
                '@type': 'updateMessageReactions',
                chatId: params.chat.id,
                id: params.messageId,
                reactions: {
                  results: rxList.map((reaction, idx) => ({ reaction, count: 1, chosenOrder: idx })),
                },
              });
              return { handled: true, response: undefined };
            }
            void this.relay.sendReactions(target, 0n, rw, mapped).catch(() => undefined);
          }
        }
      }
      // v2.4 SpiderTags: local Saved Messages reaction tags without Premium
      if (params?.chat && !this.isCurrentUserPremium && this.currentUserId !== 0n && params.chat.id === this.currentUserId.toString()) {
        const keys = (params.reactions ?? [])
          .map((r) => reactionToTagKey(r as { type: string; emoticon?: string; documentId?: string }))
          .filter((k): k is string => Boolean(k));
        const stored = await this.tags.setMessageTags(this.currentUserId, params.messageId, keys);
        this.emitUpdate?.({
          '@type': 'updateMessageReactions',
          chatId: params.chat.id,
          id: params.messageId,
          reactions: {
            areTags: true,
            results: stored.map((k) => {
              const rx = tagKeyToReaction(k)!;
              return { reaction: rx, count: 1, chosenOrder: 0 };
            }),
          },
        });
        return { handled: true, response: undefined };
      }
      // Stage 2 SpiderNotes: premium/multi reactions in ordinary chats for Spidergram peers without Premium
      if (params?.chat && !this.isCurrentUserPremium && this.currentUserId !== 0n && this.circle.isEnabled()
        && !this.msgMeta.get(`${params.chat.id}:${params.messageId}`)?.encrypted) {
        const rxList = params.reactions ?? [];
        const hasPremiumReaction = rxList.some((r) => r.type === 'custom') || rxList.length > 1;
        if (hasPremiumReaction) {
          const msg = this.plainMessages.get(`${params.chat.id}:${params.messageId}`);
          const about = msg ? this.buildMessageAbout(msg, params.chat) : undefined;
          if (about) {
            const relayRx: RelayReaction[] = rxList.slice(0, 3).map((r) => (
              r.type === 'custom'
                ? { document: BigInt(r.documentId) }
                : { emoji: r.type === 'emoji' ? r.emoticon : '❤️', document: 0n }
            ));
            await this.circle.sendNoteForMessage(
              this.currentUserId,
              about,
              NOTE_KIND_REACTION,
              packRelayReactions(relayRx),
            );
            this.applyNotesToMessage(msg!, params.chat);
            if (msg!.reactions) {
              this.emitUpdate?.({
                '@type': 'updateMessageReactions',
                chatId: params.chat.id,
                id: params.messageId,
                reactions: msg!.reactions,
              });
            }
            return { handled: true, response: undefined };
          }
        }
      }
    }

    // Stage 2 SpiderLook: emoji status without Premium via SpiderCircle
    if (fnName === 'updateEmojiStatus' && !this.isCurrentUserPremium && this.currentUserId !== 0n && this.circle.isEnabled()) {
      const [params] = args as unknown as [{ emojiStatus?: { documentId?: string; until?: number } }];
      const docId = params?.emojiStatus?.documentId ? BigInt(params.emojiStatus.documentId) : 0n;
      await this.setOwnSpiderLook({
        status: docId,
        until: params?.emojiStatus?.until || 0,
      });
      return { handled: true, response: true };
    }

    // Stage 2 SpiderWalls: mutual wallpaper note in private chats without Premium
    if (fnName === 'setShareTheme' && !this.isCurrentUserPremium && this.currentUserId !== 0n && this.circle.isEnabled()) {
      const [params] = args as unknown as [{ chat?: ApiChat; themeSlug?: string }];
      if (params?.chat && safeToSpiderDialogId(params.chat.id) > 0n) {
        const lastMsg = Array.from(this.plainMessages.values())
          .filter((m) => m.chatId === params.chat!.id)
          .sort((a, b) => b.id - a.id)[0];
        const about = lastMsg ? this.buildMessageAbout(lastMsg, params.chat) : undefined;
        if (about) {
          void this.circle.sendNoteForMessage(
            this.currentUserId,
            about,
            NOTE_KIND_WALLPAPER,
            packWallpaperNote(Boolean(params.themeSlug)),
          );
        }
      }
    }

    if (fnName === 'fetchSavedReactionTags' && !this.isCurrentUserPremium && this.currentUserId !== 0n) {
      const list = this.tags.listAllTags(this.currentUserId);
      return {
        handled: true,
        response: {
          hash: '0',
          tags: list.map((item) => ({
            reaction: tagKeyToReaction(item.key)!,
            count: item.count,
            title: item.title,
          })),
        },
      };
    }

    if (fnName === 'updateSavedReactionTag' && !this.isCurrentUserPremium && this.currentUserId !== 0n) {
      const [params] = args as unknown as [{ reaction: ApiReaction; title?: string }];
      const key = params?.reaction ? reactionToTagKey(params.reaction as { type: string; emoticon?: string; documentId?: string }) : undefined;
      if (key) {
        await this.tags.setTagTitle(this.currentUserId, key, params.title || '');
        return { handled: true, response: true };
      }
    }

    // v2.4 SpiderFolders: >10 chat folders stored locally (IDs >= 1000)
    if (fnName === 'editChatFolder' && this.currentUserId !== 0n) {
      const [params] = args as unknown as [{ id: number; folderUpdate: ApiChatFolder }];
      const isLocal = params && (isSpiderLocalFolderId(params.id) || (!this.isCurrentUserPremium && this.serverFolderCount >= 10 && params.id > 10));
      if (isLocal && params.folderUpdate) {
        const saved = await this.folders.saveLocalFolder(this.currentUserId, params.folderUpdate as unknown as LocalFolderRecord);
        this.emitUpdate?.({
          '@type': 'updateChatFolder',
          id: saved.id,
          folder: saved as unknown as ApiChatFolder,
        });
        return { handled: true, response: undefined };
      }
    }

    if (fnName === 'deleteChatFolder' && this.currentUserId !== 0n) {
      const [id] = args as unknown as [number];
      if (isSpiderLocalFolderId(id)) {
        await this.folders.deleteLocalFolder(this.currentUserId, id);
        this.emitUpdate?.({
          '@type': 'updateChatFolder',
          id,
          folder: undefined,
        });
        return { handled: true, response: undefined };
      }
    }

    if (fnName === 'sortChatFolders' && this.currentUserId !== 0n) {
      const [ids] = args as unknown as [number[]];
      if (Array.isArray(ids) && ids.some((id) => isSpiderLocalFolderId(id))) {
        await this.folders.setFolderOrder(this.currentUserId, ids);
        const serverOnly = ids.filter((id) => !isSpiderLocalFolderId(id));
        if (serverOnly.length === 0) return { handled: true, response: undefined };
        return { handled: false, args: [serverOnly] as unknown as MethodArgs<T> };
      }
    }

    // v2.4 SpiderGifs: archive every saved GIF locally beyond Telegram's 200 cap
    if (fnName === 'saveGif' && this.currentUserId !== 0n) {
      const [params] = args as unknown as [{ gif?: ApiVideo; shouldUnsave?: boolean }];
      if (params?.gif) {
        if (params.shouldUnsave) {
          void this.gifs.removeGif(this.currentUserId, params.gif.id);
        } else {
          void this.gifs.saveGif(this.currentUserId, params.gif as unknown as Record<string, unknown>);
        }
      }
    }

    if (fnName === 'sendMessageAction') {
      const [params] = args as unknown as [{ peer: ApiPeer; threadId?: number | string; action: { type: string } }];
      if (params?.peer) {
        const dialogId = safeToSpiderDialogId(params.peer.id);
        if (this.ghost.shouldHideForChat(this.currentUserId, dialogId, GHOST_TYPING)) {
          return { handled: true, response: undefined };
        }
        const relayTarget = this.relay.activeSendTarget(this.currentUserId, dialogId);
        if (relayTarget && !this.telegramConnected) {
          const topicId = params.threadId && Number(params.threadId) > 0 ? BigInt(Number(params.threadId)) : 0n;
          void this.relay.sendLive(relayTarget, params.action.type === 'cancel' ? 0 : 1, topicId);
          return { handled: true, response: undefined };
        }
      }
    }

    if (fnName === 'saveDraft') {
      const [params] = args as unknown as [{
        chat: ApiChat;
        threadId?: number | string;
        draft?: {
          text?: ApiFormattedText;
          richMessage?: MethodArgs<'sendMessage'>[0]['richMessage'];
          replyInfo?: ApiInputReplyInfo;
          suggestedPostInfo?: unknown;
          effectId?: string;
        };
      }];
      if (params?.chat && params.draft) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const tid = params.threadId && Number(params.threadId) > 0 ? BigInt(Number(params.threadId)) : 0n;
        const mustEncrypt = this.shouldBlockPlaintext(params.chat.id, tid);
        const isV2 = this.v2.isV2ChatSync(this.currentUserId, dialogId);
        const isLeader = this.v2.isLeader(this.currentUserId);
        const v1Key = (isV2 || !isLeader) ? undefined : this.getEffectiveSendingKey(this.currentUserId, dialogId, tid);
        const encryptDraft = isV2 || Boolean(v1Key) || mustEncrypt;
        const quotesEnc = !encryptDraft
          && params.draft.replyInfo?.type === 'message'
          && await this.quotesEncryptedMessageAsync(this.currentUserId, params.chat.id, params.draft.replyInfo);
        const strippedReply = (encryptDraft || quotesEnc)
          ? (params.draft.replyInfo?.type === 'ephemeral' && encryptDraft
            ? undefined
            : this.stripSensitiveReplyFields(params.draft.replyInfo))
          : params.draft.replyInfo;

        const hasText = Boolean(params.draft.text?.text);
        const hasRich = Boolean(params.draft.richMessage);
        if ((hasText || hasRich) && encryptDraft) {
          if (!isLeader) {
            return { handled: true, response: undefined };
          }
          const extras: SpiderExtras = {};
          let plainText = params.draft.text?.text || '';
          let tlEntities = apiEntitiesToTl(params.draft.text?.entities);
          if (params.draft.richMessage) {
            const richRaw = encodeRichMessageSafe(params.draft.richMessage);
            if (!richRaw) {
              return { handled: true, response: undefined };
            }
            extras.richRaw = richRaw;
            if (!plainText) {
              plainText = richMessageToPlainFallback(params.draft.richMessage.blocks);
              tlEntities = [];
            }
          }
          const body = packBody(plainText, tlEntities, undefined, extras);
          let wire: string | undefined;
          if (isV2 || (!v1Key && this.v2.hasLiveV2EpochsSync(this.currentUserId, dialogId))) {
            wire = this.v2.sealDraftSync(this.currentUserId, dialogId, body);
          } else if (v1Key) {
            wire = sealEnvelope(
              v1Key.aeadKey, v1Key.keyId, CONTEXT_DRAFT, wireChatId(this.currentUserId, dialogId),
              this.currentUserId, body, false, this.auto.canPackChat(this.currentUserId, dialogId),
            );
          }
          if (!wire) {
            return { handled: true, response: undefined };
          }
          const nextParams = {
            ...params,
            draft: {
              ...params.draft,
              text: { text: wire },
              richMessage: undefined,
              suggestedPostInfo: undefined,
              effectId: undefined,
              replyInfo: strippedReply,
            },
          };
          return { handled: false, args: [nextParams] as unknown as MethodArgs<T> };
        }
        if (!v1Key && !isV2 && mustEncrypt) {
          return { handled: true, response: undefined };
        }
        if (encryptDraft && (params.draft.suggestedPostInfo || params.draft.effectId || strippedReply !== params.draft.replyInfo)) {
          const nextParams = {
            ...params,
            draft: {
              ...params.draft,
              richMessage: undefined,
              suggestedPostInfo: undefined,
              effectId: undefined,
              replyInfo: strippedReply,
            },
          };
          return { handled: false, args: [nextParams] as unknown as MethodArgs<T> };
        }
        if (strippedReply !== params.draft.replyInfo) {
          const nextParams = {
            ...params,
            draft: { ...params.draft, replyInfo: strippedReply },
          };
          return { handled: false, args: [nextParams] as unknown as MethodArgs<T> };
        }
      }
    }

    return { handled: false, args };
  }

  private rememberMediaDescriptor(key: string, desc: SpiderMediaDescriptor): void {
    this.mediaDescriptorByMsgKey.delete(key);
    this.mediaDescriptorByMsgKey.set(key, desc);
    if (this.mediaDescriptorByMsgKey.size > 512) {
      const oldest = this.mediaDescriptorByMsgKey.keys().next().value;
      if (oldest !== undefined) this.mediaDescriptorByMsgKey.delete(oldest);
    }
  }

  private quotesEncryptedMessage(
    chatId: string,
    replyInfo?: { type?: string; replyToMsgId?: number; replyToPeerId?: string },
  ): boolean {
    if (!replyInfo || !replyInfo.replyToMsgId) return false;
    const refChat = replyInfo.replyToPeerId || chatId;
    return Boolean(this.msgMeta.get(`${refChat}:${replyInfo.replyToMsgId}`)?.encrypted);
  }

  private async quotesEncryptedMessageAsync(
    ownerUid: bigint,
    chatId: string,
    replyInfo?: { type?: string; replyToMsgId?: number; replyToPeerId?: string },
  ): Promise<boolean> {
    if (!replyInfo || !replyInfo.replyToMsgId) return false;
    if (this.quotesEncryptedMessage(chatId, replyInfo)) return true;
    const refChat = replyInfo.replyToPeerId || chatId;
    if (isRelayUiMessageId(replyInfo.replyToMsgId)) return true;
    if (this.msgToWireId.has(`${refChat}:${replyInfo.replyToMsgId}`)) return true;
    const refDialog = safeToSpiderDialogId(refChat);
    if (ownerUid !== 0n && refDialog !== 0n && Number.isInteger(replyInfo.replyToMsgId) && replyInfo.replyToMsgId > 0) {
      const rec = await this.archive.findByDialogMsg(ownerUid, refDialog, replyInfo.replyToMsgId).catch(() => undefined);
      if (rec) return true;
    }
    return false;
  }

  private stripSensitiveReplyFields<T extends ApiInputReplyInfo | undefined>(replyInfo: T): T {
    if (!replyInfo || replyInfo.type !== 'message') return replyInfo;
    if (replyInfo.quoteText || replyInfo.quoteRich || replyInfo.quoteOffset !== undefined
      || replyInfo.todoItemId !== undefined || replyInfo.pollOption !== undefined) {
      return {
        ...replyInfo,
        quoteText: undefined,
        quoteRich: undefined,
        quoteOffset: undefined,
        todoItemId: undefined,
        pollOption: undefined,
      } as T;
    }
    return replyInfo;
  }

  private async isMessageEncryptedOnDisk(
    ownerUid: bigint,
    webChatId: string,
    msg: Partial<ApiMessage> | undefined,
  ): Promise<{ encrypted: boolean; record?: SpiderArchiveRecord }> {
    if (!webChatId || !msg) return { encrypted: false };
    const dialogId = safeToSpiderDialogId(webChatId);
    const isRelay = msg.id !== undefined && isRelayUiMessageId(msg.id);
    const wireHex = msg.id !== undefined ? this.msgToWireId.get(`${webChatId}:${msg.id}`) : undefined;
    let record: SpiderArchiveRecord | undefined;
    if (ownerUid !== 0n && !msg.isScheduled) {
      if (wireHex) {
        record = await this.archive.get(ownerUid, wireHex).catch(() => undefined);
      } else if (msg.id !== undefined && Number.isInteger(msg.id) && msg.id > 0 && dialogId !== 0n) {
        record = await this.archive.findByDialogMsg(ownerUid, dialogId, msg.id).catch(() => undefined);
      }
    }
    const inLater = Boolean(msg.isScheduled && msg.id !== undefined && dialogId !== 0n && this.later.find(dialogId, msg.id));
    const encrypted = this.isMessageEncrypted(webChatId, msg) || isRelay || Boolean(wireHex) || Boolean(record) || inLater;
    return { encrypted, record };
  }

  private async resolveBoardMeta(
    webChatId: string,
    msgId: number,
  ): Promise<{ boardId?: bigint; boardKind?: 'poll' | 'todo'; isEncrypted: boolean }> {
    const meta = this.msgMeta.get(`${webChatId}:${msgId}`);
    if (meta?.boardId && meta.boardKind) {
      return { boardId: meta.boardId, boardKind: meta.boardKind, isEncrypted: true };
    }
    const dialogId = safeToSpiderDialogId(webChatId);
    const wireHex = this.msgToWireId.get(`${webChatId}:${msgId}`);
    let record: SpiderArchiveRecord | undefined;
    if (this.currentUserId !== 0n) {
      if (wireHex) {
        record = await this.archive.get(this.currentUserId, wireHex).catch(() => undefined);
      } else if (Number.isInteger(msgId) && msgId > 0 && dialogId !== 0n) {
        record = await this.archive.findByDialogMsg(this.currentUserId, dialogId, msgId).catch(() => undefined);
      }
    }
    if (record && (record.flags & ARCHIVE_FLAG_IS_MEDIA) === 0) {
      try {
        const { extras } = unpackBody(record.body);
        const wChat = wireChatId(this.currentUserId, dialogId);
        if (extras.poll) {
          const boardId = this.boards.registerPoll(
            this.currentUserId, dialogId, wChat, record.senderId, record.date, extras.poll,
          );
          this.boardToMessage.set(boardId.toString(), {
            chatId: webChatId, msgId, isCreator: record.senderId === this.currentUserId, kind: 'poll',
          });
          return { boardId, boardKind: 'poll', isEncrypted: true };
        }
        if (extras.todo) {
          const boardId = this.boards.registerTasks(
            this.currentUserId, dialogId, wChat, record.senderId, record.date, extras.todo,
          );
          this.boardToMessage.set(boardId.toString(), {
            chatId: webChatId, msgId, isCreator: record.senderId === this.currentUserId, kind: 'todo',
          });
          return { boardId, boardKind: 'todo', isEncrypted: true };
        }
      } catch {
        // Ignore malformed archive body
      }
    }
    return { isEncrypted: Boolean(meta?.encrypted || record || isRelayUiMessageId(msgId)) };
  }

  private checkScheduledTooFarWarning(webChatId: string, dialogId: bigint, scheduledAt?: number): void {
    if (!scheduledAt || this.currentUserId === 0n) return;
    if (!this.v2.isV2ChatSync(this.currentUserId, dialogId) && !this.v2.hasLiveV2EpochsSync(this.currentUserId, dialogId)) {
      return;
    }
    const nowSec = this.v2.serverNowSeconds();
    if (scheduledAt - nowSec > V2_SCHEDULED_WARN_SECONDS) {
      this.scheduledWarningByChat.set(webChatId, V2_TEXT_SCHEDULED_TOO_FAR);
      this.notifyUi();
    } else if (this.scheduledWarningByChat.has(webChatId)) {
      this.scheduledWarningByChat.delete(webChatId);
      this.notifyUi();
    }
  }

  /** Returns an error that says whether the message was queued. */
  private queuePendingV2Send(
    code: string, dialogId: bigint, args: MethodArgs<'sendMessage'> | undefined, retries: number,
  ): SpiderBlockedSendError {
    if (!args || retries >= 3) return new SpiderBlockedSendError(code, TEXT_KEY_NOT_READY);
    let list = this.pendingV2SendsByDialog.get(dialogId);
    if (!list) {
      list = [];
      this.pendingV2SendsByDialog.set(dialogId, list);
    }
    if (list.length >= 20) void this.keepRefused('sendMessage', list.shift()!.args, TEXT_KEY_NOT_READY);
    list.push({ args, retries });
    return new SpiderBlockedSendError(
      code, code === V2_MEMBER_CHECK ? V2_TEXT_MEMBER_CHECK : V2_TEXT_KEYS_PENDING, true,
    );
  }

  private async retryPendingV2Sends(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid !== this.currentUserId || !this.rawCallApi) return;
    const pending = this.pendingV2SendsByDialog;
    const queued = pending.get(dialogId);
    if (!queued || queued.length === 0) return;
    pending.delete(dialogId);
    const isSameAccount = () => ownerUid === this.currentUserId && pending === this.pendingV2SendsByDialog;
    for (const item of queued) {
      if (!isSameAccount()) return;
      let isHandedOver = false; // Telegram's own failures are shown by the app
      try {
        const retryArgs = [
          { ...item.args[0], shouldKeepDraft: true },
          ...item.args.slice(1),
        ] as MethodArgs<'sendMessage'>;
        const pre = await this.interceptSendMessage(retryArgs, item.retries + 1);
        if (!isSameAccount()) return;
        if (!pre.handled) {
          isHandedOver = true;
          const res = await this.rawCallApi('sendMessage', ...pre.args);
          await this.afterCallApi('sendMessage', pre.args, res);
          pre.afterSend?.();
        }
      } catch (err) {
        const isQueued = err instanceof SpiderBlockedSendError && err.isQueued;
        if (!isHandedOver && !isQueued && isSameAccount()) {
          const isOurs = err instanceof Error && err.message.startsWith('Spidergram');
          await this.keepRefused('sendMessage', item.args, isOurs ? err.message : TEXT_KEY_NOT_READY);
        }
      }
    }
  }

  /**
   * Resolves active send mode for a chat/topic under the strict explicit-only plaintext law.
   * For v2 chats (or chats with live v2 epochs), calls ensureEpochForSend() and NEVER falls back to v1!
   */
  private async resolveSendMode(
    ownerUid: bigint,
    webChatId: string,
    dialogId: bigint,
    topicId: bigint,
    argsForRetry?: MethodArgs<'sendMessage'>,
    retryCount = 0,
  ): Promise<
    | { mode: 'plain' }
    | { mode: 'v2'; dialogId: bigint }
    | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey }
  > {
    await this.ensureLoaded();
    await this.v2.ensureAccountLoaded(ownerUid);
    const pendingMig = this.pendingSupergroupMigrations.get(`${ownerUid}:${dialogId}`);
    if (pendingMig) {
      await pendingMig.catch(() => undefined);
    }
    const isLeader = this.v2.isLeader(ownerUid);
    if (!isLeader) {
      await this.reloadSharedStoresFromDisk(ownerUid).catch(() => undefined);
    }
    await this.waitForSavedState(ownerUid);
    if (ownerUid === 0n || ownerUid !== this.currentUserId) {
      throw new SpiderBlockedSendError('no_account', TEXT_ACCOUNT_LOADING);
    }
    if (this.isExplicitlyPlain(ownerUid, dialogId, topicId)) {
      return { mode: 'plain' };
    }
    if (!isLeader) {
      throw new SpiderBlockedSendError('standby', this.standbyText(ownerUid));
    }
    const isV2 = this.v2.isV2ChatSync(ownerUid, dialogId);
    const hasV2Epochs = this.v2.hasLiveV2EpochsSync(ownerUid, dialogId);
    if (isV2 || hasV2Epochs) {
      const ready = await this.v2.ensureEpochForSend(ownerUid, dialogId);
      if (ready === 'SENDABLE') {
        return { mode: 'v2', dialogId };
      }
      if (ready === 'MEMBER_CHECK') {
        throw this.queuePendingV2Send(V2_MEMBER_CHECK, dialogId, argsForRetry, retryCount);
      }
      if (ready === 'KEYS_PENDING') {
        throw this.queuePendingV2Send('keys_pending', dialogId, argsForRetry, retryCount);
      }
      if (!this.v2.hasTrustedOtherUserDeviceSync(ownerUid, dialogId)) {
        throw new SpiderBlockedSendError('no_key', 'Spidergram: в этом чате нет подтверждённых устройств');
      }
      throw new SpiderBlockedSendError('no_key', 'Spidergram: ключ шифрования для этого чата ещё не получен');
    }
    const v1Key = this.getEffectiveSendingKey(ownerUid, dialogId, topicId);
    if (v1Key && this.v2.isMemberCheck(ownerUid, dialogId)) {
      throw this.queuePendingV2Send(V2_MEMBER_CHECK, dialogId, argsForRetry, retryCount);
    }
    if (v1Key) {
      return { mode: 'v1', dialogId, key: v1Key };
    }
    if (this.shouldBlockPlaintext(webChatId, topicId)) {
      if (this.v2.isV2ChatSync(ownerUid, dialogId) && !this.v2.hasTrustedOtherUserDeviceSync(ownerUid, dialogId)) {
        throw new SpiderBlockedSendError('no_key', 'Spidergram: в этом чате нет подтверждённых устройств');
      }
      throw new SpiderBlockedSendError('no_key', 'Spidergram: ключ шифрования для этого чата ещё не получен');
    }
    return { mode: 'plain' };
  }

  /** Seals one outgoing payload using either v2 (atomic single-tx chain + archive + sent_cache) or legacy v1. */
  private async sealOutgoingPayload(
    ownerUid: bigint,
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    context: number,
    body: Uint8Array,
    isMedia: boolean,
    opts: {
      viewOnce?: boolean;
      isScheduled?: boolean;
      cacheKey?: string;
      arcCtx?: V2ArchiveWriteContext;
    } = {},
  ): Promise<{ wire: string; usedV2: boolean; relayTarget?: RelayBoxTarget; archiveAlreadyWritten: boolean }> {
    if (sendTarget.mode === 'v2') {
      const res = await this.v2.sendMessage(
        ownerUid,
        sendTarget.dialogId,
        context,
        body,
        isMedia,
        Boolean(opts.viewOnce),
        opts.cacheKey,
        opts.isScheduled ? undefined : opts.arcCtx,
      );
      if (!res?.wire) {
        throw new SpiderBlockedSendError(
          res?.error === V2_MEMBER_CHECK ? V2_MEMBER_CHECK : 'keys_pending', TEXT_KEY_NOT_READY,
        );
      }
      return {
        wire: res.wire,
        usedV2: true,
        relayTarget: this.relay.activeSendTarget(ownerUid, sendTarget.dialogId),
        archiveAlreadyWritten: !opts.viewOnce && !opts.isScheduled,
      };
    }
    const canPack = this.auto.canPackChat(ownerUid, sendTarget.dialogId);
    const wChat = wireChatId(ownerUid, sendTarget.dialogId);
    const wire = sealEnvelope(
      sendTarget.key.aeadKey,
      sendTarget.key.keyId,
      context,
      wChat,
      ownerUid,
      body,
      isMedia,
      canPack,
    );
    return {
      wire,
      usedV2: false,
      relayTarget: this.relay.activeSendTarget(ownerUid, sendTarget.dialogId),
      archiveAlreadyWritten: false,
    };
  }

  private getKnownUser(id: string): ApiUser | undefined {
    return this.knownUsers.get(id) ?? this.peerLookup?.getUser(id);
  }

  private getKnownChatByWebId(webId: string): ApiChat | undefined {
    const peer = this.knownPeers.get(webId);
    if (peer && 'title' in peer) return peer;
    return this.peerLookup?.getChat(webId);
  }

  private resolveUserDisplayName(uidStr: string, fromChat: ApiChat): string {
    const user = this.getKnownUser(uidStr);
    if (user) {
      if (user.type === 'userTypeDeleted') return 'Удалённый аккаунт';
      const full = `${user.firstName || ''} ${user.lastName || ''}`.trim();
      if (full) return full;
      const uname = user.usernames?.find((u) => u.isActive)?.username || user.usernames?.[0]?.username;
      if (uname) return `@${uname.replace(/^@/, '')}`;
      return 'Пользователь';
    }
    if (uidStr === this.currentUserId.toString() && this.currentUserDisplayName) {
      return this.currentUserDisplayName;
    }
    const chat = (fromChat.id === uidStr ? fromChat : undefined) ?? this.getKnownChatByWebId(uidStr);
    if (chat?.title) {
      if (looksLikePhoneTitle(chat.title)) {
        const uname = chat.usernames?.find((u) => u.isActive)?.username || chat.usernames?.[0]?.username;
        return uname ? `@${uname.replace(/^@/, '')}` : 'Пользователь';
      }
      return chat.title;
    }
    return '';
  }

  private resolveChatPublicUsername(dialogId: bigint, fromChat: ApiChat): string | undefined {
    const pick = (chat: ApiChat | undefined): string | undefined => {
      const raw = chat?.usernames?.find((u) => u.isActive)?.username || chat?.usernames?.[0]?.username;
      const clean = raw?.replace(/^@/, '');
      return isSpiderForwardUsername(clean) ? clean : undefined;
    };
    if (safeToSpiderDialogId(fromChat.id) === dialogId) {
      const u = pick(fromChat);
      if (u) return u;
    }
    const candidates = new Set<string>();
    const mapped = this.dialogToWebChat.get(`${this.currentUserId}:${dialogId}`);
    if (mapped) candidates.add(mapped);
    candidates.add(dialogId.toString());
    candidates.add(spiderDialogIdToWebChatId(dialogId, true));
    for (const cid of candidates) {
      const u = pick(this.getKnownChatByWebId(cid));
      if (u) return u;
    }
    return undefined;
  }

  private resolveChatDisplayTitle(dialogId: bigint, fromChat: ApiChat): string {
    if (safeToSpiderDialogId(fromChat.id) === dialogId && fromChat.title) {
      return fromChat.title;
    }
    const candidates = new Set<string>();
    const mapped = this.dialogToWebChat.get(`${this.currentUserId}:${dialogId}`);
    if (mapped) candidates.add(mapped);
    candidates.add(dialogId.toString());
    candidates.add(spiderDialogIdToWebChatId(dialogId, true));
    for (const cid of candidates) {
      const chat = this.getKnownChatByWebId(cid);
      if (chat?.title) return chat.title;
    }
    return '';
  }

  private getKnownUserForwardPrivacy(
    uidStr: string,
  ): { status: 'known_private'; privateForwardName: string } | { status: 'known_open' } | { status: 'unknown' } {
    const cached = this.knownUserFullInfo.get(uidStr);
    if (cached) {
      if (cached.privateForwardName) {
        return { status: 'known_private', privateForwardName: cached.privateForwardName };
      }
      return { status: 'known_open' };
    }
    const fromGlobal = this.peerLookup?.getUserFullInfo(uidStr);
    if (fromGlobal) {
      if (fromGlobal.privateForwardName) {
        return { status: 'known_private', privateForwardName: fromGlobal.privateForwardName };
      }
      // `common_chats_count` is a required non-optional TL field of `userFull`, so its presence
      // proves a full `UserFull` response was loaded rather than a partial local patch.
      if (typeof fromGlobal.commonChatsCount === 'number') {
        return { status: 'known_open' };
      }
    }
    return { status: 'unknown' };
  }

  private async tryFetchUserFullPrivacy(uidStr: string, fromChat: ApiChat): Promise<void> {
    if (!this.rawCallApi || !this.telegramConnected) return;
    const knownUser = this.getKnownUser(uidStr);
    const knownChat = (fromChat.id === uidStr ? fromChat : undefined) ?? this.getKnownChatByWebId(uidStr);
    const accessHash = knownUser?.accessHash ?? knownChat?.accessHash;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const req = this.rawCallApi('fetchFullUser', {
        id: uidStr,
        accessHash,
      }) as Promise<{ user?: ApiUser; fullInfo?: ApiUserFullInfo } | undefined>;
      const res = await Promise.race([
        req.catch(() => undefined),
        new Promise<undefined>((resolve) => {
          timer = setTimeout(() => resolve(undefined), FORWARD_FULL_USER_TIMEOUT_MS);
        }),
      ]);
      if (res?.user) this.processUserObject(res.user);
      if (res?.fullInfo) {
        this.processUserFullInfo(res.user?.id ?? uidStr, res.fullInfo, true);
      }
    } catch {
      // Ignore network errors: unknown privacy falls back to omitting user ID
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private resolveForwardPeer(
    ownerUid: bigint,
    dialogId: bigint,
    isChannelPost: boolean,
  ): { webId: string; known: boolean } {
    if (dialogId > 0n) {
      const webId = dialogId.toString();
      const known = Boolean(this.getKnownUser(webId) || this.getKnownChatByWebId(webId));
      return { webId, known };
    }
    const basicId = dialogId.toString();
    if (this.getKnownChatByWebId(basicId)) {
      return { webId: basicId, known: true };
    }
    const chanId = spiderDialogIdToWebChatId(dialogId, true);
    if (this.getKnownChatByWebId(chanId)) {
      return { webId: chanId, known: true };
    }
    const mapped = this.dialogToWebChat.get(`${ownerUid}:${dialogId}`);
    if (mapped && this.getKnownChatByWebId(mapped)) {
      return { webId: mapped, known: true };
    }
    return { webId: isChannelPost ? chanId : (mapped ?? chanId), known: false };
  }

  private async buildOutgoingForwardHeader(params: {
    msg: ApiMessage;
    fromChat: ApiChat;
    fromDialogId: bigint;
    toDialogId: bigint;
    toWireChat: bigint;
    noAuthors: boolean;
    privateForwardNameParam?: string;
    attemptedFullFetch: Set<string>;
  }): Promise<SpiderForward> {
    const {
      msg, fromChat, fromDialogId, toDialogId, toWireChat, noAuthors, privateForwardNameParam, attemptedFullFetch,
    } = params;
    const isToSaved = toDialogId === this.currentUserId && fromDialogId !== this.currentUserId;
    const savedPeer = isToSaved ? fromDialogId : 0n;
    const savedId = isToSaved && Number.isInteger(msg.id) && msg.id > 0 ? msg.id : 0;

    if (noAuthors) {
      return {
        fromId: 0n,
        fromName: '',
        date: 0,
        channelPost: 0,
        postAuthor: '',
        target: toWireChat,
        savedPeer,
        savedId,
      };
    }

    let fromId = 0n;
    let fromName = '';
    let date = 0;
    let channelPost = 0;
    let postAuthor = '';

    const old = msg.forwardInfo;
    if (old) {
      const oldWebId = old.fromId || (old.isChannelPost ? old.fromChatId : undefined);
      fromId = oldWebId ? safeToSpiderDialogId(oldWebId) : 0n;
      fromName = old.hiddenUserName || '';
      date = old.date || msg.date || Math.floor(Date.now() / 1000);
      channelPost = old.channelPostId && old.channelPostId > 0
        ? old.channelPostId
        : (old.isChannelPost && old.fromMessageId && old.fromMessageId > 0 ? old.fromMessageId : 0);
      postAuthor = old.postAuthorTitle || '';
    } else {
      if (msg.senderId) {
        fromId = safeToSpiderDialogId(msg.senderId);
      } else if (fromChat.type === 'chatTypeChannel') {
        fromId = fromDialogId;
      } else if (msg.isOutgoing) {
        fromId = this.currentUserId;
      } else {
        fromId = fromDialogId;
      }
      date = msg.date || Math.floor(Date.now() / 1000);
      if (fromChat.type === 'chatTypeChannel' && Number.isInteger(msg.id) && msg.id > 0) {
        channelPost = msg.id;
      }
    }

    if (fromId > 0n) {
      const uidStr = fromId.toString();
      let resolvedName = this.resolveUserDisplayName(uidStr, fromChat) || fromName;
      if (fromId === fromDialogId && privateForwardNameParam) {
        fromId = 0n;
        fromName = privateForwardNameParam;
      } else {
        let privacy = this.getKnownUserForwardPrivacy(uidStr);
        if (privacy.status === 'unknown' && fromId !== this.currentUserId && !attemptedFullFetch.has(uidStr)) {
          attemptedFullFetch.add(uidStr);
          await this.tryFetchUserFullPrivacy(uidStr, fromChat);
          privacy = this.getKnownUserForwardPrivacy(uidStr);
          resolvedName = this.resolveUserDisplayName(uidStr, fromChat) || fromName;
        }
        if (privacy.status === 'known_private') {
          fromId = 0n;
          fromName = privacy.privateForwardName;
        } else if (privacy.status === 'known_open' || fromId === this.currentUserId) {
          fromName = resolvedName;
        } else {
          // Unknown forward-link privacy for another user: omit their user ID so restricted links never leak.
          fromId = 0n;
          fromName = resolvedName || ANONYMOUS_FORWARD_NAME;
        }
      }
    } else if (fromId < 0n) {
      const chatTitle = this.resolveChatDisplayTitle(fromId, fromChat);
      if (chatTitle) fromName = chatTitle;
    }

    let username: string | undefined;
    if (fromId !== 0n) {
      if (fromId > 0n) {
        const user = this.getKnownUser(fromId.toString());
        const rawUname = user?.usernames?.find((u) => u.isActive)?.username || user?.usernames?.[0]?.username;
        const clean = rawUname?.replace(/^@/, '');
        if (isSpiderForwardUsername(clean)) username = clean;
      } else {
        username = this.resolveChatPublicUsername(fromId, fromChat);
      }
      if (!username) {
        const prevOrigin = this.msgMeta.get(messageKey({ chatId: fromChat.id, id: msg.id, isScheduled: msg.isScheduled }))?.forwardOrigin;
        if (prevOrigin && prevOrigin.fromId === fromId && isSpiderForwardUsername(prevOrigin.username)) {
          username = prevOrigin.username;
        }
      }
    }

    if (fromId !== 0n && !fromName && date === 0) {
      date = msg.date || Math.floor(Date.now() / 1000);
    }

    return {
      fromId,
      fromName,
      date,
      channelPost,
      postAuthor,
      target: toWireChat,
      savedPeer,
      savedId,
      ...(username ? { username } : {}),
    };
  }

  private emitOutgoingRelayForwardMessage(params: {
    chat: ApiChat;
    wire: string;
    nowSec: number;
    threadId: bigint;
    objectId?: Uint8Array;
    objectSize?: number;
  }): void {
    const { chat, wire, nowSec, threadId, objectId, objectSize } = params;
    const wid = wireIdHex(wire);
    const uiId = this.allocateChronologicalRelayId(this.currentUserId, chat.id, wid, nowSec);
    const synthMsg: ApiMessage = {
      id: uiId,
      chatId: chat.id,
      date: nowSec,
      isOutgoing: true,
      senderId: this.currentUserId.toString(),
      content: { text: { text: wire } },
      replyInfo: this.buildRestoredReplyInfo(threadId, 0),
    };
    this.decryptApiMessageInPlace(synthMsg, { relayOnly: true, objectId, objectSize });
    this.shownRelayWires.add(`${this.currentUserId}:${wid}`);
    void this.archive.markRelayPlaced(this.currentUserId, wid).catch((err) => {
      this.reportArchiveError(this.currentUserId, 'markRelayPlaced', err);
    });
    this.emitUpdate?.({
      '@type': 'newMessage',
      chatId: chat.id,
      id: uiId,
      message: synthMsg,
    });
  }

  private async interceptForwardMessages(params: {
    fromChat?: ApiChat;
    toChat?: ApiChat;
    toThreadId?: number | string;
    messages?: ApiMessage[];
    isSilent?: boolean;
    scheduledAt?: number;
    noAuthors?: boolean;
    noCaptions?: boolean;
    privateForwardName?: string;
    polls?: Record<string, ApiMessagePoll>;
  }): Promise<void> {
    const {
      fromChat, toChat, toThreadId, messages, isSilent, scheduledAt, noAuthors, noCaptions, privateForwardName, polls,
    } = params;
    if (!fromChat || !toChat || !messages || messages.length === 0 || this.currentUserId === 0n) return;
    if (!this.rawCallApi) {
      throw new Error('Spidergram: невозможно выполнить защищённую пересылку без API');
    }

    const fromDialogId = safeToSpiderDialogId(fromChat.id);
    const toDialogId = safeToSpiderDialogId(toChat.id);
    const threadId = toThreadId && Number(toThreadId) > 0 ? BigInt(Number(toThreadId)) : 0n;
    const isScheduled = Boolean(scheduledAt);

    if (isScheduled && !this.telegramConnected) {
      throw new Error('Spidergram: отложенная пересылка пока требует подключения к Telegram');
    }
    this.checkScheduledTooFarWarning(toChat.id, toDialogId, scheduledAt);

    const targetMode = await this.resolveSendMode(this.currentUserId, toChat.id, toDialogId, threadId);
    const toWireChat = wireChatId(this.currentUserId, toDialogId);

    const attemptedFullFetch = new Set<string>();
    const hasForwardableMedia = (m: ApiMessage) => Boolean(
      m.content.photo || m.content.document || m.content.video
      || m.content.audio || m.content.voice || m.content.sticker,
    );

    // Pre-analyze the entire batch before sending anything
    const analyzed: Array<{
      msg: ApiMessage;
      msgDisk: { encrypted: boolean; record?: SpiderArchiveRecord };
      msgIsEncrypted: boolean;
      kind: 'encrypt' | 'plain_target_pass' | 'openly_unencryptable';
      openlyReason?: SpiderOpenlyReason;
    }> = [];
    for (const msg of messages) {
      const msgDisk = await this.isMessageEncryptedOnDisk(this.currentUserId, fromChat.id, msg);
      const msgIsEncrypted = msgDisk.encrypted;
      const isViewOnce = Boolean(
        msg.content.ttlSeconds
        || this.msgMeta.get(messageKey({ chatId: fromChat.id, id: msg.id, isScheduled: msg.isScheduled }))?.viewOnce,
      );
      if (targetMode.mode === 'plain') {
        if (!msgIsEncrypted) {
          analyzed.push({ msg, msgDisk, msgIsEncrypted: false, kind: 'plain_target_pass' });
          continue;
        }
        if (isViewOnce) {
          throw new SpiderBlockedSendError('media', 'Spidergram: одноразовые сообщения нельзя пересылать');
        }
        if (isUnencryptableForwardContent(msg, polls)) {
          throw new SpiderBlockedSendError('media', 'Spidergram: этот тип сообщения нельзя переслать в зашифрованном виде');
        }
        analyzed.push({ msg, msgDisk, msgIsEncrypted: true, kind: 'encrypt' });
      } else {
        if (isViewOnce) {
          throw new SpiderBlockedSendError('media', 'Spidergram: одноразовые сообщения нельзя пересылать');
        }
        const unsupportedRich = Boolean(msg.content.richMessage && !encodeRichMessageSafe(msg.content.richMessage));
        const hasAnyEncPayload = hasForwardableMedia(msg) || Boolean(msg.content.pollId || msg.content.todo) || Boolean(msg.content.contact)
          || Boolean(msg.content.text?.text) || Boolean(msg.content.richMessage && !unsupportedRich);
        if (isUnencryptableForwardContent(msg, polls) || unsupportedRich || !hasAnyEncPayload) {
          if (msgIsEncrypted) {
            throw new SpiderBlockedSendError('media', 'Spidergram: этот тип сообщения нельзя переслать в зашифрованном виде');
          }
          const openlyReason: SpiderOpenlyReason = msg.content.pollId ? 'poll'
            : msg.content.todo ? 'todo'
              : msg.content.location ? 'live_location'
                : unsupportedRich ? 'rich'
                  : 'media';
          analyzed.push({ msg, msgDisk, msgIsEncrypted: false, kind: 'openly_unencryptable', openlyReason });
          continue;
        }
        analyzed.push({ msg, msgDisk, msgIsEncrypted, kind: 'encrypt' });
      }
    }

    const openItems = analyzed.filter((a) => a.kind === 'openly_unencryptable');
    if (openItems.length > 0) {
      const promptText = openItems.length === 1 && messages.length === 1
        ? 'Это сообщение нельзя зашифровать. Отправить его открыто?'
        : openItems.length === messages.length
          ? `Эти сообщения (${openItems.length}) нельзя зашифровать. Отправить их открыто?`
          : `${openItems.length} из ${messages.length} нельзя зашифровать. Отправить их открыто, а остальные — зашифрованно?`;
      const consent = await this.requestOpenlyConsent({
        fnName: 'forwardMessages',
        chatId: toChat.id,
        reason: openItems[0].openlyReason ?? 'media',
        text: promptText,
        fallbackError: new SpiderBlockedSendError(
          openItems[0].openlyReason ?? 'media',
          'Spidergram: этот тип сообщения нельзя переслать в зашифрованном виде',
        ),
        skipReadyCheck: true,
      });
      if (consent === 'cancelled') return;
    }

    const pendingAlbumSends = new Map<string, Array<Record<string, unknown>>>();
    const flushAlbumGroup = async (groupKey: string) => {
      const batch = pendingAlbumSends.get(groupKey);
      if (!batch || batch.length === 0) return;
      pendingAlbumSends.delete(groupKey);
      await Promise.all(batch.map((sendArgs) => this.rawCallApi!('sendMessage', sendArgs as never)));
    };

    // Pre-assign a fresh album groupId to each contiguous run of 2+ encryptable media messages sharing msg.groupedId
    const albumGroupByIndex = new Map<number, bigint>();
    for (let i = 0; i < analyzed.length; i++) {
      if (analyzed[i].kind !== 'encrypt') continue;
      const origGid = analyzed[i].msg.groupedId;
      if (!origGid || !hasForwardableMedia(analyzed[i].msg)) continue;
      let j = i + 1;
      while (j < analyzed.length && analyzed[j].kind === 'encrypt'
        && analyzed[j].msg.groupedId === origGid && hasForwardableMedia(analyzed[j].msg)) {
        j++;
      }
      if (j - i > 1) {
        const freshGroup = randomAlbumGroupId();
        for (let k = i; k < j; k++) {
          albumGroupByIndex.set(k, freshGroup);
        }
        i = j - 1;
      }
    }

    for (let idx = 0; idx < analyzed.length; idx++) {
      const item = analyzed[idx];
      if (item.kind === 'plain_target_pass' || item.kind === 'openly_unencryptable') {
        const runKind = item.kind;
        const runMsgs: ApiMessage[] = [item.msg];
        while (idx + 1 < analyzed.length && analyzed[idx + 1].kind === runKind) {
          idx++;
          runMsgs.push(analyzed[idx].msg);
        }
        await this.rawCallApi('forwardMessages', {
          ...params,
          polls: undefined,
          messages: runMsgs,
        } as never);
        continue;
      }

      const { msg, msgDisk, msgIsEncrypted } = item;
      let sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey };
      let context = CONTEXT_MESSAGE;

      if (targetMode.mode !== 'plain') {
        sendTarget = targetMode;
      } else {
        // Forwarding an encrypted message into a plain chat (e.g., Saved Messages):
        // keep it sealed under the source chat's key/epoch with CONTEXT_FORWARD (matches Android SpiderForward).
        if (this.v2.isV2ChatSync(this.currentUserId, fromDialogId) || this.v2.hasLiveV2EpochsSync(this.currentUserId, fromDialogId)) {
          if (!this.v2.isLeader(this.currentUserId)) {
            throw new SpiderBlockedSendError('standby', this.standbyText(this.currentUserId));
          }
          const ready = await this.v2.ensureEpochForSend(this.currentUserId, fromDialogId);
          if (ready !== 'SENDABLE') {
            throw new SpiderBlockedSendError(
              ready === 'MEMBER_CHECK' ? V2_MEMBER_CHECK : ready === 'KEYS_PENDING' ? 'keys_pending' : 'no_key',
              ready === 'MEMBER_CHECK' || ready === 'KEYS_PENDING' ? TEXT_KEY_NOT_READY : 'Spidergram: нет ключа исходного чата для защищённой пересылки',
            );
          }
          sendTarget = { mode: 'v2', dialogId: fromDialogId };
        } else {
          await this.waitForSavedState(this.currentUserId);
          const srcKey = this.keyStore.keysForChat(this.currentUserId, fromDialogId)[0];
          if (!srcKey || !this.keyStore.isSaved(this.currentUserId)) {
            throw new Error('Spidergram: нет ключа исходного чата для защищённой пересылки');
          }
          sendTarget = { mode: 'v1', dialogId: fromDialogId, key: srcKey };
        }
        context = CONTEXT_FORWARD;
      }

      const albumGroupId = albumGroupByIndex.get(idx);
      const forwardHeader = await this.buildOutgoingForwardHeader({
        msg,
        fromChat,
        fromDialogId,
        toDialogId,
        toWireChat,
        noAuthors: Boolean(noAuthors),
        privateForwardNameParam: privateForwardName,
        attemptedFullFetch,
      });
      const extras: SpiderExtras = {
        forward: forwardHeader,
        ...(albumGroupId ? { groupId: albumGroupId } : {}),
      };

      const hasMedia = hasForwardableMedia(msg);
      let plainText = (hasMedia && noCaptions) ? '' : (msg.content.text?.text || '');
      let tlEntities = (hasMedia && noCaptions) ? [] : apiEntitiesToTl(msg.content.text?.entities);
      const nowSec = this.v2.serverNowSeconds();
      const fwdCacheKey = `fwd:${fromDialogId}:${toDialogId}:${msg.id}:${nowSec}`;
      const goesRelayOnly = !isScheduled && context === CONTEXT_MESSAGE && !this.telegramConnected;
      const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
        ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;

      // Fail-closed if an encrypted message has media we haven't decrypted into a re-encryptable blob
      if (hasMedia) {
        const mediaId = msg.content.photo?.id || msg.content.document?.id || msg.content.video?.id
          || msg.content.audio?.id || msg.content.voice?.id || msg.content.sticker?.id;
        const knownMeta = mediaId
          ? (this.findMediaMeta(`photo${mediaId}`)
            || this.findMediaMeta(`document${mediaId}`)
            || this.findMediaMeta(`sticker${mediaId}`))
          : undefined;
        const origMsgKey = messageKey({ chatId: fromChat.id, id: msg.id, isScheduled: msg.isScheduled });
        const origDesc = this.mediaDescriptorByMsgKey.get(origMsgKey)
          ?? (msgDisk.record && (msgDisk.record.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0
            ? unpackMediaDescriptor(msgDisk.record.body)
            : undefined);
        const origWireHex = knownMeta?.wireHex
          ?? (msgDisk.record ? toHex(msgDisk.record.wireId) : this.msgToWireId.get(origMsgKey));

        let plainBytes: Uint8Array | undefined;
        const cachedBlob = knownMeta ? this.decryptedMediaCache.get(knownMeta.mediaUrl) : undefined;
        if (cachedBlob) {
          plainBytes = new Uint8Array(await cachedBlob.blob.arrayBuffer());
        } else if (origWireHex) {
          const archivedMedia = await this.archive.getMediaFile(this.currentUserId, origWireHex).catch(() => undefined);
          if (archivedMedia && archivedMedia.data.length > 0) {
            plainBytes = archivedMedia.data;
          }
        }
        if (!plainBytes && !msgIsEncrypted) {
          if (msg.content.sticker) {
            plainBytes = await this.fetchRawMediaBytes(`sticker${msg.content.sticker.id}`).catch(() => undefined);
          } else if (msg.content.photo) {
            plainBytes = (await this.fetchRawMediaBytes(`photo${msg.content.photo.id}`).catch(() => undefined))
              ?? (await this.fetchRawMediaBytes(`photo${msg.content.photo.id}?size=y`).catch(() => undefined));
          } else if (msg.content.document) {
            plainBytes = await this.fetchRawMediaBytes(`document${msg.content.document.id}`).catch(() => undefined);
          } else if (msg.content.video) {
            plainBytes = await this.fetchRawMediaBytes(`document${msg.content.video.id}`).catch(() => undefined);
          } else if (msg.content.audio) {
            plainBytes = await this.fetchRawMediaBytes(`document${msg.content.audio.id}`).catch(() => undefined);
          } else if (msg.content.voice) {
            plainBytes = await this.fetchRawMediaBytes(`document${msg.content.voice.id}`).catch(() => undefined);
          }
        }
        if (!plainBytes || plainBytes.length === 0) {
          throw new Error('Spidergram: сначала откройте зашифрованный файл, чтобы переслать его безопасно');
        }

        const photoSize = msg.content.photo?.sizes?.[msg.content.photo.sizes.length - 1];
        let mime = origDesc?.mime || knownMeta?.mime
          || (msg.content.photo ? 'image/jpeg'
            : msg.content.document?.mimeType
              || msg.content.video?.mimeType
              || msg.content.audio?.mimeType
              || (msg.content.voice ? 'audio/ogg' : undefined)
              || 'application/octet-stream');
        let w = origDesc?.w || photoSize?.width || msg.content.video?.width || msg.content.document?.mediaSize?.width || 0;
        let h = origDesc?.h || photoSize?.height || msg.content.video?.height || msg.content.document?.mediaSize?.height || 0;
        let attributes: TlDocumentAttribute[] = origDesc?.attributes?.length
          ? [...origDesc.attributes]
          : [];
        if (attributes.length === 0 && !msg.content.photo && !msg.content.sticker) {
          const fn = knownMeta?.fileName
            || msg.content.document?.fileName
            || msg.content.video?.fileName
            || msg.content.audio?.fileName
            || (msg.content.voice ? 'voice.ogg' : undefined);
          if (fn) attributes.push({ type: 'filename', fileName: fn });
          if (msg.content.video) {
            if (msg.content.video.isGif) attributes.push({ type: 'animated' });
            attributes.push({
              type: 'video',
              duration: msg.content.video.duration || 0,
              w,
              h,
              roundMessage: Boolean(msg.content.video.isRound),
              supportsStreaming: false,
              nosound: Boolean(msg.content.video.noSound),
            });
          } else if (msg.content.audio) {
            attributes.push({
              type: 'audio',
              voice: false,
              duration: msg.content.audio.duration || 0,
              title: msg.content.audio.title,
              performer: msg.content.audio.performer,
            });
          } else if (msg.content.voice) {
            attributes.push({
              type: 'audio',
              voice: true,
              duration: msg.content.voice.duration || 0,
              waveform: msg.content.voice.waveform ? new Uint8Array(msg.content.voice.waveform) : undefined,
            });
          } else if (msg.content.document?.mediaSize) {
            attributes.push({ type: 'imageSize', w, h });
          }
        }
        const preview = origDesc?.preview;

        if (msg.content.sticker) {
          const sticker = msg.content.sticker;
          mime = origDesc?.mime || knownMeta?.mime || (
            sticker.isLottie ? 'application/x-tgsticker' : (sticker.isVideo ? 'video/webm' : 'image/webp')
          );
          const ext = mime === 'application/x-tgsticker' ? 'tgs' : (mime === 'video/webm' ? 'webm' : 'webp');
          w = sticker.width || w || 512;
          h = sticker.height || h || 512;

          let stickerIdBig = 0n;
          try {
            stickerIdBig = BigInt(sticker.id);
          } catch {
            stickerIdBig = 0n;
          }

          if (!origDesc && sticker.isLottie) {
            try {
              const contentForHash = unpackTgsIfGzip(plainBytes);
              let packedEffect: Uint8Array | undefined;
              let effectHash: Uint8Array | undefined;
              let effectSize = 0;
              if (sticker.hasEffect) {
                const rawEffect = await this.fetchRawMediaBytes(`sticker${sticker.id}?size=f`).catch(() => undefined);
                if (rawEffect && rawEffect.length > 0) {
                  const effectRawJson = unpackTgsIfGzip(rawEffect);
                  packedEffect = packEffectGzip(effectRawJson);
                  effectHash = stickerContentHash(effectRawJson);
                  effectSize = packedEffect.length;
                }
              }
              plainBytes = packSpiderStickerContainer(contentForHash, packedEffect);
              extras.sticker = {
                hash: stickerContentHash(contentForHash),
                effect: effectHash,
                effectSize,
                dc: 0,
                id: stickerIdBig,
              };
            } catch {
              extras.sticker = {
                hash: stickerContentHash(plainBytes),
                dc: 0,
                id: stickerIdBig,
              };
            }
          } else if (origDesc?.extras?.sticker) {
            extras.sticker = origDesc.extras.sticker;
          } else {
            let contentForHash = plainBytes;
            let effectHash: Uint8Array | undefined;
            let effectSize = 0;
            if (mime === 'application/x-tgsticker') {
              try {
                contentForHash = unpackTgsIfGzip(plainBytes);
                const hiddenEffect = extractSpiderStickerEffect(plainBytes);
                if (hiddenEffect && hiddenEffect.length > 0) {
                  effectHash = stickerContentHash(unpackTgsIfGzip(hiddenEffect));
                  effectSize = hiddenEffect.length;
                }
              } catch {
                contentForHash = plainBytes;
              }
            }
            extras.sticker = {
              hash: stickerContentHash(contentForHash),
              effect: effectHash,
              effectSize,
              dc: 0,
              id: stickerIdBig,
            };
          }

          if (!attributes.some((a) => a.type === 'sticker')) {
            const fileNameAttr = attributes.find((a) => a.type === 'filename');
            attributes = [
              { type: 'filename', fileName: fileNameAttr?.fileName || knownMeta?.fileName || `sticker.${ext}` },
              { type: 'imageSize', w, h },
              { type: 'sticker', alt: sticker.emoji || '', stickerset: { type: 'empty' } },
            ];
          }
        }

        const fileKey = randomBytes(32);
        const cipherBytes = encryptFileBytes(plainBytes, fileKey);
        const plainSize = BigInt(plainBytes.length);
        const cipherSize = encryptedFileLength(plainSize);
        const descBytes = packMediaDescriptor({
          kind: msg.content.photo ? MEDIA_KIND_PHOTO : MEDIA_KIND_DOCUMENT,
          flags: origDesc?.flags ?? 0,
          fileKey,
          plainSize,
          cipherSize,
          realSize: -1n,
          w,
          h,
          sizeType: origDesc?.sizeType || 'y',
          mime,
          attributes,
          preview,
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
          caption: plainText,
          entities: tlEntities,
          extras,
        });
        const sealed = await this.sealOutgoingPayload(
          this.currentUserId, sendTarget, context, descBytes, true,
          {
            isScheduled,
            cacheKey: `${fwdCacheKey}:m`,
            arcCtx: {
              dialogId: toDialogId,
              topicId: threadId,
              date: nowSec,
              groupedId: albumGroupId ?? 0n,
              out: true,
              relayOnly: goesRelayOnly,
              forwarded: context === CONTEXT_FORWARD,
              channelState: isWebChannelChatId(toChat.id) ? 1 : 0,
            },
          },
        );
        const wire = sealed.wire;
        if (!isScheduled && this.currentUserId !== 0n) {
          const outWireHex = wireIdHex(wire);
          const fnAttr = attributes.find((a) => a.type === 'filename');
          this.archive.putMediaFile(
            this.currentUserId, outWireHex, fnAttr?.fileName || 'file', mime, plainBytes,
          ).catch((err) => {
            this.reportArchiveError(this.currentUserId, 'putMediaFile', err);
          });
        }

        if (goesRelayOnly) {
          const rawEnv = unwrapBytes(wire);
          const relayTarget = sealed.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, sendTarget.dialogId);
          if (!signerDid || !rawEnv || !relayTarget) {
            throw new Error('Spidergram: нет подключения к Telegram и запасного канала для пересылки');
          }
          const objectId = await this.relay.uploadAttachment(cipherBytes);
          await this.relay.sendItem(relayTarget, {
            type: RELAY_TYPE_MESSAGE,
            flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
            userId: this.currentUserId,
            deviceId: signerDid,
            date: BigInt(nowSec),
            topicId: threadId,
            replyTo: 0,
            objectId,
            objectSize: BigInt(cipherBytes.length),
            envelope: rawEnv,
          });
          this.emitOutgoingRelayForwardMessage({
            chat: toChat, wire, nowSec, threadId, objectId, objectSize: cipherBytes.length,
          });
          continue;
        }

        const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
          ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
          : undefined;
        const cipherBlob = new Blob([cipherBytes.slice().buffer], { type: 'application/octet-stream' });
        const encryptedAttachment: ApiAttachment = {
          blobUrl: URL.createObjectURL(cipherBlob),
          filename: 'spidergram',
          mimeType: 'application/octet-stream',
          size: cipherBytes.length,
          shouldSendAsFile: true,
          uniqueId: `fwd_${Date.now()}_${msg.id}`,
        };
        const albumGroupStr = albumGroupId ? albumGroupId.toString() : undefined;
        const sendArgs: Record<string, unknown> = {
          chat: toChat,
          text: wire,
          entities: wireEntities,
          attachment: encryptedAttachment,
          isSilent,
          scheduledAt,
          noWebPage: true,
          shouldKeepDraft: true,
          ...(albumGroupStr ? { groupedId: albumGroupStr, shouldGroupMessages: true } : {}),
          replyInfo: threadId > 0n ? { type: 'message', replyToMsgId: Number(threadId), replyToTopId: Number(threadId) } : undefined,
        };
        if (albumGroupStr) {
          let batch = pendingAlbumSends.get(albumGroupStr);
          if (!batch) {
            batch = [];
            pendingAlbumSends.set(albumGroupStr, batch);
          }
          batch.push(sendArgs);
          if (albumGroupByIndex.get(idx + 1) !== albumGroupId) {
            await flushAlbumGroup(albumGroupStr);
          }
        } else {
          await this.rawCallApi('sendMessage', sendArgs as never);
        }
        continue;
      }

      if (msg.content.contact) {
        const c = msg.content.contact;
        let contactUid = 0n;
        try {
          contactUid = c.userId ? BigInt(c.userId) : 0n;
        } catch {
          contactUid = 0n;
        }
        const descBytes = packMediaDescriptor({
          kind: MEDIA_KIND_CONTACT,
          flags: 0,
          plainSize: 0n,
          cipherSize: 0n,
          realSize: -1n,
          w: 0,
          h: 0,
          sizeType: '',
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
          phone: c.phoneNumber || '',
          firstName: c.firstName || '',
          lastName: c.lastName || '',
          vcard: '',
          userId: contactUid,
          caption: noCaptions ? '' : plainText,
          entities: noCaptions ? [] : tlEntities,
          extras,
        });
        const sealedContact = await this.sealOutgoingPayload(
          this.currentUserId, sendTarget, context, descBytes, true,
          {
            isScheduled,
            cacheKey: `${fwdCacheKey}:c`,
            arcCtx: {
              dialogId: toDialogId,
              topicId: threadId,
              date: nowSec,
              out: true,
              relayOnly: goesRelayOnly,
              forwarded: context === CONTEXT_FORWARD,
              channelState: isWebChannelChatId(toChat.id) ? 1 : 0,
            },
          },
        );
        const wire = sealedContact.wire;
        const rawEnv = unwrapBytes(wire);
        if (goesRelayOnly) {
          const relayTarget = sealedContact.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, sendTarget.dialogId);
          if (!signerDid || !rawEnv || !relayTarget) {
            throw new Error('Spidergram: нет подключения к Telegram и запасного канала для пересылки');
          }
          await this.relay.sendItem(relayTarget, {
            type: RELAY_TYPE_MESSAGE,
            flags: RELAY_FLAG_RELAY_ONLY,
            userId: this.currentUserId,
            deviceId: signerDid,
            date: BigInt(nowSec),
            topicId: threadId,
            replyTo: 0,
            envelope: rawEnv,
          });
          this.emitOutgoingRelayForwardMessage({ chat: toChat, wire, nowSec, threadId });
          continue;
        }
        const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
          ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
          : undefined;
        await this.rawCallApi('sendMessage', {
          chat: toChat,
          text: wire,
          entities: wireEntities,
          isSilent,
          scheduledAt,
          noWebPage: true,
          shouldKeepDraft: true,
          replyInfo: threadId > 0n ? { type: 'message', replyToMsgId: Number(threadId), replyToTopId: Number(threadId) } : undefined,
        });
        if (!isScheduled && context === CONTEXT_MESSAGE && sealedContact.relayTarget && signerDid && rawEnv) {
          void this.relay.sendItem(sealedContact.relayTarget, {
            type: RELAY_TYPE_MESSAGE,
            flags: 0,
            userId: this.currentUserId,
            deviceId: signerDid,
            date: BigInt(nowSec),
            topicId: threadId,
            replyTo: 0,
            envelope: rawEnv,
          }).catch(() => undefined);
        }
        continue;
      }

      if (msg.content.richMessage) {
        const richRaw = encodeRichMessageSafe(msg.content.richMessage);
        if (!richRaw) {
          throw new Error('Spidergram: форматированное сообщение содержит внешние медиа или запрещённые кнопки');
        }
        extras.richRaw = richRaw;
        if (!plainText) {
          plainText = richMessageToPlainFallback(msg.content.richMessage.blocks);
          tlEntities = [];
        }
      }

      const board = packForwardedBoard(noCaptions ? { ...msg, content: { ...msg.content, text: undefined } } : msg, polls);
      if (board) {
        Object.assign(extras, board.extras);
        plainText = board.fallbackText;
        tlEntities = [];
      }

      if (!plainText && !extras.richRaw) {
        throw new Error('Spidergram: этот тип сообщения нельзя переслать в зашифрованном виде');
      }

      const body = packBody(plainText, tlEntities, undefined, extras);
      const sealed = await this.sealOutgoingPayload(
        this.currentUserId, sendTarget, context, body, false,
        {
          isScheduled,
          cacheKey: fwdCacheKey,
          arcCtx: {
            dialogId: toDialogId,
            topicId: threadId,
            date: nowSec,
            out: true,
            relayOnly: goesRelayOnly,
            forwarded: context === CONTEXT_FORWARD,
            channelState: isWebChannelChatId(toChat.id) ? 1 : 0,
          },
        },
      );
      const wire = sealed.wire;
      const rawEnv = unwrapBytes(wire);

      if (goesRelayOnly) {
        const relayTarget = sealed.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, sendTarget.dialogId);
        if (!signerDid || !rawEnv || !relayTarget) {
          throw new Error('Spidergram: нет подключения к Telegram и запасного канала для пересылки');
        }
        await this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_MESSAGE,
          flags: RELAY_FLAG_RELAY_ONLY,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: BigInt(nowSec),
          topicId: threadId,
          replyTo: 0,
          envelope: rawEnv,
        });
        this.emitOutgoingRelayForwardMessage({ chat: toChat, wire, nowSec, threadId });
        continue;
      }

      const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
        : undefined;

      await this.rawCallApi('sendMessage', {
        chat: toChat,
        text: wire,
        entities: wireEntities,
        isSilent,
        scheduledAt,
        noWebPage: true,
        shouldKeepDraft: true,
        replyInfo: threadId > 0n ? { type: 'message', replyToMsgId: Number(threadId), replyToTopId: Number(threadId) } : undefined,
      });

      if (!isScheduled && context === CONTEXT_MESSAGE && sealed.relayTarget && signerDid && rawEnv) {
        void this.relay.sendItem(sealed.relayTarget, {
          type: RELAY_TYPE_MESSAGE,
          flags: 0,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: BigInt(nowSec),
          topicId: threadId,
          replyTo: 0,
          envelope: rawEnv,
        }).catch(() => undefined);
      }
    }
    for (const groupKey of Array.from(pendingAlbumSends.keys())) {
      await flushAlbumGroup(groupKey);
    }
  }

  private async interceptSendMessage(
    args: MethodArgs<'sendMessage'>,
    retryCount = 0,
  ): Promise<
    { handled: true; response: unknown }
    | { handled: false; args: MethodArgs<'sendMessage'>; afterSend?: (res?: unknown) => void }
  > {
    const [params, ...rest] = args;
    const chat = params?.chat;
    if (!chat) return { handled: false as const, args };
    if (this.currentUserId === 0n) throw new SpiderBlockedSendError('no_account', TEXT_ACCOUNT_LOADING);
    this.putKnownPeer(chat.id, chat);
    const dialogId = safeToSpiderDialogId(chat.id);
    this.dialogToWebChat.set(`${this.currentUserId}:${dialogId}`, chat.id);

    // Don't double-encrypt our own SpiderControl (v1 or v2) messages
    if (params.text && looksEncrypted(params.text) && envelopeKind(params.text) === SPIDER_CONTROL) {
      return { handled: false as const, args };
    }

    const replyInfo = params.replyInfo;
    const threadId = replyInfo?.type === 'message' && replyInfo.replyToTopId ? BigInt(replyInfo.replyToTopId) : 0n;
    const localMsgId = (params as { localMessage?: { id?: number } }).localMessage?.id;
    const sendMode = await this.resolveSendMode(this.currentUserId, chat.id, dialogId, threadId, args, retryCount);

    if (sendMode.mode === 'plain') {
      if (localMsgId !== undefined) {
        // Record false intent ONLY when chat is genuinely/explicitly plain (B4 rule!)
        this.outgoingIntentByMsgKey.set(`${chat.id}:${localMsgId}`, false);
      }
      let nextOrdinaryParams = params;
      // Plain chat/topic quoting an encrypted message: strip quoted fields (matches Android wirePlain)
      if (replyInfo?.type === 'message'
        && (replyInfo.quoteText || replyInfo.quoteRich || replyInfo.todoItemId !== undefined || replyInfo.pollOption !== undefined)
        && await this.quotesEncryptedMessageAsync(this.currentUserId, chat.id, replyInfo)) {
        nextOrdinaryParams = {
          ...nextOrdinaryParams,
          replyInfo: this.stripSensitiveReplyFields(replyInfo),
        };
      }
      // Stage 2 SpiderNotes: animated custom emoji in text & DM message effects without Premium
      if (!this.isCurrentUserPremium && this.circle.isEnabled() && dialogId !== this.currentUserId) {
        const customEmojis: CustomEmojiSpan[] = (params.entities || [])
          .filter((e): e is ApiMessageEntity & { type: ApiMessageEntityTypes.CustomEmoji; documentId: string } => (
            e.type === ApiMessageEntityTypes.CustomEmoji && Boolean((e as { documentId?: string }).documentId)
          ))
          .map((e) => ({ offset: e.offset, length: e.length, documentId: e.documentId }));
        let effectBig: bigint | undefined;
        if (dialogId > 0n && params.effectId) {
          try {
            const v = BigInt(params.effectId);
            if (v > 0n) effectBig = v;
          } catch {
            // Ignore invalid effectId
          }
        }
        if (customEmojis.length > 0 || effectBig) {
          const strippedEntities = (params.entities || []).filter((e) => e.type !== ApiMessageEntityTypes.CustomEmoji);
          nextOrdinaryParams = {
            ...nextOrdinaryParams,
            entities: strippedEntities.length > 0 ? strippedEntities : undefined,
            effectId: effectBig ? undefined : nextOrdinaryParams.effectId,
          };
          const pendingKey = `${chat.id}:${params.text || ''}`;
          this.pendingOutgoingNotes.set(pendingKey, {
            emojis: customEmojis.length > 0 ? customEmojis : undefined,
            effectId: effectBig,
            text: params.text || '',
          });
        }
      }
      if (nextOrdinaryParams !== params) {
        return {
          handled: false as const,
          args: [nextOrdinaryParams, ...rest] as MethodArgs<'sendMessage'>,
        };
      }
      return { handled: false as const, args };
    }

    if (localMsgId !== undefined) {
      this.recordOutgoingIntent(chat.id, localMsgId, dialogId, threadId);
    }

    const isScheduled = Boolean(params.scheduledAt);
    const canWait = isScheduled && this.canWaitOnServer(params);
    if (isScheduled && !canWait && !this.telegramConnected) {
      throw new Error(TEXT_SCHEDULED_NEEDS_TELEGRAM);
    }
    this.checkScheduledTooFarWarning(chat.id, dialogId, params.scheduledAt);

    const canPack = this.auto.canPackChat(this.currentUserId, dialogId);
    const wireChat = wireChatId(this.currentUserId, dialogId);
    const extras: SpiderExtras = {};
    const sendCacheKey = localMsgId !== undefined ? `send:${dialogId}:${localMsgId}` : undefined;

    // Carry our NoCopy and ConfirmNewDevices switches on outgoing DM messages if touched
    if (dialogId > 0n) {
      const myNoCopy = this.noCopy.getRule(this.currentUserId, dialogId, true);
      if (myNoCopy) extras.noCopy = myNoCopy;
      const myConfirm = this.securityPrefs.outgoingConfirmRule(this.currentUserId, dialogId);
      if (myConfirm) extras.confirmDevices = myConfirm;
    }

    const offerPlainSend = async (reason: SpiderOpenlyReason, promptText: string, fallbackText: string) => {
      const res = await this.requestOpenlyConsent({
        fnName: 'sendMessage',
        chatId: chat.id,
        reason,
        text: promptText,
        fallbackError: new SpiderBlockedSendError(reason, fallbackText),
        skipReadyCheck: true,
      });
      if (res === 'cancelled') {
        return { handled: true as const, response: undefined };
      }
      const cleanParams = await this.sanitizePlainOpenlyReply(params);
      return { handled: false as const, args: [cleanParams, ...rest] as MethodArgs<'sendMessage'> };
    };

    if (params.suggestedPostInfo || params.suggestedMedia) {
      return offerPlainSend(
        'media',
        'Предложенную публикацию нельзя зашифровать. Отправить её открыто?',
        'Spidergram: предложенные публикации не поддерживаются в зашифрованном чате',
      );
    }
    if ((params as { attachments?: unknown[] }).attachments?.length) {
      return offerPlainSend(
        'media',
        'Эти вложения нельзя зашифровать. Отправить их открыто?',
        'Spidergram: такой способ отправки вложений не поддерживается в зашифрованном чате',
      );
    }
    if (replyInfo?.type === 'story') {
      return offerPlainSend(
        'ephemeral',
        'Ответ на историю нельзя зашифровать. Отправить его открыто?',
        'Spidergram: ответы на истории не поддерживаются в зашифрованном чате',
      );
    }
    if (replyInfo?.type === 'ephemeral') {
      return offerPlainSend(
        'ephemeral',
        'Этот вид ответа нельзя зашифровать. Отправить его открыто?',
        'Spidergram: этот тип ответа не поддерживается в зашифрованном чате',
      );
    }

    // Carry quote inside ciphertext and strip sensitive reply fields from Telegram payload
    let nextReplyInfo = replyInfo;
    if (replyInfo?.type === 'message') {
      if (replyInfo.quoteText?.text) {
        extras.quote = {
          text: replyInfo.quoteText.text,
          entities: apiEntitiesToTl(replyInfo.quoteText.entities),
          offset: replyInfo.quoteOffset ?? 0,
        };
      }
      nextReplyInfo = this.stripSensitiveReplyFields(replyInfo);
    }

    if (params.effectId) {
      try {
        extras.effect = BigInt(params.effectId);
      } catch {
        // Ignore invalid effectId
      }
    }

    // Encrypt attachment if present (fail-closed, with SpiderParts >2GB splitting!)
    if (params.attachment) {
      if (params.attachment.gif) {
        return this.encryptAndSendGif(
          { ...params, attachment: undefined, gif: params.attachment.gif },
          rest, sendMode, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo, sendCacheKey,
        );
      }
      if (!params.attachment.blobUrl) {
        return offerPlainSend(
          'media',
          'Это вложение нельзя зашифровать. Отправить его открыто?',
          'Spidergram: это вложение нельзя зашифровать',
        );
      }
      return this.encryptAndSendAttachment(params, rest, sendMode, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo, sendCacheKey);
    }

    // Encrypted contact (no file upload needed)
    if (params.contact) {
      const c = params.contact;
      let contactUid = 0n;
      try {
        contactUid = c.userId ? BigInt(c.userId) : 0n;
      } catch {
        contactUid = 0n;
      }
      const descBytes = packMediaDescriptor({
        kind: MEDIA_KIND_CONTACT,
        flags: 0,
        plainSize: 0n,
        cipherSize: 0n,
        realSize: -1n,
        w: 0,
        h: 0,
        sizeType: '',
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
        phone: c.phoneNumber || '',
        firstName: c.firstName || '',
        lastName: c.lastName || '',
        vcard: '',
        userId: contactUid,
        caption: params.text || '',
        entities: apiEntitiesToTl(params.entities),
        extras,
      });
      if (canWait && await this.placeLater(params, dialogId, threadId, nextReplyInfo, descBytes, true)) {
        return { handled: true as const, response: undefined };
      }
      const nowSecNum = this.v2.serverNowSeconds();
      const nowSec = BigInt(nowSecNum);
      const replyToId = nextReplyInfo?.type === 'message' ? nextReplyInfo.replyToMsgId : 0;
      const replyWireStr = replyToId ? this.msgToWireId.get(`${chat.id}:${replyToId}`) : undefined;
      const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
        ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;
      const preRelayTarget = this.relay.activeSendTarget(this.currentUserId, dialogId);
      const goesRelayOnly = !isScheduled
        && (!this.telegramConnected || isRelayUiMessageId(replyToId))
        && Boolean(signerDid && preRelayTarget);

      const sealedContact = await this.sealOutgoingPayload(
        this.currentUserId, sendMode, CONTEXT_MESSAGE, descBytes, true,
        {
          isScheduled,
          cacheKey: sendCacheKey,
          arcCtx: {
            dialogId,
            topicId: threadId,
            msgId: 0,
            date: nowSecNum,
            replyToMsgId: replyToId > 0 && Number.isInteger(replyToId) ? replyToId : 0,
            replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
            out: true,
            relayOnly: goesRelayOnly,
            channelState: isWebChannelChatId(chat.id) ? 1 : 0,
          },
        },
      );
      const wire = sealedContact.wire;
      const relayTarget = sealedContact.relayTarget ?? preRelayTarget;
      const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
        : undefined;
      const rawEnvForRelay = unwrapBytes(wire);

      if (!isScheduled && !sealedContact.archiveAlreadyWritten) {
        let outFlags = ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_CHANNEL_KNOWN | ARCHIVE_FLAG_IS_MEDIA;
        if (goesRelayOnly) outFlags |= ARCHIVE_FLAG_RELAY_ONLY;
        if (isWebChannelChatId(chat.id)) outFlags |= ARCHIVE_FLAG_IS_CHANNEL;
        try {
          await this.archive.put(this.currentUserId, {
            wireId: wireIdBytes(wire),
            dialogId,
            topicId: threadId,
            msgId: 0,
            senderId: this.currentUserId,
            date: nowSecNum,
            editDate: 0,
            replyToMsgId: replyToId > 0 && Number.isInteger(replyToId) ? replyToId : 0,
            groupedId: 0n,
            replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
            lockKind: goesRelayOnly ? ARCHIVE_LOCK_RELAY_ONLY : ARCHIVE_LOCK_TELEGRAM,
            flags: outFlags,
            body: descBytes,
          });
        } catch (err) {
          this.reportArchiveError(this.currentUserId, 'send', err);
        }
      }

      if (goesRelayOnly && signerDid && rawEnvForRelay && relayTarget) {
        await this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_MESSAGE,
          flags: RELAY_FLAG_RELAY_ONLY,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: nowSec,
          topicId: threadId,
          replyTo: !isRelayUiMessageId(replyToId) && replyToId > 0 ? replyToId : 0,
          replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
          envelope: rawEnvForRelay,
        });
        const wid = wireIdHex(wire);
        const uiId = this.allocateChronologicalRelayId(this.currentUserId, chat.id, wid, nowSecNum);
        const synthReplyInfo = this.buildRestoredReplyInfo(threadId, !isRelayUiMessageId(replyToId) && replyToId > 0 ? replyToId : 0)
          ?? (replyToId ? { type: 'message', replyToMsgId: replyToId } : undefined);
        const synthMsg: ApiMessage = {
          id: uiId,
          chatId: chat.id,
          date: nowSecNum,
          isOutgoing: true,
          senderId: this.currentUserId.toString(),
          content: { text: { text: wire } },
          replyInfo: synthReplyInfo,
        };
        this.decryptApiMessageInPlace(synthMsg, { relayOnly: true });
        await this.archive.markRelayPlaced(this.currentUserId, wid).catch((err) => {
          this.reportArchiveError(this.currentUserId, 'markRelayPlaced', err);
        });
        this.emitUpdate?.({
          '@type': 'newMessage',
          chatId: chat.id,
          id: uiId,
          message: synthMsg,
        });
        return { handled: true as const, response: undefined };
      }

      const mirrorContactToRelay = isScheduled ? undefined : () => {
        const target = relayTarget ?? this.relay.activeSendTarget(this.currentUserId, dialogId);
        const rawEnv = unwrapBytes(wire);
        if (!signerDid || !rawEnv || !target) return;
        void this.relay.sendItem(target, {
          type: RELAY_TYPE_MESSAGE,
          flags: 0,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: nowSec,
          topicId: threadId,
          replyTo: replyToId > 0 ? replyToId : 0,
          envelope: rawEnv,
        }).catch(() => undefined);
      };

      const nextParams = {
        ...params,
        ...CLEARED_ENCRYPTED_SEND_FIELDS,
        attachment: undefined,
        text: wire,
        entities: wireEntities,
        replyInfo: nextReplyInfo,
      };
      return {
        handled: false as const,
        args: [nextParams, ...rest] as MethodArgs<'sendMessage'>,
        afterSend: mirrorContactToRelay,
      };
    }

    // Stage 2: Encrypted stickers (with Premium big animation), GIFs, and Music/Audio!
    if (params.sticker) {
      return this.encryptAndSendSticker(params, rest, sendMode, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo, sendCacheKey);
    }
    if (params.gif) {
      return this.encryptAndSendGif(params, rest, sendMode, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo, sendCacheKey);
    }
    if (params.audio) {
      return this.encryptAndSendAudio(params, rest, sendMode, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo, sendCacheKey);
    }

    // Non-encryptable kinds: stories, dice, location, polls with media, unsupported richMessage
    if (params.story || params.dice) {
      return offerPlainSend(
        'media',
        'Этот вид сообщения нельзя зашифровать. Отправить его открыто?',
        'Spidergram: этот тип медиа не поддерживается в зашифрованном чате',
      );
    }

    let plainText = params.text || '';
    let tlEntities = apiEntitiesToTl(params.entities);

    // v2.1: Encrypted polls (SpiderBoard)
    if (params.poll) {
      if (params.poll.attachedMedia || params.poll.solutionMedia) {
        return offerPlainSend(
          'poll',
          'Опрос с прикреплённым медиа нельзя зашифровать. Отправить его открыто?',
          'Spidergram: опросы с прикреплённым медиа не поддерживаются в зашифрованном чате',
        );
      }
      try {
        const { poll, fallbackText } = buildSpiderPollFromNewPoll(params.poll);
        extras.poll = poll;
        plainText = fallbackText;
        tlEntities = [];
      } catch {
        return offerPlainSend(
          'board_long',
          'Этот опрос слишком велик для шифрования. Отправить его открыто?',
          'Spidergram: этот опрос слишком велик для шифрования',
        );
      }
    } else if (params.todo) {
      // v2.1: Encrypted checklists (SpiderBoard)
      try {
        const { tasks, fallbackText } = buildSpiderTasksFromNewTodo(params.todo);
        extras.todo = tasks;
        plainText = fallbackText;
        tlEntities = [];
      } catch {
        return offerPlainSend(
          'board_long',
          'Этот список задач слишком велик для шифрования. Отправить его открыто?',
          'Spidergram: этот список задач слишком велик для шифрования',
        );
      }
    } else if (params.richMessage) {
      // v2.1: Encrypted formatted messages (SpiderRich)
      const richRaw = encodeRichMessageSafe(params.richMessage);
      if (!richRaw) {
        return offerPlainSend(
          'rich',
          'Это форматированное сообщение нельзя зашифровать. Отправить его открыто?',
          'Spidergram: форматированное сообщение содержит внешние медиа или запрещённые кнопки',
        );
      }
      extras.richRaw = richRaw;
      if (!plainText) {
        plainText = richMessageToPlainFallback(params.richMessage.blocks);
      }
    }

    const body = packBody(plainText, tlEntities, undefined, extras);
    if (canWait && await this.placeLater(params, dialogId, threadId, nextReplyInfo, body, false)) {
      return { handled: true as const, response: undefined };
    }
    const nowSecNum = this.v2.serverNowSeconds();
    const nowSec = BigInt(nowSecNum);
    const replyToId = nextReplyInfo?.type === 'message' ? nextReplyInfo.replyToMsgId : 0;
    const replyWireStr = replyToId ? this.msgToWireId.get(`${chat.id}:${replyToId}`) : undefined;
    const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
      ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;
    const preRelayTarget = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const goesRelayOnly = !isScheduled
      && (!this.telegramConnected || isRelayUiMessageId(replyToId))
      && Boolean(signerDid && preRelayTarget);

    const sealed = await this.sealOutgoingPayload(
      this.currentUserId,
      sendMode,
      CONTEXT_MESSAGE,
      body,
      false,
      {
        isScheduled,
        cacheKey: sendCacheKey,
        arcCtx: {
          dialogId,
          topicId: threadId,
          msgId: 0,
          date: nowSecNum,
          replyToMsgId: replyToId > 0 && Number.isInteger(replyToId) ? replyToId : 0,
          replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
          out: true,
          relayOnly: goesRelayOnly,
          channelState: isWebChannelChatId(chat.id) ? 1 : 0,
        },
      },
    );
    const wire = sealed.wire;
    const relayTarget = sealed.relayTarget ?? preRelayTarget;
    const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
      ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
      : undefined;

    const rawEnvForRelay = unwrapBytes(wire);

    // Pre-archive outgoing v1 text message (v2 already committed archive + chain + sent_cache atomically!)
    if (!isScheduled && !sealed.archiveAlreadyWritten) {
      let outFlags = ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_CHANNEL_KNOWN;
      if (goesRelayOnly) outFlags |= ARCHIVE_FLAG_RELAY_ONLY;
      if (isWebChannelChatId(chat.id)) outFlags |= ARCHIVE_FLAG_IS_CHANNEL;
      try {
        await this.archive.put(this.currentUserId, {
          wireId: wireIdBytes(wire),
          dialogId,
          topicId: threadId,
          msgId: 0,
          senderId: this.currentUserId,
          date: nowSecNum,
          editDate: 0,
          replyToMsgId: replyToId > 0 && Number.isInteger(replyToId) ? replyToId : 0,
          groupedId: 0n,
          replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
          lockKind: goesRelayOnly ? ARCHIVE_LOCK_RELAY_ONLY : ARCHIVE_LOCK_TELEGRAM,
          flags: outFlags,
          body,
        });
      } catch (err) {
        this.reportArchiveError(this.currentUserId, 'send', err);
      }
    }

    // If Telegram is offline or replying to a relay-only message, send ONLY over Yandex Cloud relay
    // (scheduled ones have either been placed on the server above or go via Telegram).
    if (goesRelayOnly && signerDid && rawEnvForRelay && relayTarget) {
      await this.relay.sendItem(relayTarget, {
        type: RELAY_TYPE_MESSAGE,
        flags: RELAY_FLAG_RELAY_ONLY,
        userId: this.currentUserId,
        deviceId: signerDid,
        date: nowSec,
        topicId: threadId,
        replyTo: !isRelayUiMessageId(replyToId) && replyToId > 0 ? replyToId : 0,
        replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
        envelope: rawEnvForRelay,
      });
      const wid = wireIdHex(wire);
      const uiId = this.allocateChronologicalRelayId(this.currentUserId, chat.id, wid, nowSecNum);
      const synthReplyInfo = this.buildRestoredReplyInfo(threadId, !isRelayUiMessageId(replyToId) && replyToId > 0 ? replyToId : 0)
        ?? (replyToId ? { type: 'message', replyToMsgId: replyToId } : undefined);
      const synthMsg: ApiMessage = {
        id: uiId,
        chatId: chat.id,
        date: nowSecNum,
        isOutgoing: true,
        senderId: this.currentUserId.toString(),
        content: { text: { text: wire } },
        replyInfo: synthReplyInfo,
      };
      this.decryptApiMessageInPlace(synthMsg, { relayOnly: true });
      await this.archive.markRelayPlaced(this.currentUserId, wid).catch((err) => {
        this.reportArchiveError(this.currentUserId, 'markRelayPlaced', err);
      });
      this.emitUpdate?.({
        '@type': 'newMessage',
        chatId: chat.id,
        id: uiId,
        message: synthMsg,
      });
      return { handled: true as const, response: undefined };
    }

    // Mirror copy to backup relay in background so peers without VPN receive it immediately.
    // Those for later must not get into the mailbox before their time
    const mirrorToRelay = isScheduled ? undefined : () => {
      const target = relayTarget ?? this.relay.activeSendTarget(this.currentUserId, dialogId);
      const rawEnv = unwrapBytes(wire);
      if (!signerDid || !rawEnv || !target) return;
      void this.relay.sendItem(target, {
        type: RELAY_TYPE_MESSAGE,
        flags: 0,
        userId: this.currentUserId,
        deviceId: signerDid,
        date: nowSec,
        topicId: threadId,
        replyTo: replyToId > 0 ? replyToId : 0,
        envelope: rawEnv,
      }).catch(() => undefined);
    };

    const nextParams = {
      ...params,
      ...CLEARED_ENCRYPTED_SEND_FIELDS,
      attachment: undefined,
      text: wire,
      entities: wireEntities,
      replyInfo: nextReplyInfo,
    };

    return {
      handled: false as const,
      args: [nextParams, ...rest] as MethodArgs<'sendMessage'>,
      afterSend: mirrorToRelay,
    };
  }

  private async fetchRawMediaBytes(url: string): Promise<Uint8Array | undefined> {
    if (!this.rawCallApi) return undefined;
    const rawRes = await this.rawCallApi('downloadMedia', {
      url,
      mediaFormat: ApiMediaFormat.BlobUrl,
    }) as { dataBlob?: Blob | string } | undefined;
    if (!rawRes?.dataBlob) return undefined;
    if (rawRes.dataBlob instanceof Blob) {
      return new Uint8Array(await rawRes.dataBlob.arrayBuffer());
    }
    const resp = await fetch(rawRes.dataBlob);
    return new Uint8Array(await resp.arrayBuffer());
  }

  private async sealAndSendMediaBytes(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    _wireChat: bigint,
    threadId: bigint,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
    plainBytes: Uint8Array,
    mime: string,
    attributes: TlDocumentAttribute[],
    w: number,
    h: number,
    extras: SpiderExtras,
    clearFields: Partial<MethodArgs<'sendMessage'>[0]>,
    sendCacheKey?: string,
  ) {
    let toEncrypt = plainBytes;
    let realSize = -1n;
    if (canPack && mime !== 'application/x-tgsticker') {
      const packed = packFileBytes(plainBytes);
      if (packed) {
        toEncrypt = packed;
        realSize = BigInt(plainBytes.length);
      }
    }

    const fileKey = randomBytes(32);
    const cipherBytes = encryptFileBytes(toEncrypt, fileKey);
    const plainSize = BigInt(toEncrypt.length);
    const cipherSize = encryptedFileLength(plainSize);

    const descBytes = packMediaDescriptor({
      kind: MEDIA_KIND_DOCUMENT,
      flags: 0,
      fileKey,
      plainSize,
      cipherSize,
      realSize,
      w,
      h,
      sizeType: 'y',
      mime,
      attributes,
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
      caption: params.text || '',
      entities: apiEntitiesToTl(params.entities),
      extras,
    });

    const nowSecNum = this.v2.serverNowSeconds();
    const sealed = await this.sealOutgoingPayload(
      this.currentUserId, sendTarget, CONTEXT_MESSAGE, descBytes, true,
      {
        isScheduled: Boolean(params.scheduledAt),
        cacheKey: sendCacheKey,
        arcCtx: {
          dialogId: sendTarget.dialogId,
          topicId: threadId,
          date: nowSecNum,
          out: true,
          channelState: params.chat && isWebChannelChatId(params.chat.id) ? 1 : 0,
        },
      },
    );
    const wire = sealed.wire;
    // Persist outgoing decrypted attachment bytes in encrypted archive media store for A4 backups
    if (!params.scheduledAt && this.currentUserId !== 0n) {
      const outWireHex = wireIdHex(wire);
      const fnAttr = attributes.find((a) => a.type === 'filename');
      const outName = fnAttr?.fileName || 'file';
      const outMime = mime || 'application/octet-stream';
      this.archive.putMediaFile(this.currentUserId, outWireHex, outName, outMime, plainBytes).catch((err) => {
        this.reportArchiveError(this.currentUserId, 'putMediaFile', err);
      });
    }
    const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
      ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
      : undefined;

    if (!params.scheduledAt && !this.telegramConnected) {
      const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
        ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;
      const rawEnv = unwrapBytes(wire);
      const relayTarget = sealed.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, sendTarget.dialogId);
      if (signerDid && rawEnv && relayTarget) {
        const objectId = await this.relay.uploadAttachment(cipherBytes);
        await this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_MESSAGE,
          flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: BigInt(nowSecNum),
          topicId: threadId,
          replyTo: 0,
          objectId,
          objectSize: BigInt(cipherBytes.length),
          envelope: rawEnv,
        });
        return { handled: true as const, response: undefined };
      }
    }

    const cipherBlob = new Blob([cipherBytes.slice().buffer], { type: 'application/octet-stream' });
    const encryptedAttachment: ApiAttachment = {
      blobUrl: URL.createObjectURL(cipherBlob),
      filename: 'spidergram',
      mimeType: 'application/octet-stream',
      size: cipherBytes.length,
      shouldSendAsFile: true,
      uniqueId: `spdr_m_${Date.now()}_${Math.floor(Math.random() * 1e6)}`,
    };

    const nextParams = {
      ...params,
      ...CLEARED_ENCRYPTED_SEND_FIELDS,
      ...clearFields,
      text: wire,
      entities: wireEntities,
      attachment: encryptedAttachment,
      replyInfo: nextReplyInfo,
    };

    return {
      handled: false as const,
      args: [nextParams, ...rest] as MethodArgs<'sendMessage'>,
    };
  }

  private async encryptAndSendSticker(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    _dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
    sendCacheKey?: string,
  ) {
    const sticker: ApiSticker = params.sticker!;
    const rawSticker = await this.fetchRawMediaBytes(`sticker${sticker.id}`);
    if (!rawSticker || rawSticker.length === 0) {
      throw new Error('Spidergram: не удалось загрузить стикер для шифрования');
    }

    const mime = sticker.isLottie
      ? 'application/x-tgsticker'
      : (sticker.isVideo ? 'video/webm' : 'image/webp');
    const ext = sticker.isLottie ? 'tgs' : (sticker.isVideo ? 'webm' : 'webp');

    let payloadBytes = rawSticker;
    let stickerIdBig = 0n;
    try {
      stickerIdBig = BigInt(sticker.id);
    } catch {
      stickerIdBig = 0n;
    }

    let contentForHash = rawSticker;
    let effectHash: Uint8Array | undefined;
    let effectSize = 0;

    if (sticker.isLottie) {
      try {
        contentForHash = unpackTgsIfGzip(rawSticker);
        let packedEffect: Uint8Array | undefined;
        if (sticker.hasEffect) {
          const rawEffect = await this.fetchRawMediaBytes(`sticker${sticker.id}?size=f`).catch(() => undefined);
          if (rawEffect && rawEffect.length > 0) {
            const effectRawJson = unpackTgsIfGzip(rawEffect);
            packedEffect = packEffectGzip(effectRawJson);
            effectHash = stickerContentHash(effectRawJson);
            effectSize = packedEffect.length;
          }
        }
        payloadBytes = packSpiderStickerContainer(contentForHash, packedEffect);
      } catch {
        payloadBytes = rawSticker;
      }
    }

    extras.sticker = {
      hash: stickerContentHash(contentForHash),
      effect: effectHash,
      effectSize,
      dc: 0,
      id: stickerIdBig,
    };

    const w = sticker.width || 512;
    const h = sticker.height || 512;
    const attrs: TlDocumentAttribute[] = [
      { type: 'filename', fileName: `sticker.${ext}` },
      { type: 'imageSize', w, h },
      { type: 'sticker', alt: sticker.emoji || '', stickerset: { type: 'empty' } },
    ];

    return this.sealAndSendMediaBytes(
      params, rest, sendTarget, wireChat, threadId, canPack, nextReplyInfo,
      payloadBytes, mime, attrs, w, h, extras,
      { sticker: undefined },
      sendCacheKey,
    );
  }

  private async encryptAndSendGif(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    _dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
    sendCacheKey?: string,
  ) {
    const gif: ApiVideo = params.gif!;
    const rawGif = await this.fetchRawMediaBytes(`document${gif.id}`);
    if (!rawGif || rawGif.length === 0) {
      throw new Error('Spidergram: не удалось загрузить GIF для шифрования');
    }
    const mime = gif.mimeType || 'video/mp4';
    const w = gif.width || 320;
    const h = gif.height || 240;
    const attrs: TlDocumentAttribute[] = [
      { type: 'filename', fileName: gif.fileName || 'animation.mp4' },
      { type: 'animated' },
      { type: 'video', duration: gif.duration || 0, w, h, roundMessage: false, supportsStreaming: false, nosound: true },
    ];
    return this.sealAndSendMediaBytes(
      params, rest, sendTarget, wireChat, threadId, canPack, nextReplyInfo,
      rawGif, mime, attrs, w, h, extras,
      { gif: undefined },
      sendCacheKey,
    );
  }

  private async encryptAndSendAudio(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    _dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
    sendCacheKey?: string,
  ) {
    const audio: ApiAudio = params.audio!;
    const rawAudio = await this.fetchRawMediaBytes(`document${audio.id}`);
    if (!rawAudio || rawAudio.length === 0) {
      throw new Error('Spidergram: не удалось загрузить аудио для шифрования');
    }
    const mime = audio.mimeType || 'audio/mpeg';
    const attrs: TlDocumentAttribute[] = [
      { type: 'filename', fileName: audio.fileName || 'audio.mp3' },
      { type: 'audio', voice: false, duration: audio.duration || 0, title: audio.title, performer: audio.performer },
    ];
    return this.sealAndSendMediaBytes(
      params, rest, sendTarget, wireChat, threadId, canPack, nextReplyInfo,
      rawAudio, mime, attrs, 0, 0, extras,
      { audio: undefined },
      sendCacheKey,
    );
  }

  private async encryptAndSendAttachment(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
    sendCacheKey?: string,
  ) {
    const att: ApiAttachment = params.attachment!;
    const ttlSeconds = att.ttlSeconds && att.ttlSeconds > 0 ? att.ttlSeconds : undefined;
    const viewOnce = Boolean(ttlSeconds);
    if (viewOnce && !this.telegramConnected) {
      throw new Error('Spidergram: одноразовые медиа требуют подключения к Telegram');
    }
    const blobResp = await fetch(att.blobUrl);
    const plainBytes = new Uint8Array(await blobResp.arrayBuffer());

    // v2.1: Split oversized files (>2 GB, or partCipherLimitBytes in tests) into up to 10 SpiderParts
    if (encryptedFileLength(BigInt(plainBytes.length)) > this.partCipherLimitBytes) {
      if (viewOnce) {
        throw new Error('Spidergram: одноразовые медиа такого размера не поддерживаются');
      }
      return this.encryptAndSendMultipartAttachment(
        params, rest, att, plainBytes, sendTarget, wireChat, threadId, extras, canPack, nextReplyInfo, sendCacheKey,
      );
    }

    let toEncrypt: Uint8Array = plainBytes;
    let realSize = -1n;
    if (canPack) {
      const packed = packFileBytes(plainBytes);
      if (packed) {
        toEncrypt = packed;
        realSize = BigInt(plainBytes.length);
      }
    }

    const fileKey = randomBytes(32);
    const cipherBytes = encryptFileBytes(toEncrypt, fileKey);
    const plainSize = BigInt(toEncrypt.length);
    const cipherSize = encryptedFileLength(plainSize);

    const isPhoto = !att.shouldSendAsFile && att.mimeType.startsWith('image/') && !att.mimeType.includes('gif');
    const attrs: TlDocumentAttribute[] = [];
    if (!isPhoto) {
      attrs.push({ type: 'filename', fileName: att.filename || 'file' });
      if (att.mimeType.startsWith('video/') && (att.quick || att.isRoundVideo)) {
        attrs.push({
          type: 'video',
          duration: att.quick?.duration || 0,
          w: att.quick?.width || (att.isRoundVideo ? 240 : 0),
          h: att.quick?.height || (att.isRoundVideo ? 240 : 0),
          roundMessage: Boolean(att.isRoundVideo),
          supportsStreaming: false,
        });
      } else if (att.quick && att.mimeType.startsWith('image/')) {
        attrs.push({ type: 'imageSize', w: att.quick.width || 0, h: att.quick.height || 0 });
      }
      if (att.voice) {
        attrs.push({
          type: 'audio',
          voice: true,
          duration: att.voice.duration || 0,
          waveform: att.voice.waveform ? new Uint8Array(att.voice.waveform) : undefined,
        });
      }
    }

    const descBytes = packMediaDescriptor({
      kind: isPhoto ? MEDIA_KIND_PHOTO : MEDIA_KIND_DOCUMENT,
      flags: att.shouldSendAsSpoiler ? 1 : 0,
      fileKey,
      plainSize,
      cipherSize,
      realSize,
      w: att.quick?.width || 0,
      h: att.quick?.height || 0,
      sizeType: 'y',
      mime: att.mimeType || 'application/octet-stream',
      attributes: attrs,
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
      caption: params.text || '',
      entities: apiEntitiesToTl(params.entities),
      extras,
    });

    const nowSecNum = this.v2.serverNowSeconds();
    const sealed = await this.sealOutgoingPayload(
      this.currentUserId,
      sendTarget,
      CONTEXT_MESSAGE,
      descBytes,
      true,
      {
        viewOnce,
        isScheduled: Boolean(params.scheduledAt),
        cacheKey: sendCacheKey,
        arcCtx: {
          dialogId,
          topicId: threadId,
          date: nowSecNum,
          out: true,
          channelState: params.chat && isWebChannelChatId(params.chat.id) ? 1 : 0,
        },
      },
    );
    const wire = sealed.wire;
    // Persist outgoing decrypted attachment bytes in encrypted archive media store for A4 backups (NEVER view-once!)
    if (!params.scheduledAt && !viewOnce && this.currentUserId !== 0n) {
      const outWireHex = wireIdHex(wire);
      const outName = att.filename || (isPhoto ? 'photo.jpg' : 'file');
      const outMime = att.mimeType || (isPhoto ? 'image/jpeg' : 'application/octet-stream');
      this.archive.putMediaFile(this.currentUserId, outWireHex, outName, outMime, plainBytes).catch((err) => {
        this.reportArchiveError(this.currentUserId, 'putMediaFile', err);
      });
    }
    const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
      ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
      : undefined;

    // If Telegram is offline, upload encrypted attachment chunks to Yandex Cloud relay
    // (never for scheduled or view-once messages — those require Telegram).
    if (!params.scheduledAt && !viewOnce && !this.telegramConnected) {
      const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
        ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;
      const rawEnv = unwrapBytes(wire);
      const relayTarget = sealed.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, dialogId);
      if (signerDid && rawEnv && relayTarget) {
        const objectId = await this.relay.uploadAttachment(cipherBytes);
        await this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_MESSAGE,
          flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: BigInt(nowSecNum),
          topicId: threadId,
          replyTo: 0,
          objectId,
          objectSize: BigInt(cipherBytes.length),
          envelope: rawEnv,
        });
        return { handled: true as const, response: undefined };
      }
    }

    const cipherBlob = new Blob([cipherBytes.slice().buffer], { type: 'application/octet-stream' });
    const cipherBlobUrl = URL.createObjectURL(cipherBlob);
    const encryptedAttachment: ApiAttachment = {
      blobUrl: cipherBlobUrl,
      filename: 'spidergram',
      mimeType: 'application/octet-stream',
      size: cipherBytes.length,
      shouldSendAsFile: true,
      uniqueId: att.uniqueId,
      ...(ttlSeconds ? { ttlSeconds } : {}),
    };

    const nextParams = {
      ...params,
      ...CLEARED_ENCRYPTED_SEND_FIELDS,
      text: wire,
      entities: wireEntities,
      attachment: encryptedAttachment,
      replyInfo: nextReplyInfo,
    };

    return {
      handled: false as const,
      args: [nextParams, ...rest] as MethodArgs<'sendMessage'>,
    };
  }

  /** Splits an oversized encrypted file into 2..10 SpiderParts album pieces (matches Android SpiderParts.java). */
  private async encryptAndSendMultipartAttachment(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    att: ApiAttachment,
    plainBytes: Uint8Array,
    sendTarget: { mode: 'v2'; dialogId: bigint } | { mode: 'v1'; dialogId: bigint; key: SpiderChatKey },
    _wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    _canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
    sendCacheKey?: string,
  ) {
    const pieceMaxPlain = Number(largestFileForCipherLimit(this.partCipherLimitBytes));
    const total = plainBytes.length;
    const count = Math.ceil(total / pieceMaxPlain);
    if (count > PARTS_MAX_COUNT) {
      throw new Error(`Spidergram: файл слишком велик (максимум ${PARTS_MAX_COUNT} частей SpiderParts)`);
    }

    const partId = randomBytes(16);
    const groupedId = String(Date.now());
    const baseName = att.filename || 'file';
    const mime = att.mimeType || 'application/octet-stream';
    const nowSecNum = this.v2.serverNowSeconds();

    for (let i = 0; i < count; i++) {
      const offset = i * pieceMaxPlain;
      const slice = plainBytes.subarray(offset, Math.min(total, offset + pieceMaxPlain));
      const pieceKey = randomBytes(32);
      const cipherBytes = encryptFileBytes(slice, pieceKey);
      const plainSize = BigInt(slice.length);
      const cipherSize = encryptedFileLength(plainSize);
      const part: SpiderPart = {
        id: partId,
        index: i,
        count,
        offset: BigInt(offset),
        total: BigInt(total),
      };
      const pieceFileName = `${baseName}.${String(i + 1).padStart(3, '0')}`;
      const descBytes = packMediaDescriptor({
        kind: MEDIA_KIND_DOCUMENT,
        flags: att.shouldSendAsSpoiler ? 1 : 0,
        fileKey: pieceKey,
        plainSize,
        cipherSize,
        realSize: -1n,
        w: 0,
        h: 0,
        sizeType: '',
        mime,
        attributes: [{ type: 'filename', fileName: pieceFileName }],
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
        caption: i === 0 ? (params.text || '') : '',
        entities: i === 0 ? apiEntitiesToTl(params.entities) : [],
        part,
        extras: i === 0 ? extras : {},
      });

      const sealedPiece = await this.sealOutgoingPayload(
        this.currentUserId,
        sendTarget,
        CONTEXT_MESSAGE,
        descBytes,
        true,
        {
          isScheduled: Boolean(params.scheduledAt),
          cacheKey: sendCacheKey ? `${sendCacheKey}:p${i}` : undefined,
          arcCtx: {
            dialogId: sendTarget.dialogId,
            topicId: threadId,
            date: nowSecNum,
            groupedId: BigInt(groupedId),
            out: true,
            channelState: params.chat && isWebChannelChatId(params.chat.id) ? 1 : 0,
          },
        },
      );
      const wire = sealedPiece.wire;
      const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
        : undefined;

      if (!params.scheduledAt && !this.telegramConnected) {
        const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
          ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;
        const rawEnv = unwrapBytes(wire);
        const relayTarget = sealedPiece.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, sendTarget.dialogId);
        if (signerDid && rawEnv && relayTarget) {
          const objectId = await this.relay.uploadAttachment(cipherBytes);
          await this.relay.sendItem(relayTarget, {
            type: RELAY_TYPE_MESSAGE,
            flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
            userId: this.currentUserId,
            deviceId: signerDid,
            date: BigInt(nowSecNum),
            topicId: threadId,
            replyTo: 0,
            objectId,
            objectSize: BigInt(cipherBytes.length),
            envelope: rawEnv,
          });
        }
        continue;
      }

      if (this.rawCallApi) {
        const cipherBlob = new Blob([cipherBytes.slice().buffer], { type: 'application/octet-stream' });
        const cipherBlobUrl = URL.createObjectURL(cipherBlob);
        const pieceAttachment: ApiAttachment = {
          blobUrl: cipherBlobUrl,
          filename: 'spidergram',
          mimeType: 'application/octet-stream',
          size: cipherBytes.length,
          shouldSendAsFile: true,
          uniqueId: `${att.uniqueId || groupedId}_p${i}`,
        };
        const pieceParams = {
          ...params,
          ...CLEARED_ENCRYPTED_SEND_FIELDS,
          text: wire,
          entities: wireEntities,
          attachment: pieceAttachment,
          groupedId,
          shouldGroupMessages: true,
          replyInfo: i === 0 ? nextReplyInfo : undefined,
        };
        await this.rawCallApi('sendMessage', ...([pieceParams, ...rest] as MethodArgs<'sendMessage'>));
      }
    }

    return { handled: true as const, response: undefined };
  }

  private async interceptEditMessage(args: MethodArgs<'editMessage'>) {
    const [params, ...rest] = args;
    const chat = params?.chat;
    if (!chat) return { handled: false as const, args };
    if (this.currentUserId === 0n) throw new SpiderBlockedSendError('no_account', TEXT_ACCOUNT_LOADING);
    await this.ensureLoaded();
    await this.v2.ensureAccountLoaded(this.currentUserId);
    const dialogId = safeToSpiderDialogId(chat.id);
    const isRelayMsg = isRelayUiMessageId(params.message.id);
    const tgMsgId = !isRelayMsg && Number.isInteger(params.message.id) && params.message.id > 0 ? params.message.id : 0;
    const entry = this.later.find(dialogId, params.message.id);
    const isScheduled = Boolean(params.message.isScheduled) || Boolean(entry);

    const origWireHex = this.msgToWireId.get(`${chat.id}:${params.message.id}`);
    const diskInfo = isScheduled
      ? { encrypted: Boolean(entry) || this.isMessageEncrypted(chat.id, params.message), record: undefined }
      : await this.isMessageEncryptedOnDisk(this.currentUserId, chat.id, params.message);
    const prevRecord = diskInfo.record;
    const wasEncrypted = diskInfo.encrypted;

    const fallbackTopic = this.extractTopicIdFromReplyInfo(params.message.replyInfo);
    const preserveTopic = prevRecord && prevRecord.topicId > 0n ? prevRecord.topicId : fallbackTopic;

    let sendMode = await this.resolveSendMode(this.currentUserId, chat.id, dialogId, preserveTopic);
    if (sendMode.mode === 'plain') {
      if (entry && !await this.later.giveToTelegram(entry)) return { handled: true as const, response: undefined };
      if (!wasEncrypted) {
        return { handled: false as const, args };
      }
      // Previously encrypted message must never be edited into plaintext even if lock is currently open
      if (!this.v2.isLeader(this.currentUserId)) {
        throw new SpiderBlockedSendError('standby', this.standbyText(this.currentUserId));
      }
      if (this.v2.isV2ChatSync(this.currentUserId, dialogId) || this.v2.hasLiveV2EpochsSync(this.currentUserId, dialogId)) {
        const ready = await this.v2.ensureEpochForSend(this.currentUserId, dialogId);
        if (ready !== 'SENDABLE') {
          throw new SpiderBlockedSendError(
            ready === 'MEMBER_CHECK' ? V2_MEMBER_CHECK : ready === 'KEYS_PENDING' ? 'keys_pending' : 'no_key',
            ready === 'MEMBER_CHECK' || ready === 'KEYS_PENDING' ? TEXT_KEY_NOT_READY : 'Spidergram: нет ключа чата для правки зашифрованного сообщения',
          );
        }
        sendMode = { mode: 'v2', dialogId };
      } else {
        const chatKey = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
        if (!chatKey || !this.keyStore.isSaved(this.currentUserId)) {
          throw new SpiderBlockedSendError('no_key', 'Spidergram: нет ключа чата для правки зашифрованного сообщения');
        }
        sendMode = { mode: 'v1', dialogId, key: chatKey };
      }
    }
    if (entry) {
      await this.editLater(entry, params);
      return { handled: true as const, response: undefined };
    }
    if (params.richMessage && params.attachment) {
      throw new Error('Spidergram: нельзя одновременно заменить вложение и форматированный текст');
    }
    if (isScheduled && params.attachment) {
      throw new Error('Spidergram: такую правку отложенного сообщения нельзя зашифровать');
    }

    const nowEdit = this.v2.serverNowSeconds();
    const fallbackReply = params.message.replyInfo?.type === 'message' && params.message.replyInfo.replyToMsgId
      ? params.message.replyInfo.replyToMsgId
      : 0;
    let fallbackGrouped = 0n;
    if (params.message.groupedId) {
      try {
        fallbackGrouped = BigInt(params.message.groupedId);
      } catch {
        fallbackGrouped = 0n;
      }
    }

    const preserveReply = prevRecord && prevRecord.replyToMsgId > 0
      ? prevRecord.replyToMsgId
      : (Number.isInteger(fallbackReply) && fallbackReply > 0 ? fallbackReply : 0);
    const preserveGrouped = prevRecord && prevRecord.groupedId !== 0n ? prevRecord.groupedId : fallbackGrouped;
    const preserveDate = prevRecord && prevRecord.date > 0 ? prevRecord.date : (params.message.date || nowEdit);
    const arcCtxBase: V2ArchiveWriteContext = {
      dialogId,
      topicId: preserveTopic,
      msgId: tgMsgId,
      date: preserveDate,
      editDate: nowEdit,
      replyToMsgId: preserveReply,
      groupedId: preserveGrouped,
      replyWire: prevRecord?.replyWire,
      relayObjectId: prevRecord?.relayObjectId,
      relayObjectSize: prevRecord?.relayObjectSize,
      out: true,
      relayOnly: isRelayMsg,
      forwarded: Boolean(prevRecord && (prevRecord.flags & ARCHIVE_FLAG_FORWARDED) !== 0),
      channelState: isWebChannelChatId(chat.id) ? 1 : 0,
    };

    // Preserve previous message extras (quote, effect, forward) without keeping stale rich/later fields
    const preservedExtras: SpiderExtras = {};
    let prevHasBoard = false;
    if (prevRecord) {
      try {
        const prevExtras = (prevRecord.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0
          ? unpackMediaDescriptor(prevRecord.body)?.extras
          : unpackBody(prevRecord.body).extras;
        if (prevExtras) {
          if (prevExtras.quote) preservedExtras.quote = prevExtras.quote;
          if (prevExtras.effect) preservedExtras.effect = prevExtras.effect;
          if (prevExtras.forward) preservedExtras.forward = prevExtras.forward;
          if (prevExtras.poll || prevExtras.todo) prevHasBoard = true;
        }
      } catch {
        // Ignore malformed previous body
      }
    }

    // Editing with replacement attachment: seal bytes and descriptor or fail closed if unsupported
    if (params.attachment) {
      const att = params.attachment;
      if (att.isFromMessageMedia && att.editState) {
        throw new Error('Spidergram: изменение обложки видео не поддерживается в зашифрованном чате');
      }
      if (att.gif) {
        throw new Error('Spidergram: замену на GIF нельзя зашифровать при правке сообщения');
      }
      if (!att.blobUrl) {
        throw new Error('Spidergram: это вложение нельзя зашифровать при правке сообщения');
      }
      if (isRelayMsg || !this.telegramConnected) {
        throw new Error('Spidergram: замена вложения при правке требует подключения к Telegram');
      }
      const blobResp = await fetch(att.blobUrl);
      const plainBytes = new Uint8Array(await blobResp.arrayBuffer());
      if (encryptedFileLength(BigInt(plainBytes.length)) > this.partCipherLimitBytes) {
        throw new Error('Spidergram: при правке нельзя заменить файл размером больше 2 ГБ');
      }
      const canPack = this.auto.canPackChat(this.currentUserId, dialogId);
      let toEncrypt: Uint8Array = plainBytes;
      let realSize = -1n;
      if (canPack) {
        const packed = packFileBytes(plainBytes);
        if (packed) {
          toEncrypt = packed;
          realSize = BigInt(plainBytes.length);
        }
      }
      const fileKey = randomBytes(32);
      const cipherBytes = encryptFileBytes(toEncrypt, fileKey);
      const plainSize = BigInt(toEncrypt.length);
      const cipherSize = encryptedFileLength(plainSize);
      const isPhoto = !att.shouldSendAsFile && att.mimeType.startsWith('image/') && !att.mimeType.includes('gif');
      const attrs: TlDocumentAttribute[] = [];
      if (!isPhoto) {
        attrs.push({ type: 'filename', fileName: att.filename || 'file' });
        if (att.quick) {
          if (att.mimeType.startsWith('video/')) {
            attrs.push({
              type: 'video',
              duration: att.quick.duration || 0,
              w: att.quick.width || 0,
              h: att.quick.height || 0,
              roundMessage: Boolean(att.isRoundVideo),
              supportsStreaming: false,
            });
          } else if (att.mimeType.startsWith('image/')) {
            attrs.push({ type: 'imageSize', w: att.quick.width || 0, h: att.quick.height || 0 });
          }
        }
        if (att.voice) {
          attrs.push({
            type: 'audio',
            voice: true,
            duration: att.voice.duration || 0,
            waveform: att.voice.waveform ? new Uint8Array(att.voice.waveform) : undefined,
          });
        }
      }
      const viewOnce = Boolean(att.ttlSeconds && att.ttlSeconds > 0);
      const editDesc: SpiderMediaDescriptor = {
        kind: isPhoto ? MEDIA_KIND_PHOTO : MEDIA_KIND_DOCUMENT,
        flags: att.shouldSendAsSpoiler ? 1 : 0,
        fileKey,
        plainSize,
        cipherSize,
        realSize,
        w: att.quick?.width || 0,
        h: att.quick?.height || 0,
        sizeType: 'y',
        mime: att.mimeType || 'application/octet-stream',
        attributes: attrs,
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
        caption: params.text || '',
        entities: apiEntitiesToTl(params.entities),
        extras: preservedExtras,
      };
      const descBytes = packMediaDescriptor(editDesc);
      const sealedAtt = await this.sealOutgoingPayload(
        this.currentUserId, sendMode, CONTEXT_MESSAGE, descBytes, true,
        { viewOnce, isScheduled, arcCtx: arcCtxBase },
      );
      const wire = sealedAtt.wire;
      const newWireHex = wireIdHex(wire);
      this.rememberMediaDescriptor(messageKey({ chatId: chat.id, id: params.message.id, isScheduled }), editDesc);
      if (!isScheduled && !viewOnce && !sealedAtt.archiveAlreadyWritten) {
        let eFlags = ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_CHANNEL_KNOWN | ARCHIVE_FLAG_IS_MEDIA;
        if (isWebChannelChatId(chat.id)) eFlags |= ARCHIVE_FLAG_IS_CHANNEL;
        if (prevRecord && (prevRecord.flags & ARCHIVE_FLAG_FORWARDED) !== 0) eFlags |= ARCHIVE_FLAG_FORWARDED;
        try {
          await this.archive.put(this.currentUserId, {
            wireId: wireIdBytes(wire),
            dialogId,
            topicId: preserveTopic,
            msgId: tgMsgId,
            senderId: prevRecord && prevRecord.senderId > 0n ? prevRecord.senderId : this.currentUserId,
            date: preserveDate,
            editDate: nowEdit,
            replyToMsgId: preserveReply,
            groupedId: preserveGrouped,
            replyWire: prevRecord?.replyWire,
            relayObjectId: prevRecord?.relayObjectId,
            relayObjectSize: prevRecord?.relayObjectSize,
            lockKind: ARCHIVE_LOCK_TELEGRAM,
            flags: eFlags,
            body: descBytes,
          });
        } catch (err) {
          this.reportArchiveError(this.currentUserId, 'edit', err);
        }
      }
      if (!isScheduled && !viewOnce && this.currentUserId !== 0n) {
        const outName = att.filename || (isPhoto ? 'photo.jpg' : 'file');
        const outMime = att.mimeType || (isPhoto ? 'image/jpeg' : 'application/octet-stream');
        this.archive.putMediaFile(this.currentUserId, newWireHex, outName, outMime, plainBytes).catch((err) => {
          this.reportArchiveError(this.currentUserId, 'putMediaFile', err);
        });
      }
      const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
        : undefined;
      const cipherBlob = new Blob([cipherBytes.slice().buffer], { type: 'application/octet-stream' });
      const encryptedAttachment: ApiAttachment = {
        blobUrl: URL.createObjectURL(cipherBlob),
        filename: 'spidergram',
        mimeType: 'application/octet-stream',
        size: cipherBytes.length,
        shouldSendAsFile: true,
        uniqueId: att.uniqueId,
        ...(att.ttlSeconds ? { ttlSeconds: att.ttlSeconds } : {}),
      };
      return {
        handled: false as const,
        args: [{
          ...params,
          text: wire,
          entities: wireEntities,
          richMessage: undefined,
          attachment: encryptedAttachment,
          noWebPage: true,
        }, ...rest] as MethodArgs<'editMessage'>,
      };
    }

    const msgKey = messageKey({ chatId: chat.id, id: params.message.id, isScheduled });
    const prevMeta = this.msgMeta.get(msgKey);
    if (prevMeta?.boardId || prevHasBoard) {
      throw new Error('Spidergram: опрос или список задач нельзя изменить обычной текстовой правкой');
    }

    const existingMediaDesc = (prevRecord && (prevRecord.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0
      ? unpackMediaDescriptor(prevRecord.body)
      : undefined) ?? this.mediaDescriptorByMsgKey.get(msgKey);
    const hasMessageMedia = Boolean(
      params.message.content?.photo || params.message.content?.video || params.message.content?.document
      || params.message.content?.audio || params.message.content?.voice
      || params.message.content?.sticker || params.message.content?.contact,
    );

    let plainText = params.text || '';
    let tlEntities = apiEntitiesToTl(params.entities);
    let body: Uint8Array;
    let isMediaEdit = false;
    let updatedMediaDesc: SpiderMediaDescriptor | undefined;
    const viewOnceEdit = Boolean(params.message.content?.ttlSeconds || prevMeta?.viewOnce);

    if (existingMediaDesc) {
      if (params.richMessage) {
        throw new Error('Spidergram: форматированный текст нельзя использовать в подписи к медиа');
      }
      updatedMediaDesc = {
        ...existingMediaDesc,
        caption: plainText,
        entities: tlEntities,
        extras: {
          ...existingMediaDesc.extras,
          ...preservedExtras,
          later: undefined,
          richRaw: undefined,
        },
      };
      body = packMediaDescriptor(updatedMediaDesc);
      isMediaEdit = true;
    } else if (hasMessageMedia) {
      throw new Error('Spidergram: не удалось найти ключ файла для правки подписи');
    } else {
      if (params.richMessage) {
        const richRaw = encodeRichMessageSafe(params.richMessage);
        if (!richRaw) {
          throw new Error('Spidergram: форматированное сообщение содержит внешние медиа или запрещённые кнопки');
        }
        preservedExtras.richRaw = richRaw;
        if (!plainText) {
          plainText = richMessageToPlainFallback(params.richMessage.blocks);
          tlEntities = [];
        }
      }
      body = packBody(plainText, tlEntities, undefined, preservedExtras);
    }

    const sealed = await this.sealOutgoingPayload(
      this.currentUserId,
      sendMode,
      CONTEXT_MESSAGE,
      body,
      isMediaEdit,
      {
        viewOnce: viewOnceEdit,
        isScheduled,
        arcCtx: arcCtxBase,
      },
    );
    const wire = sealed.wire;
    const newWireHex = wireIdHex(wire);
    if (updatedMediaDesc) {
      this.rememberMediaDescriptor(msgKey, updatedMediaDesc);
    }

    const effectiveOrigWireHex = origWireHex
      ?? (prevRecord ? toHex(prevRecord.wireId) : undefined)
      ?? (params.message.content?.text?.text && looksEncrypted(params.message.content.text.text)
        ? wireIdHex(params.message.content.text.text)
        : undefined);

    // Archive edited v1 message immediately (v2 already committed archive + chain atomically!)
    if (!isScheduled && !viewOnceEdit && !sealed.archiveAlreadyWritten) {
      let eFlags = ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_CHANNEL_KNOWN;
      if (isMediaEdit) eFlags |= ARCHIVE_FLAG_IS_MEDIA;
      if (isRelayMsg) eFlags |= ARCHIVE_FLAG_RELAY_ONLY;
      if (isWebChannelChatId(chat.id)) eFlags |= ARCHIVE_FLAG_IS_CHANNEL;
      if (prevRecord && (prevRecord.flags & ARCHIVE_FLAG_FORWARDED) !== 0) eFlags |= ARCHIVE_FLAG_FORWARDED;
      try {
        await this.archive.put(
          this.currentUserId,
          {
            wireId: wireIdBytes(wire),
            dialogId,
            topicId: preserveTopic,
            msgId: tgMsgId,
            senderId: prevRecord && prevRecord.senderId > 0n ? prevRecord.senderId : this.currentUserId,
            date: preserveDate,
            editDate: nowEdit,
            replyToMsgId: preserveReply,
            groupedId: preserveGrouped,
            replyWire: prevRecord?.replyWire,
            relayObjectId: prevRecord?.relayObjectId,
            relayObjectSize: prevRecord?.relayObjectSize,
            lockKind: isRelayMsg ? ARCHIVE_LOCK_RELAY_ONLY : ARCHIVE_LOCK_TELEGRAM,
            flags: eFlags,
            body,
          },
          isRelayMsg && effectiveOrigWireHex ? { replacesWireHex: effectiveOrigWireHex } : undefined,
        );
      } catch (err) {
        this.reportArchiveError(this.currentUserId, 'edit', err);
      }
    }
    if (!isScheduled) {
      this.msgToWireId.set(`${chat.id}:${params.message.id}`, newWireHex);
    }
    if (!isScheduled && isRelayMsg) {
      this.relayWireToUiId.set(`${this.currentUserId}:${newWireHex}`, params.message.id);
      await this.archive.markRelayPlaced(this.currentUserId, newWireHex).catch((err) => {
        this.reportArchiveError(this.currentUserId, 'markRelayPlaced', err);
      });
    }

    const signerDid = this.v2.deviceStateSync(this.currentUserId)?.deviceId
      ?? this.auto.getIdentity(this.currentUserId)?.bundle.deviceId;
    const rawEnv = unwrapBytes(wire);
    const relayTarget = sealed.relayTarget ?? this.relay.activeSendTarget(this.currentUserId, dialogId);

    if (!isScheduled && (isRelayMsg || !this.telegramConnected)) {
      if (signerDid && rawEnv && effectiveOrigWireHex && relayTarget) {
        await this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_EDIT,
          flags: 0,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: BigInt(nowEdit),
          topicId: preserveTopic,
          replyTo: 0,
          replyWire: fromHex(effectiveOrigWireHex),
          envelope: rawEnv,
        });
        this.emitUpdate?.({
          '@type': 'updateMessage',
          chatId: chat.id,
          id: params.message.id,
          message: {
            content: isMediaEdit
              ? { ...params.message.content, text: { text: plainText, entities: params.entities } }
              : { text: { text: plainText, entities: params.entities } },
            isEdited: true,
            editDate: nowEdit,
          },
        });
        return { handled: true as const, response: undefined };
      }
    }

    const mirrorEditToRelay = !isScheduled && !isRelayMsg && signerDid && rawEnv && effectiveOrigWireHex && relayTarget
      ? () => {
        void this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_EDIT,
          flags: 0,
          userId: this.currentUserId,
          deviceId: signerDid,
          date: BigInt(nowEdit),
          topicId: preserveTopic,
          replyTo: 0,
          replyWire: fromHex(effectiveOrigWireHex),
          envelope: rawEnv,
        }).catch(() => undefined);
      }
      : undefined;

    const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
      ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
      : undefined;

    return {
      handled: false as const,
      args: [{
        ...params,
        text: wire,
        entities: wireEntities,
        richMessage: undefined,
        attachment: undefined,
        noWebPage: true,
      }, ...rest] as MethodArgs<'editMessage'>,
      afterSend: mirrorEditToRelay,
    };
  }

  private async interceptDownloadMedia(args: MethodArgs<'downloadMedia'>) {
    const [params, onProgress] = args as unknown as [{ url: string; mediaFormat: ApiMediaFormat }, ApiOnProgress?];
    if (!params?.url) return { handled: false as const, args };

    const meta = this.findMediaMeta(params.url);
    if (!meta) return { handled: false as const, args };
    const isStickerEffectRequest = params.url.includes('?size=f') && Boolean(meta.stickerHasEffect);

    // Return cached decrypted blob if already decrypted
    const cached = this.decryptedMediaCache.get(meta.mediaUrl);
    if (cached) {
      if (isStickerEffectRequest) {
        const containerBytes = new Uint8Array(await cached.blob.arrayBuffer());
        const effectBytes = extractSpiderStickerEffect(containerBytes);
        if (!effectBytes) return { handled: true as const, response: undefined };
        const effectBlob = new Blob([effectBytes.slice().buffer], { type: 'application/x-tgsticker' });
        return {
          handled: true as const,
          response: await this.formatDecryptedMediaResponse(effectBlob, 'application/x-tgsticker', params.mediaFormat),
        };
      }
      return {
        handled: true as const,
        response: await this.formatDecryptedMediaResponse(cached.blob, cached.mimeType, params.mediaFormat),
      };
    }

    // Check persistent encrypted archive media store (survives restarts & serves backup-restored files!)
    if (meta.wireHex && this.currentUserId !== 0n) {
      const persisted = await this.archive.getMediaFile(this.currentUserId, meta.wireHex);
      if (persisted && persisted.data.length > 0) {
        const mime = persisted.mimeType || meta.mime;
        const blob = new Blob([persisted.data.slice().buffer], { type: mime });
        this.decryptedMediaCache.set(meta.mediaUrl, { blob, mimeType: mime });
        if (isStickerEffectRequest) {
          const effectBytes = extractSpiderStickerEffect(persisted.data);
          if (!effectBytes) return { handled: true as const, response: undefined };
          const effectBlob = new Blob([effectBytes.slice().buffer], { type: 'application/x-tgsticker' });
          return {
            handled: true as const,
            response: await this.formatDecryptedMediaResponse(effectBlob, 'application/x-tgsticker', params.mediaFormat),
          };
        }
        return {
          handled: true as const,
          response: await this.formatDecryptedMediaResponse(blob, mime, params.mediaFormat),
        };
      }
    }

    // Download ciphertext either from Yandex Cloud backup channel or from Telegram
    let cipherBytes: Uint8Array;
    if (meta.relayObjectId && meta.relayObjectSize) {
      cipherBytes = await this.relay.downloadAttachment(meta.relayObjectId, meta.relayObjectSize);
    } else if (meta.origTelegramUrl && this.rawCallApi) {
      const rawRes = await this.rawCallApi(
        'downloadMedia',
        { url: meta.origTelegramUrl, mediaFormat: ApiMediaFormat.BlobUrl },
        onProgress,
      ) as { dataBlob?: Blob | string } | undefined;
      if (!rawRes?.dataBlob) return { handled: true as const, response: undefined };
      if (rawRes.dataBlob instanceof Blob) {
        cipherBytes = new Uint8Array(await rawRes.dataBlob.arrayBuffer());
      } else {
        const fetched = await fetch(rawRes.dataBlob);
        cipherBytes = new Uint8Array(await fetched.arrayBuffer());
      }
    } else {
      return { handled: true as const, response: undefined };
    }

    // Verify STREAM AES-256-GCM tags, padding, and optional zlib decompression
    const plainBytes = decryptFileBytes(cipherBytes, meta.fileKey, meta.plainSize, meta.realSize);

    // Handle multi-part > 2 GB files (SpiderParts)
    if (meta.part && meta.partLocalId) {
      const status = this.parts.addDecryptedPiece(meta.partLocalId, meta.part, plainBytes);
      if (status.completed) {
        const assembled = this.parts.assembleBlob(meta.partLocalId, meta.mime);
        if (assembled) {
          this.decryptedMediaCache.set(meta.mediaUrl, { blob: assembled.blob, mimeType: meta.mime });
          return {
            handled: true as const,
            response: await this.formatDecryptedMediaResponse(assembled.blob, meta.mime, params.mediaFormat),
          };
        }
      }
    }

    const blob = new Blob([plainBytes.slice().buffer], { type: meta.mime });
    this.decryptedMediaCache.set(meta.mediaUrl, { blob, mimeType: meta.mime });
    if (meta.wireHex && !meta.viewOnce && this.currentUserId !== 0n) {
      this.archive.putMediaFile(this.currentUserId, meta.wireHex, meta.fileName || 'file', meta.mime, plainBytes).catch((err) => {
        this.reportArchiveError(this.currentUserId, 'putMediaFile', err);
      });
    }
    if (isStickerEffectRequest) {
      const effectBytes = extractSpiderStickerEffect(plainBytes);
      if (!effectBytes) return { handled: true as const, response: undefined };
      const effectBlob = new Blob([effectBytes.slice().buffer], { type: 'application/x-tgsticker' });
      return {
        handled: true as const,
        response: await this.formatDecryptedMediaResponse(effectBlob, 'application/x-tgsticker', params.mediaFormat),
      };
    }
    return {
      handled: true as const,
      response: await this.formatDecryptedMediaResponse(blob, meta.mime, params.mediaFormat),
    };
  }

  private findMediaMeta(url: string): SpiderEncryptedMediaMeta | undefined {
    const direct = this.mediaMeta.get(url);
    if (direct) return direct;
    // Strip size suffix (e.g. "photo<id>?size=y" -> "photo<id>", "sticker<id>?size=f" -> "sticker<id>")
    const q = url.indexOf('?');
    const baseUrl = q > 0 ? url.slice(0, q) : url;
    const base = this.mediaMeta.get(baseUrl);
    if (base) return base;
    // Web A StickerView uses `document<id>` for inline/preview while Sticker.tsx uses `sticker<id>?size=f` for effect.
    if (baseUrl.startsWith('document')) {
      const asSticker = this.mediaMeta.get(`sticker${baseUrl.slice(8)}`);
      if (asSticker) return asSticker;
    } else if (baseUrl.startsWith('sticker')) {
      const asDoc = this.mediaMeta.get(`document${baseUrl.slice(7)}`);
      if (asDoc) return asDoc;
    }
    for (const [k, v] of this.mediaMeta.entries()) {
      if (url.includes(k)) return v;
    }
    return undefined;
  }

  private async formatDecryptedMediaResponse(blob: Blob, mimeType: string, format: ApiMediaFormat) {
    if (format === ApiMediaFormat.Text) {
      return { dataBlob: await blob.text(), mimeType };
    }
    return { dataBlob: blob, mimeType };
  }

  // ---- Hook 2: afterCallApi ----

  async afterCallApi(fnName: string, args: unknown[], response: unknown): Promise<void> {
    if (!response || typeof response !== 'object') return;
    const obj = response as Record<string, unknown>;

    // B4: capture send-time encryption intent on optimistic local messages (NEVER false on missing/expired keys!)
    if (fnName === 'sendMessageLocal' && isApiMessage(response) && this.currentUserId !== 0n) {
      const [sendParams] = args as [{ chat?: ApiChat; replyInfo?: { type?: string; replyToTopId?: number } }];
      const dialogId = safeToSpiderDialogId(response.chatId);
      const tid = sendParams?.replyInfo?.type === 'message' && sendParams.replyInfo.replyToTopId
        ? BigInt(sendParams.replyInfo.replyToTopId)
        : 0n;
      if (dialogId !== 0n) {
        this.recordOutgoingIntent(response.chatId, response.id, dialogId, tid);
      }
      return;
    }

    if (Array.isArray(obj.chats)) {
      for (const c of obj.chats) {
        this.processChatObject(c as ApiChat);
      }
    }
    if (obj.chat && typeof obj.chat === 'object') {
      this.processChatObject(obj.chat as ApiChat);
    }
    if (Array.isArray(obj.users)) {
      for (const u of obj.users) {
        this.processUserObject(u as ApiUser);
      }
    }
    if (obj.user && typeof obj.user === 'object') {
      this.processUserObject(obj.user as ApiUser);
    }
    if (fnName === 'fetchFullUser' && obj.fullInfo && typeof obj.fullInfo === 'object') {
      const targetUserId = (obj.user as ApiUser | undefined)?.id ?? (args[0] as { id?: string } | undefined)?.id;
      const fullInfo = obj.fullInfo as ApiUserFullInfo;
      this.processUserFullInfo(targetUserId, fullInfo, true);
      if (targetUserId && fullInfo.profilePhoto) {
        this.avatars.noteUserFullPhoto(targetUserId, fullInfo.profilePhoto);
      }
    }

    const batchMsgs: ApiMessage[] = [];
    const listed = Array.isArray(response) ? response : obj.messages;
    if (Array.isArray(listed)) {
      for (const m of listed) {
        if (isApiMessage(m)) batchMsgs.push(m);
      }
    }
    if (isApiMessage(obj.message)) {
      batchMsgs.push(obj.message);
    }
    if (obj.lastMessageByChatId && typeof obj.lastMessageByChatId === 'object') {
      for (const m of Object.values(obj.lastMessageByChatId as Record<string, unknown>)) {
        if (isApiMessage(m)) batchMsgs.push(m);
      }
    }
    if (obj.replyMessages && typeof obj.replyMessages === 'object') {
      for (const m of Object.values(obj.replyMessages as Record<string, unknown>)) {
        if (isApiMessage(m)) batchMsgs.push(m);
      }
    }
    if (Array.isArray(obj.pinnedMessages)) {
      for (const m of obj.pinnedMessages) {
        if (isApiMessage(m)) batchMsgs.push(m);
      }
    }
    if (isApiMessage(obj.topMessage)) {
      batchMsgs.push(obj.topMessage);
    }
    if (fnName === 'fetchScheduledHistory' && Array.isArray(obj.messages)) {
      const [{ chat }] = args as MethodArgs<'fetchScheduledHistory'>;
      obj.messages = await this.completeScheduledList(chat, batchMsgs);
      return;
    }
    if (batchMsgs.length > 0) {
      await this.decryptApiMessagesBatch(batchMsgs);
    }
    if (Array.isArray(obj.messages) && batchMsgs.some((m) => this.hiddenMessages.has(messageKey(m)))) {
      obj.messages = obj.messages.filter((m) => !isApiMessage(m) || !this.hiddenMessages.has(messageKey(m)));
    }
    if (fnName === 'fetchFullChat' || fnName === 'fetchFullUser') {
      const [arg0] = args as [ApiChat | { id: string }];
      const id = arg0?.id;
      const fullInfo = obj.fullInfo as {
        hasScheduledMessages?: boolean;
        adminMembersById?: Record<string, { userId: string; isAdmin?: boolean; isOwner?: boolean }>;
        members?: Array<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>;
      } | undefined;
      if (fullInfo && id && this.later.visible(safeToSpiderDialogId(id)).length > 0) {
        fullInfo.hasScheduledMessages = true;
      }
      if (fnName === 'fetchFullChat' && id && this.currentUserId !== 0n) {
        const dialogId = safeToSpiderDialogId(id);
        if (dialogId < 0n) {
          const chatObj = (this.knownPeers.get(id) ?? arg0) as ApiChat | undefined;
          const admins = this.extractAdminsFromFullInfo(chatObj, fullInfo);
          if (admins) {
            this.recordGroupAdmins(this.currentUserId, dialogId, admins);
          }
        }
      }
    }
    if (fnName === 'fetchMembers' && this.currentUserId !== 0n) {
      const [params] = args as [{ chat?: ApiChat; memberFilter?: string }];
      if (params?.chat && params.memberFilter === 'admin' && Array.isArray(obj.members)) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        if (dialogId < 0n) {
          const admins = this.extractAdminsFromMemberList(
            obj.members as Array<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>,
            true,
          );
          this.recordGroupAdmins(this.currentUserId, dialogId, admins);
        }
      }
    }
    // v2.4 SpiderFolders: merge local folders (id >= 1000) into fetchChatFolders response
    if (fnName === 'fetchChatFolders' && this.currentUserId !== 0n && obj.byId && typeof obj.byId === 'object') {
      const byId = obj.byId as Record<number, ApiChatFolder>;
      const orderedIds = Array.isArray(obj.orderedIds) ? (obj.orderedIds as number[]) : [];
      this.serverFolderCount = Object.keys(byId).length;
      for (const lf of this.folders.listLocalFolders(this.currentUserId)) {
        byId[lf.id] = lf as unknown as ApiChatFolder;
        if (!orderedIds.includes(lf.id)) orderedIds.push(lf.id);
      }
    }
    // v2.4 SpiderGifs: merge archived local GIFs directly into fetchSavedGifs response
    if (fnName === 'fetchSavedGifs' && this.currentUserId !== 0n && Array.isArray(obj.gifs)) {
      const serverGifs = obj.gifs as Array<Record<string, unknown>>;
      obj.gifs = this.gifs.mergeFromServerSync(this.currentUserId, serverGifs);
    }
  }

  // ---- Hook 3: onWorkerUpdate ----

  /** False if nobody should see the update. */
  onWorkerUpdate(update: ApiUpdate): boolean {
    this.processWorkerUpdate(update);
    return update['@type'] !== 'newMessage' || !update.message
      || !this.hiddenMessages.has(messageKey(update.message as ApiMessage));
  }

  private processWorkerUpdate(update: ApiUpdate): void {
    this.hasOwnUpdates = true;
    switch (update['@type']) {
      case 'updateCurrentUser':
        this.isCurrentUserPremium = Boolean(update.currentUser?.isPremium);
        if (update.currentUser) {
          this.processUserObject(update.currentUser);
          const fn = update.currentUser.firstName || '';
          const ln = update.currentUser.lastName || '';
          const activeUname = update.currentUser.usernames?.find((u) => u.isActive)?.username
            || update.currentUser.usernames?.[0]?.username;
          this.currentUserDisplayName = `${fn} ${ln}`.trim()
            || (activeUname ? `@${activeUname.replace(/^@/, '')}` : '');
          if (update.currentUserFullInfo) {
            this.processUserFullInfo(update.currentUser.id, update.currentUserFullInfo, true);
          }
        }
        this.setCurrentUser(update.currentUser?.id);
        break;
      case 'updateEntities':
        if (update.chats) {
          for (const c of Object.values(update.chats)) {
            this.processChatObject(c);
          }
        }
        if (update.users) {
          for (const u of Object.values(update.users)) {
            this.processUserObject(u);
          }
        }
        break;
      case 'updateServerTimeOffset':
        if (typeof update.serverTimeOffset === 'number' && Number.isFinite(update.serverTimeOffset)) {
          this.v2.noteServerTime(Math.floor(Date.now() / 1000) + Math.trunc(update.serverTimeOffset));
        }
        break;
      case 'updateConnectionState': {
        const wasConnected = this.telegramConnected;
        this.telegramConnected = update.connectionState === 'connectionStateReady';
        this.relay.setContext({ telegramConnected: this.telegramConnected });
        this.later.poke();
        if (this.currentUserId !== 0n) {
          if (this.telegramConnected) {
            this.groupAdminsRefreshCooldownMs.clear();
            void this.v2.onTelegramConnected(this.currentUserId);
            this.joinOpenChat();
            void this.flushPendingTelegramDeletes(this.currentUserId).catch(() => undefined);
            if (this.circle.isEnabled()) {
              void this.circle.ensureJoined(this.currentUserId).then(() => {
                this.circle.startPolling(this.currentUserId, Boolean(this.openWebChatId));
              });
            }
          } else if (wasConnected) {
            this.v2.onTelegramDisconnected(this.currentUserId);
          }
        }
        this.notifyUi();
        break;
      }
      case 'updateAuthorizationState':
        if (update.authorizationState === 'authorizationStateWaitPhoneNumber') {
          this.relay.stop();
          this.circle.stopPolling();
          this.avatars.clear();
          if (this.currentUserId !== 0n) {
            this.v2.onTelegramDisconnected(this.currentUserId);
          }
        }
        break;
      case 'updateChatFullInfo':
        if (this.currentUserId !== 0n && update.id && update.fullInfo) {
          const dialogId = safeToSpiderDialogId(update.id);
          if (dialogId < 0n) {
            const chatObj = this.knownPeers.get(update.id) as ApiChat | undefined;
            const fullInfo = update.fullInfo as {
              adminMembersById?: Record<string, { userId: string; isAdmin?: boolean; isOwner?: boolean }>;
              members?: Array<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>;
              migratedFrom?: { chatId?: string };
            };
            const admins = this.extractAdminsFromFullInfo(chatObj, fullInfo);
            if (admins) {
              this.recordGroupAdmins(this.currentUserId, dialogId, admins);
            }
            if (fullInfo.migratedFrom?.chatId) {
              const fromDialogId = safeToSpiderDialogId(fullInfo.migratedFrom.chatId);
              if (fromDialogId < 0n && fromDialogId !== dialogId) {
                this.triggerSupergroupMigration(this.currentUserId, fromDialogId, dialogId);
              }
            }
          }
        }
        break;
      case 'updateChatMembers':
        if (this.currentUserId !== 0n && update.id) {
          const dialogId = safeToSpiderDialogId(update.id);
          if (dialogId < 0n) {
            const cacheKey = `${this.currentUserId}:${dialogId}`;
            const cached = this.groupAdminsCache.get(cacheKey);
            if (update.deletedMemberId) {
              const removedUid = safeToSpiderDialogId(update.deletedMemberId);
              if (removedUid > 0n) {
                if (cached) cached.admins.delete(removedUid);
                if (removedUid === this.currentUserId) this.knownAdminDialogs.delete(dialogId);
                // It has no date and may be old, so the server is asked; the service message says when it was
                void this.v2.onUserMaybeLeft(this.currentUserId, dialogId, removedUid);
              }
            }
            if (Array.isArray(update.replacedMembers) && cached) {
              for (const m of update.replacedMembers) {
                let mid = 0n;
                try {
                  mid = BigInt(m.userId);
                } catch {
                  continue;
                }
                if (mid <= 0n) continue;
                if (m.isAdmin || m.isOwner) {
                  if (Date.now() - cached.fetchedAtMs <= GROUP_ADMINS_TTL_MS) {
                    cached.admins.add(mid);
                  }
                } else {
                  cached.admins.delete(mid);
                  if (mid === this.currentUserId) this.knownAdminDialogs.delete(dialogId);
                }
              }
            }
          }
        }
        break;
      case 'updateUser':
        if (update.user) {
          this.processUserObject(update.user as ApiUser, update.id);
        }
        if (update.id && update.fullInfo) {
          this.processUserFullInfo(update.id, update.fullInfo, true);
        }
        break;
      case 'updateUserFullInfo':
        if (update.id && update.fullInfo) {
          this.processUserFullInfo(
            update.id,
            update.fullInfo,
            typeof update.fullInfo.commonChatsCount === 'number',
          );
          if (update.fullInfo.profilePhoto) {
            this.avatars.noteUserFullPhoto(update.id, update.fullInfo.profilePhoto);
          }
        }
        break;
      case 'newMessage':
      case 'newScheduledMessage':
      case 'updateMessageSendSucceeded':
      case 'updateScheduledMessageSendSucceeded':
        if (update.message) {
          const m = update.message as ApiMessage;
          this.handleMessageActionForV2(m);
          this.decryptApiMessageInPlace(m);
          if (update['@type'] === 'updateScheduledMessageSendSucceeded') {
            this.later.onNumber(safeToSpiderDialogId(m.chatId), update.localId, m.id);
          }
          if (update['@type'] === 'updateMessageSendSucceeded') {
            this.flushPendingOutgoingNotes(m);
            const localId = (update as { localId?: number }).localId;
            if (typeof localId === 'number') {
              const prevIntent = this.outgoingIntentByMsgKey.get(`${m.chatId}:${localId}`);
              if (prevIntent !== undefined) {
                this.outgoingIntentByMsgKey.delete(`${m.chatId}:${localId}`);
                this.outgoingIntentByMsgKey.set(`${m.chatId}:${m.id}`, prevIntent);
              }
              if (this.currentUserId !== 0n) {
                const did = safeToSpiderDialogId(m.chatId);
                if (did !== 0n) {
                  void this.v2.clearSentCache(this.currentUserId, `send:${did}:${localId}`);
                }
              }
              const pending = this.pendingBackupDeliveries.get(localId);
              if (pending && Number.isInteger(m.id) && m.id > 0) {
                clearTimeout(pending.timer);
                this.pendingBackupDeliveries.delete(localId);
                pending.resolve(m.id);
              }
            }
          }
          if (this.currentUserId !== 0n && m.content?.document?.fileName?.endsWith('.spiderhistory')) {
            const did = safeToSpiderDialogId(m.chatId);
            if (m.chatId === this.currentUserId.toString() || did < 0n) {
              void this.tryImportHistoryDocumentMessage(this.currentUserId, m);
            }
          }
        }
        break;
      case 'updateScheduledMessageSendFailed':
        this.later.onRefused(safeToSpiderDialogId(update.chatId), update.localId);
        break;
      case 'deleteScheduledMessages': {
        const dialogId = safeToSpiderDialogId(update.chatId);
        const isSent = Boolean(update.newIds?.length);
        this.noteScheduled(this.currentUserId, { chatId: update.chatId, ids: update.ids, isSent });
        // It stays in the list until the mailbox server cannot send it either
        if (!isSent) update.ids = update.ids.filter((id) => !this.later.find(dialogId, id));
        break;
      }
      case 'updateMessageSendFailed': {
        const failedLocalId = (update as { localId?: number }).localId;
        if (typeof failedLocalId === 'number') {
          const pending = this.pendingBackupDeliveries.get(failedLocalId);
          if (pending) {
            clearTimeout(pending.timer);
            this.pendingBackupDeliveries.delete(failedLocalId);
            pending.resolve(undefined);
          }
        }
        break;
      }
      case 'updateMessage':
      case 'updateScheduledMessage':
        if (update.message && update.chatId && update.id) {
          const isScheduled = update['@type'] === 'updateScheduledMessage' || undefined;
          if (isScheduled && update.isFromNew && update.isFull) {
            // Others are only what this app has asked for, not what Telegram has
            this.noteScheduled(this.currentUserId, { chatId: update.chatId, messages: [copyMessage(update.message)] });
          }
          this.decryptPartialMessageUpdate(update.chatId, update.id, update.message, isScheduled);
        }
        break;
      case 'updateCommonBoxMessages':
        if (update.messageUpdate?.content?.text?.text && Array.isArray(update.ids)) {
          for (const mid of update.ids) {
            this.decryptPartialMessageUpdate('', mid, update.messageUpdate);
          }
        }
        break;
      case 'updateChannelMessages':
        if (update.messageUpdate?.content?.text?.text && update.channelId && Array.isArray(update.ids)) {
          for (const mid of update.ids) {
            this.decryptPartialMessageUpdate(update.channelId, mid, update.messageUpdate);
          }
        }
        break;
      case 'deleteMessages':
        if (this.currentUserId !== 0n && Array.isArray(update.ids) && update.ids.length > 0) {
          const did = update.chatId ? safeToSpiderDialogId(update.chatId) : 0n;
          for (const [id, { msg }] of this.unreadByKey) {
            if (update.ids.includes(msg.id) && (!update.chatId || update.chatId === msg.chatId)) this.unreadByKey.delete(id);
          }
          void this.archive.deleteByMsgIds(
            this.currentUserId,
            did !== 0n ? did : undefined,
            update.ids.filter((id) => Number.isInteger(id) && id > 0),
          );
        }
        break;
      case 'deleteHistory':
        if (this.currentUserId !== 0n && update.chatId) {
          const did = safeToSpiderDialogId(update.chatId);
          if (did !== 0n) {
            void this.archive.deleteDialog(this.currentUserId, did);
          }
        }
        break;
      case 'deleteParticipantHistory':
        if (this.currentUserId !== 0n && update.chatId && update.peerId) {
          const did = safeToSpiderDialogId(update.chatId);
          const sid = safeToSpiderDialogId(update.peerId);
          if (did !== 0n && sid !== 0n) {
            void this.archive.deleteBySender(this.currentUserId, did, sid);
          }
        }
        break;
      case 'updateMessageReactions':
        if (update.chatId && update.id && update.reactions?.results) {
          this.rememberMessageReactions(update.chatId, update.id, update.reactions.results);
        }
        break;
      case 'updateChat':
        if (update.chat) {
          this.processChatObject(update.chat as ApiChat, update.id);
        }
        break;
      case 'updateChatLastMessage':
        if (update.lastMessage) {
          this.decryptApiMessageInPlace(update.lastMessage);
        }
        break;
      case 'draftMessage':
        if (update.draft?.text?.text && looksEncrypted(update.draft.text.text)) {
          this.decryptDraftInPlace(update.chatId, update.draft.text);
        }
        break;
      default:
        break;
    }
  }

  private handleMessageActionForV2(msg: ApiMessage): void {
    if (this.currentUserId === 0n) return;
    const action = msg.content?.action;
    if (!action) return;
    const dialogId = safeToSpiderDialogId(msg.chatId);
    if (dialogId >= 0n) return;
    if (!this.v2.isLeader(this.currentUserId)) {
      if (action.type === 'chatDeleteUser' || action.type === 'chatAddUser'
        || action.type === 'chatJoinedByLink' || action.type === 'chatJoinedByRequest'
        || action.type === 'chatJoinedViaCommunity'
        || action.type === 'chatMigrateTo' || action.type === 'channelMigrateFrom') {
        void this.passToLeader(this.currentUserId, msg).catch(() => undefined);
      }
      return;
    }
    const eventSec = msg.date && msg.date > 0 ? msg.date : this.v2.serverNowSeconds();
    if (action.type === 'chatDeleteUser' && 'userId' in action && action.userId) {
      const removedUid = safeToSpiderDialogId(action.userId);
      if (removedUid > 0n) {
        void this.v2.onUserLeft(this.currentUserId, dialogId, removedUid, eventSec, isChatMessageNumber(msg) ? msg.id : 0);
      }
    } else if (action.type === 'chatAddUser' && 'userIds' in action && Array.isArray(action.userIds)) {
      for (const uidStr of action.userIds) {
        const addedUid = safeToSpiderDialogId(uidStr);
        if (addedUid > 0n) {
          void this.v2.onUserJoined(this.currentUserId, dialogId, addedUid, eventSec);
        }
      }
    } else if (action.type === 'chatJoinedByLink' || action.type === 'chatJoinedByRequest' || action.type === 'chatJoinedViaCommunity') {
      const joinedUid = msg.senderId ? safeToSpiderDialogId(msg.senderId) : 0n;
      if (joinedUid > 0n) {
        void this.v2.onUserJoined(this.currentUserId, dialogId, joinedUid, eventSec);
      }
    } else if (action.type === 'chatMigrateTo' && 'channelId' in action && action.channelId) {
      const toDialogId = safeToSpiderDialogId(action.channelId);
      if (toDialogId < 0n && toDialogId !== dialogId) {
        this.triggerSupergroupMigration(this.currentUserId, dialogId, toDialogId);
      }
    } else if (action.type === 'channelMigrateFrom' && 'chatId' in action && action.chatId) {
      const fromDialogId = safeToSpiderDialogId(action.chatId);
      if (fromDialogId < 0n && fromDialogId !== dialogId) {
        this.triggerSupergroupMigration(this.currentUserId, fromDialogId, dialogId);
      }
    }
  }

  private triggerSupergroupMigration(ownerUid: bigint, fromDialogId: bigint, toDialogId: bigint): void {
    if (ownerUid === 0n || fromDialogId >= 0n || toDialogId >= 0n || fromDialogId === toDialogId) return;
    const key = `${ownerUid}:${toDialogId}`;
    const loaded = this.initialized && this.v2.isAccountLoadedSync(ownerUid);
    const oldWasEncrypted = !loaded
      || this.v2.isV2ChatSync(ownerUid, fromDialogId)
      || this.v2.hasLiveV2EpochsSync(ownerUid, fromDialogId)
      || this.auto.isAutoEnabled(ownerUid, fromDialogId)
      || this.keyStore.keysForChat(ownerUid, fromDialogId).length > 0;
    if (!oldWasEncrypted) return;
    this.encryptedSupergroupTargets.add(key);
    if (this.pendingSupergroupMigrations.has(key)) return;
    const task = (async () => {
      try {
        await this.v2.ensureAccountLoaded(ownerUid);
        const nowV2 = this.v2.isV2ChatSync(ownerUid, fromDialogId) || this.v2.hasLiveV2EpochsSync(ownerUid, fromDialogId);
        const nowV1 = this.auto.isAutoEnabled(ownerUid, fromDialogId)
          || this.keyStore.keysForChat(ownerUid, fromDialogId).length > 0;
        if (!nowV2 && !nowV1) {
          this.encryptedSupergroupTargets.delete(key);
          return;
        }
        const isNew = !this.v2.isV2ChatSync(ownerUid, toDialogId) && !this.auto.isAutoEnabled(ownerUid, toDialogId);
        if (isNew && this.v2.isLeader(ownerUid) && this.keyStore.isSendExplicitlyDisabled(ownerUid, fromDialogId)) {
          await this.keyStore.setSendEnabled(ownerUid, toDialogId, false); // the user has turned it off
        }
        if (nowV2) {
          await this.v2.migrateGroupToSupergroup(ownerUid, fromDialogId, toDialogId);
        }
        if (nowV1 && !this.auto.isAutoEnabled(ownerUid, toDialogId) && this.v2.isLeader(ownerUid)) {
          await this.auto.enableChat(ownerUid, toDialogId, false);
        }
        if (this.v2.isV2ChatSync(ownerUid, toDialogId) || this.auto.isAutoEnabled(ownerUid, toDialogId)) {
          this.encryptedSupergroupTargets.delete(key);
        }
      } finally {
        this.pendingSupergroupMigrations.delete(key);
      }
    })();
    this.pendingSupergroupMigrations.set(key, task);
  }

  /** Stores a peer in `knownPeers` without overwriting a full non-min `accessHash` with a `min` object. */
  private putKnownPeer(id: string, peer: Partial<ApiPeer>): ApiPeer {
    const prev = this.knownPeers.get(id);
    const sameKind = Boolean(prev && ('title' in prev) === ('title' in peer));
    const merged = (sameKind ? { ...prev, ...peer, id } : { ...peer, id }) as ApiPeer;
    if (prev && 'isMin' in prev && !prev.isMin && 'isMin' in peer && peer.isMin) {
      (merged as { isMin?: boolean }).isMin = false;
      if ('accessHash' in prev && prev.accessHash) {
        (merged as { accessHash?: string }).accessHash = prev.accessHash;
      }
    }
    this.knownPeers.set(id, merged);
    return merged;
  }

  private rememberGroupUserMsgId(ownerUid: bigint, dialogId: bigint, userId: bigint, msgId: number): void {
    if (ownerUid === 0n || dialogId >= 0n || userId <= 0n || msgId <= 0) return;
    const key = `${ownerUid}:${dialogId}:${userId}`;
    const prev = this.groupUserLastMsgId.get(key) ?? 0;
    if (msgId > prev) {
      if (this.groupUserLastMsgId.size >= 4000 && !this.groupUserLastMsgId.has(key)) {
        const oldest = this.groupUserLastMsgId.keys().next().value;
        if (oldest !== undefined) this.groupUserLastMsgId.delete(oldest);
      }
      this.groupUserLastMsgId.set(key, msgId);
    }
  }

  private processChatObject(chat: Partial<ApiChat> | undefined, idOverride?: string): void {
    const id = chat?.id || idOverride;
    if (!chat || !id) return;
    const merged = this.putKnownPeer(id, chat) as ApiChat;
    if (this.currentUserId !== 0n) {
      const dialogId = safeToSpiderDialogId(id);
      if (dialogId !== 0n) {
        this.dialogToWebChat.set(`${this.currentUserId}:${dialogId}`, id);
        if (dialogId > 0n) {
          this.circle.meetUser(dialogId);
        } else if (merged.isOwner || merged.adminRights) {
          this.knownAdminDialogs.add(dialogId);
        } else if ('isOwner' in chat || 'adminRights' in chat) {
          this.knownAdminDialogs.delete(dialogId);
          const cached = this.groupAdminsCache.get(`${this.currentUserId}:${dialogId}`);
          if (cached) cached.admins.delete(this.currentUserId);
        }
        if (dialogId < 0n && merged.migratedTo?.chatId) {
          const toDialogId = safeToSpiderDialogId(merged.migratedTo.chatId);
          if (toDialogId < 0n && toDialogId !== dialogId) {
            this.triggerSupergroupMigration(this.currentUserId, dialogId, toDialogId);
          }
        }
      }
      if (dialogId > 0n && this.noCopy.isProtected(this.currentUserId, dialogId)) {
        chat.isProtected = true;
        merged.isProtected = true;
      }
    }
  }

  private processUserObject(user: Partial<ApiUser> | undefined, idOverride?: string): void {
    const id = user?.id || idOverride;
    if (!user || !id) return;
    const prev = this.knownUsers.get(id);
    const merged = (prev ? { ...prev, ...user, id } : { ...user, id }) as ApiUser;
    if (prev && !prev.isMin && user.isMin) {
      merged.isMin = false;
      if (prev.accessHash) merged.accessHash = prev.accessHash;
    }
    this.knownUsers.set(id, merged);
    if (merged.isPremium) {
      this.premiumUsers.add(id);
      return;
    }
    let uid = 0n;
    try {
      uid = BigInt(id);
    } catch {
      return;
    }
    if (uid <= 0n) return;
    this.circle.meetUser(uid);
    const look = this.circle.getLook(uid);
    if (look && this.circle.isEnabled()) {
      this.applyLookFields(user, look);
    }
  }

  private processUserFullInfo(
    id: string | undefined,
    fullInfo: Partial<ApiUserFullInfo> | undefined,
    isComplete: boolean,
  ): void {
    if (!id || !fullInfo) return;
    if (isComplete) {
      this.knownUserFullInfo.set(id, { privateForwardName: fullInfo.privateForwardName });
      return;
    }
    if ('privateForwardName' in fullInfo) {
      const prev = this.knownUserFullInfo.get(id);
      if (fullInfo.privateForwardName || prev) {
        this.knownUserFullInfo.set(id, { privateForwardName: fullInfo.privateForwardName });
      }
    }
  }

  private applyLookFields(target: Partial<ApiUser>, look: SpiderLookData): void {
    const nowSec = Math.floor(Date.now() / 1000);
    if (look.status !== 0n && (look.until === 0 || look.until > nowSec)) {
      target.emojiStatus = {
        type: 'regular',
        documentId: look.status.toString(),
        until: look.until || undefined,
      };
    }
    if (look.nameColor >= 0) {
      target.color = {
        type: 'regular',
        color: look.nameColor,
        backgroundEmojiId: look.nameIcon !== 0n ? look.nameIcon.toString() : undefined,
      };
    }
    if (look.profileColor >= 0) {
      target.profileColor = {
        type: 'regular',
        color: look.profileColor,
        backgroundEmojiId: look.profileIcon !== 0n ? look.profileIcon.toString() : undefined,
      };
    }
  }

  private applyLookToUser(uid: bigint, look: SpiderLookData | undefined): void {
    const idStr = uid.toString();
    if (!look || this.premiumUsers.has(idStr) || !this.emitUpdate) return;
    const patch: Partial<ApiUser> = {};
    this.applyLookFields(patch, look);
    if (Object.keys(patch).length > 0) {
      this.emitUpdate({
        '@type': 'updateUser',
        id: idStr,
        user: patch,
      });
    }
  }

  private buildMessageAbout(msg: ApiMessage, chatOverride?: ApiChat): MessageAbout | undefined {
    if (this.currentUserId === 0n || !msg.chatId || msg.id <= 0 || msg.date <= 0) return undefined;
    const dialogId = safeToSpiderDialogId(msg.chatId);
    if (dialogId === 0n || dialogId === this.currentUserId) return undefined;
    const chat = chatOverride ?? (this.knownPeers.get(msg.chatId) as ApiChat | undefined);
    let chatKind: 'private' | 'group' | 'supergroup' | 'channel';
    if (dialogId > 0n) {
      chatKind = 'private';
    } else if (chat?.type === 'chatTypeChannel') {
      chatKind = 'channel';
    } else if (chat?.type === 'chatTypeBasicGroup' || !isWebChannelChatId(msg.chatId)) {
      chatKind = 'group';
    } else {
      chatKind = 'supergroup';
    }
    const senderUid = resolveSenderUid(msg, this.currentUserId, dialogId);
    const fwdChannelId = msg.forwardInfo?.isChannelPost && msg.forwardInfo.fromId
      ? safeToSpiderDialogId(msg.forwardInfo.fromId)
      : 0n;
    return computeMessageAbout({
      ownerUid: this.currentUserId,
      dialogId,
      msgId: msg.id,
      date: msg.date || 0,
      editDate: msg.editDate,
      isOutgoing: Boolean(msg.isOutgoing),
      senderUid,
      chatKind,
      text: msg.content.text?.text,
      photoId: msg.content.photo?.id,
      documentId: msg.content.document?.id || msg.content.video?.id || msg.content.audio?.id || msg.content.voice?.id,
      hasOtherMedia: Boolean(msg.content.contact || msg.content.location || msg.content.pollId || msg.content.sticker),
      fwdChannelId: fwdChannelId < 0n ? -fwdChannelId : 0n,
      fwdMsgId: msg.forwardInfo?.channelPostId,
      fwdDate: msg.forwardInfo?.date,
    });
  }

  private applyNotesToMessage(msg: ApiMessage, chatOverride?: ApiChat): boolean {
    const about = this.buildMessageAbout(msg, chatOverride);
    if (!about) return false;
    const msgKey = `${msg.chatId}:${msg.id}`;
    this.plainMessages.set(msgKey, msg);
    if (this.plainMessages.size > 4000) {
      const oldest = this.plainMessages.keys().next().value;
      if (oldest !== undefined) this.plainMessages.delete(oldest);
    }
    for (const k of [about.tagHex, about.nameHex]) {
      let set = this.noteKeyToMsgKeys.get(k);
      if (!set) {
        set = new Set();
        this.noteKeyToMsgKeys.set(k, set);
      }
      set.add(msgKey);
    }

    const notes = this.circle.getNotesForMessage(about);
    if (notes.length === 0) return false;

    let changed = false;
    const reactionNotes: Array<{ author: bigint; list: RelayReaction[] }> = [];

    for (const n of notes) {
      if (n.kind === NOTE_KIND_REACTION) {
        const list = unpackRelayReactions(n.data);
        if (list) reactionNotes.push({ author: n.author, list });
      } else if (n.kind === NOTE_KIND_EMOJI && msg.content.text) {
        const res = unpackEmojiNote(msg.content.text.text, n.data, n.date, msg.editDate || 0);
        if (res && res.emojis.length > 0) {
          const nonCustom = (msg.content.text.entities || []).filter((e) => e.type !== ApiMessageEntityTypes.CustomEmoji);
          const customEntities: ApiMessageEntity[] = res.emojis.map((e) => ({
            type: ApiMessageEntityTypes.CustomEmoji,
            offset: e.offset,
            length: e.length,
            documentId: e.documentId,
          }));
          msg.content.text = {
            ...msg.content.text,
            entities: [...nonCustom, ...customEntities],
          };
          changed = true;
        }
      } else if (n.kind === NOTE_KIND_EFFECT && !msg.effectId) {
        const eff = unpackEffectNote(n.data);
        if (eff && eff !== 0n) {
          msg.effectId = eff.toString();
          changed = true;
        }
      } else if (n.kind === NOTE_KIND_WALLPAPER && about.partner !== 0n) {
        const mode = unpackWallpaperNote(n.data);
        if (mode === WALLPAPER_FOR_BOTH) {
          this.circle.setChatWallpaper(msg.chatId, 'spidergram-mutual');
        } else if (mode === WALLPAPER_TAKEN_OFF) {
          this.circle.setChatWallpaper(msg.chatId, undefined);
        }
      }
    }

    if (reactionNotes.length > 0) {
      const existing = msg.reactions?.results ? [...msg.reactions.results] : [];
      let order = existing.reduce((acc, r) => Math.max(acc, r.chosenOrder ?? 0), 0);
      for (const rn of reactionNotes) {
        const isMine = rn.author === this.currentUserId;
        for (const item of rn.list.slice(0, 3)) {
          const apiRx: ApiReaction = item.emoji !== undefined
            ? { type: 'emoji', emoticon: item.emoji }
            : { type: 'custom', documentId: item.document.toString() };
          const found = existing.find((r) => (
            r.reaction.type === apiRx.type
            && (apiRx.type === 'custom'
              ? (r.reaction as { documentId?: string }).documentId === apiRx.documentId
              : (r.reaction as { emoticon?: string }).emoticon === apiRx.emoticon)
          ));
          if (found) {
            if (isMine && found.chosenOrder === undefined) {
              found.chosenOrder = ++order;
              found.count += 1;
              changed = true;
            }
          } else {
            existing.push({
              reaction: apiRx,
              count: 1,
              chosenOrder: isMine ? ++order : undefined,
            });
            changed = true;
          }
        }
      }
      if (changed) {
        msg.reactions = {
          ...(msg.reactions || {}),
          results: existing,
        };
      }
    }

    return changed;
  }

  private refreshMessagesForNoteKeys(keys: readonly string[]): void {
    const visited = new Set<string>();
    for (const key of keys) {
      const msgKeys = this.noteKeyToMsgKeys.get(key);
      if (!msgKeys) continue;
      for (const mk of msgKeys) {
        if (visited.has(mk)) continue;
        visited.add(mk);
        const msg = this.plainMessages.get(mk);
        if (!msg) continue;
        if (this.applyNotesToMessage(msg) && this.emitUpdate) {
          this.emitUpdate({
            '@type': 'updateMessage',
            chatId: msg.chatId,
            id: msg.id,
            message: {
              content: msg.content,
              effectId: msg.effectId,
            },
          });
          if (msg.reactions) {
            this.emitUpdate({
              '@type': 'updateMessageReactions',
              chatId: msg.chatId,
              id: msg.id,
              reactions: msg.reactions,
            });
          }
        }
      }
    }
  }

  private flushPendingOutgoingNotes(msg: ApiMessage): void {
    if (this.currentUserId === 0n || !msg.content.text?.text) return;
    const pendingKey = `${msg.chatId}:${msg.content.text.text}`;
    const pending = this.pendingOutgoingNotes.get(pendingKey);
    if (!pending) return;
    this.pendingOutgoingNotes.delete(pendingKey);

    const about = this.buildMessageAbout(msg);
    if (!about) return;

    if (pending.emojis && pending.emojis.length > 0) {
      const data = packEmojiNote(pending.text, pending.emojis);
      void this.circle.sendNoteForMessage(this.currentUserId, about, NOTE_KIND_EMOJI, data).then(() => {
        this.applyNotesToMessage(msg);
        this.emitUpdate?.({
          '@type': 'updateMessage',
          chatId: msg.chatId,
          id: msg.id,
          message: { content: msg.content },
        });
      });
    }
    if (pending.effectId) {
      const data = packEffectNote(pending.effectId);
      void this.circle.sendNoteForMessage(this.currentUserId, about, NOTE_KIND_EFFECT, data).then(() => {
        this.applyNotesToMessage(msg);
        this.emitUpdate?.({
          '@type': 'updateMessage',
          chatId: msg.chatId,
          id: msg.id,
          message: { effectId: msg.effectId },
        });
      });
    }
  }

  private decryptDraftInPlace(webChatId: string, formatted: ApiFormattedText): void {
    if (this.currentUserId === 0n) return;
    const dialogId = safeToSpiderDialogId(webChatId);
    // Try v2 service-key draft first
    if (peekServiceEpochId(formatted.text)) {
      const rawV2 = this.v2.openDraftSync(this.currentUserId, formatted.text);
      if (rawV2) {
        try {
          const body = unpackBody(rawV2);
          formatted.text = body.text;
          formatted.entities = toApiFormattedText(body.text, body.entities).entities;
          return;
        } catch {
          // Leave untouched if corrupt
        }
      }
      return;
    }
    const env = parseEnvelope(formatted.text);
    if (!env) return;
    const key = this.keyStore.byKeyId(this.currentUserId, env.keyId);
    if (!key) return;
    try {
      const raw = openEnvelope(env, key.aeadKey, CONTEXT_DRAFT, wireChatId(this.currentUserId, dialogId), this.currentUserId);
      const body = unpackBody(raw);
      formatted.text = body.text;
      formatted.entities = toApiFormattedText(body.text, body.entities).entities;
    } catch {
      // Leave untouched if key mismatch
    }
  }

  private decryptPartialMessageUpdate(
    webChatId: string, msgId: number, partial: Partial<ApiMessage>, isScheduled?: true,
  ): void {
    const text = partial.content?.text?.text;
    if (!text || !looksEncrypted(text)) return;
    const synthetic = {
      id: msgId,
      chatId: webChatId,
      date: partial.date || Math.floor(Date.now() / 1000),
      editDate: partial.editDate,
      isScheduled,
      // Telegram does not say reliably whose message was edited, so the update comes without it
      isOutgoing: Boolean(partial.isOutgoing ?? this.peerLookup?.getMessage?.(webChatId, msgId)?.isOutgoing),
      senderId: partial.senderId,
      content: partial.content!,
      replyInfo: partial.replyInfo,
    } as ApiMessage;
    this.decryptApiMessageInPlace(synthetic);
    partial.content = synthetic.content;
    partial.replyInfo = synthetic.replyInfo;
    partial.forwardInfo = synthetic.forwardInfo;
    partial.effectId = synthetic.effectId;
    partial.isProtected = synthetic.isProtected;
  }

  /** Batched decryption for fetched pages (1 single IndexedDB transaction per chat page in v2!). */
  async decryptApiMessagesBatch(msgs: ApiMessage[]): Promise<void> {
    if (this.currentUserId === 0n && msgs.some(({ content }) => looksEncrypted(content?.text?.text))) {
      await this.waitForAccount();
    }
    if (msgs.length === 0 || this.currentUserId === 0n) return;
    const ownerUid = this.currentUserId;

    // 1. Process control packets and non-v2 messages first (so KEYS_V2/MEMBERS_V2 in the same page install before decrypting data!)
    const v2ByDialog = new Map<bigint, Array<{ msg: ApiMessage; rawText: string; senderUid: bigint; wid: string; widBytes: Uint8Array; viewOnce: boolean; ctx: V2ArchiveWriteContext }>>();

    for (const msg of msgs) {
      this.handleMessageActionForV2(msg);
      if (msg.content?.document?.fileName?.endsWith('.spiderhistory')) {
        const did = safeToSpiderDialogId(msg.chatId);
        if (msg.chatId === ownerUid.toString() || did < 0n) {
          void this.tryImportHistoryDocumentMessage(ownerUid, msg);
        }
      }
      const rawText = msg.content?.text?.text;
      const dialogId = safeToSpiderDialogId(msg.chatId);
      if (!rawText || !looksEncrypted(rawText) || dialogId === 0n) {
        this.decryptApiMessageInPlace(msg);
        continue;
      }
      const kind = envelopeKind(rawText);
      if (kind === SPIDER_CONTROL) {
        const raw = unwrapBytes(rawText);
        const ctrlType = raw && raw.length >= 2 ? raw[1] : 0;
        if (isV2ControlType(ctrlType)) {
          const senderUid = resolveSenderUid(msg, ownerUid, dialogId);
          const label = CONTROL_LABELS[ctrlType] || '🔑 Служебное сообщение Spidergram';
          msg.content = { text: { text: label } };
          this.msgMeta.set(messageKey(msg), {
            encrypted: true,
            relayOnly: false,
            isControl: true,
            controlLabel: label,
          });
          this.noteSpiderSender(msg, ownerUid, dialogId, senderUid, rawText, kind);
          if (this.v2.isLeader(ownerUid)) {
            await this.takeControl(msg, ownerUid, dialogId, senderUid, rawText);
          } else {
            await this.passToLeader(ownerUid, { ...msg, content: { text: { text: rawText } } });
          }
        } else {
          this.decryptApiMessageInPlace(msg);
        }
        continue;
      }
      if (kind === VERSION_MSG_V2) {
        if (isChatMessageNumber(msg) && msg.date > 0) {
          this.recordChatAnchor(msg.chatId, msg.id, msg.date);
        }
        if (dialogId > 0n && this.noCopy.isProtected(ownerUid, dialogId)) {
          msg.isProtected = true;
        }
        this.dialogToWebChat.set(`${ownerUid}:${dialogId}`, msg.chatId);
        const senderUid = resolveSenderUid(msg, ownerUid, dialogId);
        if (!msg.isScheduled) this.noteSpiderSender(msg, ownerUid, dialogId, senderUid, rawText, kind);
        const wid = wireIdHex(rawText);
        const widBytes = wireIdBytes(rawText);
        const viewOnce = Boolean(msg.content?.ttlSeconds);
        const replyMsgId = msg.replyInfo?.type === 'message' ? (msg.replyInfo.replyToMsgId ?? 0) : 0;
        const topId = this.extractTopicIdFromReplyInfo(msg.replyInfo);
        let groupedBig = 0n;
        if (msg.groupedId) {
          try {
            groupedBig = BigInt(msg.groupedId);
          } catch {
            groupedBig = 0n;
          }
        }
        const ctx: V2ArchiveWriteContext = {
          dialogId,
          topicId: topId,
          msgId: isChatMessageNumber(msg) ? msg.id : 0,
          date: msg.date || this.v2.serverNowSeconds(),
          editDate: msg.editDate || 0,
          replyToMsgId: Number.isInteger(replyMsgId) && replyMsgId > 0 ? replyMsgId : 0,
          groupedId: groupedBig,
          out: Boolean(msg.isOutgoing),
          relayOnly: false,
          forwarded: false,
          channelState: isWebChannelChatId(msg.chatId) ? 1 : 0,
        };
        let list = v2ByDialog.get(dialogId);
        if (!list) {
          list = [];
          v2ByDialog.set(dialogId, list);
        }
        list.push({ msg, rawText, senderUid, wid, widBytes, viewOnce, ctx });
        continue;
      }
      this.decryptApiMessageInPlace(msg);
    }

    // 2. Decrypt each chat's v2 messages in ONE batched transaction!
    for (const [dialogId, entries] of v2ByDialog.entries()) {
      const items: V2BatchRecvItem[] = entries.map((e) => ({
        context: CONTEXT_MESSAGE,
        wire: e.rawText,
        transportSenderUid: e.senderUid,
        viewOnce: e.viewOnce,
        messageDate: BigInt(e.msg.date || 0),
      }));
      const ctxMap = new Map<string, V2ArchiveWriteContext>();
      for (const e of entries) {
        ctxMap.set(e.wid, e.ctx);
      }
      const results = await this.v2.receiveBatch(ownerUid, dialogId, items, ctxMap);
      for (let i = 0; i < entries.length; i++) {
        const e = entries[i];
        let res = results[i];
        let isForwarded = false;
        if (!res || res.status === 'UNKNOWN_EPOCH' || res.status === 'MALFORMED' || res.status === 'DECRYPT_FAILED') {
          const fwd = await this.v2.openForwardedV2(
            ownerUid,
            e.rawText,
            dialogId,
            e.senderUid,
            isChatMessageNumber(e.msg) ? e.msg.id : 0,
            e.msg.date || 0,
            e.viewOnce,
            isWebChannelChatId(e.msg.chatId) ? 1 : 0,
          );
          if (fwd) {
            res = fwd.result;
            isForwarded = true;
          }
        }
        if (res) {
          this.applyV2RecvResultToMessage(e.msg, ownerUid, dialogId, e.senderUid, e.rawText, e.wid, res, isForwarded, undefined, e.viewOnce);
        } else {
          this.waitForLeaderToDecrypt(ownerUid, e.msg, e.wid, e.viewOnce);
        }
      }
    }
  }

  /** Must be called before the content is replaced with a placeholder. */
  private rememberPendingMessage(msg: ApiMessage, wireHex: string, viewOnce: boolean): void {
    this.pendingUnknownMsgByWire.set(wireHex, {
      chatId: msg.chatId,
      msgId: msg.id,
      isScheduled: msg.isScheduled,
      isOutgoing: Boolean(msg.isOutgoing),
      replyInfo: msg.replyInfo?.type === 'message' ? msg.replyInfo : undefined,
      content: msg.content,
      viewOnce,
    });
  }

  /** Shows a placeholder and asks the window that owns the account to decrypt and archive the message. */
  private waitForLeaderToDecrypt(ownerUid: bigint, msg: ApiMessage, wireHex: string, viewOnce: boolean): void {
    const origTtlSeconds = msg.content?.ttlSeconds;
    this.rememberPendingMessage(msg, wireHex, viewOnce);
    // View-once messages are never archived, so the owner window could not hand the text back
    if (!viewOnce) void this.passToLeader(ownerUid, msg).catch(() => undefined);
    msg.content = {
      text: { text: viewOnce ? '🔒 Откройте в основном окне' : V2_TEXT_WAITING_KEY },
      ...(origTtlSeconds ? { ttlSeconds: origTtlSeconds } : {}),
    };
    this.msgMeta.set(messageKey(msg), {
      encrypted: true,
      relayOnly: false,
      wireId: wireHex,
      trustedLock: false,
      viewOnce,
    });
  }

  /** Async single-message decryption (used for relay arrivals and live v2 updates). */
  async decryptApiMessageAsync(
    msg: ApiMessage,
    relayInfo?: { relayOnly: boolean; objectId?: Uint8Array; objectSize?: number; replacesWireHex?: string },
  ): Promise<boolean> {
    const rawText = msg.content?.text?.text;
    const dialogId = safeToSpiderDialogId(msg.chatId);
    if (!rawText || !looksEncrypted(rawText) || this.currentUserId === 0n || dialogId === 0n) {
      return this.decryptApiMessageInPlace(msg, relayInfo);
    }
    const kind = envelopeKind(rawText);
    const ownerUid = this.currentUserId;
    if (kind === SPIDER_CONTROL) {
      const raw = unwrapBytes(rawText);
      const ctrlType = raw && raw.length >= 2 ? raw[1] : 0;
      if (isV2ControlType(ctrlType)) {
        const senderUid = resolveSenderUid(msg, ownerUid, dialogId);
        const label = CONTROL_LABELS[ctrlType] || '🔑 Служебное сообщение Spidergram';
        msg.content = { text: { text: label } };
        this.msgMeta.set(messageKey(msg), {
          encrypted: true,
          relayOnly: Boolean(relayInfo?.relayOnly),
          isControl: true,
          controlLabel: label,
        });
        if (!relayInfo && !msg.isScheduled) this.noteSpiderSender(msg, ownerUid, dialogId, senderUid, rawText, kind);
        await this.takeControl(msg, ownerUid, dialogId, senderUid, rawText, relayInfo);
        return true;
      }
      return this.decryptApiMessageInPlace(msg, relayInfo);
    }
    if (kind !== VERSION_MSG_V2) {
      return this.decryptApiMessageInPlace(msg, relayInfo);
    }

    if (!relayInfo && isChatMessageNumber(msg) && msg.date > 0) {
      this.recordChatAnchor(msg.chatId, msg.id, msg.date);
    }
    if (dialogId > 0n && this.noCopy.isProtected(ownerUid, dialogId)) {
      msg.isProtected = true;
    }
    this.dialogToWebChat.set(`${ownerUid}:${dialogId}`, msg.chatId);
    const senderUid = resolveSenderUid(msg, ownerUid, dialogId);
    if (!relayInfo && !msg.isScheduled) this.noteSpiderSender(msg, ownerUid, dialogId, senderUid, rawText, kind);
    const wid = wireIdHex(rawText);
    const viewOnce = Boolean(msg.content?.ttlSeconds);
    const replyMsgId = msg.replyInfo?.type === 'message' ? (msg.replyInfo.replyToMsgId ?? 0) : 0;
    const topId = this.extractTopicIdFromReplyInfo(msg.replyInfo);
    const isRelayOnlyMsg = Boolean(relayInfo?.relayOnly) && (!Number.isInteger(msg.id) || msg.id <= 0);
    let groupedBig = 0n;
    if (msg.groupedId) {
      try {
        groupedBig = BigInt(msg.groupedId);
      } catch {
        groupedBig = 0n;
      }
    }
    const arcCtx: V2ArchiveWriteContext = {
      dialogId,
      topicId: topId,
      msgId: !relayInfo && isChatMessageNumber(msg) ? msg.id : 0,
      date: msg.date || this.v2.serverNowSeconds(),
      editDate: msg.editDate || 0,
      replyToMsgId: Number.isInteger(replyMsgId) && replyMsgId > 0 ? replyMsgId : 0,
      groupedId: groupedBig,
      relayObjectId: relayInfo?.objectId,
      relayObjectSize: relayInfo?.objectSize !== undefined ? BigInt(relayInfo.objectSize) : undefined,
      out: Boolean(msg.isOutgoing),
      relayOnly: isRelayOnlyMsg,
      forwarded: false,
      channelState: isWebChannelChatId(msg.chatId) ? 1 : 0,
    };

    let res = await this.v2.receiveSingle(
      ownerUid, dialogId, CONTEXT_MESSAGE, rawText, senderUid, viewOnce, msg.date || 0, arcCtx,
    );
    let isForwarded = false;
    if (!res || res.status === 'UNKNOWN_EPOCH' || res.status === 'MALFORMED' || res.status === 'DECRYPT_FAILED') {
      const fwd = await this.v2.openForwardedV2(
        ownerUid,
        rawText,
        dialogId,
        senderUid,
        !relayInfo && isChatMessageNumber(msg) ? msg.id : 0,
        msg.date || 0,
        viewOnce,
        isWebChannelChatId(msg.chatId) ? 1 : 0,
      );
      if (fwd) {
        res = fwd.result;
        isForwarded = true;
      }
    }
    if (!res) {
      if (!relayInfo && !this.v2.isLeader(ownerUid)) this.waitForLeaderToDecrypt(ownerUid, msg, wid, viewOnce);
      return false;
    }
    return this.applyV2RecvResultToMessage(msg, ownerUid, dialogId, senderUid, rawText, wid, res, isForwarded, relayInfo, viewOnce);
  }

  private applyV2RecvResultToMessage(
    msg: ApiMessage,
    ownerUid: bigint,
    dialogId: bigint,
    senderUid: bigint,
    rawText: string,
    wid: string,
    res: V2RecvResult,
    isForwarded: boolean,
    relayInfo: { relayOnly: boolean; objectId?: Uint8Array; objectSize?: number; replacesWireHex?: string } | undefined,
    viewOnce: boolean,
  ): boolean {
    if (this.hideReplaced(msg, ownerUid, dialogId, senderUid, wid, Boolean(relayInfo))) return true;
    const archivedRec = this.archive.getSync(ownerUid, wid);
    const effectiveForwarded = isForwarded || Boolean(res.forwarded)
      || Boolean(archivedRec && (archivedRec.flags & ARCHIVE_FLAG_FORWARDED) !== 0);
    const adminTransferred = Boolean(archivedRec && (archivedRec.flags & ARCHIVE_FLAG_ADMIN_TRANSFERRED) !== 0);
    const untrustedFromArchive = Boolean(archivedRec && (archivedRec.flags & ARCHIVE_FLAG_UNTRUSTED_LOCK) !== 0);

    if (res.status === 'SENDER_REJECTED' || res.status === 'INVALID_SIGNATURE' || res.authorUnverified) {
      msg.content = { text: { text: V2_TEXT_AUTHOR_UNVERIFIED } };
      this.msgMeta.set(messageKey(msg), {
        encrypted: true,
        relayOnly: Boolean(relayInfo?.relayOnly),
        wireId: wid,
        trustedLock: false,
        authorUnverified: true,
        viewOnce,
      });
      return true;
    }

    if (res.status === 'EXPIRED_KEY' || res.status === 'KEY_ERASED' || res.status === 'DOWNGRADE_REJECTED') {
      msg.content = { text: { text: V2_TEXT_UNAVAILABLE } };
      this.msgMeta.set(messageKey(msg), {
        encrypted: true,
        relayOnly: Boolean(relayInfo?.relayOnly),
        wireId: wid,
        trustedLock: false,
        viewOnce,
      });
      return true;
    }

    if (res.status === 'UNKNOWN_EPOCH') {
      const origTtlSeconds = msg.content?.ttlSeconds;
      this.rememberPendingMessage(msg, wid, viewOnce);
      msg.content = {
        text: { text: V2_TEXT_WAITING_KEY },
        ...(origTtlSeconds ? { ttlSeconds: origTtlSeconds } : {}),
      };
      this.msgMeta.set(messageKey(msg), {
        encrypted: true,
        relayOnly: Boolean(relayInfo?.relayOnly),
        wireId: wid,
        trustedLock: false,
        viewOnce,
      });
      void this.v2.onUnknownEpoch(
        ownerUid,
        dialogId,
        rawText,
        isChatMessageNumber(msg) ? msg.id : 0,
        senderUid,
        msg.date || 0,
        viewOnce,
      );
      return true;
    }

    if ((res.status !== 'OK' && res.status !== 'FROM_ARCHIVE' && res.status !== 'OK_LEGACY_V1' && res.status !== 'DOWNGRADE_LEGACY_V1')
      || !res.body) {
      return false;
    }

    // Track Telegram copy for deduplication against relay
    if (!relayInfo && isChatMessageNumber(msg)) {
      this.telegramWireToMsgId.set(`${ownerUid}:${wid}`, { chatId: msg.chatId, msgId: msg.id });
      const prevRelayUiId = this.relayWireToUiId.get(`${ownerUid}:${wid}`);
      if (prevRelayUiId !== undefined) {
        this.relayWireToUiId.delete(`${ownerUid}:${wid}`);
        this.emitUpdate?.({
          '@type': 'deleteMessages',
          chatId: msg.chatId,
          ids: [prevRelayUiId],
        });
      }
    }
    this.msgToWireId.set(messageKey(msg), wid);
    this.pendingUnknownMsgByWire.delete(wid);
    if (!relayInfo && this.relay.isWaitedFor(ownerUid, dialogId, wid)) {
      void this.replayPendingRelayEdits(ownerUid, dialogId, wid).catch(() => undefined);
    }

    const wChat = wireChatId(ownerUid, dialogId);
    const legacyFormat = res.status === 'DOWNGRADE_LEGACY_V1' || res.legacyFormat
      || Boolean(archivedRec && (archivedRec.flags & ARCHIVE_FLAG_LEGACY_FORMAT) !== 0);
    const trustedLock = res.trustedLock && !legacyFormat && !untrustedFromArchive;
    const meta: SpiderMessageMeta = {
      encrypted: true,
      relayOnly: Boolean(relayInfo?.relayOnly),
      wireId: wid,
      trustedLock,
      legacyFormat,
      adminTransferred,
      authorUnverified: false,
      viewOnce,
    };

    if (res.isMedia) {
      let desc: SpiderMediaDescriptor | undefined;
      try {
        desc = unpackMediaDescriptor(res.body);
      } catch {
        desc = undefined;
      }
      if (!desc) {
        msg.content = { text: { text: '🔒 Spidergram: повреждённое сообщение' } };
        meta.trustedLock = false;
        this.msgMeta.set(messageKey(msg), meta);
        return true;
      }
      this.rememberMediaDescriptor(messageKey(msg), desc);
      const origDocId = msg.content.document?.id;
      const origTtlSeconds = msg.content?.ttlSeconds;
      let partLocalId: string | undefined;
      if (desc.part) {
        const fnAttr = desc.attributes.find((a) => a.type === 'filename');
        partLocalId = this.parts.registerPartMeta(
          ownerUid, dialogId, senderUid, desc.part, fnAttr?.fileName || 'file',
        );
      }
      const { content, meta: mediaMeta } = buildMediaContentFromDescriptor({
        desc,
        origDocId,
        relayObjectId: relayInfo?.objectId,
        relayObjectSize: relayInfo?.objectSize,
        msgDate: msg.date,
        partLocalId,
      });
      if (content.text) {
        const completed = completeSpiderEntities(desc.caption, desc.entities);
        content.text = toApiFormattedText(desc.caption, completed);
      }
      if (origTtlSeconds) {
        content.ttlSeconds = origTtlSeconds;
      }
      msg.content = content;
      if (mediaMeta) {
        mediaMeta.wireHex = wid;
        mediaMeta.viewOnce = viewOnce;
        this.mediaMeta.set(mediaMeta.mediaUrl, mediaMeta);
      }
      this.applyExtras(msg, desc.extras, ownerUid, dialogId, wChat, senderUid, meta);
    } else {
      try {
        const body = unpackBody(res.body);
        const completedEntities = completeSpiderEntities(body.text, body.entities);
        msg.content = {
          text: toApiFormattedText(body.text, completedEntities),
        };
        this.applyExtras(msg, body.extras, ownerUid, dialogId, wChat, senderUid, meta);
      } catch {
        msg.content = { text: { text: '🔒 Spidergram: повреждённое сообщение' } };
        meta.trustedLock = false;
      }
    }

    this.noteVersions(msg, effectiveForwarded, ownerUid, dialogId, senderUid, meta);
    if (effectiveForwarded && archivedRec && !relayInfo && isChatMessageNumber(msg)
      && !this.v2.isStandbyOrAcquiringSync(ownerUid)) {
      void this.archive.updateMsgId(ownerUid, wid, dialogId, msg.id).catch(() => undefined);
    }
    this.msgMeta.set(messageKey(msg), meta);
    return true;
  }

  private handlePendingV2MessagesDecrypted(
    ownerUid: bigint,
    dialogId: bigint,
    items: V2DecryptedPendingItem[],
  ): void {
    if (ownerUid !== this.currentUserId || items.length === 0) return;
    const defaultWebChatId = this.resolveWebChatId(ownerUid, dialogId);
    for (const item of items) {
      const tracked = this.pendingUnknownMsgByWire.get(item.wireHex);
      const chatId = tracked?.chatId || defaultWebChatId;
      const msgId = tracked?.msgId || item.msgId;
      if (!chatId || !msgId) continue;
      const synth: ApiMessage = {
        id: msgId,
        chatId,
        date: item.date,
        isScheduled: tracked?.isScheduled,
        isOutgoing: tracked?.isOutgoing ?? (item.senderId === ownerUid),
        senderId: item.senderId.toString(),
        content: { ...tracked?.content, text: { text: '' } },
        replyInfo: tracked?.replyInfo,
      };
      const ok = this.applyV2RecvResultToMessage(
        synth, ownerUid, dialogId, item.senderId, '', item.wireHex, item.result, false, undefined,
        tracked?.viewOnce || item.viewOnce,
      );
      if (ok) this.showOpened(synth);
    }
    this.notifyUi();
  }

  /** The message was on the screen with a placeholder. */
  private showOpened(msg: ApiMessage): void {
    if (this.hiddenMessages.has(messageKey(msg))) {
      this.emitUpdate?.({ '@type': 'deleteMessages', chatId: msg.chatId, ids: [msg.id] });
      return;
    }
    const { chatId, id } = msg;
    const message = {
      content: msg.content,
      replyInfo: msg.replyInfo,
      forwardInfo: msg.forwardInfo,
      effectId: msg.effectId,
      isProtected: msg.isProtected,
      ...(msg.groupedId ? { groupedId: msg.groupedId, isInAlbum: msg.isInAlbum } : {}),
    };
    this.emitUpdate?.(msg.isScheduled
      ? { '@type': 'updateScheduledMessage', chatId, id, message }
      : { '@type': 'updateMessage', chatId, id, message });
  }

  /** Core incoming decryption pipeline (mirrors Android Spidergram.onMessage). */
  decryptApiMessageInPlace(
    msg: ApiMessage,
    relayInfo?: { relayOnly: boolean; objectId?: Uint8Array; objectSize?: number; replacesWireHex?: string },
    pendingArchiveWrites?: Promise<void>[],
  ): boolean {
    const rawText = msg.content?.text?.text;
    const dialogId = safeToSpiderDialogId(msg.chatId);

    // Record integer Telegram message anchors (id, date) for chronological placement of relay messages
    if (!relayInfo && isChatMessageNumber(msg) && msg.date > 0) {
      this.recordChatAnchor(msg.chatId, msg.id, msg.date);
    }
    if (!relayInfo && this.currentUserId !== 0n && dialogId < 0n && isChatMessageNumber(msg)) {
      const msgSenderUid = resolveSenderUid(msg, this.currentUserId, dialogId);
      if (msgSenderUid > 0n && msgSenderUid !== this.currentUserId) {
        this.rememberGroupUserMsgId(this.currentUserId, dialogId, msgSenderUid, msg.id);
      }
    }

    // Enforce SpiderNoCopy on all messages of a protected private chat
    if (this.currentUserId !== 0n && dialogId > 0n && this.noCopy.isProtected(this.currentUserId, dialogId)) {
      msg.isProtected = true;
    }

    // Apply local Saved Messages tags (v2.4 SpiderTags) when user does not have Telegram Premium
    if (!this.isCurrentUserPremium && this.currentUserId !== 0n && msg.chatId === this.currentUserId.toString()) {
      const localTags = this.tags.getTagsForMessage(this.currentUserId, msg.id);
      if (localTags.length > 0 && (!msg.reactions || msg.reactions.results.length === 0)) {
        msg.reactions = {
          areTags: true,
          results: localTags.map((k) => ({ reaction: tagKeyToReaction(k)!, count: 1, chosenOrder: 0 })),
        };
      }
    }

    if (!rawText || !looksEncrypted(rawText) || this.currentUserId === 0n || dialogId === 0n) {
      // Unencrypted message: apply any SpiderNotes (premium reactions, animated emoji, effects, mutual wallpapers)
      if (!relayInfo && this.currentUserId !== 0n && dialogId !== 0n && this.circle.isEnabled()) {
        this.applyNotesToMessage(msg);
      }
      if (!relayInfo && this.currentUserId !== 0n && dialogId !== 0n
        && msg.chatId && msg.id !== undefined && (!rawText || !looksEncrypted(rawText))
        && this.isEncryptedOrWaitingDialog(this.currentUserId, dialogId)) {
        const key = messageKey(msg);
        if (!this.msgMeta.has(key)) {
          this.msgMeta.set(key, { encrypted: false, relayOnly: false });
        }
      }
      return false;
    }

    const ownerUid = this.currentUserId;
    this.dialogToWebChat.set(`${ownerUid}:${dialogId}`, msg.chatId);
    const senderUid = resolveSenderUid(msg, ownerUid, dialogId);
    const kind = envelopeKind(rawText);
    if (!relayInfo && !msg.isScheduled) this.noteSpiderSender(msg, ownerUid, dialogId, senderUid, rawText, kind);
    if (!relayInfo) this.unreadByKey.delete(messageKey(msg)); // an edit replaces what was waiting

    // 1. Key-exchange control packet (v1 ANNOUNCE/KEYS/VOUCH or v2 ANNOUNCE_V2/MEMBERS_V2/KEYS_V2/VOUCH_V2)
    if (kind === SPIDER_CONTROL) {
      const raw = unwrapBytes(rawText);
      const ctrlType = raw && raw.length >= 2 ? raw[1] : 0;
      const label = CONTROL_LABELS[ctrlType] || '🔑 Служебное сообщение Spidergram';
      msg.content = {
        text: { text: label },
      };
      this.msgMeta.set(messageKey(msg), {
        encrypted: true,
        relayOnly: Boolean(relayInfo?.relayOnly),
        isControl: true,
        controlLabel: label,
      });
      if (!relayInfo && !this.v2.isLeader(ownerUid)) {
        void this.passToLeader(ownerUid, { ...msg, content: { text: { text: rawText } } }).catch(() => undefined);
        return true;
      }
      void this.takeControl(msg, ownerUid, dialogId, senderUid, rawText, relayInfo);
      return true;
    }

    // 2. Release B v2 message envelope (0x04): decrypt synchronously from archive if cached, else async commit + live update
    if (kind === VERSION_MSG_V2) {
      const wid = wireIdHex(rawText);
      const widBytes = wireIdBytes(rawText);
      const viewOnce = Boolean(msg.content?.ttlSeconds);
      const cached = this.v2.peekArchiveSync(ownerUid, dialogId, widBytes, senderUid);
      if (cached) {
        return this.applyV2RecvResultToMessage(msg, ownerUid, dialogId, senderUid, rawText, wid, cached, false, relayInfo, viewOnce);
      }
      const liveCopy: ApiMessage = { ...msg, content: { ...msg.content } };
      const origTtlSeconds = msg.content?.ttlSeconds;
      // Show clean non-ciphertext placeholder immediately, then decrypt + atomically commit in rt.enqueue and emit updateMessage
      msg.content = {
        text: { text: V2_TEXT_WAITING_KEY },
        ...(origTtlSeconds ? { ttlSeconds: origTtlSeconds } : {}),
      };
      this.msgMeta.set(messageKey(msg), {
        encrypted: true,
        relayOnly: Boolean(relayInfo?.relayOnly),
        wireId: wid,
        trustedLock: false,
        viewOnce,
      });
      const asyncP = this.decryptApiMessageAsync(liveCopy, relayInfo).then((ok) => {
        if (ok) {
          msg.content = liveCopy.content;
          msg.replyInfo = liveCopy.replyInfo;
          msg.forwardInfo = liveCopy.forwardInfo;
          msg.effectId = liveCopy.effectId;
          msg.isProtected = liveCopy.isProtected;
          if (liveCopy.groupedId) {
            msg.groupedId = liveCopy.groupedId;
            msg.isInAlbum = liveCopy.isInAlbum;
          }
          this.showOpened(liveCopy);
        }
      });
      if (pendingArchiveWrites) pendingArchiveWrites.push(asyncP);
      return true;
    }

    // 3. Legacy v1 encrypted message or attachment descriptor (0x01)
    if (kind !== SPIDER_VERSION) return false;
    const env = parseEnvelope(rawText);
    if (!env) return false;

    const wid = wireIdHex(rawText);
    const widBytes = wireIdBytes(rawText);
    const key = this.keyStore.byKeyId(ownerUid, env.keyId);
    const viewOnce = Boolean(msg.content?.ttlSeconds);
    const onV2Chat = this.v2.isV2ChatSync(ownerUid, dialogId);

    let opened: { media: boolean; body: Uint8Array } | undefined;
    let isForwarded = false;
    let fromArchive = false;
    let legacyDowngrade = false;
    let archiveAdminTransferred = false;
    let archiveUntrusted = false;

    if (key) {
      const wChat = wireChatId(ownerUid, dialogId);
      try {
        opened = openEnvelopeAny(env, key.aeadKey, CONTEXT_MESSAGE, wChat, senderUid);
        if (onV2Chat) {
          const upgradedAt = this.v2.v2UpgradedAtSync(ownerUid, dialogId);
          const msgDateSec = msg.date && msg.date > 0 ? msg.date : this.v2.serverNowSeconds();
          if (upgradedAt <= 0 || msgDateSec > upgradedAt + 300) {
            legacyDowngrade = true;
          }
        }
      } catch {
        // Encrypted message forwarded into an unencrypted chat (e.g. Saved Messages) using CONTEXT_FORWARD
        try {
          const srcWireChat = wireChatId(ownerUid, key.dialogId);
          opened = openEnvelopeAny(env, key.aeadKey, CONTEXT_FORWARD, srcWireChat, senderUid);
          isForwarded = true;
        } catch {
          opened = undefined;
        }
      }
    }

    // A3 fallback: if key is missing/expired or decryption failed, restore from the local encrypted archive!
    if (!opened) {
      const archived = this.archive.getSync(ownerUid, wid);
      if (archived && (archived.dialogId === dialogId || (archived.flags & ARCHIVE_FLAG_FORWARDED) !== 0)) {
        isForwarded = (archived.flags & ARCHIVE_FLAG_FORWARDED) !== 0;
        if (!isForwarded && senderUid > 0n && archived.senderId > 0n && archived.senderId !== senderUid) {
          msg.content = { text: { text: V2_TEXT_AUTHOR_UNVERIFIED } };
          this.msgMeta.set(messageKey(msg), {
            encrypted: true,
            relayOnly: Boolean(relayInfo?.relayOnly),
            wireId: wid,
            trustedLock: false,
            authorUnverified: true,
            viewOnce,
          });
          return true;
        }
        opened = {
          media: (archived.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0,
          body: archived.body,
        };
        legacyDowngrade = (archived.flags & ARCHIVE_FLAG_LEGACY_FORMAT) !== 0;
        archiveAdminTransferred = (archived.flags & ARCHIVE_FLAG_ADMIN_TRANSFERRED) !== 0;
        archiveUntrusted = (archived.flags & ARCHIVE_FLAG_UNTRUSTED_LOCK) !== 0;
        fromArchive = true;
      }
    }

    if (!relayInfo && !viewOnce && !fromArchive && this.v2.isStandbyOrAcquiringSync(ownerUid)
      && !this.archive.getSync(ownerUid, wid)) {
      void this.passToLeader(ownerUid, msg).catch(() => undefined);
    }

    if (!opened) {
      if (!key && !relayInfo && !msg.isScheduled && !msg.forwardInfo && !onV2Chat
        && !this.keyStore.isPruned(ownerUid, env.keyId)) {
        this.noteMissedKey(msg, ownerUid, dialogId, env.keyId);
        this.unreadByKey.set(messageKey(msg), { ownerUid, keyId: env.keyId, msg: { ...msg, content: { ...msg.content } } });
        if (this.unreadByKey.size > MAX_UNREAD_MESSAGES) this.unreadByKey.delete(this.unreadByKey.keys().next().value!);
      }
      if (!key && (onV2Chat || this.keyStore.isPruned(ownerUid, env.keyId))) {
        msg.content = {
          text: { text: onV2Chat ? V2_TEXT_UNAVAILABLE : '🔒 Сообщение зашифровано старым ключом (удалён спустя 90 дней)' },
        };
      }
      return false;
    }

    // Track Telegram copy for deduplication against relay
    if (!relayInfo && isChatMessageNumber(msg)) {
      this.telegramWireToMsgId.set(`${ownerUid}:${wid}`, { chatId: msg.chatId, msgId: msg.id });
      const prevRelayUiId = this.relayWireToUiId.get(`${ownerUid}:${wid}`);
      if (prevRelayUiId !== undefined) {
        this.relayWireToUiId.delete(`${ownerUid}:${wid}`);
        this.emitUpdate?.({
          '@type': 'deleteMessages',
          chatId: msg.chatId,
          ids: [prevRelayUiId],
        });
      }
    }
    this.msgToWireId.set(messageKey(msg), wid);
    if (!relayInfo && this.relay.isWaitedFor(ownerUid, dialogId, wid)) {
      void this.replayPendingRelayEdits(ownerUid, dialogId, wid).catch(() => undefined);
    }

    const wChat = wireChatId(ownerUid, dialogId);
    const meta: SpiderMessageMeta = {
      encrypted: true,
      relayOnly: Boolean(relayInfo?.relayOnly),
      wireId: wid,
      trustedLock: !legacyDowngrade && !archiveUntrusted,
      legacyFormat: legacyDowngrade,
      adminTransferred: archiveAdminTransferred,
      authorUnverified: false,
      viewOnce,
    };

    if (opened.media) {
      let desc: SpiderMediaDescriptor | undefined;
      try {
        desc = unpackMediaDescriptor(opened.body);
      } catch {
        desc = undefined;
      }
      if (!desc) {
        msg.content = { text: { text: '🔒 Spidergram: повреждённое сообщение' } };
        meta.trustedLock = false;
        this.msgMeta.set(messageKey(msg), meta);
        return true;
      }
      this.rememberMediaDescriptor(messageKey(msg), desc);
      const origDocId = msg.content.document?.id;
      const origTtlSeconds = msg.content?.ttlSeconds;
      let partLocalId: string | undefined;
      if (desc.part) {
        const fnAttr = desc.attributes.find((a) => a.type === 'filename');
        partLocalId = this.parts.registerPartMeta(
          ownerUid, dialogId, senderUid, desc.part, fnAttr?.fileName || 'file',
        );
      }
      const { content, meta: mediaMeta } = buildMediaContentFromDescriptor({
        desc,
        origDocId,
        relayObjectId: relayInfo?.objectId,
        relayObjectSize: relayInfo?.objectSize,
        msgDate: msg.date,
        partLocalId,
      });
      if (content.text) {
        const completed = completeSpiderEntities(desc.caption, desc.entities);
        content.text = toApiFormattedText(desc.caption, completed);
      }
      if (origTtlSeconds) {
        content.ttlSeconds = origTtlSeconds;
      }
      msg.content = content;
      if (mediaMeta) {
        mediaMeta.wireHex = wid;
        mediaMeta.viewOnce = viewOnce;
        this.mediaMeta.set(mediaMeta.mediaUrl, mediaMeta);
      }
      this.applyExtras(msg, desc.extras, ownerUid, dialogId, wChat, senderUid, meta);
    } else {
      try {
        const body = unpackBody(opened.body);
        const completedEntities = completeSpiderEntities(body.text, body.entities);
        msg.content = {
          text: toApiFormattedText(body.text, completedEntities),
        };
        this.applyExtras(msg, body.extras, ownerUid, dialogId, wChat, senderUid, meta);
      } catch {
        msg.content = { text: { text: '🔒 Spidergram: повреждённое сообщение' } };
        meta.trustedLock = false;
      }
    }

    // View-once media is never archived, and only the window that owns the account writes the archive
    if (!viewOnce && !this.v2.isStandbyOrAcquiringSync(ownerUid)) {
      if (fromArchive) {
        if (!relayInfo && isChatMessageNumber(msg)) {
          const upd = this.archive.updateMsgId(ownerUid, wid, dialogId, msg.id);
          if (pendingArchiveWrites) pendingArchiveWrites.push(upd);
          else upd.catch((err) => this.reportArchiveError(ownerUid, 'updateMsgId', err));
        }
      } else {
        const isRelayOnlyMsg = Boolean(relayInfo?.relayOnly) && (!Number.isInteger(msg.id) || msg.id <= 0);
        let flags = msg.chatId ? ARCHIVE_FLAG_CHANNEL_KNOWN : 0;
        if (isRelayOnlyMsg) flags |= ARCHIVE_FLAG_RELAY_ONLY;
        if (msg.isOutgoing) flags |= ARCHIVE_FLAG_OUT;
        if (isForwarded) flags |= ARCHIVE_FLAG_FORWARDED;
        if (opened.media) flags |= ARCHIVE_FLAG_IS_MEDIA;
        if (isWebChannelChatId(msg.chatId)) flags |= ARCHIVE_FLAG_IS_CHANNEL;
        const replyMsgId = msg.replyInfo?.type === 'message' ? (msg.replyInfo.replyToMsgId ?? 0) : 0;
        const topId = this.extractTopicIdFromReplyInfo(msg.replyInfo);
        let groupedBig = 0n;
        if (msg.groupedId) {
          try {
            groupedBig = BigInt(msg.groupedId);
          } catch {
            groupedBig = 0n;
          }
        }
        const rec: SpiderArchiveRecord = {
          wireId: widBytes,
          dialogId,
          topicId: topId,
          msgId: !relayInfo && isChatMessageNumber(msg) ? msg.id : 0,
          senderId: senderUid,
          date: msg.date || Math.floor(Date.now() / 1000),
          editDate: msg.editDate || 0,
          replyToMsgId: Number.isInteger(replyMsgId) && replyMsgId > 0 ? replyMsgId : 0,
          groupedId: groupedBig,
          relayObjectId: relayInfo?.objectId,
          relayObjectSize: relayInfo?.objectSize !== undefined ? BigInt(relayInfo.objectSize) : undefined,
          lockKind: isRelayOnlyMsg
            ? ARCHIVE_LOCK_RELAY_ONLY
            : (isForwarded ? ARCHIVE_LOCK_FORWARDED : ARCHIVE_LOCK_TELEGRAM),
          flags,
          body: opened.body,
        };
        const putP = this.archive.put(ownerUid, rec, relayInfo?.replacesWireHex ? { replacesWireHex: relayInfo.replacesWireHex } : undefined);
        if (pendingArchiveWrites) pendingArchiveWrites.push(putP);
        else putP.catch((err) => this.reportArchiveError(ownerUid, 'put', err));
      }
    }

    if (this.hideReplaced(msg, ownerUid, dialogId, senderUid, wid, Boolean(relayInfo))) return true;
    this.noteVersions(msg, isForwarded, ownerUid, dialogId, senderUid, meta);
    this.msgMeta.set(messageKey(msg), meta);
    return true;
  }

  private applyExtras(
    msg: ApiMessage,
    extras: SpiderExtras,
    ownerUid: bigint,
    dialogId: bigint,
    wChat: bigint,
    senderUid: bigint,
    meta: SpiderMessageMeta,
  ): void {
    meta.later = extras.later;
    if (extras.quote) {
      msg.replyInfo = applyQuoteToReplyInfo(msg.replyInfo, extras.quote);
    }
    if (extras.forward && (extras.forward.target === 0n || extras.forward.target === wChat)) {
      meta.forwardOrigin = {
        fromId: extras.forward.fromId,
        username: extras.forward.username,
        fromName: extras.forward.fromName,
        channelPost: extras.forward.channelPost,
        isChannelPost: extras.forward.channelPost > 0,
      };
      const fwd = buildForwardInfoFromSpider(extras.forward, {
        resolvePeer: (peerDialogId, isChannelPost) => this.resolveForwardPeer(ownerUid, peerDialogId, isChannelPost),
      });
      if (fwd) msg.forwardInfo = fwd;
    }
    if (extras.groupId && extras.groupId !== 0n && !msg.groupedId) {
      msg.groupedId = extras.groupId.toString();
      msg.isInAlbum = Boolean(msg.content.photo || msg.content.video);
    }
    if (extras.effect && extras.effect !== 0n) {
      msg.effectId = extras.effect.toString();
    }
    if (extras.noCopy && dialogId > 0n) {
      const isMine = senderUid === ownerUid;
      const rule = extras.noCopy;
      void this.v2.ensureAccountLoaded(ownerUid).then(async () => {
        if (!await this.noCopy.onMessageRule(ownerUid, dialogId, isMine, rule)) return;
        this.emitUpdate?.({
          '@type': 'updateChat',
          id: msg.chatId,
          chat: { isProtected: this.noCopy.isProtected(ownerUid, dialogId) },
        });
        if (this.openWebChatId === msg.chatId) {
          this.refreshWindowScreenProtection();
        }
        this.notifyUi();
      }).catch(() => undefined);
      if (extras.noCopy.on || this.noCopy.isProtected(ownerUid, dialogId)) {
        msg.isProtected = true;
      }
    }
    if (extras.confirmDevices && dialogId > 0n) {
      const isMine = senderUid === ownerUid;
      const rule = extras.confirmDevices;
      void this.v2.ensureAccountLoaded(ownerUid).then(async () => {
        if (!await this.securityPrefs.onIncomingConfirmRule(ownerUid, dialogId, isMine, rule)) return;
        await this.auto.onConfirmDevicesSettingChanged(ownerUid, dialogId);
        this.notifyUi();
      }).catch(() => undefined);
    }
    if (extras.richRaw) {
      const rich = decodeRichMessageSafe(extras.richRaw);
      if (rich) {
        msg.content = { richMessage: rich };
      }
    }
    if (extras.poll) {
      const boardId = this.boards.registerPoll(ownerUid, dialogId, wChat, senderUid, msg.date, extras.poll);
      const view = this.boards.getPollView(ownerUid, boardId);
      if (view) {
        const apiPoll = buildApiPollFromSpider(view, senderUid === ownerUid);
        msg.content = { pollId: apiPoll.summary.id };
        this.emitUpdate?.({
          '@type': 'updateMessagePoll',
          pollId: apiPoll.summary.id,
          pollUpdate: apiPoll,
        });
        meta.boardId = boardId;
        meta.boardKind = 'poll';
        this.boardToMessage.set(boardId.toString(), {
          chatId: msg.chatId, msgId: msg.id, isCreator: senderUid === ownerUid, kind: 'poll',
        });
      }
    } else if (extras.todo) {
      const boardId = this.boards.registerTasks(ownerUid, dialogId, wChat, senderUid, msg.date, extras.todo);
      const view = this.boards.getTasksView(ownerUid, boardId);
      if (view) {
        msg.content = { todo: buildApiTodoFromSpider(view) };
        meta.boardId = boardId;
        meta.boardKind = 'todo';
        this.boardToMessage.set(boardId.toString(), {
          chatId: msg.chatId, msgId: msg.id, isCreator: senderUid === ownerUid, kind: 'todo',
        });
      }
    }
  }

  // ---- Backup Channel (Relay) Handlers ----

  private resolveWebChatId(ownerUid: bigint, dialogId: bigint): string {
    const cached = this.dialogToWebChat.get(`${ownerUid}:${dialogId}`);
    if (cached) return cached;
    // Default supergroup mapping for negative IDs when chat wasn't seen yet
    return spiderDialogIdToWebChatId(dialogId, dialogId < 0n);
  }

  private recordChatAnchor(webChatId: string, id: number, date: number): void {
    let list = this.chatAnchors.get(webChatId);
    if (!list) {
      list = [];
      this.chatAnchors.set(webChatId, list);
    }
    const existing = list.find((a) => a.id === id);
    if (existing) return;
    list.push({ id, date });
    list.sort((a, b) => a.date - b.date || a.id - b.id);
    if (list.length > 200) {
      list.splice(0, list.length - 200);
    }
  }

  /**
   * Places a backup-channel message at its chronological date position in Web A's sorted ID list
   * using Web A's native fractional local ID scheme (`anchorId + seq / 1_000_000`).
   */
  private allocateChronologicalRelayId(ownerUid: bigint, webChatId: string, wireId: string, date: number): number {
    const key = `${ownerUid}:${wireId}`;
    const existing = this.relayWireToUiId.get(key);
    if (existing !== undefined) return existing;
    const anchors = this.chatAnchors.get(webChatId);
    let anchorId = 0;
    if (anchors && anchors.length > 0) {
      for (let i = anchors.length - 1; i >= 0; i--) {
        if (anchors[i].date <= date) {
          anchorId = anchors[i].id;
          break;
        }
      }
      if (anchorId === 0) anchorId = Math.max(0, anchors[0].id - 1);
    }
    const uiId = anchorId + (++this.relayFractionalSeq / 1_000_000);
    this.relayWireToUiId.set(key, uiId);
    return uiId;
  }

  private async handleRelayMessage(delivered: RelayDeliveredMessage): Promise<void> {
    const wireScope = `${delivered.ownerUid}:${delivered.wireId}`;
    // Deduplicate against already received Telegram or already shown relay message
    if (this.telegramWireToMsgId.has(wireScope) || this.shownRelayWires.has(wireScope)) {
      return;
    }
    const existing = this.inFlightRelayWires.get(wireScope);
    if (existing) {
      await existing;
      return;
    }
    const task = this.handleRelayMessageInner(delivered, wireScope);
    this.inFlightRelayWires.set(wireScope, task);
    try {
      await task;
    } finally {
      if (this.inFlightRelayWires.get(wireScope) === task) {
        this.inFlightRelayWires.delete(wireScope);
      }
    }
  }

  private async handleRelayMessageInner(delivered: RelayDeliveredMessage, wireScope: string): Promise<void> {
    if (this.telegramWireToMsgId.has(wireScope) || this.shownRelayWires.has(wireScope)) {
      return;
    }
    const webChatId = this.resolveWebChatId(delivered.ownerUid, delivered.dialogId);
    const msgDate = Number(delivered.item.date);
    const uiId = this.allocateChronologicalRelayId(delivered.ownerUid, webChatId, delivered.wireId, msgDate);
    const msg: ApiMessage = {
      id: uiId,
      chatId: webChatId,
      date: msgDate,
      isOutgoing: delivered.item.userId === delivered.ownerUid,
      senderId: delivered.item.userId.toString(),
      content: {
        text: { text: delivered.wire },
      },
      replyInfo: this.buildRestoredReplyInfo(delivered.item.topicId, delivered.item.replyTo),
    };

    const ok = await this.decryptApiMessageAsync(msg, {
      relayOnly: delivered.relayOnly,
      objectId: delivered.item.objectId,
      objectSize: delivered.item.objectSize ? Number(delivered.item.objectSize) : undefined,
    });
    if (!ok || this.hiddenMessages.has(messageKey(msg))) return;

    if (msg.isOutgoing && delivered.relayOnly) {
      this.archive.markRelayOnly(delivered.ownerUid, delivered.wireId, msgDate).catch((err) => {
        this.reportArchiveError(delivered.ownerUid, 'markRelayOnly', err);
      });
    }
    this.archive.markRelayPlaced(delivered.ownerUid, delivered.wireId).catch((err) => {
      this.reportArchiveError(delivered.ownerUid, 'markRelayPlaced', err);
    });

    this.shownRelayWires.add(wireScope);
    if (this.shownRelayWires.size > 4000) {
      const oldest = this.shownRelayWires.values().next().value;
      if (oldest) this.shownRelayWires.delete(oldest);
    }
    this.emitUpdate?.({
      '@type': 'newMessage',
      chatId: webChatId,
      id: msg.id,
      message: msg,
    });
    await this.replayPendingRelayEdits(delivered.ownerUid, delivered.dialogId, delivered.wireId);
  }

  /** Edits and reactions that came before their message. */
  private async replayPendingRelayEdits(ownerUid: bigint, dialogId: bigint, wireHex: string): Promise<void> {
    if (!this.relay.isWaitedFor(ownerUid, dialogId, wireHex)) return;
    await this.relay.replayHeldItemsForChat(ownerUid, dialogId, wireHex);
  }

  private async handleRelayEdit(
    ownerUid: bigint,
    dialogId: bigint,
    replyWireHex: string,
    newWire: string,
    senderUid: bigint,
    date: number,
  ): Promise<RelayItemFate> {
    if (this.v2.isUserExcludedSync(ownerUid, dialogId, senderUid) !== undefined
      || this.auto.isUserExcluded(ownerUid, dialogId, senderUid) !== undefined) {
      return undefined;
    }
    const prev = this.archive.getSync(ownerUid, replyWireHex);
    const target = this.findMessageByWire(ownerUid, dialogId, replyWireHex);
    // Who may change it is known only when the message itself is here
    if (!prev || prev.senderId <= 0n || !target) return 'wait';
    if (prev.dialogId !== dialogId || prev.senderId !== senderUid) {
      return undefined;
    }
    const isRelayTarget = isRelayUiMessageId(target.msgId);
    const msg: ApiMessage = {
      id: target.msgId,
      chatId: target.chatId,
      date: prev.date > 0 ? prev.date : date,
      editDate: date,
      isEdited: true,
      isOutgoing: senderUid === ownerUid,
      senderId: senderUid.toString(),
      groupedId: prev.groupedId !== 0n ? prev.groupedId.toString() : undefined,
      replyInfo: this.buildRestoredReplyInfo(prev.topicId, prev.replyToMsgId),
      content: { text: { text: newWire } },
    };
    const ok = await this.decryptApiMessageAsync(msg, isRelayTarget
      ? { relayOnly: true, replacesWireHex: replyWireHex }
      : undefined);
    if (!ok) return undefined;
    if (isRelayTarget) {
      const newHex = wireIdHex(newWire);
      this.msgToWireId.set(`${target.chatId}:${target.msgId}`, newHex);
      this.relayWireToUiId.set(`${ownerUid}:${newHex}`, target.msgId);
      this.archive.markRelayPlaced(ownerUid, newHex).catch((err) => {
        this.reportArchiveError(ownerUid, 'markRelayPlaced', err);
      });
    }
    this.emitUpdate?.({
      '@type': 'updateMessage',
      chatId: target.chatId,
      id: target.msgId,
      message: {
        content: msg.content,
        isEdited: true,
        editDate: date,
      },
    });
    return undefined;
  }

  /** `isContent`: whoever has sent it could not ask Telegram to delete its copies. */
  private handleRelayDelete(
    ownerUid: bigint, dialogId: bigint, wireIds: string[], senderUid: bigint, isContent: boolean,
  ): void {
    if (this.v2.isUserExcludedSync(ownerUid, dialogId, senderUid) !== undefined
      || this.auto.isUserExcluded(ownerUid, dialogId, senderUid) !== undefined) {
      return;
    }
    const gone: string[] = [];
    for (const wid of wireIds) {
      const record = this.archive.getSync(ownerUid, wid);
      const isAuthor = record?.dialogId === dialogId && record.senderId === senderUid;
      const isFromTelegram = this.telegramWireToMsgId.has(`${ownerUid}:${wid}`) || Boolean(record?.msgId);
      const isFromMailbox = this.relayWireToUiId.has(`${ownerUid}:${wid}`)
        || Boolean(record && record.flags & ARCHIVE_FLAG_RELAY_ONLY);
      if (isFromTelegram) {
        if (!isContent || !isAuthor) continue;
        this.unwanted.noteOutdated(ownerUid, dialogId, [wid], senderUid);
      } else if (!isFromMailbox) {
        this.unwanted.noteOutdated(ownerUid, dialogId, [wid], senderUid); // Telegram may still bring it at its time
        continue;
      } else if (dialogId < 0n && !isAuthor) {
        continue;
      }
      gone.push(wid);
    }
    this.removeMessages(ownerUid, dialogId, gone);
  }

  private removeMessages(ownerUid: bigint, dialogId: bigint, wireIds: string[]): void {
    if (wireIds.length === 0) return;
    this.archive.deleteByWireHexes(ownerUid, wireIds).catch((err) => {
      this.reportArchiveError(ownerUid, 'removeMessages', err);
    });
    const ids: number[] = [];
    for (const wid of wireIds) {
      const shown = this.findMessageByWire(ownerUid, dialogId, wid);
      if (!shown) continue;
      ids.push(shown.msgId);
      this.hiddenMessages.add(`${shown.chatId}:${shown.msgId}`);
      this.telegramWireToMsgId.delete(`${ownerUid}:${wid}`);
      this.relayWireToUiId.delete(`${ownerUid}:${wid}`);
    }
    if (ids.length > 0) {
      this.emitUpdate?.({ '@type': 'deleteMessages', chatId: this.resolveWebChatId(ownerUid, dialogId), ids });
    }
  }

  // ---- Scheduled messages (`engine/later.ts`) ----

  /** Its author has replaced or taken back this version. */
  private hideReplaced(
    msg: ApiMessage, ownerUid: bigint, dialogId: bigint, senderUid: bigint, wireId: string, isFromMailbox: boolean,
  ): boolean {
    if (msg.isScheduled) return false;
    const isMine = senderUid === ownerUid && !isFromMailbox && isChatMessageNumber(msg)
      && this.unwanted.isTakenBack(ownerUid, dialogId, wireId);
    if (!isMine && !this.unwanted.isOutdated(ownerUid, dialogId, wireId, senderUid)) return false;
    msg.content = { text: { text: TEXT_REPLACED } };
    msg.replyInfo = undefined;
    this.hiddenMessages.add(messageKey(msg));
    this.msgMeta.set(messageKey(msg), { encrypted: true, relayOnly: isFromMailbox, wireId });
    this.pendingUnknownMsgByWire.delete(wireId);
    this.archive.deleteByWireHexes(ownerUid, [wireId]).catch(() => undefined);
    const chat = this.knownPeers.get(msg.chatId) as ApiChat | undefined;
    if (isMine && chat) {
      void this.rawCallApi?.('deleteMessages', {
        chat, messageIds: [msg.id], shouldDeleteForAll: true,
      }).catch(() => undefined);
    }
    return true;
  }

  /** The author of the message is verified by now, so it may replace what the same author has sent before. */
  private noteVersions(
    msg: ApiMessage, isForwarded: boolean, ownerUid: bigint, dialogId: bigint, senderUid: bigint,
    { wireId, later }: SpiderMessageMeta,
  ): void {
    if (msg.isScheduled || isForwarded || !wireId) return;
    if (senderUid === ownerUid && isChatMessageNumber(msg) && this.later.onWent(dialogId, wireId)) {
      this.archive.updateMsgId(ownerUid, wireId, dialogId, msg.id).catch((err) => {
        this.reportArchiveError(ownerUid, 'updateMsgId', err);
      });
    }
    const older = later?.before.filter((id) => {
      const record = this.archive.getSync(ownerUid, id);
      return id !== wireId && (!record || (record.dialogId === dialogId && record.senderId === senderUid));
    });
    if (!older?.length) return;
    this.unwanted.noteOutdated(ownerUid, dialogId, older, senderUid);
    this.removeMessages(ownerUid, dialogId, older.filter((id) => this.archive.getSync(ownerUid, id)));
  }

  private toast(message: string): void {
    this.emitUpdate?.({ '@type': 'error', error: { message } });
  }

  /** Files, polls and lists, and whatever is repeated or paid for, only Telegram can send later. */
  private canWaitOnServer(params: MethodArgs<'sendMessage'>[0]): boolean {
    return !(params.attachment || params.sticker || params.gif || params.audio || params.story || params.dice
      || params.poll || params.todo || params.scheduleRepeatPeriod || params.messagePriceInStars
      || params.suggestedPostInfo || params.chat?.type === 'chatTypeChannel'
      || (params.sendAs && params.sendAs.id !== this.currentUserId.toString()));
  }

  private async placeLater(
    params: MethodArgs<'sendMessage'>[0], dialogId: bigint, topicId: bigint,
    replyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'], body: Uint8Array, isMedia: boolean,
  ): Promise<boolean> {
    const chat = params.chat!;
    const replyId = replyInfo?.type === 'message' ? replyInfo.replyToMsgId : 0;
    const isReplyInTelegram = Number.isInteger(replyId) && replyId > 0;
    const topicReply = topicId > 0n
      ? { type: 'message' as const, replyToMsgId: Number(topicId), replyToTopId: Number(topicId) }
      : undefined;
    const entry = this.later.begin({
      dialogId,
      topicId,
      replyTo: isReplyInTelegram ? replyId : 0,
      replyWire: replyId ? this.msgToWireId.get(`${chat.id}:${replyId}`) : undefined,
      at: params.scheduledAt!,
      last: params.lastMessageId ?? 0,
      chat: toLaterChat(chat),
      send: {
        replyInfo: replyId && !isReplyInTelegram ? topicReply : replyInfo,
        isSilent: params.isSilent,
        sendAs: params.sendAs,
        lastMessageId: params.lastMessageId,
      },
    });
    if (entry && await this.later.place(entry, toBase64(body), isMedia)) return true;
    if (!this.telegramConnected) throw new Error(TEXT_SCHEDULED_NEEDS_TELEGRAM);
    return false;
  }

  private async editLater(entry: LaterEntry, params: MethodArgs<'editMessage'>[0]): Promise<void> {
    if (params.attachment || entry.media) {
      throw new Error('Spidergram: такую правку отложенного сообщения нельзя зашифровать');
    }
    const previous = this.laterBody(entry);
    const extras: SpiderExtras = { ...(previous && unpackBody(previous).extras), later: undefined, richRaw: undefined };
    let text = params.text || '';
    if (params.richMessage) {
      extras.richRaw = encodeRichMessageSafe(params.richMessage);
      if (!extras.richRaw) {
        throw new Error('Spidergram: форматированное сообщение содержит внешние медиа или запрещённые кнопки');
      }
      text = text || richMessageToPlainFallback(params.richMessage.blocks);
    }
    const body = packBody(text, apiEntitiesToTl(params.entities), undefined, extras);
    if (!await this.later.edit(entry, toBase64(body))) this.toast(LATER_OLD_TEXT);
  }

  private async interceptScheduled(
    fnName: 'rescheduleMessage' | 'sendScheduledMessages' | 'deleteScheduledMessages' | 'fetchScheduledHistory',
    [params]: [ScheduledCallParams],
  ): Promise<{ handled: true; response: unknown } | { handled: false; args: unknown[] } | undefined> {
    const ownerUid = this.currentUserId;
    if (ownerUid === 0n) return undefined;
    await this.v2.ensureAccountLoaded(ownerUid);
    const dialogId = safeToSpiderDialogId(params.chat.id);
    if (fnName === 'fetchScheduledHistory') {
      const waiting = this.later.visible(dialogId);
      return !this.telegramConnected && waiting.length > 0
        ? { handled: true, response: { messages: waiting.map((e) => this.laterMessage(e)) } }
        : undefined;
    }

    const ids = params.messageIds ?? params.ids ?? [params.message!.id];
    const entries = ids.map((id) => this.later.find(dialogId, id)).filter(Boolean);
    if (entries.length === 0) return undefined;
    if (!this.v2.isLeader(ownerUid)) {
      this.toast(this.standbyText(ownerUid));
      return { handled: true, response: undefined };
    }
    if (fnName === 'rescheduleMessage') {
      const [entry] = entries;
      const isDone = await this.later.move(entry, params.scheduledAt!, params.scheduleRepeatPeriod);
      return isDone || !entry.mid ? { handled: true, response: undefined } : undefined;
    }
    for (const entry of entries) {
      if (fnName === 'deleteScheduledMessages') await this.later.cancel(entry);
      else await this.later.sendNow(entry);
    }
    const others = ids.filter((id) => Number.isInteger(id) && !entries.some((e) => id === e.mid));
    if (others.length === 0) return { handled: true, response: undefined };
    return {
      handled: false,
      args: [{ ...params, ...(params.messageIds ? { messageIds: others } : { ids: others }) }],
    };
  }

  private laterBody(entry: LaterEntry): Uint8Array | undefined {
    if (entry.plain) return fromBase64(entry.plain);
    return entry.wire ? this.archive.getSync(this.currentUserId, wireIdHex(entry.wire))?.body : undefined;
  }

  /** As the list of scheduled messages shows it. */
  private laterMessage(entry: LaterEntry): ApiMessage {
    const ownerUid = this.currentUserId;
    const dialogId = BigInt(entry.dialogId);
    const msg: ApiMessage = {
      id: laterId(entry),
      chatId: entry.chat?.id ?? this.resolveWebChatId(ownerUid, dialogId),
      date: entry.at,
      isOutgoing: true,
      isScheduled: true,
      senderId: ownerUid.toString(),
      content: { text: { text: V2_TEXT_UNAVAILABLE } },
      replyInfo: this.buildRestoredReplyInfo(BigInt(entry.topicId), entry.replyTo),
    };
    const body = this.laterBody(entry);
    if (body && entry.wire) {
      this.applyV2RecvResultToMessage(msg, ownerUid, dialogId, ownerUid, entry.wire, wireIdHex(entry.wire), {
        status: 'FROM_ARCHIVE',
        body,
        isMedia: Boolean(entry.media),
        senderUserId: ownerUid,
        senderDeviceId: 0n,
        msgIndex: -1,
        archiveFailed: false,
        needRotation: false,
        snapshotRollbackDetected: false,
        duplicateIndexAnomaly: false,
        trustedLock: true,
        legacyFormat: false,
      }, false, undefined, false);
    }
    return msg;
  }

  /** Telegram has told something about its list; the window that owns the account has to know. */
  private noteScheduled(ownerUid: bigint, change: ScheduledChange): void {
    if (ownerUid === 0n || ownerUid !== this.currentUserId) return;
    if (!this.v2.isLeader(ownerUid)) {
      this.postToSiblings(ownerUid, { type: 'scheduled', change });
      return;
    }
    if (change.messages) void this.openScheduled(change.chatId, change.messages).catch(() => undefined);
    if (change.ids) this.later.onUnlisted(safeToSpiderDialogId(change.chatId), change.ids, Boolean(change.isSent));
  }

  /** Decrypts what Telegram's list has, and tells the engine. */
  private async openScheduled(chatId: string, messages: ApiMessage[]): Promise<void> {
    const ownerUid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(chatId);
    const wires = messages.map((msg) => msg.content.text?.text);
    for (const msg of messages) msg.isScheduled = true;
    await this.decryptApiMessagesBatch(messages);
    if (ownerUid !== this.currentUserId) return;
    const chat = this.knownPeers.get(chatId) as ApiChat | undefined;
    messages.forEach((msg, i) => {
      const later = this.msgMeta.get(messageKey(msg))?.later;
      const wire = wires[i];
      if (!later || !wire || !looksEncrypted(wire) || resolveSenderUid(msg, ownerUid, dialogId) !== ownerUid) return;
      this.later.onListed({
        dialogId,
        mid: msg.id,
        date: msg.date || 0,
        wire,
        later,
        isOurs: !msg.scheduleRepeatPeriod && msg.date !== WHEN_ONLINE,
        chat: chat && toLaterChat(chat),
      });
    });
  }

  /** Telegram's list together with what it has not got yet, and without what is over. */
  private async completeScheduledList(chat: ApiChat, messages: ApiMessage[]): Promise<ApiMessage[]> {
    const dialogId = safeToSpiderDialogId(chat.id);
    this.putKnownPeer(chat.id, chat);
    await this.openScheduled(chat.id, messages);
    this.later.onList(dialogId, messages.map(({ id }) => id));
    const waiting = this.later.visible(dialogId);
    const mine = new Set(waiting.filter((e) => !e.mid || this.later.isAhead(e)
      || !messages.some(({ id }) => id === e.mid)).map(laterId));
    return [
      ...messages.filter(({ id }) => !mine.has(id) && !this.later.isOver(dialogId, id)),
      ...waiting.filter((e) => mine.has(laterId(e))).map((e) => this.laterMessage(e)),
    ];
  }

  private createLaterHost(): LaterHost {
    const wireText = (wire: string) => ({
      text: wire,
      entities: wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true } as const]
        : undefined,
      noWebPage: true,
    });
    const chatOf = (e: LaterEntry) => (
      this.knownPeers.get(e.chat?.id ?? this.resolveWebChatId(this.currentUserId, BigInt(e.dialogId))) ?? e.chat
    ) as ApiChat;
    const callTelegram: RawApiCaller = (fnName, ...args) => (
      this.rawCallApi ? this.rawCallApi(fnName, ...args) : Promise.reject(new Error('not ready'))
    );
    const chatIdOf = (e: LaterEntry) => e.chat?.id ?? this.resolveWebChatId(this.currentUserId, BigInt(e.dialogId));

    return {
      now: () => this.v2.serverNowSeconds(),
      isTelegramDown: () => !this.telegramConnected,
      load: (uid) => (this.forgottenAccounts.has(uid.toString())
        ? Promise.resolve(undefined)
        : this.archive.getSecretText(uid, LATER_STORE_NAME)),
      save: (uid, text) => ((uid !== this.currentUserId
        || this.forgottenAccounts.has(uid.toString())
        || !this.v2.canWriteStores(uid))
        ? Promise.reject(new Error('account logged out'))
        : this.archive.putSecretText(uid, LATER_STORE_NAME, text)),
      ask: (request) => this.relay.ask(request),
      boxOf: (dialogId) => this.relay.activeSendTarget(this.currentUserId, dialogId)?.boxHex,
      sealItem: (e, box, wire, isRelayOnly) => {
        const target = this.relay.allTargetsForDialog(this.currentUserId, BigInt(e.dialogId))
          .find(({ boxHex }) => boxHex === box);
        const envelope = unwrapBytes(wire);
        return target && envelope && this.relay.sealItem(target, {
          type: RELAY_TYPE_MESSAGE,
          flags: isRelayOnly ? RELAY_FLAG_RELAY_ONLY : 0,
          date: BigInt(e.at),
          topicId: BigInt(e.topicId),
          replyTo: e.replyTo,
          replyWire: e.replyWire ? fromHex(e.replyWire) : undefined,
          envelope,
        });
      },
      seal: async (e, plain, isMedia, tag) => {
        const ownerUid = this.currentUserId;
        if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString()) || !this.v2.canWriteStores(ownerUid)) {
          throw new Error('account logged out');
        }
        const dialogId = BigInt(e.dialogId);
        const topicId = BigInt(e.topicId);
        const sendMode = await this.resolveSendMode(ownerUid, chatIdOf(e), dialogId, topicId);
        if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(ownerUid.toString())) {
          throw new Error('account logged out');
        }
        if (sendMode.mode === 'plain') {
          throw new SpiderBlockedSendError('no_key', 'Spidergram: шифрование в этом чате выключено');
        }
        const sealed = await this.sealOutgoingPayload(
          ownerUid, sendMode, CONTEXT_MESSAGE, addLaterTag(fromBase64(plain), isMedia, tag), isMedia,
          { arcCtx: { dialogId, topicId, date: e.at, replyToMsgId: e.replyTo, out: true, channelState: this.resolveChannelState(chatIdOf(e), e.chat?.type) } },
        );
        if (ownerUid !== this.currentUserId || this.forgottenAccounts.has(ownerUid.toString())) {
          throw new Error('account logged out');
        }
        if (!sealed.relayTarget) {
          if (this.v2.isV2ChatSync(ownerUid, dialogId) && !this.v2.hasTrustedOtherUserDeviceSync(ownerUid, dialogId)) {
            throw new SpiderBlockedSendError('no_key', 'Spidergram: в этом чате нет подтверждённых устройств');
          }
          throw new SpiderBlockedSendError('no_key', 'Spidergram: ключ шифрования для этого чата ещё не получен');
        }
        return { wire: sealed.wire, box: sealed.relayTarget.boxHex };
      },
      telegramSend: (e, wire) => callTelegram('sendMessage', {
        ...(e.send as MethodArgs<'sendMessage'>[0]),
        ...wireText(wire),
        chat: chatOf(e),
        scheduledAt: e.at,
        localMessage: this.laterMessage(e),
        shouldKeepDraft: true,
      }),
      telegramEdit: (e, wire) => callTelegram('editMessage', {
        ...wireText(wire), chat: chatOf(e), message: this.laterMessage(e), isAppliedLocally: true,
      }),
      telegramSendNow: (e) => callTelegram('sendScheduledMessages', { chat: chatOf(e), ids: [e.mid] }),
      telegramDelete: (e) => callTelegram('deleteScheduledMessages', { chat: chatOf(e), messageIds: [e.mid] }),
      telegramList: async (e) => {
        const res = await callTelegram('fetchScheduledHistory', { chat: chatOf(e) });
        const messages = (res as { messages?: ApiMessage[] } | undefined)?.messages;
        if (!messages) return undefined;
        await this.openScheduled(chatIdOf(e), messages);
        return messages.map(({ id }) => id);
      },
      seek: async (e) => {
        const params = { chat: chatOf(e), threadId: MAIN_THREAD_ID, limit: 100 } as MethodArgs<'fetchMessages'>[0];
        const res = await callTelegram('fetchMessages', params).catch(() => undefined);
        await this.afterCallApi('fetchMessages', [params], res);
        return Boolean(res);
      },
      isShown: (dialogId, wireId) => {
        const record = this.archive.getSync(this.currentUserId, wireId);
        return this.telegramWireToMsgId.has(`${this.currentUserId}:${wireId}`)
          || Boolean(record && record.dialogId === dialogId && record.msgId > 0);
      },
      fetchMine: (dialogId) => {
        void this.relay.pollDialogForKeys(this.currentUserId, dialogId).catch(() => undefined);
      },
      takeBack: (dialogId, wireIds) => this.unwanted.takeBack(this.currentUserId, dialogId, wireIds),
      keep: (dialogId, wireIds) => this.unwanted.keep(this.currentUserId, dialogId, wireIds),
      tellTakenBack: (dialogId, wireIds) => {
        const ownerUid = this.currentUserId;
        const deviceId = this.getOwnSignerDeviceId(ownerUid);
        if (!deviceId) return;
        for (const target of this.relay.allTargetsForDialog(ownerUid, dialogId)) {
          void this.relay.sendItem(target, {
            type: RELAY_TYPE_DELETE,
            flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_CONTENT,
            userId: ownerUid,
            deviceId,
            date: BigInt(this.v2.serverNowSeconds()),
            topicId: 0n,
            replyTo: 0,
            envelope: fromHex(wireIds.join(''))!,
          }).catch(() => undefined);
        }
      },
      forgetWires: (wireIds) => {
        void this.archive.deleteByWireHexes(this.currentUserId, wireIds).catch(() => undefined);
      },
      show: (e) => {
        const message = this.laterMessage(e);
        this.emitUpdate?.({ '@type': 'newScheduledMessage', chatId: message.chatId, id: message.id, message });
      },
      unlist: (e, id) => {
        this.emitUpdate?.({ '@type': 'deleteScheduledMessages', chatId: chatIdOf(e), ids: [id] });
      },
      changed: () => {
        if (this.v2.isLeader(this.currentUserId)) this.broadcastStateSync(this.currentUserId);
        this.notifyUi();
      },
      toast: (text) => this.toast(text),
    };
  }

  private resolveChannelState(webChatId: string | undefined, chatType?: string): 1 | 0 | -1 {
    if (chatType === 'chatTypeSuperGroup' || chatType === 'chatTypeChannel') return 1;
    if (chatType === 'chatTypePrivate' || chatType === 'chatTypeBasicGroup') return 0;
    if (webChatId && webChatId.length > 0) {
      return isWebChannelChatId(webChatId) ? 1 : 0;
    }
    return -1;
  }

  private rememberMessageReactions(chatId: string, msgId: number, results: readonly ApiReactionCount[] | undefined): void {
    if (!chatId || !msgId || !results) return;
    const key = `${chatId}:${msgId}`;
    this.messageReactionsCache.set(key, results.map((r) => ({ ...r, reaction: { ...r.reaction } })));
    if (this.messageReactionsCache.size > 1000) {
      const oldest = this.messageReactionsCache.keys().next().value;
      if (oldest !== undefined) this.messageReactionsCache.delete(oldest);
    }
  }

  private handleRelayReaction(
    ownerUid: bigint,
    dialogId: bigint,
    replyWireHex: string,
    senderUid: bigint,
    reactions: RelayReaction[],
  ): RelayItemFate {
    // B24 (K21): Ignore relay reactions while Telegram is live; merge (do not overwrite) when offline!
    if (this.telegramConnected) return undefined;
    if (senderUid > 0n && (this.v2.isUserExcludedSync(ownerUid, dialogId, senderUid) !== undefined
      || this.auto.isUserExcluded(ownerUid, dialogId, senderUid) !== undefined)) {
      return undefined;
    }
    const target = this.findMessageByWire(ownerUid, dialogId, replyWireHex);
    if (!target) return 'wait';
    const cacheKey = `${target.chatId}:${target.msgId}`;
    const merged: ApiReactionCount[] = (this.messageReactionsCache.get(cacheKey) ?? [])
      .map((r) => ({ ...r, reaction: { ...r.reaction } }));
    const reactionKey = (r: ApiReactionCount['reaction']): string => (
      r.type === 'emoji' ? `e:${r.emoticon}` : (r.type === 'custom' ? `c:${r.documentId}` : r.type)
    );
    for (const incoming of reactions) {
      const rx: ApiReactionCount['reaction'] = incoming.emoji
        ? { type: 'emoji', emoticon: incoming.emoji }
        : { type: 'custom', documentId: incoming.document.toString() };
      const k = reactionKey(rx);
      const existing = merged.find((m) => reactionKey(m.reaction) === k);
      if (existing) {
        existing.count += 1;
        if (senderUid === ownerUid && existing.chosenOrder === undefined) {
          existing.chosenOrder = merged.length;
        }
      } else {
        merged.push({
          reaction: rx,
          count: 1,
          ...(senderUid === ownerUid ? { chosenOrder: merged.length } : {}),
        });
      }
    }
    this.rememberMessageReactions(target.chatId, target.msgId, merged);
    this.emitUpdate?.({
      '@type': 'updateMessageReactions',
      chatId: target.chatId,
      id: target.msgId,
      reactions: {
        results: merged,
      },
    });
    return undefined;
  }

  private handleRelayBoard(
    ownerUid: bigint,
    dialogId: bigint,
    senderUid: bigint,
    date: number,
    envelope: Uint8Array,
  ): void {
    const boardId = this.boards.applyLetterEnvelope(ownerUid, dialogId, senderUid, date, envelope);
    if (!boardId) return;
    const ref = this.boardToMessage.get(boardId.toString());
    if (!ref) return;
    if (ref.kind === 'poll') {
      const view = this.boards.getPollView(ownerUid, boardId);
      if (view) {
        const apiPoll = buildApiPollFromSpider(view, ref.isCreator);
        this.emitUpdate?.({
          '@type': 'updateMessagePoll',
          pollId: apiPoll.summary.id,
          pollUpdate: apiPoll,
        });
      }
    } else {
      const view = this.boards.getTasksView(ownerUid, boardId);
      if (view) {
        this.emitUpdate?.({
          '@type': 'updateMessage',
          chatId: ref.chatId,
          id: ref.msgId,
          message: { content: { todo: buildApiTodoFromSpider(view) } },
        });
      }
    }
  }

  private getOwnSignerDeviceId(ownerUid: bigint): bigint | undefined {
    return this.v2.deviceStateSync(ownerUid)?.deviceId ?? this.auto.getIdentity(ownerUid)?.bundle.deviceId;
  }

  private async sendEncryptedPollVote(webChatId: string, msgId: number, boardId: bigint, serializedOptions: string[]): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
    if (!target || !deviceId) return;
    const options = serializedOptions.map((s) => deserializeOptionBytes(s));
    const letter = packBoardLetter({
      op: LETTER_VOTE,
      board: boardId,
      options,
      done: [],
      undone: [],
      items: [],
      removed: [],
    });
    const nowSec = this.v2.serverNowSeconds();
    await this.relay.sendItem(target, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
    void msgId;
  }

  private async sendEncryptedPollAddOption(webChatId: string, boardId: bigint, text: string): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
    if (!target || !deviceId || !text.trim()) return;
    const optBytes = randomBytes(4);
    const letter = packBoardLetter({
      op: LETTER_ADD_OPTION,
      board: boardId,
      options: [optBytes],
      text: { text: text.trim(), entities: [] },
      done: [],
      undone: [],
      items: [],
      removed: [],
    });
    const nowSec = this.v2.serverNowSeconds();
    await this.relay.sendItem(target, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async sendEncryptedPollClose(webChatId: string, boardId: bigint): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
    if (!target || !deviceId) return;
    const letter = packBoardLetter({
      op: LETTER_CLOSE,
      board: boardId,
      options: [],
      done: [],
      undone: [],
      items: [],
      removed: [],
    });
    const nowSec = this.v2.serverNowSeconds();
    await this.relay.sendItem(target, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async sendEncryptedTodoMarks(
    webChatId: string,
    _msgId: number,
    boardId: bigint,
    completedIds: number[],
    incompletedIds: number[],
  ): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
    if (!target || !deviceId) return;
    const letter = packBoardLetter({
      op: LETTER_MARKS,
      board: boardId,
      options: [],
      done: completedIds,
      undone: incompletedIds,
      items: [],
      removed: [],
    });
    const nowSec = this.v2.serverNowSeconds();
    await this.relay.sendItem(target, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async sendEncryptedTodoAppend(
    webChatId: string,
    boardId: bigint,
    items: Array<{ id: number; title: ApiFormattedText }>,
  ): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
    if (!target || !deviceId || items.length === 0) return;
    const letter = packBoardLetter({
      op: LETTER_APPEND,
      board: boardId,
      options: [],
      done: [],
      undone: [],
      items: items.map((it) => ({
        id: it.id,
        title: { text: it.title.text, entities: apiEntitiesToTl(it.title.entities) },
      })),
      removed: [],
    });
    const nowSec = this.v2.serverNowSeconds();
    await this.relay.sendItem(target, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async sendEncryptedTodoEdit(
    webChatId: string,
    boardId: bigint,
    newTodo: { todo: { title: ApiFormattedText; items: Array<{ id: number; title: ApiFormattedText }>; othersCanAppend?: boolean; othersCanComplete?: boolean } },
  ): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const deviceId = this.getOwnSignerDeviceId(this.currentUserId);
    if (!target || !deviceId) return;
    const prevView = this.boards.getTasksView(this.currentUserId, boardId);
    const { tasks } = buildSpiderTasksFromNewTodo(newTodo);
    const nextIds = new Set(tasks.items.map((it) => it.id));
    const removed = prevView
      ? prevView.items.map((it) => it.id).filter((oldId) => !nextIds.has(oldId))
      : [];
    const letter = packBoardLetter({
      op: LETTER_EDITION,
      board: boardId,
      options: [],
      done: [],
      undone: [],
      items: [],
      tasks,
      removed,
    });
    const nowSec = this.v2.serverNowSeconds();
    await this.relay.sendItem(target, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async resolveWireHexForMsg(webChatId: string, dialogId: bigint, msgId: number): Promise<string | undefined> {
    const cached = this.msgToWireId.get(`${webChatId}:${msgId}`);
    if (cached) return cached;
    if (this.currentUserId !== 0n && dialogId !== 0n && Number.isInteger(msgId) && msgId > 0) {
      const rec = await this.archive.findByDialogMsg(this.currentUserId, dialogId, msgId).catch(() => undefined);
      if (rec) return toHex(rec.wireId);
    }
    return undefined;
  }

  private async sendRelayReactionsForMessage(
    webChatId: string,
    msgId: number,
    reactions: Array<{ type: string; emoticon?: string; documentId?: string }>,
  ): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const target = this.relay.activeSendTarget(this.currentUserId, dialogId);
    const wireHex = this.msgToWireId.get(`${webChatId}:${msgId}`);
    const rw = wireHex ? fromHex(wireHex) : undefined;
    if (!target || !rw) return;
    const mapped: RelayReaction[] = reactions.map((r) => (
      r.type === 'custom' && r.documentId
        ? { document: BigInt(r.documentId) }
        : { emoji: r.emoticon || '👍', document: 0n }
    ));
    await this.relay.sendReactions(target, 0n, rw, mapped);
  }

  private findMessageByWire(ownerUid: bigint, dialogId: bigint, wireHex: string): { chatId: string; msgId: number } | undefined {
    const tg = this.telegramWireToMsgId.get(`${ownerUid}:${wireHex}`);
    if (tg) return tg;
    const uiId = this.relayWireToUiId.get(`${ownerUid}:${wireHex}`);
    if (uiId !== undefined) {
      return { chatId: this.resolveWebChatId(ownerUid, dialogId), msgId: uiId };
    }
    return undefined;
  }

  private emitSyntheticTextMessage(
    chatId: string,
    id: number,
    date: number,
    text: string,
    entities: ApiMessageEntity[] | undefined,
    isOutgoing: boolean,
    wireId: string,
    relayOnly: boolean,
    replyInfo: ApiMessageReplyInfo | undefined,
    senderId: string = this.currentUserId.toString(),
    editDate: number = 0,
    metaExtras?: Partial<SpiderMessageMeta>,
  ): void {
    this.msgMeta.set(`${chatId}:${id}`, { encrypted: true, relayOnly, wireId, ...metaExtras });
    this.msgToWireId.set(`${chatId}:${id}`, wireId);
    this.emitUpdate?.({
      '@type': 'newMessage',
      chatId,
      id,
      message: {
        id,
        chatId,
        date,
        editDate: editDate > 0 ? editDate : undefined,
        isEdited: editDate > 0 ? true : undefined,
        isOutgoing,
        senderId,
        content: {
          text: entities && entities.length > 0 ? { text, entities } : { text },
        },
        replyInfo,
      },
    });
  }

  private async sendV2ControlTelegram(ownerUid: bigint, dialogId: bigint, wire: string): Promise<boolean> {
    if (!this.rawCallApi || !this.telegramConnected) return false;
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    const peer = this.knownPeers.get(webChatId);
    if (!peer) return false;
    try {
      const entities: ApiMessageEntity[] = [{
        type: ApiMessageEntityTypes.Blockquote,
        offset: 0,
        length: wire.length,
        canCollapse: true,
      }];
      const res = await this.rawCallApi('sendMessage', {
        chat: peer as ApiChat,
        text: wire,
        entities,
        noWebPage: true,
        isSilent: true,
        shouldKeepDraft: true,
      } as MethodArgs<'sendMessage'>[0]);
      return res !== undefined;
    } catch {
      return false;
    }
  }

  private async ensureDialogPeerResolvedForV2(ownerUid: bigint, dialogId: bigint): Promise<'OK' | 'TRANSIENT' | 'PERMANENT'> {
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    if (this.knownPeers.has(webChatId)) return 'OK';
    if (!this.rawCallApi || !this.telegramConnected) return 'TRANSIENT';

    const MAX_DIALOG_PAGES = 50;
    let reachedEndOfAllFolders = true;
    for (const archived of [false, true]) {
      let offsetDate: number | undefined;
      let offsetId: number | undefined;
      let offsetPeer: ApiPeer | undefined;
      let folderExhausted = false;

      for (let page = 0; page < MAX_DIALOG_PAGES; page++) {
        if (!this.rawCallApi || !this.telegramConnected) return 'TRANSIENT';
        try {
          const res = await this.rawCallApi('fetchChats', {
            limit: 100,
            archived,
            offsetDate,
            offsetId,
            offsetPeer,
            throwOnError: true,
          } as MethodArgs<'fetchChats'>[0]) as {
            chats?: ApiChat[];
            users?: ApiUser[];
            nextOffsetDate?: number;
            nextOffsetId?: number;
            nextOffsetPeerId?: string;
            isLastPage?: boolean;
            isFullyLoaded?: boolean;
          } | undefined;
          if (!res) {
            return 'TRANSIENT';
          }
          const chats = res.chats ?? [];
          for (const c of chats) {
            this.processChatObject(c);
          }
          if (this.knownPeers.has(this.resolveWebChatId(ownerUid, dialogId))) {
            return 'OK';
          }
          if (res.isLastPage || res.isFullyLoaded || chats.length === 0 || !res.nextOffsetDate || !res.nextOffsetId || !res.nextOffsetPeerId) {
            folderExhausted = true;
            break;
          }
          const nextPeer: ApiPeer | undefined = chats.find((c) => c.id === res.nextOffsetPeerId)
            ?? res.users?.find((u) => u.id === res.nextOffsetPeerId)
            ?? this.knownPeers.get(res.nextOffsetPeerId);
          if (!nextPeer) {
            folderExhausted = true;
            break;
          }
          if (res.nextOffsetDate === offsetDate && res.nextOffsetId === offsetId && res.nextOffsetPeerId === offsetPeer?.id) {
            folderExhausted = true;
            break;
          }
          offsetDate = res.nextOffsetDate;
          offsetId = res.nextOffsetId;
          offsetPeer = nextPeer;
        } catch {
          return 'TRANSIENT';
        }
      }
      if (!folderExhausted) {
        reachedEndOfAllFolders = false;
      }
    }
    return reachedEndOfAllFolders ? 'PERMANENT' : 'TRANSIENT';
  }

  private async fetchDialogHistoryPageForV2(
    ownerUid: bigint,
    dialogId: bigint,
    params: { offsetId?: number; offsetDate?: number; addOffset?: number; limit: number },
  ): Promise<V2HistoryPageResult> {
    if (!this.rawCallApi || !this.telegramConnected) {
      return { ok: false, errorCode: 0, errorText: 'OFFLINE' };
    }
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    const peer = this.knownPeers.get(webChatId) as ApiChat | undefined;
    if (!peer) {
      return { ok: false, errorCode: 400, errorText: 'PEER_ID_INVALID' };
    }
    try {
      const res = await this.rawCallApi('fetchMessages', {
        chat: peer,
        threadId: MAIN_THREAD_ID,
        offsetId: params.offsetId || 0,
        offsetDate: params.offsetDate || 0,
        addOffset: params.addOffset || 0,
        limit: params.limit,
        throwOnError: true,
      } as MethodArgs<'fetchMessages'>[0]) as { messages?: ApiMessage[] } | undefined;
      if (!res || !Array.isArray(res.messages)) {
        return { ok: false, errorCode: 0, errorText: 'NETWORK_DISCONNECTED' };
      }
      const msgs = res.messages.map((m) => ({
        id: m.id,
        date: m.date,
        senderId: resolveSenderUid(m, ownerUid, dialogId),
        text: m.content?.text?.text || '',
        viewOnce: Boolean(m.content?.ttlSeconds),
      }));
      return { ok: true, messages: msgs };
    } catch (err: unknown) {
      const rec = err && typeof err === 'object' ? err as { code?: number; errorCode?: number; errorMessage?: string; message?: string } : undefined;
      const code = typeof rec?.code === 'number'
        ? rec.code
        : (typeof rec?.errorCode === 'number' ? rec.errorCode : 500);
      const msg = rec?.errorMessage || rec?.message || (err instanceof Error ? err.message : String(err));
      return { ok: false, errorCode: code, errorText: msg };
    }
  }

  private extractAdminsFromMemberList(
    members: ReadonlyArray<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>,
    fromAdminFilter: boolean,
  ): Set<bigint> {
    const set = new Set<bigint>();
    for (const m of members) {
      if (!m?.userId) continue;
      const isAdmin = fromAdminFilter
        ? (m.isAdmin !== false || Boolean(m.isOwner))
        : Boolean(m.isAdmin || m.isOwner);
      if (!isAdmin) continue;
      try {
        const uid = BigInt(m.userId);
        if (uid > 0n) set.add(uid);
      } catch {
        // Skip invalid id
      }
    }
    return set;
  }

  private extractAdminsFromFullInfo(
    chat: ApiChat | undefined,
    fullInfo: {
      adminMembersById?: Record<string, { userId: string; isAdmin?: boolean; isOwner?: boolean }>;
      members?: Array<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>;
    } | undefined,
  ): Set<bigint> | undefined {
    if (!fullInfo) return undefined;
    if (fullInfo.adminMembersById) {
      return this.extractAdminsFromMemberList(Object.values(fullInfo.adminMembersById), true);
    }
    if (Array.isArray(fullInfo.members) && (!chat || chat.type === 'chatTypeBasicGroup')) {
      return this.extractAdminsFromMemberList(fullInfo.members, false);
    }
    return undefined;
  }

  private recordGroupAdmins(ownerUid: bigint, dialogId: bigint, admins: Set<bigint>): void {
    if (ownerUid === 0n || dialogId >= 0n) return;
    const key = `${ownerUid}:${dialogId}`;
    const copy = new Set(admins);
    this.groupAdminsCache.set(key, { admins: copy, fetchedAtMs: Date.now() });
    this.groupAdminsRefreshCooldownMs.delete(key);
    if (copy.has(ownerUid)) {
      this.knownAdminDialogs.add(dialogId);
    } else {
      this.knownAdminDialogs.delete(dialogId);
    }
    void this.v2.onGroupAdminsUpdated(ownerUid, dialogId).catch(() => undefined);
  }

  private areGroupAdminsKnown(ownerUid: bigint, dialogId: bigint): boolean {
    if (dialogId >= 0n) return true;
    const entry = this.groupAdminsCache.get(`${ownerUid}:${dialogId}`);
    return Boolean(entry && Date.now() - entry.fetchedAtMs <= GROUP_ADMINS_TTL_MS);
  }

  private isKnownGroupAdmin(ownerUid: bigint, dialogId: bigint, userId: bigint): boolean {
    if (dialogId >= 0n) return false;
    const entry = this.groupAdminsCache.get(`${ownerUid}:${dialogId}`);
    if (entry && Date.now() - entry.fetchedAtMs <= GROUP_ADMINS_TTL_MS) {
      return entry.admins.has(userId);
    }
    if (userId === ownerUid) {
      const webChatId = this.resolveWebChatId(ownerUid, dialogId);
      const chat = this.knownPeers.get(webChatId) as ApiChat | undefined;
      return Boolean(chat && (chat.isOwner || chat.adminRights));
    }
    return false;
  }

  private async refreshGroupAdmins(ownerUid: bigint, dialogId: bigint): Promise<boolean> {
    if (dialogId >= 0n || ownerUid === 0n || ownerUid !== this.currentUserId || !this.rawCallApi || !this.telegramConnected) {
      return false;
    }
    if (this.areGroupAdminsKnown(ownerUid, dialogId)) return true;
    const key = `${ownerUid}:${dialogId}`;
    const cooldownUntil = this.groupAdminsRefreshCooldownMs.get(key) ?? 0;
    if (Date.now() < cooldownUntil || this.groupAdminsRefreshInFlight.has(key)) {
      return false;
    }
    this.groupAdminsRefreshInFlight.add(key);
    try {
      const admins = await this.fetchGroupAdmins(dialogId);
      if (admins) {
        return true;
      }
      this.groupAdminsRefreshCooldownMs.set(key, Date.now() + GROUP_ADMINS_RETRY_COOLDOWN_MS);
      return false;
    } finally {
      this.groupAdminsRefreshInFlight.delete(key);
    }
  }

  /** False if Telegram has not taken it. */
  private async sendControlWire(ownerUid: bigint, dialogId: bigint, wire: string): Promise<boolean> {
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    const peer = this.knownPeers.get(webChatId);
    const relayTarget = this.relay.activeSendTarget(ownerUid, dialogId);
    let isSent = false;

    // Send over Telegram if connected and peer is known
    if (this.rawCallApi && peer && this.telegramConnected) {
      try {
        const entities: ApiMessageEntity[] = [{
          type: ApiMessageEntityTypes.Blockquote,
          offset: 0,
          length: wire.length,
          canCollapse: true,
        }];
        const res = await this.rawCallApi('sendMessage', {
          chat: peer as ApiChat,
          text: wire,
          entities,
          noWebPage: true,
          isSilent: true,
          shouldKeepDraft: true,
        } as MethodArgs<'sendMessage'>[0]);
        isSent = res !== undefined;
      } catch {
        // Fallback to relay below
      }
    }

    // Mirror control packet to backup relay if a box target exists
    if (relayTarget) {
      const deviceId = this.getOwnSignerDeviceId(ownerUid);
      const rawEnv = unwrapBytes(wire);
      if (deviceId && rawEnv) {
        void this.relay.sendItem(relayTarget, {
          type: RELAY_TYPE_CONTROL,
          flags: 0,
          userId: ownerUid,
          deviceId,
          date: BigInt(this.v2.serverNowSeconds()),
          topicId: 0n,
          replyTo: 0,
          envelope: rawEnv,
        }).catch(() => undefined);
      }
    }
    return isSent;
  }

  /** The same question goes to the server at most once in 20 seconds, see `V2ManagerTransport.askMembers`. */
  private async askMembers(
    ownerUid: bigint, dialogId: bigint, about: ReadonlyMap<bigint, number>,
  ): Promise<{ answers: ReadonlyMap<bigint, V2ServerAnswer>; againInMs: number }> {
    const answers = new Map<bigint, V2ServerAnswer>();
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    const chat = this.knownPeers.get(webChatId) as ApiChat | undefined;
    if (ownerUid !== this.currentUserId || !this.rawCallApi || !this.telegramConnected || !chat) {
      return { answers, againInMs: ASK_MEMBERS_AGAIN_MS };
    }
    const isBasicGroup = !isWebChannelChatId(webChatId);
    let againInMs = 0;
    const people: {
      id: string;
      accessHash?: string;
      isMin?: boolean;
      isSelf?: boolean;
      messageId?: number;
      adminsFallbackOnly?: boolean;
    }[] = [];
    const nowMs = Date.now();
    const groupWait = (this.membersAskedAtMs.get(`${ownerUid}:${dialogId}`) ?? 0) + ASK_MEMBERS_AGAIN_MS - nowMs;
    for (const [userId, messageId] of about) {
      const key = isBasicGroup ? `${ownerUid}:${dialogId}` : `${ownerUid}:${dialogId}:${userId}`;
      const wait = isBasicGroup ? groupWait : (this.membersAskedAtMs.get(key) ?? 0) + ASK_MEMBERS_AGAIN_MS - nowMs;
      if (wait > 0) {
        againInMs = againInMs ? Math.min(againInMs, wait) : wait;
        continue;
      }
      const id = userId.toString();
      const knownUser = this.knownUsers.get(id);
      const knownPeer = this.knownPeers.get(id);
      const isSelf = Boolean(knownUser?.isSelf) || userId === this.currentUserId;
      const fullUserHash = knownUser && !knownUser.isMin ? knownUser.accessHash : undefined;
      const fullPeerHash = knownPeer && !knownPeer.isMin ? knownPeer.accessHash : undefined;
      const accessHash = fullUserHash || fullPeerHash;
      const effectiveMsgId = messageId || this.groupUserLastMsgId.get(`${ownerUid}:${dialogId}:${userId}`) || 0;
      if (!isBasicGroup && !isSelf && !accessHash && !effectiveMsgId) {
        this.membersAskedAtMs.set(key, nowMs);
        const tries = (this.unresolvedPeerTries.get(key) ?? 0) + 1;
        this.unresolvedPeerTries.set(key, tries);
        if (tries < 2) {
          againInMs = againInMs || ASK_MEMBERS_AGAIN_MS;
          continue;
        }
        people.push({ id, adminsFallbackOnly: true });
        continue;
      }
      this.unresolvedPeerTries.delete(key);
      this.membersAskedAtMs.set(key, nowMs);
      people.push({
        id,
        accessHash: isSelf ? undefined : accessHash,
        isSelf: isSelf || undefined,
        messageId: effectiveMsgId || undefined,
      });
    }
    if (people.length > 0) {
      const res = await this.rawCallApi('checkMembership', { chat, isBasicGroup, people }) as
        Record<string, V2ServerAnswer> | undefined;
      for (const { id } of people) {
        const answer = res?.[id];
        if (answer) {
          const uidKey = isBasicGroup ? `${ownerUid}:${dialogId}` : `${ownerUid}:${dialogId}:${id}`;
          this.unresolvedPeerTries.delete(uidKey);
          answers.set(BigInt(id), answer);
        } else {
          againInMs = againInMs || ASK_MEMBERS_AGAIN_MS;
        }
      }
    }
    return { answers, againInMs };
  }

  private async fetchGroupAdmins(dialogId: bigint): Promise<Set<bigint> | undefined> {
    if (dialogId >= 0n || !this.rawCallApi || this.currentUserId === 0n) return undefined;
    const webChatId = this.resolveWebChatId(this.currentUserId, dialogId);
    const peer = this.knownPeers.get(webChatId) as ApiChat | undefined;
    if (!peer) return undefined;
    try {
      if (isWebChannelChatId(webChatId)) {
        const res = await this.rawCallApi('fetchMembers', {
          chat: peer,
          memberFilter: 'admin',
        } as MethodArgs<'fetchMembers'>[0]) as {
          members?: Array<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>;
        } | undefined;
        if (res?.members) {
          const set = this.extractAdminsFromMemberList(res.members, true);
          this.recordGroupAdmins(this.currentUserId, dialogId, set);
          return set;
        }
      } else {
        const res = await this.rawCallApi('fetchFullChat', peer) as {
          fullInfo?: {
            adminMembersById?: Record<string, { userId: string; isAdmin?: boolean; isOwner?: boolean }>;
            members?: Array<{ userId: string; isAdmin?: boolean; isOwner?: boolean }>;
          };
        } | undefined;
        const set = this.extractAdminsFromFullInfo(peer, res?.fullInfo);
        if (set) {
          this.recordGroupAdmins(this.currentUserId, dialogId, set);
          return set;
        }
      }
    } catch {
      // Ignore if admin list cannot be fetched
    }
    return undefined;
  }
}

export function isRelayUiMessageId(id: number): boolean {
  return id < 0 || !Number.isInteger(id);
}

function toLaterChat({ id, accessHash, type, title, isForum }: ApiChat): LaterChat {
  return { id, accessHash, type, title, isForum };
}

function addLaterTag(plain: Uint8Array, isMedia: boolean, later: SpiderLaterTag): Uint8Array {
  if (isMedia) {
    const descriptor = unpackMediaDescriptor(plain)!;
    return packMediaDescriptor({ ...descriptor, extras: { ...descriptor.extras, later } });
  }
  const { text, entities, extras } = unpackBody(plain);
  return packBody(text, entities, undefined, { ...extras, later });
}

function safeToSpiderDialogId(webChatId: string): bigint {
  try {
    return webChatIdToSpiderDialogId(webChatId);
  } catch {
    return 0n;
  }
}

function isApiMessage(val: unknown): val is ApiMessage {
  return Boolean(
    val && typeof val === 'object' && 'id' in val && 'chatId' in val && 'content' in val,
  );
}

function randomAlbumGroupId(): bigint {
  for (;;) {
    const b = randomBytes(8);
    let n = 0n;
    for (let i = 0; i < 8; i++) n = (n << 8n) | BigInt(b[i]);
    n &= 0x7fffffffffffffffn;
    if (n !== 0n) return n;
  }
}

function resolveSenderUid(msg: ApiMessage, ownerUid: bigint, dialogId: bigint): bigint {
  if (msg.senderId) {
    try {
      return webChatIdToSpiderDialogId(msg.senderId);
    } catch {
      // Fallback below
    }
  }
  if (msg.isOutgoing) return ownerUid;
  return dialogId > 0n ? dialogId : 0n;
}

export const spidergramRuntime = new SpidergramDesktopRuntime();
export { CAPS_NO_COPY, CAPS_PACK, CAPS_PARTS, CAPS_V2, wireIdBytes };
