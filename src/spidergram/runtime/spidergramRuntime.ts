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
  ApiMessage,
  ApiMessageEntity,
  ApiMessageReplyInfo,
  ApiOnProgress,
  ApiPeer,
  ApiPhoto,
  ApiReaction,
  ApiSticker,
  ApiUpdate,
  ApiUser,
  ApiVideo,
} from '../../api/types';
import { ApiMediaFormat, ApiMessageEntityTypes } from '../../api/types';
import type { MethodArgs, Methods } from '../../api/gramjs/methods/types';

import {
  ARCHIVE_FLAG_CHANNEL_KNOWN,
  ARCHIVE_FLAG_FORWARDED,
  ARCHIVE_FLAG_IS_CHANNEL,
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_OUT,
  ARCHIVE_FLAG_RELAY_ONLY,
  ARCHIVE_LOCK_FORWARDED,
  ARCHIVE_LOCK_RELAY_ONLY,
  ARCHIVE_LOCK_TELEGRAM,
  type SpiderArchiveRecord,
} from '../core/archiveCodec';
import { fromHex } from '../core/bytes';
import {
  CAPS_NO_COPY,
  CAPS_PACK,
  CAPS_PARTS,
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
  TYPE_VOUCH,
} from '../core/control';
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
  type SpiderPart,
  unpackBody,
  unpackMediaDescriptor,
} from '../core/formats';
import { encodeRichMessageSafe, richMessageToPlainFallback } from '../core/rich';
import {
  exportSpiderKey,
  type SpiderChatKey,
  spiderKeyFingerprint,
  SpiderKeyStore,
} from '../core/keys';
import {
  packRelayReactions,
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
  type RelayDeliveredMessage,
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
  apiEntitiesToTl,
  applyQuoteToReplyInfo,
  buildApiPollFromSpider,
  buildApiTodoFromSpider,
  buildForwardInfoFromSpider,
  buildMediaContentFromDescriptor,
  buildSpiderPollFromNewPoll,
  buildSpiderTasksFromNewTodo,
  decodeRichMessageSafe,
  deserializeOptionBytes,
  type SpiderEncryptedMediaMeta,
  toApiFormattedText,
} from './adapters';

export interface SpiderMessageMeta {
  encrypted: boolean;
  relayOnly: boolean;
  wireId?: string;
  isControl?: boolean;
  controlLabel?: string;
  boardId?: bigint;
  boardKind?: 'poll' | 'todo';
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
  confirmNewDevicesActive: boolean;
  confirmByPeer: boolean;
  relayStatus: RelayStatus;
  telegramConnected: boolean;
  capsLevel: number;
}

type RawApiCaller = <T extends keyof Methods>(fnName: T, ...args: MethodArgs<T>) => Promise<unknown>;
type UpdateEmitter = (update: ApiUpdate) => void;
type UiListener = () => void;

const CONTROL_LABELS: Record<number, string> = {
  [TYPE_ANNOUNCE]: '🔑 Запрос ключей Spidergram',
  [TYPE_KEYS]: '🔑 Обмен ключами Spidergram',
  [TYPE_VOUCH]: '🔑 Подтверждение устройства Spidergram',
};

const QUOTE_MIN_CHARS = 46;
const NO_COPY_ON_TEXT = '🚫 Spidergram: копировать и пересылать сообщения этого чата теперь нельзя';
const NO_COPY_OFF_TEXT = '✅ Spidergram: копировать и пересылать сообщения этого чата снова можно';
const DEFAULT_PART_CIPHER_LIMIT = 2000n * 1024n * 1024n;

export class SpidergramDesktopRuntime {
  readonly store = createDpapiSecureStore();
  readonly keyStore = new SpiderKeyStore(this.store);
  readonly capsStore = new SpiderCapsStore(this.store);
  readonly archive = new SpiderArchiveStore(this.store);
  readonly backup = new SpiderBackupManager(this.store, this.archive);
  readonly boards = new SpiderBoardsManager();
  readonly noCopy = new SpiderNoCopyManager(this.store);
  readonly securityPrefs = new SpiderSecurityPrefsStore(this.store);
  readonly ghost = new SpiderGhostEngine(this.store);
  readonly tags = new SpiderTagsManager(this.store);
  readonly folders = new SpiderFoldersManager(this.store);
  readonly gifs = new SpiderGifsManager(this.store);
  readonly circle = new SpiderCircleEngine(this.store, () => this.notifyUi());
  readonly avatars = new SpiderAvatarsManager<ApiUser, ApiPhoto>();
  readonly music = new SpiderMusicManager(this.store);
  readonly themes = new SpiderThemesManager(this.store);
  readonly parts = new SpiderPartsAssembler();
  readonly auto: SpiderAutoEngine;
  readonly relay: SpiderRelayEngine;

  private rawCallApi: RawApiCaller | undefined;
  private emitUpdate: UpdateEmitter | undefined;
  private readonly uiListeners = new Set<UiListener>();

  private currentUserId = 0n;
  private isCurrentUserPremium = false;
  private serverFolderCount = 0;
  private openWebChatId = '';
  private openThreadId = 0n;
  private telegramConnected = false;
  private initialized = false;
  private initPromise: Promise<void> | undefined;

  /** Map "webChatId:msgId" -> SpiderMessageMeta */
  private readonly msgMeta = new Map<string, SpiderMessageMeta>();
  /** Map mediaUrl (e.g. "photo...", "document...", "sticker...") -> encryption metadata */
  private readonly mediaMeta = new Map<string, SpiderEncryptedMediaMeta>();
  /** Map webChatId -> cached ApiPeer (accessHash etc.) for sending control messages & relay lookups */
  private readonly knownPeers = new Map<string, ApiPeer>();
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
  private relayFractionalSeq = 1;
  /** Decrypted blob URLs cache */
  private readonly decryptedMediaCache = new Map<string, { blob: Blob; mimeType: string }>();
  private backupSchedulerTimer: ReturnType<typeof setInterval> | undefined;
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
  /** Known Telegram Premium users (SpiderLook never overrides real Telegram Premium) */
  private readonly premiumUsers = new Set<string>();
  /** Ciphertext size threshold above which files split into SpiderParts (overridable in tests) */
  private partCipherLimitBytes: bigint = DEFAULT_PART_CIPHER_LIMIT;
  /** Desktop in-app self-updater state */
  private updateState: SpiderUpdateUiState = {
    currentVersion: '0.1.0',
    isPortable: true,
    canSelfUpdate: false,
    checking: false,
    installing: false,
    hasUpdate: false,
    dismissed: false,
    checkedOnce: false,
  };
  private startupUpdateScheduled = false;
  private readonly backfillRunning = new Set<string>();

  setPartCipherLimitForTests(bytes: bigint): void {
    this.partCipherLimitBytes = bytes > 0n ? bytes : DEFAULT_PART_CIPHER_LIMIT;
  }

  constructor() {
    this.keyStore.setPruneGuard(
      (ownerUid, dialogId) => this.archive.isDialogBackfillCompleteSync(ownerUid, dialogId),
    );

    this.auto = new SpiderAutoEngine(this.store, this.keyStore, this.capsStore, {
      sendControlMessage: async (ownerUid, dialogId, wire) => {
        await this.sendControlWire(ownerUid, dialogId, wire);
      },
      getGroupAdmins: async (_ownerUid, dialogId) => this.fetchGroupAdmins(dialogId),
      onStateChanged: () => this.notifyUi(),
      onNewKeyReceived: (ownerUid, _dialogId, key) => {
        void this.relay.sendHelloIfNeeded(key);
        this.scheduleArchiveBackfill(ownerUid);
        this.notifyUi();
      },
    }, undefined, this.securityPrefs);

    this.relay = new SpiderRelayEngine(this.store, this.keyStore, this.auto, this.capsStore, {
      onRelayMessage: (msg) => this.handleRelayMessage(msg),
      onRelayEdit: (ownerUid, dialogId, replyWireHex, newWire, item) => {
        this.handleRelayEdit(ownerUid, dialogId, replyWireHex, newWire, item.userId, Number(item.date));
      },
      onRelayDelete: (ownerUid, dialogId, wireIds) => {
        this.handleRelayDelete(ownerUid, dialogId, wireIds);
      },
      onRelayReaction: (ownerUid, dialogId, replyWireHex, _senderUid, reactions) => {
        this.handleRelayReaction(ownerUid, dialogId, replyWireHex, reactions);
      },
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
    });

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

  async ensureLoaded(): Promise<void> {
    if (this.initialized) return;
    if (!this.initPromise) {
      this.initPromise = (async () => {
        await Promise.all([
          this.keyStore.load(),
          this.capsStore.load(),
          this.auto.load(),
          this.relay.load(),
          this.noCopy.load(),
          this.securityPrefs.load(),
          this.ghost.load(),
          this.tags.load(),
          this.folders.load(),
          this.gifs.load(),
          this.circle.load(),
          this.music.load(),
          this.themes.load(),
        ]);
        this.initialized = true;
        this.scheduleStartupUpdateCheck();
        this.notifyUi();
      })();
    }
    await this.initPromise;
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

  /** True if plaintext must never leave the device for this chat/thread (encrypted, alwaysEncrypt, or waiting for key). */
  shouldBlockPlaintext(webChatId: string | undefined, threadId?: number | string | bigint): boolean {
    if (!webChatId || this.currentUserId === 0n) return false;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (dialogId === 0n) return false;
    const tid = typeof threadId === 'bigint'
      ? threadId
      : (threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n);
    const alwaysEnc = this.securityPrefs.effective(this.currentUserId, dialogId).alwaysEncrypt;
    if (alwaysEnc && (this.auto.isAutoEnabled(this.currentUserId, dialogId) || this.keyStore.keysForChat(this.currentUserId, dialogId).length > 0)) {
      return true;
    }
    if (this.keyStore.currentForSending(this.currentUserId, dialogId, tid, alwaysEnc)) return true;
    if (tid > 0n && this.keyStore.isTopicPlain(this.currentUserId, dialogId, tid)) return false;
    return this.auto.waitsForKey(this.currentUserId, dialogId);
  }

  /** Effective sending key honoring A5 alwaysEncrypt (overrides paused lock / plain topic). */
  getEffectiveSendingKey(ownerUid: bigint, dialogId: bigint, topicId = 0n): SpiderChatKey | undefined {
    const alwaysEnc = this.securityPrefs.effective(ownerUid, dialogId).alwaysEncrypt;
    return this.keyStore.currentForSending(ownerUid, dialogId, topicId, alwaysEnc);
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
    const encrypted = this.isMessageEncrypted(webChatId, msg);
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

  isOpenChatEncryptedOrWaiting(): boolean {
    return this.shouldBlockPlaintext(this.openWebChatId, this.openThreadId);
  }

  isMessageEncrypted(webChatId: string | undefined, msg: Partial<ApiMessage> | undefined): boolean {
    if (!webChatId || !msg) return false;
    if (msg.id !== undefined && this.msgMeta.get(`${webChatId}:${msg.id}`)?.encrypted) return true;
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

  setCurrentUser(userIdStr: string | undefined): void {
    if (!userIdStr) return;
    let next: bigint;
    try {
      next = BigInt(userIdStr);
    } catch {
      return;
    }
    if (next <= 0n || next === this.currentUserId) return;
    this.currentUserId = next;
    void this.ensureLoaded().then(async () => {
      await Promise.all([
        this.auto.ensureIdentity(next),
        this.circle.ensureIdentity(next),
        this.archive.loadAccount(next),
        this.backup.loadAccount(next),
      ]);
      if (isTauriRuntime()) {
        const curBk = this.backup.getSettings(next);
        if (!curBk.folderName) {
          const defDir = await getDefaultBackupDir();
          if (defDir) {
            curBk.folderName = defDir;
            await this.backup.saveSettings(next, curBk);
          }
        }
      }
      this.relay.setContext({ ownerUid: next, telegramConnected: this.telegramConnected });
      this.relay.start();
      this.circle.startPolling(next, false);
      this.scheduleArchiveBackfill(next);
      this.startBackupScheduler(next);
      void this.probeSavedMessagesForBackup(next);
      void this.checkSavedMessagesHistoryTransfers(next);
      this.notifyUi();
    });
  }

  private startBackupScheduler(ownerUid: bigint): void {
    this.stopBackupScheduler();
    if (ownerUid === 0n) return;
    setTimeout(() => {
      void this.checkScheduledBackup();
    }, 15_000);
    this.backupSchedulerTimer = setInterval(() => {
      void this.checkScheduledBackup();
    }, 15 * 60 * 1000);
  }

  private stopBackupScheduler(): void {
    if (this.backupSchedulerTimer !== undefined) {
      clearInterval(this.backupSchedulerTimer);
      this.backupSchedulerTimer = undefined;
    }
  }

  async checkScheduledBackup(): Promise<BackupCreateResult | undefined> {
    const uid = this.currentUserId;
    if (uid === 0n) return undefined;
    await this.ensureLoaded();
    if (!this.backup.isDueForScheduledBackup(uid)) return undefined;
    const s = this.backup.getSettings(uid);
    if (s.destination === 'saved_messages' && (!this.telegramConnected || !this.rawCallApi)) {
      return undefined;
    }
    return this.createBackupNow(false);
  }

  /** Wipes all local Spidergram secrets and the per-account encrypted archive on logout. */
  async forgetAccount(ownerUid?: bigint): Promise<void> {
    const uid = ownerUid ?? this.currentUserId;
    if (uid === 0n) return;
    this.stopBackupScheduler();
    for (const pending of this.pendingBackupDeliveries.values()) {
      clearTimeout(pending.timer);
      pending.resolve(undefined);
    }
    this.pendingBackupDeliveries.clear();
    this.probedSavedBackupAccounts.delete(uid.toString());
    this.backfillRunning.delete(uid.toString());
    this.relay.stop();
    this.circle.stopPolling();
    this.avatars.clear();
    await this.archive.forgetAccount(uid);
    await this.backup.forgetAccount(uid);
    await this.auto.forgetAccount(uid);
    await this.keyStore.forgetAccount(uid);
    await this.noCopy.forgetAccount(uid);
    await this.securityPrefs.forgetAccount(uid);
    this.decryptedMediaCache.clear();
    if (uid === this.currentUserId) {
      this.currentUserId = 0n;
    }
    this.msgMeta.clear();
    this.mediaMeta.clear();
    this.msgToWireId.clear();
    this.telegramWireToMsgId.clear();
    this.relayWireToUiId.clear();
    this.decryptedMediaCache.clear();
    this.notifyUi();
  }

  /** Paced 90-day archive backfill over Telegram history (resumes across restarts). */
  scheduleArchiveBackfill(ownerUid: bigint): void {
    const uidStr = ownerUid.toString();
    if (ownerUid === 0n || this.backfillRunning.has(uidStr)) return;
    this.backfillRunning.add(uidStr);
    setTimeout(() => {
      void this.runArchiveBackfillLoop(ownerUid);
    }, 5000);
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
              offsetId,
              limit: 50,
            } as MethodArgs<'fetchMessages'>[0]) as { messages?: ApiMessage[] } | undefined;
            const msgs = res?.messages ?? [];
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

        // 2. Per-chat settings (keys + explicit A5 overrides)
        const dialogs = new Set<bigint>([
          ...this.keyStore.listChats(ownerUid),
          ...this.securityPrefs.listOverriddenDialogs(ownerUid),
        ]);
        for (const did of dialogs) {
          if (did === 0n || excluded.has(did)) continue;
          let flags = 0;
          if (this.keyStore.currentForSending(ownerUid, did)) flags |= CHAT_FLAG_SEND;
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
        for (const did of this.keyStore.listChats(ownerUid)) {
          if (excluded.has(did)) continue;
          for (const dv of this.auto.listDevices(ownerUid, did)) {
            if (!dv.verified) continue;
            const pub = this.auto.getDeviceEd25519Public(dv.deviceKey);
            if (!pub) continue;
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

  async createBackupNow(manual = true): Promise<BackupCreateResult> {
    await this.ensureLoaded();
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
    const res = await this.backup.restoreFromSources(uid, partSources, recoveryCode, this.makeBackupHost());
    if (res.ok && res.relayRecords.length > 0) {
      await this.placeRestoredRelayRecords(uid, res.relayRecords);
    }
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
          this.emitSyntheticTextMessage(webChatId, uiId, rec.date, fallbackText, undefined, isOut, wireHex, true, restoredReplyInfo, senderStr, rec.editDate);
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
      await this.importOwnHistoryTransfer(packet);
    } catch {
      this.importedHistoryMsgIds.delete(key);
    }
  }

  /** Called by UI when user switches open chat or forum topic. */
  setOpenChat(webChatId: string | undefined, threadId?: number | string): void {
    this.openWebChatId = webChatId || '';
    this.openThreadId = threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n;
    const dialogId = webChatId ? safeToSpiderDialogId(webChatId) : 0n;
    if (webChatId && dialogId !== 0n && this.currentUserId !== 0n) {
      this.dialogToWebChat.set(`${this.currentUserId}:${dialogId}`, webChatId);
    }
    this.relay.setContext({
      ownerUid: this.currentUserId,
      openDialogId: dialogId,
      telegramConnected: this.telegramConnected,
    });
    this.refreshWindowScreenProtection();
    this.notifyUi();
  }

  /** Re-applies SetWindowDisplayAffinity for the currently open chat (always resets to false outside protected chats). */
  refreshWindowScreenProtection(): void {
    const uid = this.currentUserId;
    const dialogId = this.openWebChatId ? safeToSpiderDialogId(this.openWebChatId) : 0n;
    const hasEnc = uid !== 0n && dialogId !== 0n
      && (this.auto.isAutoEnabled(uid, dialogId) || this.keyStore.keysForChat(uid, dialogId).length > 0);
    const noShots = hasEnc && this.securityPrefs.effective(uid, dialogId).noScreenshots;
    const noCopyProt = uid !== 0n && dialogId > 0n && this.noCopy.isProtected(uid, dialogId);
    void setWindowScreenProtection(Boolean(noShots || noCopyProt));
  }

  // ---- A5 / A6 Security settings helpers for UI ----

  getSecurityGlobal(): SecurityGlobalConfig {
    return this.securityPrefs.getGlobal(this.currentUserId);
  }

  async setSecurityGlobal(next: SecurityGlobalConfig): Promise<void> {
    await this.ensureLoaded();
    if (this.currentUserId === 0n) return;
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

  listEnabledWebChats(): Array<{ webChatId: string; dialogId: bigint; isPrivate: boolean; pending: number; noCopyByMe: boolean; noCopyByThem: boolean }> {
    const uid = this.currentUserId;
    if (uid === 0n) return [];
    const out: Array<{ webChatId: string; dialogId: bigint; isPrivate: boolean; pending: number; noCopyByMe: boolean; noCopyByThem: boolean }> = [];
    for (const did of this.auto.listEnabledDialogs(uid)) {
      const mapped = this.dialogToWebChat.get(`${uid}:${did}`) ?? spiderDialogIdToWebChatId(did, false);
      out.push({
        webChatId: mapped,
        dialogId: did,
        isPrivate: did > 0n,
        pending: this.auto.pendingDevices(uid, did).length,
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
  } {
    const uid = this.currentUserId;
    const chats = this.listEnabledWebChats();
    const pendingTotal = chats.reduce((acc, c) => acc + c.pending, 0);
    const id = uid !== 0n ? this.auto.getIdentity(uid) : undefined;
    const myFullCode = id ? bundleFullCode(id.bundle) : '—';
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
    };
  }

  getMessageMeta(webChatId: string, msgId: number): SpiderMessageMeta | undefined {
    return this.msgMeta.get(`${webChatId}:${msgId}`);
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
    const sendingKey = uid !== 0n && dialogId !== 0n ? this.getEffectiveSendingKey(uid, dialogId, topicId) : undefined;
    const id = uid !== 0n ? this.auto.getIdentity(uid) : undefined;
    const devices = uid !== 0n && dialogId !== 0n ? this.auto.listDevices(uid, dialogId) : [];

    return {
      supported,
      isPrivateChat: dialogId > 0n,
      hasKey: keys.length > 0,
      isSendingEncrypted: Boolean(sendingKey),
      isTopicPlain: topicId !== 0n && uid !== 0n && dialogId !== 0n
        ? this.keyStore.isTopicPlain(uid, dialogId, topicId)
        : false,
      isNoCopyProtected: uid !== 0n && dialogId > 0n && this.noCopy.isProtected(uid, dialogId),
      noCopyByMe: uid !== 0n && dialogId > 0n && this.noCopy.byMe(uid, dialogId),
      noCopyByThem: uid !== 0n && dialogId > 0n && this.noCopy.byThem(uid, dialogId),
      peerSupportsNoCopy: uid !== 0n && dialogId > 0n
        ? this.auto.everybodyHasCap(uid, dialogId, CAPS_NO_COPY)
        : false,
      myCode: id ? bundleCode(id.bundle) : '—',
      myFullCode: id ? bundleFullCode(id.bundle) : '—',
      keyFingerprint: keys[0] ? spiderKeyFingerprint(keys[0]) : undefined,
      keyExport: keys[0] ? exportSpiderKey(keys[0]) : undefined,
      devices,
      pendingCount: devices.filter((d) => d.state === 1).length,
      historyOffers: uid !== 0n && dialogId > 0n ? this.auto.pendingHistoryOffers(uid, dialogId) : [],
      peerOutdatedConfirmWarning: uid !== 0n && dialogId > 0n && this.auto.hasPeerOutdatedConfirmWarning(uid, dialogId),
      confirmNewDevicesActive: uid !== 0n && dialogId > 0n && this.securityPrefs.effectiveConfirmNewDevices(uid, dialogId),
      confirmByPeer: uid !== 0n && dialogId > 0n
        && this.securityPrefs.effective(uid, dialogId).peerConfirmNewDevices
        && !this.securityPrefs.myConfirmNewDevices(uid, dialogId),
      relayStatus: this.relay.getStatus(),
      telegramConnected: this.telegramConnected,
      capsLevel: DESKTOP_CAPS_LEVEL,
    };
  }

  /** Builds an encrypted own-device archive transfer packet (SPHT) for a chat (or all chats if webChatId empty). */
  async buildOwnHistoryTransfer(webChatId: string, targetDeviceKey: string): Promise<Uint8Array> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    if (uid === 0n) throw new Error('not logged in');
    const dialogId = webChatId ? safeToSpiderDialogId(webChatId) : 0n;
    const records = await this.archive.exportRecords(uid, dialogId !== 0n ? { dialogId } : undefined);
    const packet = await this.auto.sealOwnHistoryTransfer(uid, dialogId, targetDeviceKey, records);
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
      } as Parameters<Methods['sendMessage']>[0]);
      return true;
    } catch {
      return false;
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
  }

  /** Verifies and atomically imports an incoming own-device SPHT archive transfer packet. */
  async importOwnHistoryTransfer(packet: Uint8Array): Promise<number> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    if (uid === 0n) return -1;
    const opened = this.auto.openOwnHistoryTransfer(uid, packet);
    if (!opened || opened.senderUid !== uid) return -1;
    const imported = await this.archive.importRecordsAtomic(uid, opened.records);
    this.notifyUi();
    return imported;
  }

  async dismissHistoryOffer(webChatId: string, targetDeviceKey: string): Promise<void> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId <= 0n) return;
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
    if (peer) this.knownPeers.set(webChatId, peer);
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n || !isSupportedSpiderDialog(uid, dialogId)) {
      return { ok: false };
    }
    this.dialogToWebChat.set(`${uid}:${dialogId}`, webChatId);

    const topicId = threadId && Number(threadId) > 0 ? BigInt(Number(threadId)) : 0n;
    const keys = this.keyStore.keysForChat(uid, dialogId);
    const alwaysEnc = this.securityPrefs.effective(uid, dialogId).alwaysEncrypt;

    if (keys.length === 0) {
      await this.auto.enableChat(uid, dialogId, true);
      const created = this.keyStore.keysForChat(uid, dialogId)[0];
      if (created) void this.relay.sendHelloIfNeeded(created);
    } else if (topicId !== 0n) {
      const currentlyPlain = this.keyStore.isTopicPlain(uid, dialogId, topicId);
      if (!currentlyPlain && alwaysEnc) {
        return { ok: false, blockedByAlwaysEncrypt: true, message: 'Этот чат всегда шифруется' };
      }
      await this.keyStore.setTopicPlain(uid, dialogId, topicId, !currentlyPlain);
    } else {
      const sending = Boolean(this.getEffectiveSendingKey(uid, dialogId));
      if (sending && alwaysEnc) {
        return { ok: false, blockedByAlwaysEncrypt: true, message: 'Этот чат всегда шифруется' };
      }
      await this.keyStore.setSendEnabled(uid, dialogId, !sending);
    }
    this.refreshWindowScreenProtection();
    this.notifyUi();
    return { ok: true };
  }

  async importManualKey(webChatId: string, exportedText: string): Promise<boolean> {
    await this.ensureLoaded();
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId === 0n) return false;
    try {
      const key = await this.keyStore.importKey(uid, dialogId, exportedText);
      this.dialogToWebChat.set(`${uid}:${dialogId}`, webChatId);
      void this.relay.sendHelloIfNeeded(key);
      this.notifyUi();
      return true;
    } catch {
      return false;
    }
  }

  async approveDevice(webChatId: string, dk: string): Promise<boolean> {
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return false;
    return this.auto.approveDevice(this.currentUserId, dialogId, dk);
  }

  async rejectDevice(webChatId: string, dk: string): Promise<boolean> {
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return false;
    return this.auto.rejectDevice(this.currentUserId, dialogId, dk);
  }

  async rotateChatKey(webChatId: string): Promise<boolean> {
    const dialogId = safeToSpiderDialogId(webChatId);
    if (this.currentUserId === 0n || dialogId === 0n) return false;
    const res = await this.auto.rotateKey(this.currentUserId, dialogId);
    return Boolean(res);
  }

  /** Toggles our own SpiderNoCopy switch in a private encrypted chat (matches Android SpiderNoCopy.toggle). */
  async toggleNoCopy(webChatId: string, peer?: ApiPeer): Promise<{ ok: boolean; message: string }> {
    await this.ensureLoaded();
    if (peer) this.knownPeers.set(webChatId, peer);
    const uid = this.currentUserId;
    const dialogId = safeToSpiderDialogId(webChatId);
    if (uid === 0n || dialogId <= 0n) {
      return { ok: false, message: 'Запрет копирования доступен только в личных чатах.' };
    }
    const currentlyByMe = this.noCopy.byMe(uid, dialogId);
    const nextOn = !currentlyByMe;
    const sendingKey = this.getEffectiveSendingKey(uid, dialogId);
    if (nextOn && !sendingKey) {
      return { ok: false, message: 'Сначала включите шифрование Spidergram в этом чате.' };
    }

    await this.noCopy.setMyRule(uid, dialogId, nextOn);
    const isProt = this.noCopy.isProtected(uid, dialogId);
    this.emitUpdate?.({
      '@type': 'updateChat',
      id: webChatId,
      chat: { isProtected: isProt },
    });
    if (this.openWebChatId === webChatId) {
      void setWindowScreenProtection(isProt);
    }
    this.notifyUi();

    // Send encrypted notice message (our rule is automatically attached via extras.noCopy)
    if (sendingKey) {
      const chatObj = (peer || this.knownPeers.get(webChatId) || { id: webChatId }) as ApiChat;
      const noticeText = nextOn ? NO_COPY_ON_TEXT : NO_COPY_OFF_TEXT;
      const pre = await this.interceptSendMessage([{ chat: chatObj, text: noticeText }]);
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
    await this.ensureLoaded();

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
      if (this.isOpenChatEncryptedOrWaiting()) {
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
      const [params] = args as unknown as [{ chat?: ApiChat; replyInfo?: { replyToTopId?: number } }];
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id, params.replyInfo?.replyToTopId)) {
        throw new Error('Spidergram: встроенные боты не работают в зашифрованном чате');
      }
    }
    if (fnName === 'fetchPreparedInlineMessage') {
      if (this.isOpenChatEncryptedOrWaiting()) {
        return { handled: true, response: undefined };
      }
    }

    // 3. Ephemeral messages, quick replies, AI compose, rich media upload
    if (fnName === 'sendEphemeralMessage' || fnName === 'sendEphemeralMessageLocal') {
      const [params] = args as unknown as [{ chat?: ApiChat; replyInfo?: { type?: string; replyToTopId?: number }; topMsgId?: number }];
      const tid = params?.replyInfo?.type === 'message' ? params.replyInfo.replyToTopId : params?.topMsgId;
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id, tid)) {
        throw new Error('Spidergram: этот тип сообщений не поддерживается в зашифрованном чате');
      }
    }
    if (fnName === 'sendQuickReply') {
      const [params] = args as unknown as [{ chat?: ApiChat }];
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: быстрые ответы не поддерживаются в зашифрованном чате');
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
        throw new Error('Spidergram: загрузка незашифрованных медиа запрещена в зашифрованном чате');
      }
    }

    // 4. Server translation, summary, transcription, server search in encrypted chats
    if (fnName === 'translateText') {
      const [params] = args as unknown as [{ chat?: ApiChat; messageIds?: number[]; text?: unknown[] }];
      if (params && 'chat' in params && params.chat) {
        if (this.shouldBlockPlaintext(params.chat.id)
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
        if (this.shouldBlockPlaintext(params.chat.id) || hasEncMsg) {
          return { handled: true, response: undefined };
        }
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
      }];
      if (params?.fromChat && this.isChatNoCopyProtected(params.fromChat.id)) {
        // Honor SpiderNoCopy: forbid forwarding from protected private chats
        return { handled: true, response: undefined };
      }
      const hasEncryptedSource = Boolean(
        params?.fromChat && params?.messages?.some((m) => this.isMessageEncrypted(params.fromChat!.id, m)),
      );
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
      const meta = params?.chat ? this.msgMeta.get(`${params.chat.id}:${params.messageId}`) : undefined;
      if (meta?.boardId && meta.boardKind === 'poll') {
        await this.sendEncryptedPollVote(params.chat.id, params.messageId, meta.boardId, params.options);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: голосование в незашифрованном опросе запрещено в зашифрованном чате');
      }
    }

    if (fnName === 'appendPollAnswer') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number; text: string }];
      const meta = params?.chat ? this.msgMeta.get(`${params.chat.id}:${params.messageId}`) : undefined;
      if (meta?.boardId && meta.boardKind === 'poll') {
        await this.sendEncryptedPollAddOption(params.chat.id, meta.boardId, params.text);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: добавление варианта опроса запрещено без шифрования');
      }
    }

    if (fnName === 'closePoll') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number }];
      const meta = params?.chat ? this.msgMeta.get(`${params.chat.id}:${params.messageId}`) : undefined;
      if (meta?.boardId && meta.boardKind === 'poll') {
        await this.sendEncryptedPollClose(params.chat.id, meta.boardId);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: закрытие незашифрованного опроса запрещено в зашифрованном чате');
      }
    }

    if (fnName === 'toggleTodoCompleted') {
      const [params] = args as unknown as [{ chat: ApiChat; messageId: number; completedIds: number[]; incompletedIds: number[] }];
      const meta = params?.chat ? this.msgMeta.get(`${params.chat.id}:${params.messageId}`) : undefined;
      if (meta?.boardId && meta.boardKind === 'todo') {
        await this.sendEncryptedTodoMarks(params.chat.id, params.messageId, meta.boardId, params.completedIds, params.incompletedIds);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: изменение незашифрованного списка задач запрещено в зашифрованном чате');
      }
    }

    if (fnName === 'appendTodoList') {
      const [params] = args as unknown as [{ chat: ApiChat; message: ApiMessage; items: Array<{ id: number; title: ApiFormattedText }> }];
      const meta = params?.chat && params?.message ? this.msgMeta.get(`${params.chat.id}:${params.message.id}`) : undefined;
      if (meta?.boardId && meta.boardKind === 'todo') {
        await this.sendEncryptedTodoAppend(params.chat.id, meta.boardId, params.items);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: добавление задач запрещено без шифрования');
      }
    }

    if (fnName === 'editTodo') {
      const [params] = args as unknown as [{ chat: ApiChat; message: ApiMessage; todo: { todo: { title: ApiFormattedText; items: Array<{ id: number; title: ApiFormattedText }>; othersCanAppend?: boolean; othersCanComplete?: boolean } } }];
      const meta = params?.chat && params?.message ? this.msgMeta.get(`${params.chat.id}:${params.message.id}`) : undefined;
      if (meta?.boardId && meta.boardKind === 'todo') {
        await this.sendEncryptedTodoEdit(params.chat.id, meta.boardId, params.todo);
        return { handled: true, response: undefined };
      }
      if (params?.chat && this.shouldBlockPlaintext(params.chat.id)) {
        throw new Error('Spidergram: редактирование списка задач запрещено без шифрования');
      }
    }

    if (fnName === 'deleteMessages') {
      const [params] = args as unknown as [{ chat: ApiChat; messageIds: number[] }];
      if (params?.chat && params.messageIds?.length) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const tgIds = params.messageIds.filter((id) => !isRelayUiMessageId(id));
        if (this.currentUserId !== 0n && tgIds.length > 0) {
          void this.archive.deleteByMsgIds(this.currentUserId, dialogId !== 0n ? dialogId : undefined, tgIds);
        }
        if (params.messageIds.some((id) => isRelayUiMessageId(id))) {
          await this.deleteRelayMessages(params.chat.id, params.messageIds.filter((id) => isRelayUiMessageId(id)));
          if (tgIds.length === 0) {
            return { handled: true, response: undefined };
          }
          const nextArgs = [{ ...params, messageIds: tgIds }] as unknown as MethodArgs<T>;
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
        const key = this.getEffectiveSendingKey(this.currentUserId, dialogId);
        if (key && !this.telegramConnected) {
          const topicId = params.threadId && Number(params.threadId) > 0 ? BigInt(Number(params.threadId)) : 0n;
          void this.relay.sendLive(key, params.action.type === 'cancel' ? 0 : 1, topicId);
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
          replyInfo?: { type?: string; replyToMsgId?: number; replyToPeerId?: string; quoteText?: ApiFormattedText; quoteOffset?: number };
        };
      }];
      if (params?.chat && params.draft) {
        const dialogId = safeToSpiderDialogId(params.chat.id);
        const tid = params.threadId && Number(params.threadId) > 0 ? BigInt(Number(params.threadId)) : 0n;
        const key = this.getEffectiveSendingKey(this.currentUserId, dialogId, tid);
        if (!key && this.shouldBlockPlaintext(params.chat.id, tid)) {
          // Fail-closed: waiting for encryption key, never upload plaintext draft
          return { handled: true, response: undefined };
        }
        const strippedReply = params.draft.replyInfo?.quoteText
          && (Boolean(key) || this.quotesEncryptedMessage(params.chat.id, params.draft.replyInfo))
          ? { ...params.draft.replyInfo, quoteText: undefined, quoteOffset: undefined }
          : params.draft.replyInfo;

        if (key && params.draft.text?.text) {
          const body = packBody(params.draft.text.text, apiEntitiesToTl(params.draft.text.entities));
          const wire = sealEnvelope(
            key.aeadKey, key.keyId, CONTEXT_DRAFT, wireChatId(this.currentUserId, dialogId),
            this.currentUserId, body, false, this.auto.canPackChat(this.currentUserId, dialogId),
          );
          const nextParams = {
            ...params,
            draft: { ...params.draft, text: { text: wire }, replyInfo: strippedReply },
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

  private quotesEncryptedMessage(
    chatId: string,
    replyInfo?: { type?: string; replyToMsgId?: number; replyToPeerId?: string },
  ): boolean {
    if (!replyInfo || !replyInfo.replyToMsgId) return false;
    const refChat = replyInfo.replyToPeerId || chatId;
    return Boolean(this.msgMeta.get(`${refChat}:${replyInfo.replyToMsgId}`)?.encrypted);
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
  }): Promise<void> {
    const { fromChat, toChat, toThreadId, messages, isSilent, scheduledAt, noAuthors, noCaptions } = params;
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

    const targetKey = this.getEffectiveSendingKey(this.currentUserId, toDialogId, threadId);
    if (!targetKey && this.shouldBlockPlaintext(toChat.id, threadId)) {
      throw new Error('Spidergram: ключ шифрования целевого чата ещё не получен');
    }

    const sourceKeys = this.keyStore.keysForChat(this.currentUserId, fromDialogId);
    const toWireChat = wireChatId(this.currentUserId, toDialogId);
    const fromWireChat = wireChatId(this.currentUserId, fromDialogId);

    for (const msg of messages) {
      const msgIsEncrypted = this.isMessageEncrypted(fromChat.id, msg);
      let key: SpiderChatKey | undefined = targetKey;
      let context = CONTEXT_MESSAGE;
      let sealWireChat = toWireChat;

      if (!key) {
        if (!msgIsEncrypted) continue;
        // Forwarding an encrypted message into a plain chat (e.g., Saved Messages):
        // keep it sealed under the source chat's key with CONTEXT_FORWARD (matches Android SpiderForward).
        key = sourceKeys[0];
        if (!key) {
          throw new Error('Spidergram: нет ключа исходного чата для защищённой пересылки');
        }
        context = CONTEXT_FORWARD;
        sealWireChat = fromWireChat;
      }

      const canPack = this.auto.canPackChat(this.currentUserId, key.dialogId);
      const origSenderUid = msg.forwardInfo?.fromId
        ? safeToSpiderDialogId(msg.forwardInfo.fromId)
        : resolveSenderUid(msg, this.currentUserId, fromDialogId);
      const origName = msg.forwardInfo?.hiddenUserName || '';
      const extras: SpiderExtras = {
        forward: {
          fromId: noAuthors ? 0n : origSenderUid,
          fromName: noAuthors ? '' : origName,
          date: msg.forwardInfo?.date || msg.date || Math.floor(Date.now() / 1000),
          target: toWireChat,
          channelPost: msg.forwardInfo?.fromMessageId || 0,
          postAuthor: msg.forwardInfo?.postAuthorTitle || '',
          savedPeer: toDialogId === this.currentUserId ? fromDialogId : 0n,
          savedId: toDialogId === this.currentUserId ? msg.id : 0,
        },
      };

      const hasMedia = Boolean(
        msg.content.photo || msg.content.document || msg.content.video
        || msg.content.audio || msg.content.voice || msg.content.sticker,
      );
      const plainText = (hasMedia && noCaptions) ? '' : (msg.content.text?.text || '');
      const tlEntities = (hasMedia && noCaptions) ? [] : apiEntitiesToTl(msg.content.text?.entities);

      // Fail-closed if an encrypted message has media we haven't decrypted into a re-encryptable blob
      if (hasMedia) {
        const mediaId = msg.content.photo?.id || msg.content.document?.id || msg.content.video?.id
          || msg.content.audio?.id || msg.content.voice?.id;
        const knownMeta = mediaId
          ? (this.findMediaMeta(`photo${mediaId}`) || this.findMediaMeta(`document${mediaId}`))
          : undefined;
        const cachedBlob = knownMeta ? this.decryptedMediaCache.get(knownMeta.mediaUrl) : undefined;
        if (!knownMeta || !cachedBlob) {
          throw new Error('Spidergram: сначала откройте зашифрованный файл, чтобы переслать его безопасно');
        }
        const plainBytes = new Uint8Array(await cachedBlob.blob.arrayBuffer());
        const fileKey = randomBytes(32);
        const cipherBytes = encryptFileBytes(plainBytes, fileKey);
        const plainSize = BigInt(plainBytes.length);
        const cipherSize = encryptedFileLength(plainSize);
        const descBytes = packMediaDescriptor({
          kind: msg.content.photo ? MEDIA_KIND_PHOTO : MEDIA_KIND_DOCUMENT,
          flags: 0,
          fileKey,
          plainSize,
          cipherSize,
          realSize: -1n,
          w: msg.content.photo?.sizes?.[0]?.width || 0,
          h: msg.content.photo?.sizes?.[0]?.height || 0,
          sizeType: 'y',
          mime: knownMeta.mime || 'application/octet-stream',
          attributes: knownMeta.fileName ? [{ type: 'filename', fileName: knownMeta.fileName }] : [],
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
        const wire = sealEnvelope(key.aeadKey, key.keyId, context, sealWireChat, this.currentUserId, descBytes, true, canPack);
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
        await this.rawCallApi('sendMessage', {
          chat: toChat,
          text: wire,
          entities: wireEntities,
          attachment: encryptedAttachment,
          isSilent,
          scheduledAt,
          noWebPage: true,
          replyInfo: threadId > 0n ? { type: 'message', replyToMsgId: Number(threadId), replyToTopId: Number(threadId) } : undefined,
        });
        continue;
      }

      const body = packBody(plainText, tlEntities, undefined, extras);
      const wire = sealEnvelope(key.aeadKey, key.keyId, context, sealWireChat, this.currentUserId, body, false, canPack);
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
        replyInfo: threadId > 0n ? { type: 'message', replyToMsgId: Number(threadId), replyToTopId: Number(threadId) } : undefined,
      });

      if (!isScheduled && context === CONTEXT_MESSAGE) {
        const id = this.auto.getIdentity(this.currentUserId);
        const rawEnv = unwrapBytes(wire);
        if (id && rawEnv) {
          void this.relay.sendItem(key, {
            type: RELAY_TYPE_MESSAGE,
            flags: 0,
            userId: this.currentUserId,
            deviceId: id.bundle.deviceId,
            date: BigInt(Math.floor(Date.now() / 1000)),
            topicId: threadId,
            replyTo: 0,
            envelope: rawEnv,
          }).catch(() => undefined);
        }
      }
    }
  }

  private async interceptSendMessage(args: MethodArgs<'sendMessage'>) {
    const [params, ...rest] = args;
    const chat = params?.chat;
    if (!chat || this.currentUserId === 0n) {
      return { handled: false as const, args };
    }
    this.knownPeers.set(chat.id, chat);
    const dialogId = safeToSpiderDialogId(chat.id);
    this.dialogToWebChat.set(`${this.currentUserId}:${dialogId}`, chat.id);

    // Don't double-encrypt our own SpiderControl messages
    if (params.text && looksEncrypted(params.text) && envelopeKind(params.text) === SPIDER_CONTROL) {
      return { handled: false as const, args };
    }

    const replyInfo = params.replyInfo;
    const threadId = replyInfo?.type === 'message' && replyInfo.replyToTopId ? BigInt(replyInfo.replyToTopId) : 0n;
    const key = this.getEffectiveSendingKey(this.currentUserId, dialogId, threadId);
    if (!key) {
      // Fail-closed: if encryption is enabled/announced in this chat and key has not arrived yet, never leak plaintext!
      if (this.shouldBlockPlaintext(chat.id, threadId)) {
        throw new Error('Spidergram: ключ шифрования для этого чата ещё не получен');
      }
      let nextOrdinaryParams = params;
      // Plain chat/topic quoting an encrypted message: strip quoted plaintext (matches Android wirePlain)
      if (replyInfo?.type === 'message' && replyInfo.quoteText && this.quotesEncryptedMessage(chat.id, replyInfo)) {
        nextOrdinaryParams = {
          ...nextOrdinaryParams,
          replyInfo: { ...replyInfo, quoteText: undefined, quoteOffset: undefined },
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

    const isScheduled = Boolean(params.scheduledAt);
    if (isScheduled && !this.telegramConnected) {
      throw new Error('Spidergram: отложенные сообщения пока требуют подключения к Telegram');
    }

    const canPack = this.auto.canPackChat(this.currentUserId, dialogId);
    const wireChat = wireChatId(this.currentUserId, dialogId);
    const extras: SpiderExtras = {};

    // Carry our NoCopy and ConfirmNewDevices switches on outgoing DM messages if touched
    if (dialogId > 0n) {
      const myNoCopy = this.noCopy.getRule(this.currentUserId, dialogId, true);
      if (myNoCopy) extras.noCopy = myNoCopy;
      const myConfirm = this.securityPrefs.outgoingConfirmRule(this.currentUserId, dialogId);
      if (myConfirm) extras.confirmDevices = myConfirm;
    }

    // Carry quote inside ciphertext (Telegram cannot quote ciphertext!)
    let nextReplyInfo = replyInfo;
    if (replyInfo?.type === 'message' && replyInfo.quoteText?.text) {
      extras.quote = {
        text: replyInfo.quoteText.text,
        entities: apiEntitiesToTl(replyInfo.quoteText.entities),
        offset: replyInfo.quoteOffset ?? 0,
      };
      nextReplyInfo = {
        ...replyInfo,
        quoteText: undefined,
        quoteOffset: undefined,
      };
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
      return this.encryptAndSendAttachment(params, rest, key, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo);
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
      const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChat, this.currentUserId, descBytes, true, canPack);
      const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
        : undefined;
      const nextParams = {
        ...params,
        contact: undefined,
        text: wire,
        entities: wireEntities,
        replyInfo: nextReplyInfo,
        noWebPage: true,
        effectId: undefined,
      };
      return { handled: false as const, args: [nextParams, ...rest] as MethodArgs<'sendMessage'> };
    }

    // Stage 2: Encrypted stickers (with Premium big animation), GIFs, and Music/Audio!
    if (params.sticker) {
      return this.encryptAndSendSticker(params, rest, key, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo);
    }
    if (params.gif) {
      return this.encryptAndSendGif(params, rest, key, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo);
    }
    if (params.audio) {
      return this.encryptAndSendAudio(params, rest, key, dialogId, wireChat, threadId, extras, canPack, nextReplyInfo);
    }

    // Fail-closed: stories and server-rolled dice cannot be encrypted
    if (params.story || params.dice) {
      throw new Error('Spidergram: этот тип медиа не поддерживается в зашифрованном чате');
    }

    let plainText = params.text || '';
    let tlEntities = apiEntitiesToTl(params.entities);

    // v2.1: Encrypted polls (SpiderBoard)
    if (params.poll) {
      const { poll, fallbackText } = buildSpiderPollFromNewPoll(params.poll);
      extras.poll = poll;
      plainText = fallbackText;
      tlEntities = [];
    } else if (params.todo) {
      // v2.1: Encrypted checklists (SpiderBoard)
      const { tasks, fallbackText } = buildSpiderTasksFromNewTodo(params.todo);
      extras.todo = tasks;
      plainText = fallbackText;
      tlEntities = [];
    } else if (params.richMessage) {
      // v2.1: Encrypted formatted messages (SpiderRich)
      const richRaw = encodeRichMessageSafe(params.richMessage);
      if (!richRaw) {
        throw new Error('Spidergram: форматированное сообщение содержит внешние медиа или запрещённые кнопки');
      }
      extras.richRaw = richRaw;
      if (!plainText) {
        plainText = richMessageToPlainFallback(params.richMessage.blocks);
      }
    }

    const body = packBody(plainText, tlEntities, undefined, extras);
    const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChat, this.currentUserId, body, false, canPack);
    const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
      ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
      : undefined;

    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    const replyToId = nextReplyInfo?.type === 'message' ? nextReplyInfo.replyToMsgId : 0;
    const replyWireStr = replyToId ? this.msgToWireId.get(`${chat.id}:${replyToId}`) : undefined;
    const relayIdentity = this.auto.getIdentity(this.currentUserId);
    const rawEnvForRelay = unwrapBytes(wire);
    const goesRelayOnly = !isScheduled
      && (!this.telegramConnected || isRelayUiMessageId(replyToId))
      && Boolean(relayIdentity && rawEnvForRelay);

    // Pre-archive outgoing text message so clearing cache / key expiry never loses our own message
    if (!isScheduled) {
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
          date: Number(nowSec),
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
    // (never for scheduled messages — until Stage 4, scheduled messages go strictly via Telegram).
    if (goesRelayOnly && relayIdentity && rawEnvForRelay) {
      await this.relay.sendItem(key, {
        type: RELAY_TYPE_MESSAGE,
        flags: RELAY_FLAG_RELAY_ONLY,
        userId: this.currentUserId,
        deviceId: relayIdentity.bundle.deviceId,
        date: nowSec,
        topicId: threadId,
        replyTo: !isRelayUiMessageId(replyToId) && replyToId > 0 ? replyToId : 0,
        replyWire: replyWireStr ? fromHex(replyWireStr) : undefined,
        envelope: rawEnvForRelay,
      });
      const wid = wireIdHex(wire);
      const uiId = this.allocateChronologicalRelayId(this.currentUserId, chat.id, wid, Number(nowSec));
      const synthReplyInfo = this.buildRestoredReplyInfo(threadId, !isRelayUiMessageId(replyToId) && replyToId > 0 ? replyToId : 0)
        ?? (replyToId ? { type: 'message', replyToMsgId: replyToId } : undefined);
      const synthMsg: ApiMessage = {
        id: uiId,
        chatId: chat.id,
        date: Number(nowSec),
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
    // Never mirror scheduled messages to relay: otherwise peers would see them after TELEGRAM_GRACE (8s)!
    const mirrorToRelay = isScheduled ? undefined : () => {
      const id = this.auto.getIdentity(this.currentUserId);
      const rawEnv = unwrapBytes(wire);
      if (!id || !rawEnv) return;
      void this.relay.sendItem(key, {
        type: RELAY_TYPE_MESSAGE,
        flags: 0,
        userId: this.currentUserId,
        deviceId: id.bundle.deviceId,
        date: nowSec,
        topicId: threadId,
        replyTo: replyToId > 0 ? replyToId : 0,
        envelope: rawEnv,
      }).catch(() => undefined);
    };

    const nextParams = {
      ...params,
      poll: undefined,
      todo: undefined,
      richMessage: undefined,
      text: wire,
      entities: wireEntities,
      replyInfo: nextReplyInfo,
      noWebPage: true, // Never leak link previews to Telegram!
      effectId: undefined,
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
    key: SpiderChatKey,
    wireChat: bigint,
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

    const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChat, this.currentUserId, descBytes, true, canPack);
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
      const id = this.auto.getIdentity(this.currentUserId);
      const rawEnv = unwrapBytes(wire);
      if (id && rawEnv) {
        const objectId = await this.relay.uploadAttachment(cipherBytes);
        await this.relay.sendItem(key, {
          type: RELAY_TYPE_MESSAGE,
          flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
          userId: this.currentUserId,
          deviceId: id.bundle.deviceId,
          date: BigInt(Math.floor(Date.now() / 1000)),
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
      ...clearFields,
      text: wire,
      entities: wireEntities,
      attachment: encryptedAttachment,
      replyInfo: nextReplyInfo,
      noWebPage: true,
      effectId: undefined,
    };

    return {
      handled: false as const,
      args: [nextParams, ...rest] as MethodArgs<'sendMessage'>,
    };
  }

  private async encryptAndSendSticker(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    key: SpiderChatKey,
    _dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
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
      params, rest, key, wireChat, threadId, canPack, nextReplyInfo,
      payloadBytes, mime, attrs, w, h, extras,
      { sticker: undefined },
    );
  }

  private async encryptAndSendGif(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    key: SpiderChatKey,
    _dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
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
      params, rest, key, wireChat, threadId, canPack, nextReplyInfo,
      rawGif, mime, attrs, w, h, extras,
      { gif: undefined },
    );
  }

  private async encryptAndSendAudio(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    key: SpiderChatKey,
    _dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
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
      params, rest, key, wireChat, threadId, canPack, nextReplyInfo,
      rawAudio, mime, attrs, 0, 0, extras,
      { audio: undefined },
    );
  }

  private async encryptAndSendAttachment(
    params: MethodArgs<'sendMessage'>[0],
    rest: unknown[],
    key: SpiderChatKey,
    dialogId: bigint,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
  ) {
    const att: ApiAttachment = params.attachment!;
    const blobResp = await fetch(att.blobUrl);
    const plainBytes = new Uint8Array(await blobResp.arrayBuffer());

    // v2.1: Split oversized files (>2 GB, or partCipherLimitBytes in tests) into up to 10 SpiderParts
    if (encryptedFileLength(BigInt(plainBytes.length)) > this.partCipherLimitBytes) {
      return this.encryptAndSendMultipartAttachment(
        params, rest, att, plainBytes, key, wireChat, threadId, extras, canPack, nextReplyInfo,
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
      if (att.quick) {
        if (att.mimeType.startsWith('video/')) {
          attrs.push({
            type: 'video',
            duration: att.quick.duration || 0,
            w: att.quick.width || 0,
            h: att.quick.height || 0,
            roundMessage: Boolean(att.voice),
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

    const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChat, this.currentUserId, descBytes, true, canPack);
    // Persist outgoing decrypted attachment bytes in encrypted archive media store for A4 backups
    if (!params.scheduledAt && !(att as { ttlSeconds?: number }).ttlSeconds && this.currentUserId !== 0n) {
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
    // (never for scheduled messages — scheduled attachments require Telegram until Stage 4).
    if (!params.scheduledAt && !this.telegramConnected) {
      const id = this.auto.getIdentity(this.currentUserId);
      const rawEnv = unwrapBytes(wire);
      if (id && rawEnv) {
        const objectId = await this.relay.uploadAttachment(cipherBytes);
        const nowSec = BigInt(Math.floor(Date.now() / 1000));
        await this.relay.sendItem(key, {
          type: RELAY_TYPE_MESSAGE,
          flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
          userId: this.currentUserId,
          deviceId: id.bundle.deviceId,
          date: nowSec,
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
    };

    const nextParams = {
      ...params,
      text: wire,
      entities: wireEntities,
      attachment: encryptedAttachment,
      replyInfo: nextReplyInfo,
      noWebPage: true,
      effectId: undefined,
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
    key: SpiderChatKey,
    wireChat: bigint,
    threadId: bigint,
    extras: SpiderExtras,
    canPack: boolean,
    nextReplyInfo: MethodArgs<'sendMessage'>[0]['replyInfo'],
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

      const wire = sealEnvelope(key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChat, this.currentUserId, descBytes, true, canPack);
      const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
        ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
        : undefined;

      if (!params.scheduledAt && !this.telegramConnected) {
        const id = this.auto.getIdentity(this.currentUserId);
        const rawEnv = unwrapBytes(wire);
        if (id && rawEnv) {
          const objectId = await this.relay.uploadAttachment(cipherBytes);
          await this.relay.sendItem(key, {
            type: RELAY_TYPE_MESSAGE,
            flags: RELAY_FLAG_RELAY_ONLY | RELAY_FLAG_OBJECT,
            userId: this.currentUserId,
            deviceId: id.bundle.deviceId,
            date: BigInt(Math.floor(Date.now() / 1000)),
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
          text: wire,
          entities: wireEntities,
          attachment: pieceAttachment,
          groupedId,
          shouldGroupMessages: true,
          replyInfo: i === 0 ? nextReplyInfo : undefined,
          noWebPage: true,
          effectId: undefined,
        };
        await this.rawCallApi('sendMessage', ...([pieceParams, ...rest] as MethodArgs<'sendMessage'>));
      }
    }

    return { handled: true as const, response: undefined };
  }

  private async interceptEditMessage(args: MethodArgs<'editMessage'>) {
    const [params, ...rest] = args;
    const chat = params?.chat;
    if (!chat || this.currentUserId === 0n) {
      return { handled: false as const, args };
    }
    const dialogId = safeToSpiderDialogId(chat.id);
    const key = this.getEffectiveSendingKey(this.currentUserId, dialogId);
    const isScheduled = Boolean(params.message.isScheduled);
    const wasEncrypted = this.isMessageEncrypted(chat.id, params.message);
    if (!key) {
      if (this.shouldBlockPlaintext(chat.id)) {
        throw new Error('Spidergram: ключ шифрования для этого чата ещё не получен');
      }
      return { handled: false as const, args };
    }
    if (!wasEncrypted && !isScheduled && params.message.id > 0) {
      return { handled: false as const, args };
    }

    const wireChat = wireChatId(this.currentUserId, dialogId);
    const body = packBody(params.text || '', apiEntitiesToTl(params.entities));
    const wire = sealEnvelope(
      key.aeadKey, key.keyId, CONTEXT_MESSAGE, wireChat, this.currentUserId, body, false,
      this.auto.canPackChat(this.currentUserId, dialogId),
    );
    const origWireHex = this.msgToWireId.get(`${chat.id}:${params.message.id}`);
    const newWireHex = wireIdHex(wire);
    const isRelayMsg = isRelayUiMessageId(params.message.id);
    const tgMsgId = !isRelayMsg && Number.isInteger(params.message.id) && params.message.id > 0 ? params.message.id : 0;

    // Archive edited text immediately, preserving topicId, replyToMsgId, groupedId, original date,
    // and NEVER marking a Telegram message as RELAY_ONLY even when offline.
    if (!isScheduled) {
      const nowEdit = Math.floor(Date.now() / 1000);
      const prevRecord = origWireHex
        ? await this.archive.get(this.currentUserId, origWireHex).catch(() => undefined)
        : (tgMsgId > 0 ? await this.archive.findByDialogMsg(this.currentUserId, dialogId, tgMsgId).catch(() => undefined) : undefined);

      const fallbackTopic = this.extractTopicIdFromReplyInfo(params.message.replyInfo);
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

      const preserveTopic = prevRecord && prevRecord.topicId > 0n ? prevRecord.topicId : fallbackTopic;
      const preserveReply = prevRecord && prevRecord.replyToMsgId > 0
        ? prevRecord.replyToMsgId
        : (Number.isInteger(fallbackReply) && fallbackReply > 0 ? fallbackReply : 0);
      const preserveGrouped = prevRecord && prevRecord.groupedId !== 0n ? prevRecord.groupedId : fallbackGrouped;
      const preserveDate = prevRecord && prevRecord.date > 0 ? prevRecord.date : (params.message.date || nowEdit);

      let eFlags = ARCHIVE_FLAG_OUT | ARCHIVE_FLAG_CHANNEL_KNOWN;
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
          isRelayMsg && origWireHex ? { replacesWireHex: origWireHex } : undefined,
        );
        if (isRelayMsg) {
          this.msgToWireId.set(`${chat.id}:${params.message.id}`, newWireHex);
          this.relayWireToUiId.set(`${this.currentUserId}:${newWireHex}`, params.message.id);
          await this.archive.markRelayPlaced(this.currentUserId, newWireHex);
        }
      } catch (err) {
        this.reportArchiveError(this.currentUserId, 'edit', err);
      }
    }

    if (!isScheduled && (isRelayMsg || !this.telegramConnected)) {
      const id = this.auto.getIdentity(this.currentUserId);
      const rawEnv = unwrapBytes(wire);
      if (id && rawEnv && origWireHex) {
        await this.relay.sendItem(key, {
          type: RELAY_TYPE_EDIT,
          flags: 0,
          userId: this.currentUserId,
          deviceId: id.bundle.deviceId,
          date: BigInt(Math.floor(Date.now() / 1000)),
          topicId: 0n,
          replyTo: 0,
          replyWire: fromHex(origWireHex),
          envelope: rawEnv,
        });
        this.emitUpdate?.({
          '@type': 'updateMessage',
          chatId: chat.id,
          id: params.message.id,
          message: {
            content: { text: { text: params.text || '', entities: params.entities } },
            isEdited: true,
            editDate: Math.floor(Date.now() / 1000),
          },
        });
        return { handled: true as const, response: undefined };
      }
    }

    const wireEntities: ApiMessageEntity[] | undefined = wire.length >= QUOTE_MIN_CHARS
      ? [{ type: ApiMessageEntityTypes.Blockquote, offset: 0, length: wire.length, canCollapse: true }]
      : undefined;

    return {
      handled: false as const,
      args: [{ ...params, text: wire, entities: wireEntities, noWebPage: true }, ...rest] as MethodArgs<'editMessage'>,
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
    if (meta.wireHex && this.currentUserId !== 0n) {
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

  afterCallApi(fnName: string, _args: unknown[], response: unknown): void {
    if (!response || typeof response !== 'object') return;
    const obj = response as Record<string, unknown>;

    if (Array.isArray(obj.messages)) {
      for (const m of obj.messages) {
        if (isApiMessage(m)) this.decryptApiMessageInPlace(m);
      }
    }
    if (isApiMessage(obj.message)) {
      this.decryptApiMessageInPlace(obj.message);
    }
    if (Array.isArray(obj.chats)) {
      for (const c of obj.chats) {
        this.processChatObject(c as ApiChat);
      }
    }
    if (Array.isArray(obj.users)) {
      for (const u of obj.users) {
        this.processUserObject(u as ApiUser);
      }
    }
    if (fnName === 'fetchFullUser' && obj.user && (obj.fullInfo as { profilePhoto?: ApiPhoto } | undefined)?.profilePhoto) {
      this.avatars.noteUserFullPhoto((obj.user as ApiUser).id, (obj.fullInfo as { profilePhoto?: ApiPhoto }).profilePhoto);
    }
    if (obj.lastMessageByChatId && typeof obj.lastMessageByChatId === 'object') {
      for (const m of Object.values(obj.lastMessageByChatId as Record<string, unknown>)) {
        if (isApiMessage(m)) this.decryptApiMessageInPlace(m);
      }
    }
    if (obj.replyMessages && typeof obj.replyMessages === 'object') {
      for (const m of Object.values(obj.replyMessages as Record<string, unknown>)) {
        if (isApiMessage(m)) this.decryptApiMessageInPlace(m);
      }
    }
    if (Array.isArray(obj.pinnedMessages)) {
      for (const m of obj.pinnedMessages) {
        if (isApiMessage(m)) this.decryptApiMessageInPlace(m);
      }
    }
    if (isApiMessage(obj.topMessage)) {
      this.decryptApiMessageInPlace(obj.topMessage);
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

  onWorkerUpdate(update: ApiUpdate): void {
    switch (update['@type']) {
      case 'updateCurrentUser':
        this.isCurrentUserPremium = Boolean(update.currentUser?.isPremium);
        this.setCurrentUser(update.currentUser?.id);
        break;
      case 'updateConnectionState':
        this.telegramConnected = update.connectionState === 'connectionStateReady';
        this.relay.setContext({ telegramConnected: this.telegramConnected });
        if (this.telegramConnected && this.currentUserId !== 0n && this.circle.isEnabled()) {
          void this.circle.ensureJoined(this.currentUserId).then(() => {
            this.circle.startPolling(this.currentUserId, Boolean(this.openWebChatId));
          });
        }
        this.notifyUi();
        break;
      case 'updateAuthorizationState':
        if (update.authorizationState === 'authorizationStateWaitPhoneNumber') {
          this.relay.stop();
          this.circle.stopPolling();
          this.avatars.clear();
        }
        break;
      case 'updateUser':
        if (update.user) {
          this.processUserObject(update.user as ApiUser);
        }
        break;
      case 'updateUserFullInfo':
        if (update.id && update.fullInfo?.profilePhoto) {
          this.avatars.noteUserFullPhoto(update.id, update.fullInfo.profilePhoto);
        }
        break;
      case 'newMessage':
      case 'newScheduledMessage':
      case 'updateMessageSendSucceeded':
      case 'updateScheduledMessageSendSucceeded':
        if (update.message) {
          const m = update.message as ApiMessage;
          this.decryptApiMessageInPlace(m);
          if (update['@type'] === 'updateMessageSendSucceeded') {
            this.flushPendingOutgoingNotes(m);
            const localId = (update as { localId?: number }).localId;
            if (typeof localId === 'number') {
              const pending = this.pendingBackupDeliveries.get(localId);
              if (pending && Number.isInteger(m.id) && m.id > 0) {
                clearTimeout(pending.timer);
                this.pendingBackupDeliveries.delete(localId);
                pending.resolve(m.id);
              }
            }
          }
          if (this.currentUserId !== 0n && m.chatId === this.currentUserId.toString()
            && m.content?.document?.fileName?.endsWith('.spiderhistory')) {
            void this.tryImportHistoryDocumentMessage(this.currentUserId, m);
          }
        }
        break;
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
          this.decryptPartialMessageUpdate(update.chatId, update.id, update.message);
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
      case 'updateChat':
        if (update.chat) {
          this.processChatObject(update.chat as ApiChat);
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

  private processChatObject(chat: ApiChat | undefined): void {
    if (!chat?.id) return;
    this.knownPeers.set(chat.id, chat);
    if (this.currentUserId !== 0n) {
      const dialogId = safeToSpiderDialogId(chat.id);
      if (dialogId !== 0n) {
        this.dialogToWebChat.set(`${this.currentUserId}:${dialogId}`, chat.id);
        if (dialogId > 0n) {
          this.circle.meetUser(dialogId);
        }
      }
      if (dialogId > 0n && this.noCopy.isProtected(this.currentUserId, dialogId)) {
        chat.isProtected = true;
      }
    }
  }

  private processUserObject(user: Partial<ApiUser> | undefined): void {
    if (!user?.id) return;
    if (user.isPremium) {
      this.premiumUsers.add(user.id);
      return;
    }
    let uid = 0n;
    try {
      uid = BigInt(user.id);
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
      date: msg.date,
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

  private decryptPartialMessageUpdate(webChatId: string, msgId: number, partial: Partial<ApiMessage>): void {
    const text = partial.content?.text?.text;
    if (!text || !looksEncrypted(text)) return;
    const synthetic = {
      id: msgId,
      chatId: webChatId,
      date: partial.date || Math.floor(Date.now() / 1000),
      editDate: partial.editDate,
      isOutgoing: Boolean(partial.isOutgoing),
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

  /** Core incoming decryption pipeline (mirrors Android Spidergram.onMessage). */
  decryptApiMessageInPlace(
    msg: ApiMessage,
    relayInfo?: { relayOnly: boolean; objectId?: Uint8Array; objectSize?: number; replacesWireHex?: string },
    pendingArchiveWrites?: Promise<void>[],
  ): boolean {
    const rawText = msg.content?.text?.text;
    const dialogId = safeToSpiderDialogId(msg.chatId);

    // Record integer Telegram message anchors (id, date) for chronological placement of relay messages
    if (!relayInfo && Number.isInteger(msg.id) && msg.id > 0 && msg.date > 0) {
      this.recordChatAnchor(msg.chatId, msg.id, msg.date);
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
      return false;
    }

    const ownerUid = this.currentUserId;
    this.dialogToWebChat.set(`${ownerUid}:${dialogId}`, msg.chatId);
    const senderUid = resolveSenderUid(msg, ownerUid, dialogId);
    const kind = envelopeKind(rawText);

    // 1. Key-exchange control packet (ANNOUNCE / KEYS / VOUCH)
    if (kind === SPIDER_CONTROL) {
      const raw = unwrapBytes(rawText);
      const ctrlType = raw && raw.length >= 2 ? raw[1] : 0;
      const label = CONTROL_LABELS[ctrlType] || '🔑 Служебное сообщение Spidergram';
      msg.content = {
        text: { text: label },
      };
      this.msgMeta.set(`${msg.chatId}:${msg.id}`, {
        encrypted: true,
        relayOnly: Boolean(relayInfo?.relayOnly),
        isControl: true,
        controlLabel: label,
      });
      void this.auto.onControlMessage(
        ownerUid,
        dialogId,
        senderUid,
        rawText,
        BigInt(msg.date || 0),
        BigInt(msg.editDate || 0),
      );
      return true;
    }

    // 2. Encrypted message or attachment descriptor
    if (kind !== SPIDER_VERSION) return false;
    const env = parseEnvelope(rawText);
    if (!env) return false;

    const wid = wireIdHex(rawText);
    const widBytes = wireIdBytes(rawText);
    const key = this.keyStore.byKeyId(ownerUid, env.keyId);
    const viewOnce = Boolean(msg.content?.ttlSeconds);

    let opened: { media: boolean; body: Uint8Array } | undefined;
    let isForwarded = false;
    let fromArchive = false;

    if (key) {
      const wChat = wireChatId(ownerUid, dialogId);
      try {
        opened = openEnvelopeAny(env, key.aeadKey, CONTEXT_MESSAGE, wChat, senderUid);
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
        opened = {
          media: (archived.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0,
          body: archived.body,
        };
        isForwarded = (archived.flags & ARCHIVE_FLAG_FORWARDED) !== 0;
        fromArchive = true;
      }
    }

    if (!opened) {
      if (!key && this.keyStore.isPruned(ownerUid, env.keyId)) {
        msg.content = {
          text: { text: '🔒 Сообщение зашифровано старым ключом (удалён спустя 90 дней)' },
        };
      }
      return false;
    }

    // Track Telegram copy for deduplication against relay
    if (!relayInfo && Number.isInteger(msg.id) && msg.id > 0) {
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
    this.msgToWireId.set(`${msg.chatId}:${msg.id}`, wid);

    const wChat = wireChatId(ownerUid, dialogId);
    const meta: SpiderMessageMeta = {
      encrypted: true,
      relayOnly: Boolean(relayInfo?.relayOnly),
      wireId: wid,
    };

    if (opened.media) {
      const desc = unpackMediaDescriptor(opened.body);
      if (!desc) return false;
      const origDocId = msg.content.document?.id;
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
      msg.content = content;
      if (mediaMeta) {
        mediaMeta.wireHex = wid;
        this.mediaMeta.set(mediaMeta.mediaUrl, mediaMeta);
      }
      this.applyExtras(msg, desc.extras, ownerUid, dialogId, wChat, senderUid, meta);
    } else {
      const body = unpackBody(opened.body);
      const completedEntities = completeSpiderEntities(body.text, body.entities);
      msg.content = {
        text: toApiFormattedText(body.text, completedEntities),
      };
      this.applyExtras(msg, body.extras, ownerUid, dialogId, wChat, senderUid, meta);
    }

    // Persist decrypted message in the per-account encrypted archive (never archive view-once media!)
    if (!viewOnce) {
      if (fromArchive) {
        if (!relayInfo && Number.isInteger(msg.id) && msg.id > 0) {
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
          msgId: !relayInfo && Number.isInteger(msg.id) && msg.id > 0 ? msg.id : 0,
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

    this.msgMeta.set(`${msg.chatId}:${msg.id}`, meta);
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
    if (extras.quote) {
      msg.replyInfo = applyQuoteToReplyInfo(msg.replyInfo, extras.quote);
    }
    if (extras.forward && (extras.forward.target === 0n || extras.forward.target === wChat)) {
      const fwd = buildForwardInfoFromSpider(extras.forward);
      if (fwd) msg.forwardInfo = fwd;
    }
    if (extras.effect && extras.effect !== 0n) {
      msg.effectId = extras.effect.toString();
    }
    if (extras.noCopy && dialogId > 0n) {
      const isMine = senderUid === ownerUid;
      void this.noCopy.onMessageRule(ownerUid, dialogId, isMine, extras.noCopy).then((changed) => {
        if (changed) {
          const isProt = this.noCopy.isProtected(ownerUid, dialogId);
          this.emitUpdate?.({
            '@type': 'updateChat',
            id: msg.chatId,
            chat: { isProtected: isProt },
          });
          if (this.openWebChatId === msg.chatId) {
            this.refreshWindowScreenProtection();
          }
          this.notifyUi();
        }
      });
      if (extras.noCopy.on || this.noCopy.isProtected(ownerUid, dialogId)) {
        msg.isProtected = true;
      }
    }
    if (extras.confirmDevices && dialogId > 0n) {
      const isMine = senderUid === ownerUid;
      void this.securityPrefs.onIncomingConfirmRule(ownerUid, dialogId, isMine, extras.confirmDevices).then((changed) => {
        if (changed) {
          void this.auto.onConfirmDevicesSettingChanged(ownerUid, dialogId).then(() => this.notifyUi());
        }
      });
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

  private handleRelayMessage(delivered: RelayDeliveredMessage): void {
    // Deduplicate against already received Telegram message
    if (this.telegramWireToMsgId.has(`${delivered.ownerUid}:${delivered.wireId}`)) {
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

    const ok = this.decryptApiMessageInPlace(msg, {
      relayOnly: delivered.relayOnly,
      objectId: delivered.item.objectId,
      objectSize: delivered.item.objectSize ? Number(delivered.item.objectSize) : undefined,
    });
    if (!ok) return;

    this.archive.markRelayPlaced(delivered.ownerUid, delivered.wireId).catch((err) => {
      this.reportArchiveError(delivered.ownerUid, 'markRelayPlaced', err);
    });

    this.emitUpdate?.({
      '@type': 'newMessage',
      chatId: webChatId,
      id: msg.id,
      message: msg,
    });
  }

  private handleRelayEdit(
    ownerUid: bigint,
    dialogId: bigint,
    replyWireHex: string,
    newWire: string,
    senderUid: bigint,
    date: number,
  ): void {
    const target = this.findMessageByWire(ownerUid, dialogId, replyWireHex);
    if (!target) return;
    const prev = this.archive.getSync(ownerUid, replyWireHex);
    const isRelayTarget = isRelayUiMessageId(target.msgId);
    const msg: ApiMessage = {
      id: target.msgId,
      chatId: target.chatId,
      date: prev && prev.date > 0 ? prev.date : date,
      editDate: date,
      isEdited: true,
      isOutgoing: senderUid === ownerUid,
      senderId: senderUid.toString(),
      groupedId: prev && prev.groupedId !== 0n ? prev.groupedId.toString() : undefined,
      replyInfo: prev ? this.buildRestoredReplyInfo(prev.topicId, prev.replyToMsgId) : undefined,
      content: { text: { text: newWire } },
    };
    const ok = this.decryptApiMessageInPlace(msg, isRelayTarget
      ? { relayOnly: true, replacesWireHex: replyWireHex }
      : undefined);
    if (!ok) return;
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
  }

  private handleRelayDelete(ownerUid: bigint, dialogId: bigint, wireIds: string[]): void {
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    this.archive.deleteByWireHexes(ownerUid, wireIds).catch((err) => {
      this.reportArchiveError(ownerUid, 'relayDelete', err);
    });
    const ids: number[] = [];
    for (const wid of wireIds) {
      const uiId = this.relayWireToUiId.get(`${ownerUid}:${wid}`);
      if (uiId !== undefined) ids.push(uiId);
    }
    if (ids.length > 0) {
      this.emitUpdate?.({
        '@type': 'deleteMessages',
        chatId: webChatId,
        ids,
      });
    }
  }

  private handleRelayReaction(
    ownerUid: bigint,
    dialogId: bigint,
    replyWireHex: string,
    reactions: RelayReaction[],
  ): void {
    const target = this.findMessageByWire(ownerUid, dialogId, replyWireHex);
    if (!target) return;
    this.emitUpdate?.({
      '@type': 'updateMessageReactions',
      chatId: target.chatId,
      id: target.msgId,
      reactions: {
        results: reactions.map((r) => ({
          reaction: r.emoji
            ? { type: 'emoji', emoticon: r.emoji }
            : { type: 'custom', documentId: r.document.toString() },
          count: 1,
        })),
      },
    });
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

  private async sendEncryptedPollVote(webChatId: string, msgId: number, boardId: bigint, serializedOptions: string[]): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    if (!key || !id) return;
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
    const nowSec = Math.floor(Date.now() / 1000);
    await this.relay.sendItem(key, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId: id.bundle.deviceId,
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
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    if (!key || !id || !text.trim()) return;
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
    const nowSec = Math.floor(Date.now() / 1000);
    await this.relay.sendItem(key, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId: id.bundle.deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async sendEncryptedPollClose(webChatId: string, boardId: bigint): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    if (!key || !id) return;
    const letter = packBoardLetter({
      op: LETTER_CLOSE,
      board: boardId,
      options: [],
      done: [],
      undone: [],
      items: [],
      removed: [],
    });
    const nowSec = Math.floor(Date.now() / 1000);
    await this.relay.sendItem(key, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId: id.bundle.deviceId,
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
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    if (!key || !id) return;
    const letter = packBoardLetter({
      op: LETTER_MARKS,
      board: boardId,
      options: [],
      done: completedIds,
      undone: incompletedIds,
      items: [],
      removed: [],
    });
    const nowSec = Math.floor(Date.now() / 1000);
    await this.relay.sendItem(key, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId: id.bundle.deviceId,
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
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    if (!key || !id || items.length === 0) return;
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
    const nowSec = Math.floor(Date.now() / 1000);
    await this.relay.sendItem(key, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId: id.bundle.deviceId,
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
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    if (!key || !id) return;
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
    const nowSec = Math.floor(Date.now() / 1000);
    await this.relay.sendItem(key, {
      type: RELAY_TYPE_BOARD,
      flags: 0,
      userId: this.currentUserId,
      deviceId: id.bundle.deviceId,
      date: BigInt(nowSec),
      topicId: 0n,
      replyTo: 0,
      envelope: letter,
    });
    this.handleRelayBoard(this.currentUserId, dialogId, this.currentUserId, nowSec, letter);
  }

  private async deleteRelayMessages(webChatId: string, localIds: number[]): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const id = this.auto.getIdentity(this.currentUserId);
    const wireBytes: Uint8Array[] = [];
    const wireHexes: string[] = [];
    for (const lid of localIds) {
      const hex = this.msgToWireId.get(`${webChatId}:${lid}`);
      if (hex) wireHexes.push(hex);
      const b = hex ? fromHex(hex) : undefined;
      if (b && b.length === 16) wireBytes.push(b);
    }
    if (this.currentUserId !== 0n && wireHexes.length > 0) {
      void this.archive.deleteByWireHexes(this.currentUserId, wireHexes);
    }
    if (key && id && wireBytes.length > 0) {
      const flat = new Uint8Array(wireBytes.length * 16);
      wireBytes.forEach((b, i) => flat.set(b, i * 16));
      void this.relay.sendItem(key, {
        type: RELAY_TYPE_DELETE,
        flags: 0,
        userId: this.currentUserId,
        deviceId: id.bundle.deviceId,
        date: BigInt(Math.floor(Date.now() / 1000)),
        topicId: 0n,
        replyTo: 0,
        envelope: flat,
      }).catch(() => undefined);
    }
    this.emitUpdate?.({
      '@type': 'deleteMessages',
      chatId: webChatId,
      ids: localIds,
    });
  }

  private async sendRelayReactionsForMessage(
    webChatId: string,
    msgId: number,
    reactions: Array<{ type: string; emoticon?: string; documentId?: string }>,
  ): Promise<void> {
    const dialogId = safeToSpiderDialogId(webChatId);
    const key = this.keyStore.keysForChat(this.currentUserId, dialogId)[0];
    const wireHex = this.msgToWireId.get(`${webChatId}:${msgId}`);
    const rw = wireHex ? fromHex(wireHex) : undefined;
    if (!key || !rw) return;
    const mapped: RelayReaction[] = reactions.map((r) => (
      r.type === 'custom' && r.documentId
        ? { document: BigInt(r.documentId) }
        : { emoji: r.emoticon || '👍', document: 0n }
    ));
    await this.relay.sendReactions(key, 0n, rw, mapped);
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
  ): void {
    this.msgMeta.set(`${chatId}:${id}`, { encrypted: true, relayOnly, wireId });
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

  private async sendControlWire(ownerUid: bigint, dialogId: bigint, wire: string): Promise<void> {
    const webChatId = this.resolveWebChatId(ownerUid, dialogId);
    const peer = this.knownPeers.get(webChatId);
    const key = this.keyStore.keysForChat(ownerUid, dialogId)[0];

    // Send over Telegram if connected and peer is known
    if (this.rawCallApi && peer && this.telegramConnected) {
      try {
        const entities: ApiMessageEntity[] = [{
          type: ApiMessageEntityTypes.Blockquote,
          offset: 0,
          length: wire.length,
          canCollapse: true,
        }];
        await this.rawCallApi('sendMessage', {
          chat: peer as ApiChat,
          text: wire,
          entities,
          noWebPage: true,
          isSilent: true,
        } as MethodArgs<'sendMessage'>[0]);
      } catch {
        // Fallback to relay below
      }
    }

    // Mirror control packet to backup relay if a chat key exists
    if (key) {
      const id = this.auto.getIdentity(ownerUid);
      const rawEnv = unwrapBytes(wire);
      if (id && rawEnv) {
        void this.relay.sendItem(key, {
          type: RELAY_TYPE_CONTROL,
          flags: 0,
          userId: ownerUid,
          deviceId: id.bundle.deviceId,
          date: BigInt(Math.floor(Date.now() / 1000)),
          topicId: 0n,
          replyTo: 0,
          envelope: rawEnv,
        }).catch(() => undefined);
      }
    }
  }

  private async fetchGroupAdmins(dialogId: bigint): Promise<Set<bigint> | undefined> {
    if (dialogId >= 0n || !this.rawCallApi) return undefined;
    const webChatId = this.resolveWebChatId(this.currentUserId, dialogId);
    const peer = this.knownPeers.get(webChatId) as ApiChat | undefined;
    if (!peer || !isWebChannelChatId(webChatId)) return undefined;
    try {
      const res = await this.rawCallApi('fetchMembers', {
        chat: peer,
        memberFilter: 'admin',
      } as MethodArgs<'fetchMembers'>[0]) as { members?: Array<{ userId: string }> } | undefined;
      if (res?.members) {
        const set = new Set<bigint>();
        for (const m of res.members) {
          try {
            set.add(BigInt(m.userId));
          } catch {
            // Skip invalid id
          }
        }
        return set;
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
export { CAPS_NO_COPY, CAPS_PACK, CAPS_PARTS, wireIdBytes };
