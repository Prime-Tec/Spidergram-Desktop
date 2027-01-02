/**
 * SpiderV2Manager: Desktop v2 protocol runtime manager (Release B, Part 3).
 *
 * Mirrors Android SpiderV2Manager.java 1:1 with Desktop-specific guarantees:
 *  - Single active core per account via AccountCoreLock (Tauri OS lock + Web Locks + BroadcastChannel handover).
 *  - All engine mutations serialize per account and flush durably in ONE IndexedDB readwrite
 *    transaction (zero awaits inside tx) BEFORE any wire leaves to network; commit failure reloads disk state.
 *  - Server-anchored monotonic clock (`performance.now()`) + Windows sleep/hibernate detection.
 *  - Seamless v0.1.0 migration preserving deviceId + Ed25519 + v1 keys (aeadKey!) + verifications.
 *  - Exact markSynced() gating across syncGeneration, multi-pass deep catch-up past 100 pages
 *    (persisted cursor + 7d / 2000p deadline), permanent vs transient error classification.
 *  - Per-packet confirmEpochPacketSent, autoRotate=false with background rotation, Step 0 clean epoch
 *    recovery with SHA-256 leader stagger + explicit-send ensureEpochForSend + plainOk invalidation.
 */
import { bytesEqual, fromBase64, fromHex, toBase64, toHex, utf8Encode } from '../core/bytes';
import { CONTEXT_FORWARD, CONTEXT_MESSAGE, SPIDER_CONTROL, unwrapBytes, wireChatId } from '../core/codec';
import {
  type DeviceBundle, type DeviceIdentity, parseAnnounce, parseVouch, TYPE_ANNOUNCE, TYPE_VOUCH,
} from '../core/control';
import { sha256 } from '../core/crypto';
import { openHistoryTransfer, type OpenedHistoryTransfer } from '../core/historyTransfer';
import type { SecureStoreBackend, SpiderKeyStore } from '../core/keys';
import { wireIdBytes, wireIdHex } from '../core/relayCodec';
import type { SpiderArchiveStore } from '../engine/archive';
import {
  DEVICE_STATE_PENDING,
  DEVICE_STATE_REJECTED,
  DEVICE_STATE_TRUSTED,
  type DeviceInfoView,
  type SpiderAutoEngine,
} from '../engine/auto';
import type { SpiderSecurityPrefsStore } from '../engine/securityPrefs';
import {
  ANNOUNCE_FLAG_NEED_EPOCH,
  CAPS_LEVEL_V2,
  parseAnnounceV2,
  parseMessageV2,
  parseVouchV2,
  peekServiceEpochId,
  TYPE_ANNOUNCE_V2,
  TYPE_KEYS_V2,
  TYPE_MEMBERS_V2,
  TYPE_VOUCH_V2,
  type V2AuthVerifyResult,
  VERDICT_APPROVE,
  VERDICT_REJECT,
  v2FullSafetyCode24,
  v2SafetyCode16,
} from './codec';
import {
  decodePreKeySecret,
  encodeChatState,
  EPOCH_ROTATE_MESSAGES,
  EPOCH_ROTATE_SECONDS,
  SILENT_DEVICE_PATIENCE_SECONDS,
  SpiderV2Engine,
  V2_UPGRADE_GRACE_SECONDS,
  type V2BatchRecvItem,
  type V2ChatState,
  type V2DeviceState,
  type V2EpochState,
  type V2PeerDevice,
  type V2RecvResult,
  type V2PresenceTodo,
  type V2RotateResult,
  type V2SendResult,
  type V2ServerAnswer,
  V2_MEMBER_CHECK,
  V2_NOT_SAVED,
  V2_UNPROVEN,
} from './engine';
import { AccountCoreLock, defaultAccountLockProvider, type AccountLockProvider } from './lock';
import {
  SpiderV2Store,
  type V2ArchiveWriteContext,
  type V2HeldAdminControl,
  type V2StoreCrashHook,
  type V2TgPendingKeyPacket,
} from './store';

// ---- Protocol runtime bounds (matching Android SpiderV2Manager.java & v2-design.md) -----------

const MAX_HELD_CONTROLS = 64;
const HELD_CONTROL_KEEP_SEC = 7 * 86400;
const ASK_WHO_IS_HERE_MS = 30_000;
const ANNOUNCE_AGAIN_MS = 10 * 60_000;
/** The service message about a departure, "dialogId:userId" -> its id. */
const META_LEFT_IN_PREFIX = 'left_in:';
const UNKNOWN_SEARCH_COOLDOWN_MS = 5 * 60_000;
const NEED_EPOCH_COOLDOWN_SEC = 3600;
const CATCHUP_OFFLINE_THRESHOLD_SEC = 3600;
const CATCHUP_SINCE_GRACE_SEC = 3600;
const CATCHUP_PAGE_SIZE = 50;
const CATCHUP_PAGES_PER_PASS = 100;
const CATCHUP_CONTINUATION_DELAY_MS = 1200;
const CATCHUP_MAX_HOLD_SECONDS = 7 * 86400;
const MAX_CATCHUP_TOTAL_PAGES_PER_DIALOG = 2000;
const MAX_CATCHUP_TRANSIENT_RETRIES = 6;
const CATCHUP_REQUEST_TIMEOUT_MS = 20_000;
const CATCHUP_RETRY_BASE_MS = 15_000;
const CATCHUP_RETRY_MAX_MS = 5 * 60_000;
const UNKNOWN_EPOCH_RETRY_MAX = 4;
const SEARCH_EPOCH_MAX_PAGES = 10;
const SEARCH_EPOCH_WINDOW_BACK_SEC = 7 * 86400;
const SYNC_FRESHNESS_MAX_SEC = 1800;
const SYNC_MIN_INTERVAL_MS = 60_000;
const INFLIGHT_KEY_PACKET_TTL_MS = 30_000;
const SENT_CACHE_TTL_SEC = 14 * 86400;
const PENDING_WIRE_TTL_SEC = 7 * 86400;
const LEGACY_IDENTITY_PRUNE_GRACE_SEC = 14 * 86400;
const EPOCH_REFRESH_LEADER_STEP_MS = 2000;
const EPOCH_REFRESH_LEADER_MAX_DELAY_MS = 12_000;
const EPOCH_AUTO_REFRESH_FAIL_COOLDOWN_MS = 15_000;
const SLEEP_GAP_THRESHOLD_MS = 60_000;
const MIN_VALID_UNIX = 1_700_000_000;

const META_CATCHUP_CURSOR_PREFIX = 'catchup_cur:';
const META_SENDABLE_SEQ_PREFIX = 'v2_sendable_seq:';

export type EpochSendReady = 'SENDABLE' | 'KEYS_PENDING' | 'MEMBER_CHECK' | 'NO_KEY';
export type V2PeerResolveResult = 'OK' | 'TRANSIENT' | 'PERMANENT';

export interface V2RelayBox {
  readonly epochHex: string;
  readonly epochSeq: number;
  readonly createdAt: number;
  readonly relayKey: Uint8Array;
  readonly relayItemKey: Uint8Array;
}

export interface V2WaitingPeer {
  readonly deviceKey: string;
  readonly userId: bigint;
  readonly deviceId: bigint;
  readonly code: string;
  readonly missingPreKey: boolean;
  readonly silentOver10Days: boolean;
  readonly silentDays: number;
}

export interface V2UpgradeStatus {
  readonly onV2: boolean;
  readonly v2ReadySince: number;
  readonly daysUntilV2: number;
  readonly activeEpochCreated: number;
  readonly waitingPeers: V2WaitingPeer[];
  readonly showCodeFormatNotice: boolean;
}

export interface V2HistoryMessage {
  readonly id: number;
  readonly date: number;
  readonly senderId: bigint;
  readonly text: string;
  readonly viewOnce?: boolean;
}

export interface V2HistoryPageResult {
  readonly ok: boolean;
  readonly messages?: V2HistoryMessage[];
  readonly errorCode?: number;
  readonly errorText?: string;
}

export interface V2DecryptedPendingItem {
  readonly dialogId: bigint;
  readonly msgId: number;
  readonly wireHex: string;
  readonly senderId: bigint;
  readonly date: number;
  readonly viewOnce: boolean;
  readonly result: V2RecvResult;
}

export interface V2ManagerTransport {
  /** Sends a v2 control packet via Telegram MTProto; returns true ONLY on real server ack (no error). */
  sendControlTelegram(ownerUid: bigint, dialogId: bigint, wire: string): Promise<boolean>;
  /** Best-effort backup-channel post for ANNOUNCE_V2 / VOUCH_V2. Returns true when confirmed on at least one mailbox. */
  postControlRelay(ownerUid: bigint, dialogId: bigint, wire: string, extraRelayKeys?: Uint8Array[]): Promise<boolean | void>;
  /** Durable backup-channel write targeting ONLY prior known boxes (excluding excludeEpochHex). Returns true ONLY after durable persist! */
  postControlRelayDurable(
    ownerUid: bigint,
    dialogId: bigint,
    wire: string,
    extraRelayKeys: Uint8Array[] | undefined,
    excludeEpochHex: string,
  ): Promise<boolean>;
  /** Triggers an immediate on-demand relay poll across all boxes of one dialog (for UNKNOWN_EPOCH). */
  pollDialogRelayForKeys(ownerUid: bigint, dialogId: bigint): Promise<void>;
  /** Wakes relay polling for fresh syncGeneration pass. */
  wakeRelay(): void;
  /** Ensures Telegram peer/access_hash is loaded before history pagination, distinguishing transient errors from permanent missing dialogs. */
  ensureDialogPeerResolved?(ownerUid: bigint, dialogId: bigint): Promise<V2PeerResolveResult>;
  /** Fetches one page of Telegram chat history for catch-up / UNKNOWN_EPOCH key search. */
  fetchDialogHistoryPage?(
    ownerUid: bigint,
    dialogId: bigint,
    params: { offsetId?: number; offsetDate?: number; addOffset?: number; limit: number },
  ): Promise<V2HistoryPageResult>;
  /** Checks whether senderUid is a group admin in dialogId. */
  isGroupAdmin?(ownerUid: bigint, dialogId: bigint, userId: bigint): boolean;
  /** True when fresh Telegram group admin data is cached for dialogId (false if unknown or stale). */
  areGroupAdminsKnown?(ownerUid: bigint, dialogId: bigint): boolean;
  /** Fetches fresh group admin data from Telegram and triggers recheck of held control packets. */
  refreshGroupAdmins?(ownerUid: bigint, dialogId: bigint): Promise<boolean>;
  /**
   * Asks Telegram whether these people are in the group (user id -> the service message about them, 0 if unknown).
   * Those without an answer are left out; `againInMs` tells when to ask about them once more.
   */
  askMembers?(
    ownerUid: bigint, dialogId: bigint, about: ReadonlyMap<bigint, number>,
  ): Promise<{ answers: ReadonlyMap<bigint, V2ServerAnswer>; againInMs: number }>;
  /** True while this chat is on the screen or a message waits to be sent to it. */
  isDialogWaiting?(ownerUid: bigint, dialogId: bigint): boolean;
  /** Checks if MTProto connection is currently ready/connected. */
  isTelegramConnected?(): boolean;
  /** Called whenever a chat gains/confirms a sendable v2 epoch (auto-retry keys_pending & UI refresh). */
  onSendableEpochReady?(ownerUid: bigint, dialogId: bigint, epochSeq: number): void;
  /** Called whenever v2 chat state changes for UI refresh. */
  onV2StateChanged?(ownerUid: bigint, dialogId: bigint): void;
  /** Called when UNKNOWN_EPOCH pending wires decrypt upon KEYS_V2 arrival (live UI & notification update). */
  onPendingMessagesDecrypted?(ownerUid: bigint, dialogId: bigint, items: V2DecryptedPendingItem[]): void;
  /** Rereads account state that the manager does not hold itself. Must throw when the disk cannot be read. */
  reloadAccountState?(ownerUid: bigint): Promise<void>;
  /** Moves that state out of the storage shared by all accounts, once this window owns the account. */
  migrateAccountState?(ownerUid: bigint): Promise<void>;
  /** Called when leadership changes across windows/processes for this account. */
  onLeadershipChanged?(ownerUid: bigint, isLeader: boolean): void;
  /** Optional callback fired when SpiderV2Manager shuts down (e.g. closing cross-window channels). */
  onShutdown?(): void;
}

interface PendingOutboxDispatch {
  dialogId: bigint;
  wireChatId: bigint;
  epochId: Uint8Array;
  packets: string[];
}

interface CatchupCursor {
  targetSinceUnix: number;
  downOffsetId: number;
  highWaterId: number;
  topOffsetId: number;
  topMaxId: number;
  startedAtSec: number;
  totalPages: number;
}

function serializeCatchupCursor(c: CatchupCursor): string {
  return `${c.targetSinceUnix}:${c.downOffsetId}:${c.highWaterId}:${c.topOffsetId}:${c.topMaxId}:${c.startedAtSec}:${c.totalPages}`;
}

function parseCatchupCursor(raw: string | undefined): CatchupCursor | undefined {
  if (!raw) return undefined;
  const parts = raw.split(':');
  if (parts.length === 7) {
    const targetSinceUnix = Number(parts[0]);
    const downOffsetId = Number(parts[1]);
    const highWaterId = Number(parts[2]);
    const topOffsetId = Number(parts[3]);
    const topMaxId = Number(parts[4]);
    const startedAtSec = Number(parts[5]);
    const totalPages = Number(parts[6]);
    if (!Number.isFinite(targetSinceUnix) || targetSinceUnix < 0
      || !Number.isInteger(downOffsetId) || downOffsetId <= 0
      || !Number.isInteger(highWaterId) || highWaterId < 0
      || !Number.isInteger(topOffsetId) || topOffsetId < 0
      || !Number.isInteger(topMaxId) || topMaxId < 0
      || !Number.isFinite(startedAtSec) || startedAtSec <= 0
      || !Number.isInteger(totalPages) || totalPages < 0) {
      return undefined;
    }
    return {
      targetSinceUnix,
      downOffsetId,
      highWaterId: highWaterId > 0 ? highWaterId : downOffsetId,
      topOffsetId,
      topMaxId,
      startedAtSec,
      totalPages,
    };
  }
  // Backward-compatible upgrade from legacy 4-field cursor `targetSince:offsetId:startedAt:totalPages`
  if (parts.length === 4) {
    const targetSinceUnix = Number(parts[0]);
    const downOffsetId = Number(parts[1]);
    const startedAtSec = Number(parts[2]);
    const totalPages = Number(parts[3]);
    if (!Number.isFinite(targetSinceUnix) || targetSinceUnix < 0
      || !Number.isInteger(downOffsetId) || downOffsetId <= 0
      || !Number.isFinite(startedAtSec) || startedAtSec <= 0
      || !Number.isInteger(totalPages) || totalPages < 0) {
      return undefined;
    }
    return {
      targetSinceUnix,
      downOffsetId,
      highWaterId: downOffsetId,
      topOffsetId: 0,
      topMaxId: 0,
      startedAtSec,
      totalPages,
    };
  }
  return undefined;
}

/** Whom an announcement or an approval is about, 0 for other packets. */
function subjectOfControl(wire: string): bigint {
  const raw = unwrapBytes(wire);
  if (!raw || raw.length < 2) return 0n;
  if (raw[1] === TYPE_ANNOUNCE_V2) return parseAnnounceV2(wire)?.userId ?? 0n;
  if (raw[1] === TYPE_VOUCH_V2) return parseVouchV2(wire)?.targetUserId ?? 0n;
  if (raw[1] === TYPE_ANNOUNCE) return parseAnnounce(raw)?.bundle.userId ?? 0n;
  if (raw[1] === TYPE_VOUCH) return parseVouch(raw)?.targetUserId ?? 0n;
  return 0n;
}

class AccountRuntime {
  readonly store: SpiderV2Store;
  engine: SpiderV2Engine;
  readonly lock: AccountCoreLock;

  readonly epochToDialog = new Map<string, bigint>();
  readonly unknownSearchAtMs = new Map<string, number>();
  readonly lastNeedEpochAtSec = new Map<string, number>();
  readonly viewOnceWireByMsg = new Map<string, Uint8Array>();
  readonly sentWireLru = new Map<string, string>();
  readonly inFlightKeyPackets = new Map<string, number>();
  readonly pendingKeysAwaitingMembers = new Map<string, V2HeldAdminControl[]>();
  /** Group KEYS_V2 / VOUCH_V2 packets held while Telegram group admin data is unknown or stale (persisted in store). */
  readonly pendingAdminCheckControls = new Map<string, V2HeldAdminControl[]>();
  /** Per-dialog Telegram channel outbox for key packets awaiting Telegram ack (independent of relay ack, R8). */
  readonly tgPendingKeyPackets = new Map<string, V2TgPendingKeyPacket[]>();
  readonly scheduledEpochRefresh = new Map<string, ReturnType<typeof setTimeout>>();
  /** Groups the server is asked about: the next time. */
  readonly askTimers = new Map<bigint, ReturnType<typeof setTimeout>>();
  readonly announcedAtMs = new Map<bigint, number>();
  readonly lastAutoEpochRefreshFailMs = new Map<string, number>();
  /** Tracks per-dialog syncGeneration for which Phase 1 top sweep has already completed. */
  readonly catchupTopSweptGen = new Map<string, number>();
  catchupRetryTimer?: ReturnType<typeof setTimeout>;
  catchupRetryAttempt = 0;
  readonly unknownEpochRetryTimers = new Map<string, ReturnType<typeof setTimeout>>();
  readonly unknownEpochRetryAttempts = new Map<string, number>();

  syncGeneration = 1;
  syncEpochStartedAtSec = 0;
  telegramSynced = false;
  telegramSyncedGen = 0;
  telegramSyncedAtSec = 0;
  telegramSyncedMonoSec = 0;
  telegramCatchupRunning = false;
  telegramCatchupPromise?: Promise<void>;
  relaySynced = false;
  relaySyncedGen = 0;
  relaySyncedAtSec = 0;
  relaySyncedMonoSec = 0;
  lastMarkSyncedMs = 0;
  lastPartialMaintSec = 0;
  hasCodeNotice = false;
  forgotten = false;
  initialized = false;
  leadershipState: 'standby' | 'acquiring' | 'leader' = 'standby';
  /** False until the disk was read successfully; while it is false, nothing may leave the device as plain text. */
  isStateFresh = false;
  /** The disk was reread while holding the account lock, so writing cannot overwrite newer data of another window. */
  canWriteStores = false;
  handoverPromise?: Promise<void>;

  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    readonly ownerUid: bigint,
    store: SpiderV2Store,
    clockFn: () => bigint,
    lock: AccountCoreLock,
  ) {
    this.store = store;
    this.engine = new SpiderV2Engine(ownerUid, store, clockFn);
    this.lock = lock;
  }

  isActiveLeader(): boolean {
    return !this.forgotten && this.lock.isLeader() && this.leadershipState === 'leader';
  }

  leaveLeadership(): void {
    this.leadershipState = 'standby';
    this.canWriteStores = false;
  }

  enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn);
    this.queue = next.catch(() => undefined);
    return next;
  }

  currentQueue(): Promise<unknown> {
    return this.queue;
  }

  async drainQueue(timeoutMs?: number): Promise<boolean> {
    const tail = this.queue.catch(() => undefined);
    if (timeoutMs === undefined) {
      await tail;
      return true;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<boolean>((resolve) => {
      timer = setTimeout(() => resolve(false), timeoutMs);
    });
    try {
      return await Promise.race([tail.then(() => true), timeout]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }
}

const DEFAULT_V2_FORGET_DRAIN_TIMEOUT_MS = 500;

export class SpiderV2Manager {
  private readonly runtimes = new Map<bigint, AccountRuntime>();
  private readonly initPromises = new Map<bigint, Promise<AccountRuntime>>();
  private readonly forgottenAccounts = new Set<bigint>();
  private readonly lockProvider: AccountLockProvider;
  private crashHook?: V2StoreCrashHook;
  private catchupRequestTimeoutMs = CATCHUP_REQUEST_TIMEOUT_MS;
  private catchupRetryBaseMs = CATCHUP_RETRY_BASE_MS;
  private catchupMaxTransientRetries = MAX_CATCHUP_TRANSIENT_RETRIES;
  private forgetDrainTimeoutMs = DEFAULT_V2_FORGET_DRAIN_TIMEOUT_MS;

  // Server-anchored monotonic clock
  private anchoredServerTimeSec = 0;
  private anchoredMonoSec = 0;
  private hasFreshServerTime = false;
  private persistedServerTimeSec = 0;
  private testClockOffsetSec = 0;

  // Sleep/hibernate detection
  private lastWallMs = Date.now();
  private lastMonoMs = monotonicMs();
  private sleepTimer?: ReturnType<typeof setInterval>;
  private lifecycleAttached = false;
  private onlineHandler?: () => void;
  private offlineHandler?: () => void;
  private visibilityHandler?: () => void;

  constructor(
    private readonly archive: SpiderArchiveStore,
    private readonly secureStore: SecureStoreBackend,
    private readonly keyStore: SpiderKeyStore,
    private readonly autoEngine: SpiderAutoEngine,
    private readonly securityPrefs: SpiderSecurityPrefsStore,
    private readonly transport: V2ManagerTransport,
    lockProvider: AccountLockProvider = defaultAccountLockProvider,
  ) {
    this.lockProvider = lockProvider;
    this.autoEngine.setV2HasSomethingOf((ownerUid, dialogId, userId) => this.hasSomethingOfSync(ownerUid, dialogId, userId));
    this.autoEngine.setV2LegacyPeerWarnCheck(
      (ownerUid, dialogId, senderUid, msgDateSec) => this.shouldWarnLegacyV1PeerSync(ownerUid, dialogId, senderUid, msgDateSec),
    );
  }

  // ---- Lifecycle & sleep/wake monitoring (Step 1.6) -------------------------------------------

  attachSystemLifecycleListeners(): void {
    if (this.lifecycleAttached) return;
    this.lifecycleAttached = true;
    this.lastWallMs = Date.now();
    this.lastMonoMs = monotonicMs();

    if (typeof window !== 'undefined') {
      this.offlineHandler = () => {
        for (const uid of this.runtimes.keys()) {
          this.onTelegramDisconnected(uid);
        }
      };
      this.onlineHandler = () => {
        this.checkSleepGap();
        this.transport.wakeRelay();
      };
      this.visibilityHandler = () => {
        if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
          this.checkSleepGap();
        }
      };
      window.addEventListener('offline', this.offlineHandler);
      window.addEventListener('online', this.onlineHandler);
      if (typeof document !== 'undefined') {
        document.addEventListener('visibilitychange', this.visibilityHandler);
      }
    }
    this.sleepTimer = setInterval(() => this.checkSleepGap(), 30_000);
  }

  detachSystemLifecycleListeners(): void {
    if (!this.lifecycleAttached) return;
    this.lifecycleAttached = false;
    if (this.sleepTimer) {
      clearInterval(this.sleepTimer);
      this.sleepTimer = undefined;
    }
    if (typeof window !== 'undefined') {
      if (this.offlineHandler) window.removeEventListener('offline', this.offlineHandler);
      if (this.onlineHandler) window.removeEventListener('online', this.onlineHandler);
    }
    if (typeof document !== 'undefined' && this.visibilityHandler) {
      document.removeEventListener('visibilitychange', this.visibilityHandler);
    }
    this.offlineHandler = undefined;
    this.onlineHandler = undefined;
    this.visibilityHandler = undefined;
  }

  /** Detects Windows sleep/hibernate or large wall-vs-monotonic drift and opens a new syncGeneration. */
  checkSleepGap(): boolean {
    const wall = Date.now();
    const mono = monotonicMs();
    const wallDelta = wall - this.lastWallMs;
    const monoDelta = mono - this.lastMonoMs;
    this.lastWallMs = wall;
    this.lastMonoMs = mono;
    if (Math.abs(wallDelta - monoDelta) > SLEEP_GAP_THRESHOLD_MS) {
      for (const uid of this.runtimes.keys()) {
        this.onTelegramDisconnected(uid);
      }
      return true;
    }
    return false;
  }

  // ---- Server-anchored monotonic clock --------------------------------------------------------

  noteServerTime(serverSec: number): void {
    if (!Number.isFinite(serverSec) || serverSec < MIN_VALID_UNIX) return;
    const sec = Math.floor(serverSec);
    const mono = monotonicSec();
    const prev = this.persistedServerTimeSec;
    this.anchoredServerTimeSec = sec;
    this.anchoredMonoSec = mono;
    this.hasFreshServerTime = true;
    let shouldPersist = false;
    if (sec > prev) {
      this.persistedServerTimeSec = sec;
      if (sec - prev >= 300) {
        shouldPersist = true;
      }
    }
    if (shouldPersist) {
      for (const rt of this.runtimes.values()) {
        if (!rt.isActiveLeader()) continue;
        void rt.enqueue(async () => {
          if (!rt.isActiveLeader()) return;
          await rt.store.putMeta('last_server_time', String(sec));
        });
      }
    }
  }

  serverNowSeconds(): number {
    if (this.anchoredServerTimeSec >= MIN_VALID_UNIX) {
      const delta = Math.max(0, monotonicSec() - this.anchoredMonoSec);
      return this.anchoredServerTimeSec + delta + this.testClockOffsetSec;
    }
    const wall = Math.floor(Date.now() / 1000);
    if (this.persistedServerTimeSec >= MIN_VALID_UNIX) {
      const chosen = Math.abs(wall - this.persistedServerTimeSec) > 86400
        ? this.persistedServerTimeSec
        : Math.max(this.persistedServerTimeSec, wall);
      return chosen + this.testClockOffsetSec;
    }
    return wall + this.testClockOffsetSec;
  }

  hasVerifiedServerTime(): boolean {
    return this.hasFreshServerTime;
  }

  setTestClockOffsetSeconds(offsetSec: number): void {
    this.testClockOffsetSec = offsetSec;
  }

  setTestFreshServerTime(fresh: boolean): void {
    this.hasFreshServerTime = fresh;
    if (!fresh) {
      this.anchoredServerTimeSec = 0;
      this.anchoredMonoSec = 0;
    }
  }

  setCrashHook(hook?: V2StoreCrashHook): void {
    this.crashHook = hook;
    for (const rt of this.runtimes.values()) {
      rt.store.setCrashHook(hook);
    }
  }

  setCatchupTimingsForTest(opts: {
    requestTimeoutMs?: number;
    retryDelayMs?: number;
    transientRetries?: number;
  }): void {
    if (opts.requestTimeoutMs !== undefined) this.catchupRequestTimeoutMs = Math.max(10, opts.requestTimeoutMs);
    if (opts.retryDelayMs !== undefined) this.catchupRetryBaseMs = Math.max(10, opts.retryDelayMs);
    if (opts.transientRetries !== undefined) this.catchupMaxTransientRetries = Math.max(0, opts.transientRetries);
  }

  setForgetDrainTimeoutForTest(ms: number): void {
    this.forgetDrainTimeoutMs = Math.max(10, ms);
  }

  /** Re-enables v2 account loading upon a fresh explicit login. */
  allowAccount(ownerUid: bigint): void {
    if (ownerUid === 0n) return;
    this.forgottenAccounts.delete(ownerUid);
  }

  storeFor(ownerUid: bigint): SpiderV2Store | undefined {
    return this.runtimes.get(ownerUid)?.store;
  }

  isLeader(ownerUid: bigint): boolean {
    const rt = this.runtimes.get(ownerUid);
    return Boolean(rt && rt.isActiveLeader());
  }

  /** True when the account is open here, but this window does not own it or is still taking it over. */
  isStandbyOrAcquiringSync(ownerUid: bigint): boolean {
    if (ownerUid === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    return Boolean(rt && !rt.forgotten && rt.initialized && !rt.isActiveLeader());
  }

  /** True when this window could not take the account over although no other window owns it. */
  isAccountUnreadableSync(ownerUid: bigint): boolean {
    const rt = this.runtimes.get(ownerUid);
    return Boolean(rt && !rt.forgotten && rt.initialized && rt.leadershipState === 'standby'
      && !rt.lock.isHeldElsewhere());
  }

  /** False while the state is unknown: before the first load, while taking the account over, after a failed read. */
  isAccountLoadedSync(ownerUid: bigint): boolean {
    if (ownerUid === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    return Boolean(rt && !rt.forgotten && rt.initialized && rt.isStateFresh && rt.leadershipState !== 'acquiring');
  }

  /** Only the window that holds the account lock and has reread the disk may write the account's stores. */
  canWriteStores(ownerUid: bigint): boolean {
    const rt = this.runtimes.get(ownerUid);
    return Boolean(rt && !rt.forgotten && rt.canWriteStores && rt.lock.isLeader());
  }

  /** Rereads everything a window without the account lock knows. Does nothing in the window that owns the account. */
  async refreshStandbyState(ownerUid: bigint): Promise<void> {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized || rt.leadershipState !== 'standby') return;
    await rt.enqueue(async () => {
      if (rt.forgotten || rt.leadershipState !== 'standby') return;
      await this.loadStandbyLocked(rt);
    });
  }

  // ---- Runtime initialization & seamless v0.1.0 migration (Step 1.2 & 1.4) --------------------

  /** Must not be awaited inside `AccountRuntime.enqueue`, because it waits for work in the same queue. */
  async ensureAccountLoaded(ownerUid: bigint): Promise<AccountRuntime | undefined> {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid)) return undefined;
    let rt = this.runtimes.get(ownerUid);
    if (!rt || !rt.initialized || rt.forgotten) {
      let pending = this.initPromises.get(ownerUid);
      if (!pending) {
        pending = this.initAccountInternal(ownerUid).finally(() => {
          this.initPromises.delete(ownerUid);
        });
        this.initPromises.set(ownerUid, pending);
      }
      rt = await pending;
    }
    if (!rt || rt.forgotten || this.forgottenAccounts.has(ownerUid)) return undefined;
    await rt.handoverPromise;
    if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) return undefined;
    if (!rt.isStateFresh) await this.refreshStandbyState(ownerUid).catch(() => undefined);
    if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) return undefined;
    return rt;
  }

  private async initAccountInternal(ownerUid: bigint): Promise<AccountRuntime> {
    const store = new SpiderV2Store(ownerUid, this.archive, this.secureStore, wireChatId);
    if (this.crashHook) store.setCrashHook(this.crashHook);

    const lock: AccountCoreLock = new AccountCoreLock(ownerUid, this.lockProvider, (becameLeader) => {
      if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) return;
      if (becameLeader) {
        this.startTakeover(rt);
      } else {
        rt.leaveLeadership();
        this.transport.onLeadershipChanged?.(ownerUid, false);
      }
    });
    const rt = new AccountRuntime(ownerUid, store, () => BigInt(this.serverNowSeconds()), lock);
    if (this.forgottenAccounts.has(ownerUid)) {
      rt.forgotten = true;
      store.markForgotten();
      return rt;
    }
    this.runtimes.set(ownerUid, rt);
    this.attachSystemLifecycleListeners();

    await rt.enqueue(async () => {
      if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) return;
      if (await lock.acquireOrStandby()) {
        if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) {
          await lock.release().catch(() => undefined);
          return;
        }
        rt.leadershipState = 'acquiring';
        await this.takeOverLocked(rt);
      } else {
        if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) return;
        await this.loadStandbyLocked(rt).catch(() => undefined);
      }
      if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) {
        rt.leaveLeadership();
        await lock.release().catch(() => undefined);
        return;
      }
      rt.initialized = true;
      this.announceLeadership(rt);
    });
    if (rt.forgotten || this.forgottenAccounts.has(ownerUid)) {
      if (this.runtimes.get(ownerUid) === rt) this.runtimes.delete(ownerUid);
      rt.forgotten = true;
      rt.leaveLeadership();
      store.markForgotten();
      await store.wipePreKeysAndMemory().catch(() => undefined);
      await lock.release().catch(() => undefined);
      return rt;
    }
    // The lock can be granted while the standby state is still loading
    if (lock.isLeader()) this.startTakeover(rt);
    return rt;
  }

  private startTakeover(rt: AccountRuntime): void {
    if (rt.forgotten || !rt.initialized || rt.leadershipState !== 'standby') return;
    rt.leadershipState = 'acquiring';
    const handover = rt.enqueue(async () => {
      await this.takeOverLocked(rt);
      this.announceLeadership(rt);
    }).catch(() => undefined).finally(() => {
      if (rt.handoverPromise === handover) rt.handoverPromise = undefined;
    });
    rt.handoverPromise = handover;
  }

  private announceLeadership(rt: AccountRuntime): void {
    if (rt.isActiveLeader()) this.transport.onLeadershipChanged?.(rt.ownerUid, true);
  }

  /** Becomes the leader only after the whole state was reread and synchronized; otherwise gives the lock back. */
  private async takeOverLocked(rt: AccountRuntime): Promise<void> {
    const { ownerUid } = rt;
    try {
      rt.isStateFresh = false;
      await this.reloadStoresLocked(ownerUid);
      await this.archive.reloadAccount(ownerUid);
      await rt.store.reloadFromDisk();
      this.rebuildEngine(rt);
      rt.canWriteStores = true;
      // The own slot already wins over the shared one, so a failed move is simply retried on the next start
      await this.autoEngine.migrateAccount(ownerUid).catch(() => undefined);
      await this.securityPrefs.migrateAccount(ownerUid).catch(() => undefined);
      await this.transport.migrateAccountState?.(ownerUid).catch(() => undefined);
      await this.postLoadSyncRuntimeLocked(rt);
      if (rt.forgotten || !rt.lock.isLeader()) throw new Error('account lock lost');
      rt.isStateFresh = true;
      rt.leadershipState = 'leader';
      rt.lock.confirmTakeover();
    } catch {
      rt.leaveLeadership();
      await rt.lock.stepDownToStandby();
    }
  }

  private async loadStandbyLocked(rt: AccountRuntime): Promise<void> {
    try {
      await this.reloadStoresLocked(rt.ownerUid);
      await this.archive.loadAccountReadOnly(rt.ownerUid);
      await rt.store.reloadFromDisk(true);
      this.rebuildEngine(rt);
      rt.hasCodeNotice = rt.store.getMeta('code_notice') === '1';
      this.indexEpochsReadOnly(rt);
      rt.isStateFresh = true;
    } catch (err) {
      rt.isStateFresh = false;
      throw err;
    }
  }

  private async reloadStoresLocked(ownerUid: bigint): Promise<void> {
    await this.autoEngine.reload({ ownerUid });
    await this.securityPrefs.reload({ ownerUid });
    await this.transport.reloadAccountState?.(ownerUid);
  }

  private rebuildEngine(rt: AccountRuntime): void {
    const savedTime = Number(rt.store.getMeta('last_server_time'));
    if (savedTime >= MIN_VALID_UNIX && Number.isFinite(savedTime) && savedTime > this.persistedServerTimeSec) {
      this.persistedServerTimeSec = savedTime;
    }
    rt.engine = new SpiderV2Engine(rt.ownerUid, rt.store, () => BigInt(this.serverNowSeconds()));
  }

  private indexEpochsReadOnly(rt: AccountRuntime): void {
    rt.epochToDialog.clear();
    for (const wCid of rt.store.listChatIds()) {
      const dialogId = rt.store.resolveDialogIdForWireChat(wCid);
      if (dialogId === 0n) continue;
      const cs = rt.engine.chat(wCid);
      for (const epHex of cs.epochs.keys()) {
        rt.epochToDialog.set(epHex, dialogId);
      }
    }
  }

  private async postLoadSyncRuntimeLocked(rt: AccountRuntime): Promise<void> {
    const hadDeviceBefore = rt.store.loadDeviceMeta() !== undefined;
    const legacyId = this.autoEngine.getIdentity(rt.ownerUid);
    if (!hadDeviceBefore && legacyId) {
      rt.engine.ensureInitialized(legacyId.bundle.deviceId, {
        publicKey: legacyId.bundle.ed25519,
        privateKey: legacyId.ed25519Private,
      });
      await this.flushOrReload(rt);
      await rt.store.putMeta('code_notice', '1');
      rt.hasCodeNotice = true;
    } else {
      rt.engine.ensureInitialized(legacyId?.bundle.deviceId);
      await this.flushOrReload(rt);
      rt.hasCodeNotice = rt.store.getMeta('code_notice') === '1';
    }

    // If the active pre-key secret was corrupt or missing on disk, rotate immediately to a fresh pre-key (B16)
    const curPkId = rt.engine.deviceState().currentPreKeyId;
    const curPkRaw = rt.store.loadPreKey(curPkId);
    if (!curPkRaw || !decodePreKeySecret(curPkRaw)) {
      rt.engine.maybeRotatePreKey(true);
      await this.flushOrReload(rt);
    }

    // Sweep any unreferenced DPAPI pre-key files left behind by a prior crash or locked unlink
    await rt.store.sweepOrphanPreKeys(new Set(rt.engine.deviceState().preKeys.keys()));

    if (rt.store.getMeta('v1_migrated') !== '1') {
      await this.migrateExistingV1ChatsLocked(rt);
      await rt.store.putMeta('v1_migrated', '1');
    }

    rt.epochToDialog.clear();
    rt.pendingAdminCheckControls.clear();
    for (const heldDialogId of rt.store.listHeldAdminDialogIds()) {
      const held = rt.store.loadHeldAdminControls(heldDialogId);
      if (held.length > 0) {
        rt.pendingAdminCheckControls.set(heldDialogId.toString(), held);
      }
    }
    rt.tgPendingKeyPackets.clear();
    for (const tgDialogId of rt.store.listTgPendingKeyDialogIds()) {
      const pkts = rt.store.loadTgPendingKeyPackets(tgDialogId);
      if (pkts.length > 0) {
        rt.tgPendingKeyPackets.set(tgDialogId.toString(), pkts);
      }
    }
    const clearPlainDialogs: bigint[] = [];
    for (const wCid of rt.store.listChatIds()) {
      const dialogId = rt.store.resolveDialogIdForWireChat(wCid);
      const cs = rt.engine.chat(wCid);
      if (dialogId !== 0n) {
        if (!cs.hasTrustTail) {
          const v1Peers = this.autoEngine.exportV1PeersForMigration(rt.ownerUid, dialogId);
          if (rt.engine.rebuildTrustFromV1IfLegacy(wCid, v1Peers)) {
            await this.flushOrReload(rt);
          }
        }
        if (cs.protocolVersion >= 2 && cs.epochs.size === 0) {
          await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, true);
        }
        const activeEp = rt.engine.activeSendEpoch(wCid);
        if (activeEp) {
          await this.recordSendableEpochSeqLocked(rt, wCid, activeEp.epochSeq);
          clearPlainDialogs.push(dialogId);
        }
        for (const epHex of cs.epochs.keys()) {
          rt.epochToDialog.set(epHex, dialogId);
        }
      }
    }

    if (!legacyId) {
      const ds = rt.engine.deviceState();
      await this.autoEngine.ensureIdentity(rt.ownerUid, {
        deviceId: ds.deviceId,
        ed25519Public: ds.ed25519Pub,
        ed25519Private: ds.ed25519Priv,
      });
    }
    for (const d of clearPlainDialogs) {
      await this.autoEngine.clearPlainOk(rt.ownerUid, d);
    }
    await this.keyStore.pruneExpired(rt.ownerUid);
  }

  private async migrateExistingV1ChatsLocked(rt: AccountRuntime): Promise<void> {
    const dialogs = new Set<bigint>();
    for (const d of this.keyStore.listChats(rt.ownerUid)) dialogs.add(d);
    for (const d of this.autoEngine.listEnabledDialogs(rt.ownerUid)) dialogs.add(d);
    for (const dialogId of dialogs) {
      await this.migrateSingleChatLocked(rt, dialogId);
    }
  }

  private async migrateSingleChatLocked(rt: AccountRuntime, dialogId: bigint): Promise<void> {
    if (dialogId === 0n) return;
    const wCid = wireChatId(rt.ownerUid, dialogId);
    await rt.store.rememberDialogMapping(wCid, dialogId);
    const peers = this.autoEngine.exportV1PeersForMigration(rt.ownerUid, dialogId);
    const confirm = dialogId > 0n && this.securityPrefs.effectiveConfirmNewDevices(rt.ownerUid, dialogId);
    const v1Keys = this.keyStore.keysForChat(rt.ownerUid, dialogId);
    if (v1Keys.length === 0) {
      const cs = rt.engine.chat(wCid);
      cs.confirmNewDevices = confirm;
      for (const p of peers) {
        const pk = `${p.userId}:${p.deviceId}`;
        if (!cs.knownDevices.has(pk)) {
          cs.knownDevices.set(pk, p);
        }
      }
      rt.store.commitBatch('chat_migrate_empty', 'NORMAL', [
        { type: 'saveChatMeta', chatId: wCid, data: encodeChatState(cs) },
      ]);
      await this.flushOrReload(rt);
    } else {
      for (let i = 0; i < v1Keys.length; i++) {
        const k = v1Keys[i];
        // CRITICAL (Памятка п. 1): pass k.aeadKey, NEVER k.secret!
        rt.engine.initV1Chat(wCid, k.keyId, k.aeadKey, i === 0 ? peers : undefined, confirm);
      }
      await this.flushOrReload(rt);
    }
  }

  async noteV1ChatKey(ownerUid: bigint, dialogId: bigint, keyId: number, aeadKey: Uint8Array): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const wCid = wireChatId(ownerUid, dialogId);
      await rt.store.rememberDialogMapping(wCid, dialogId);
      const confirm = dialogId > 0n && this.securityPrefs.effectiveConfirmNewDevices(ownerUid, dialogId);
      rt.engine.initV1Chat(wCid, keyId, aeadKey, this.autoEngine.exportV1PeersForMigration(ownerUid, dialogId), confirm);
      await this.flushOrReload(rt);
    });
  }

  private async flushOrReload(rt: AccountRuntime): Promise<void> {
    try {
      await rt.store.flushPendingCommits();
    } catch (err) {
      // On commit failure / crash hook, reload exact disk state so RAM never drifts ahead of disk
      await rt.store.reloadFromDisk().catch(() => undefined);
      this.rebuildEngine(rt);
      this.indexEpochsReadOnly(rt);
      throw err;
    }
  }

  // ---- Synchronous read queries (over loaded RAM cache) ---------------------------------------

  deviceStateSync(ownerUid: bigint): V2DeviceState | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    try {
      return rt.engine.deviceState();
    } catch {
      return undefined;
    }
  }

  buildAnnounceSync(ownerUid: bigint, dialogId: bigint, needEpoch = false): string | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    try {
      return rt.engine.buildAnnounce(wireChatId(ownerUid, dialogId), needEpoch);
    } catch {
      return undefined;
    }
  }

  myFullCodeSync(ownerUid: bigint): string | undefined {
    const d = this.deviceStateSync(ownerUid);
    return d ? v2FullSafetyCode24(d.ed25519Pub) : undefined;
  }

  hasCodeFormatNoticeSync(ownerUid: bigint): boolean {
    return Boolean(this.runtimes.get(ownerUid)?.hasCodeNotice);
  }

  isV2ChatSync(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return false;
    return !rt.engine.canSendV1(wireChatId(ownerUid, dialogId));
  }

  hasLiveV2EpochsSync(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return false;
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    return cs.protocolVersion >= 2 && cs.epochs.size > 0;
  }

  /**
   * True when an incoming v1 control packet from `senderUid` genuinely indicates the peer
   * still runs an older build after our static v1 KEM pair was erased.
   */
  shouldWarnLegacyV1PeerSync(ownerUid: bigint, dialogId: bigint, senderUid: bigint, msgDateSec: number): boolean {
    if (ownerUid === 0n || dialogId === 0n || senderUid <= 0n || senderUid === ownerUid) return false;
    if (!this.isAccountLoadedSync(ownerUid)) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt) return false;
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    if (cs.epochs.size > 0 || cs.maxEpochSeq > 0) return false;
    for (const p of cs.knownDevices.values()) {
      if (p.userId === senderUid && p.capsLevel >= CAPS_LEVEL_V2) {
        return false;
      }
    }
    if (cs.knownDevices.size > 0 && cs.v2UpgradedAt > 0n && msgDateSec > 0 && BigInt(msgDateSec) < cs.v2UpgradedAt) {
      return false;
    }
    return true;
  }

  hasSendableV2EpochSync(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    const cs = rt.engine.chat(wCid);
    if (cs.protocolVersion < 2 || rt.engine.usersInDoubt(wCid).length > 0) return false;
    return rt.engine.activeSendEpoch(wCid) !== undefined;
  }

  hasPendingKeyPacketsSync(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    const cs = rt.engine.chat(wCid);
    return cs.protocolVersion >= 2 && rt.engine.pendingEpochPackets(wCid).length > 0;
  }

  v2UpgradedAtSync(ownerUid: bigint, dialogId: bigint): number {
    if (ownerUid === 0n || dialogId === 0n) return 0;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return 0;
    return Number(rt.engine.chat(wireChatId(ownerUid, dialogId)).v2UpgradedAt);
  }

  hasTrustedOtherUserDeviceSync(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    if (dialogId === ownerUid) return true; // Saved Messages
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return false;
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    for (const p of cs.knownDevices.values()) {
      if (p.userId !== ownerUid && p.trusted && !p.rejected && !cs.excludedUsers.has(p.userId)) {
        return true;
      }
    }
    return false;
  }

  listV2DialogsSync(ownerUid: bigint): bigint[] {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return [];
    const out: bigint[] = [];
    for (const wCid of rt.store.listChatIds()) {
      const cs = rt.engine.chat(wCid);
      if (cs.epochs.size > 0 || cs.protocolVersion >= 2) {
        const d = rt.store.resolveDialogIdForWireChat(wCid);
        if (d !== 0n) out.push(d);
      }
    }
    return out;
  }

  relayBoxesForDialogSync(ownerUid: bigint, dialogId: bigint): V2RelayBox[] {
    if (ownerUid === 0n || dialogId === 0n) return [];
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return [];
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    const out: V2RelayBox[] = [];
    for (const ep of cs.epochs.values()) {
      out.push({
        epochHex: toHex(ep.epochId),
        epochSeq: ep.epochSeq,
        createdAt: Number(ep.createdAt),
        relayKey: ep.relayKey.slice(),
        relayItemKey: ep.relayItemKey.slice(),
      });
    }
    out.sort((a, b) => (b.epochSeq - a.epochSeq) || (b.createdAt - a.createdAt));
    return out;
  }

  activeSendRelayBoxSync(ownerUid: bigint, dialogId: bigint): V2RelayBox | undefined {
    if (ownerUid === 0n || dialogId === 0n) return undefined;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const ep = rt.engine.activeSendEpoch(wireChatId(ownerUid, dialogId));
    if (ep) {
      return {
        epochHex: toHex(ep.epochId),
        epochSeq: ep.epochSeq,
        createdAt: Number(ep.createdAt),
        relayKey: ep.relayKey.slice(),
        relayItemKey: ep.relayItemKey.slice(),
      };
    }
    const all = this.relayBoxesForDialogSync(ownerUid, dialogId);
    return all[0];
  }

  listDevicesSync(ownerUid: bigint, dialogId: bigint): Array<{
    userId: bigint;
    deviceId: bigint;
    trusted: boolean;
    rejected: boolean;
    verified: boolean;
  }> {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return [];
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    return Array.from(cs.knownDevices.values()).map((p) => ({
      userId: p.userId,
      deviceId: p.deviceId,
      trusted: p.trusted,
      rejected: p.rejected,
      verified: p.verified,
    }));
  }

  listVerifiedDevicesForBackupSync(
    ownerUid: bigint,
    dialogId: bigint,
  ): Array<{ userId: bigint; deviceId: bigint; ed25519Public: Uint8Array; code: string }> {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return [];
    const st = rt.engine.chat(wireChatId(ownerUid, dialogId));
    const out: Array<{ userId: bigint; deviceId: bigint; ed25519Public: Uint8Array; code: string }> = [];
    for (const p of st.knownDevices.values()) {
      if (!p.verified || p.rejected) continue;
      out.push({
        userId: p.userId,
        deviceId: p.deviceId,
        ed25519Public: p.ed25519Pub.slice(),
        code: v2SafetyCode16(p.ed25519Pub),
      });
    }
    return out;
  }

  private verifiedBackupMetaKey(dialogId: bigint): string {
    return `verified_bk:${dialogId.toString()}`;
  }

  private readRestoredVerifiedMap(rt: AccountRuntime, dialogId: bigint): Record<string, string> {
    const raw = rt.store.getMeta(this.verifiedBackupMetaKey(dialogId));
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, string> : {};
    } catch {
      return {};
    }
  }

  private applyRestoredVerifiedIfMatchedLocked(rt: AccountRuntime, dialogId: bigint, wCid: bigint): boolean {
    const map = this.readRestoredVerifiedMap(rt, dialogId);
    const keys = Object.keys(map);
    if (keys.length === 0) return false;
    let changed = false;
    const st = rt.engine.chat(wCid);
    for (const dk of keys) {
      const p = st.knownDevices.get(dk);
      if (!p || p.verified || p.rejected) continue;
      const expected = fromBase64(map[dk]);
      if (expected.length > 0 && bytesEqual(p.ed25519Pub, expected)) {
        if (rt.engine.setDeviceVerified(wCid, p.userId, p.deviceId, true, expected)) {
          changed = true;
        }
      }
    }
    return changed;
  }

  async setDeviceVerified(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    verified: boolean,
    expectedEd25519?: Uint8Array,
  ): Promise<boolean> {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    let ok = false;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      if (!rt.engine.setDeviceVerified(wCid, userId, deviceId, verified, expectedEd25519)) return;
      await this.flushOrReload(rt);
      ok = true;
    });
    if (ok) this.transport.onV2StateChanged?.(ownerUid, dialogId);
    return ok;
  }

  /** Stores an Ed25519-bound verification mark from backup and applies it now or upon future ANNOUNCE_V2 (B19/A22). */
  async restoreVerifiedDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Public: Uint8Array,
  ): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || userId <= 0n || deviceId === 0n || ed25519Public.length === 0) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    const wCid = wireChatId(ownerUid, dialogId);
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const map = this.readRestoredVerifiedMap(rt, dialogId);
      const dk = `${userId}:${deviceId}`;
      map[dk] = toBase64(ed25519Public);
      await rt.store.putMeta(this.verifiedBackupMetaKey(dialogId), JSON.stringify(map));
      if (rt.engine.setDeviceVerified(wCid, userId, deviceId, true, ed25519Public)) {
        await this.flushOrReload(rt);
      }
    });
  }

  /** Builds UI device views for a v2 chat strictly from the v2 engine state (R5). */
  listDeviceViewsSync(ownerUid: bigint, dialogId: bigint): DeviceInfoView[] {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return [];
    const ds = rt.engine.deviceState();
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    const out: DeviceInfoView[] = [{
      deviceKey: `${ds.ownerUid}:${ds.deviceId}`,
      userId: ds.ownerUid,
      deviceId: ds.deviceId,
      code: v2SafetyCode16(ds.ed25519Pub),
      fullCode: v2FullSafetyCode24(ds.ed25519Pub),
      isSelf: true,
      state: DEVICE_STATE_TRUSTED,
      verified: true,
      firstSeen: 0n,
    }];
    for (const p of cs.knownDevices.values()) {
      if (p.userId === ds.ownerUid && p.deviceId === ds.deviceId) continue;
      if (cs.excludedUsers.has(p.userId)) continue;
      const state = p.rejected
        ? DEVICE_STATE_REJECTED
        : p.trusted
          ? DEVICE_STATE_TRUSTED
          : DEVICE_STATE_PENDING;
      out.push({
        deviceKey: `${p.userId}:${p.deviceId}`,
        userId: p.userId,
        deviceId: p.deviceId,
        code: v2SafetyCode16(p.ed25519Pub),
        fullCode: v2FullSafetyCode24(p.ed25519Pub),
        isSelf: false,
        state,
        verified: p.verified,
        firstSeen: p.firstSeenAt,
        unsaid: state === DEVICE_STATE_PENDING && rt.engine.isUserUnsaid(cs.chatId, p.userId),
      });
    }
    return out;
  }

  /** Single authoritative trust check for relay items in a v2 chat (R5). */
  getDeviceTrustStateSync(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
  ): 'self' | 'trusted' | 'pending' | 'rejected' | 'excluded' | 'unknown' {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return 'unknown';
    const ds = rt.engine.deviceState();
    if (userId === ds.ownerUid && deviceId === ds.deviceId) return 'self';
    const wCid = wireChatId(ownerUid, dialogId);
    const cs = rt.engine.chat(wCid);
    if (cs.excludedUsers.has(userId)) return 'excluded';
    const k = `${userId}:${deviceId}`;
    const peer = cs.knownDevices.get(k);
    if (peer) {
      if (peer.rejected) return 'rejected';
      return peer.trusted && !rt.engine.usersInDoubt(wCid).includes(userId) ? 'trusted' : 'pending';
    }
    const dec = cs.decisions.get(k);
    if (dec && dec.verdict === VERDICT_REJECT) return 'rejected';
    return 'unknown';
  }

  getPinnedEd25519Sync(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): Uint8Array | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const d = rt.engine.deviceState();
    if (userId === d.ownerUid && deviceId === d.deviceId) return d.ed25519Pub.slice();
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    const peer = cs.knownDevices.get(`${userId}:${deviceId}`);
    return peer ? peer.ed25519Pub.slice() : undefined;
  }

  /** Step 0 fix #2: highest observed v2 epochSeq when recording temporary plainOk wait consent. */
  currentEpochSeqForPlainConsentSync(ownerUid: bigint, dialogId: bigint): number {
    if (ownerUid === 0n || dialogId === 0n) return 0;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return 0;
    const wCid = wireChatId(ownerUid, dialogId);
    const cs = rt.engine.chat(wCid);
    const stored = Number(rt.store.getMeta(`${META_SENDABLE_SEQ_PREFIX}${wCid.toString()}`) ?? '0');
    return Math.max(cs.maxEpochSeq, Number.isFinite(stored) ? stored : 0);
  }

  /**
   * Step 0 fix #2 + fail-closed startup & standby rule:
   * Returns true if temporary plainOk consent is invalidated by a current/past v2 epoch,
   * OR before v2 finishes loading, OR in a standby window ("unknown" -> never allow plain consent).
   */
  isPlainConsentInvalidatedSync(ownerUid: bigint, dialogId: bigint, plainOkV2Seq: number): boolean {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized || !rt.isActiveLeader()) return true;
    const wCid = wireChatId(ownerUid, dialogId);
    const cs = rt.engine.chat(wCid);
    const active = rt.engine.activeSendEpoch(wCid);
    if (active) {
      return true;
    }
    if (plainOkV2Seq < 0 && (cs.epochs.size > 0 || cs.seenEpochIds.size > 0 || cs.maxEpochSeq > 0)) {
      return true;
    }
    const stored = Number(rt.store.getMeta(`${META_SENDABLE_SEQ_PREFIX}${wCid.toString()}`) ?? '0');
    return Number.isFinite(stored) && stored > 0 && (plainOkV2Seq < 0 || stored > plainOkV2Seq);
  }

  upgradeStatusSync(ownerUid: bigint, dialogId: bigint): V2UpgradeStatus {
    const empty: V2UpgradeStatus = {
      onV2: false,
      v2ReadySince: 0,
      daysUntilV2: 0,
      activeEpochCreated: 0,
      waitingPeers: [],
      showCodeFormatNotice: false,
    };
    if (ownerUid === 0n || dialogId === 0n) return empty;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return empty;
    const wCid = wireChatId(ownerUid, dialogId);
    const now = this.serverNowSeconds();
    const cs = rt.engine.chat(wCid);
    if (cs.protocolVersion >= 2) {
      const ep = rt.engine.activeSendEpoch(wCid);
      return {
        onV2: true,
        v2ReadySince: Number(cs.v2ReadySince),
        daysUntilV2: 0,
        activeEpochCreated: ep ? Number(ep.createdAt) : 0,
        waitingPeers: [],
        showCodeFormatNotice: rt.hasCodeNotice,
      };
    }
    const waiting: V2WaitingPeer[] = [];
    for (const p of cs.knownDevices.values()) {
      if (!p.trusted || p.rejected) continue;
      const hasPk = p.highestPreKeyId > 0 && Boolean(p.x25519Pub) && Boolean(p.mlkemPub);
      if (p.capsLevel < CAPS_LEVEL_V2 || !hasPk) {
        const ageSec = p.firstSeenAt > 0n ? Math.max(0, now - Number(p.firstSeenAt)) : 0;
        const silent = ageSec >= Number(SILENT_DEVICE_PATIENCE_SECONDS);
        const days = Math.floor(ageSec / 86400);
        waiting.push({
          deviceKey: `${p.userId}:${p.deviceId}`,
          userId: p.userId,
          deviceId: p.deviceId,
          code: v2SafetyCode16(p.ed25519Pub),
          missingPreKey: p.capsLevel >= CAPS_LEVEL_V2 && !hasPk,
          silentOver10Days: silent,
          silentDays: days,
        });
      }
    }
    let daysLeft = 0;
    if (waiting.length === 0 && cs.v2ReadySince > 0n) {
      const rem = Math.max(0, (Number(cs.v2ReadySince) + Number(V2_UPGRADE_GRACE_SECONDS)) - now);
      daysLeft = Math.floor((rem + 86399) / 86400);
    }
    return {
      onV2: false,
      v2ReadySince: Number(cs.v2ReadySince),
      daysUntilV2: daysLeft,
      activeEpochCreated: 0,
      waitingPeers: waiting,
      showCodeFormatNotice: rt.hasCodeNotice,
    };
  }

  // ---- Step 0 fix #1: clean epoch recovery & deterministic SHA-256 leader stagger -------------

  private hasTrustedV2PeerWithPreKey(cs: V2ChatState, ownerUid: bigint, isSelfChat: boolean): boolean {
    if (isSelfChat) return true;
    for (const p of cs.knownDevices.values()) {
      if (!p.trusted || p.rejected || cs.excludedUsers.has(p.userId)) continue;
      if (p.userId === ownerUid) continue;
      if (p.capsLevel >= CAPS_LEVEL_V2 && p.highestPreKeyId > 0 && p.x25519Pub && p.mlkemPub) {
        return true;
      }
    }
    return false;
  }

  private epochRefreshLeaderRank(rt: AccountRuntime, wCid: bigint, cs: V2ChatState): number {
    const me = rt.engine.deviceState();
    const myScore = leaderScoreBytes(wCid, cs.maxEpochSeq, me.ownerUid, me.deviceId);
    let rank = 0;
    for (const p of cs.knownDevices.values()) {
      if (!p.trusted || p.rejected) continue;
      if (p.userId === me.ownerUid && p.deviceId === me.deviceId) continue;
      if (p.capsLevel < CAPS_LEVEL_V2 || p.highestPreKeyId <= 0 || !p.x25519Pub || !p.mlkemPub) continue;
      const peerScore = leaderScoreBytes(wCid, cs.maxEpochSeq, p.userId, p.deviceId);
      if (compareBytesUnsigned(peerScore, myScore) < 0) {
        rank++;
      }
    }
    return rank;
  }

  private scheduleStaggeredEpochRefresh(rt: AccountRuntime, dialogId: bigint, wCid: bigint, delayMs: number): void {
    const key = dialogId.toString();
    if (rt.forgotten || rt.scheduledEpochRefresh.has(key)) return;
    const timer = setTimeout(() => {
      rt.scheduledEpochRefresh.delete(key);
      if (!rt.isActiveLeader()) return;
      void this.runStaggeredEpochRefresh(rt, dialogId, wCid);
    }, delayMs);
    rt.scheduledEpochRefresh.set(key, timer);
  }

  private async runStaggeredEpochRefresh(rt: AccountRuntime, dialogId: bigint, wCid: bigint): Promise<void> {
    const outbox: PendingOutboxDispatch[] = [];
    let sendableSeq = 0;
    let created = false;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      if (rt.engine.hasSendableOrPendingCleanEpoch(wCid)) return;
      created = await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, true, outbox);
      const active = rt.engine.activeSendEpoch(wCid);
      if (active) {
        await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
        sendableSeq = active.epochSeq;
      }
    });
    for (const d of outbox) {
      await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, undefined);
    }
    if (sendableSeq > 0) {
      await this.notifySendableEpochReady(rt, dialogId, sendableSeq);
    } else if (created) {
      this.transport.onV2StateChanged?.(rt.ownerUid, dialogId);
    }
  }

  private async maybeEnsureSendableEpochLocked(
    rt: AccountRuntime,
    dialogId: bigint,
    wCid: bigint,
    immediate: boolean,
    outboxOut?: PendingOutboxDispatch[],
  ): Promise<boolean> {
    const cs = rt.engine.chat(wCid);
    if (cs.protocolVersion < 2 || rt.engine.hasSendableOrPendingCleanEpoch(wCid)) {
      return false;
    }
    const isSelfChat = dialogId === rt.ownerUid;
    if (!this.autoEngine.isAutoEnabled(rt.ownerUid, dialogId) || !this.hasTrustedV2PeerWithPreKey(cs, rt.ownerUid, isSelfChat)) {
      return false;
    }
    const nowMs = monotonicMs();
    const dKey = dialogId.toString();
    if (!immediate) {
      const lastFail = rt.lastAutoEpochRefreshFailMs.get(dKey);
      if (lastFail !== undefined && nowMs - lastFail < EPOCH_AUTO_REFRESH_FAIL_COOLDOWN_MS) {
        return false;
      }
      const rank = this.epochRefreshLeaderRank(rt, wCid, cs);
      if (rank > 0) {
        const delay = Math.min(EPOCH_REFRESH_LEADER_MAX_DELAY_MS, rank * EPOCH_REFRESH_LEADER_STEP_MS);
        this.scheduleStaggeredEpochRefresh(rt, dialogId, wCid, delay);
        return false;
      }
    }
    const isInitialEpoch = cs.epochs.size === 0;
    const rr = rt.engine.rotateEpoch(wCid, isInitialEpoch, isSelfChat);
    if (!rr.ok || !rr.epochId) {
      rt.lastAutoEpochRefreshFailMs.set(dKey, nowMs);
      return false;
    }
    await this.flushOrReload(rt);
    rt.lastAutoEpochRefreshFailMs.delete(dKey);
    rt.epochToDialog.set(toHex(rr.epochId), dialogId);
    if (outboxOut && rr.packets.length > 0) {
      outboxOut.push({ dialogId, wireChatId: wCid, epochId: rr.epochId, packets: rr.packets });
    }
    const active = rt.engine.activeSendEpoch(wCid);
    if (active) {
      await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
    }
    return true;
  }

  /** Step 0 fix #1: Explicit send prepares a clean sendable epoch immediately if missing/expired. */
  async ensureEpochForSend(ownerUid: bigint, dialogId: bigint): Promise<EpochSendReady> {
    if (ownerUid === 0n || dialogId === 0n) return 'NO_KEY';
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || rt.forgotten) return 'NO_KEY';
    if (!rt.isActiveLeader()) {
      return this.hasSendableV2EpochSync(ownerUid, dialogId) ? 'SENDABLE' : 'NO_KEY';
    }
    const wCid = wireChatId(ownerUid, dialogId);
    const outbox: PendingOutboxDispatch[] = [];
    let sendableSeq = 0;
    let hasPendingClean = false;
    let earlyResult: EpochSendReady | undefined;

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) {
        earlyResult = 'NO_KEY';
        return;
      }
      const cs = rt.engine.chat(wCid);
      if (cs.protocolVersion < 2) {
        earlyResult = 'NO_KEY';
        return;
      }
      if (rt.engine.usersInDoubt(wCid).length > 0) {
        earlyResult = 'MEMBER_CHECK';
        return;
      }
      const active = rt.engine.activeSendEpoch(wCid);
      if (active) {
        earlyResult = 'SENDABLE';
        return;
      }
      if (rt.engine.hasSendableOrPendingCleanEpoch(wCid)) {
        hasPendingClean = true;
      } else if (await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, true)) {
        const after = rt.engine.activeSendEpoch(wCid);
        if (after) {
          await this.recordSendableEpochSeqLocked(rt, wCid, after.epochSeq);
          sendableSeq = after.epochSeq;
        } else if (rt.engine.hasSendableOrPendingCleanEpoch(wCid)) {
          hasPendingClean = true;
        }
      }
      if (hasPendingClean) {
        for (const ob of rt.engine.pendingEpochPackets(wCid)) {
          outbox.push({ dialogId, wireChatId: wCid, epochId: ob.epochId, packets: ob.packets });
        }
      }
    });

    if (earlyResult === 'MEMBER_CHECK') void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
    if (earlyResult) return earlyResult;
    if (sendableSeq > 0) {
      await this.notifySendableEpochReady(rt, dialogId, sendableSeq);
      return 'SENDABLE';
    }
    if (outbox.length > 0) {
      // Dispatch asynchronously so blocked send returns KEYS_PENDING immediately and auto-retries when confirmed
      void (async () => {
        for (const d of outbox) {
          await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, undefined);
        }
      })();
    }
    return hasPendingClean ? 'KEYS_PENDING' : 'NO_KEY';
  }

  private async recordSendableEpochSeqLocked(rt: AccountRuntime, wCid: bigint, epochSeq: number): Promise<void> {
    if (epochSeq <= 0) return;
    const key = `${META_SENDABLE_SEQ_PREFIX}${wCid.toString()}`;
    const prev = Number(rt.store.getMeta(key) ?? '0');
    if (!Number.isFinite(prev) || epochSeq > prev) {
      await rt.store.putMeta(key, String(epochSeq));
    }
  }

  private async notifySendableEpochReady(rt: AccountRuntime, dialogId: bigint, epochSeq: number): Promise<void> {
    if (rt.forgotten || dialogId === 0n) return;
    await this.autoEngine.clearPlainOk(rt.ownerUid, dialogId);
    this.transport.onSendableEpochReady?.(rt.ownerUid, dialogId, epochSeq);
    this.transport.onV2StateChanged?.(rt.ownerUid, dialogId);
  }

  // ---- Sync lifecycle, multi-pass deep catch-up & exact markSynced() gating -------------------

  onTelegramDisconnected(ownerUid: bigint): void {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten) return;
    rt.syncGeneration++;
    rt.syncEpochStartedAtSec = this.serverNowSeconds();
    rt.telegramSynced = false;
    rt.telegramSyncedGen = 0;
    rt.telegramSyncedAtSec = 0;
    rt.telegramSyncedMonoSec = 0;
    rt.telegramCatchupRunning = false;
    rt.telegramCatchupPromise = undefined;
    if (rt.catchupRetryTimer !== undefined) {
      clearTimeout(rt.catchupRetryTimer);
      rt.catchupRetryTimer = undefined;
    }
    rt.catchupRetryAttempt = 0;
    rt.relaySynced = false;
    rt.relaySyncedGen = 0;
    rt.relaySyncedAtSec = 0;
    rt.relaySyncedMonoSec = 0;
    rt.catchupTopSweptGen.clear();
  }

  async onTelegramConnected(ownerUid: bigint, serverTimeSec?: number): Promise<void> {
    if (serverTimeSec !== undefined) this.noteServerTime(serverTimeSec);
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;

    const now = this.serverNowSeconds();
    if (rt.syncEpochStartedAtSec === 0 || !rt.telegramSynced || rt.telegramSyncedGen !== rt.syncGeneration) {
      rt.syncEpochStartedAtSec = now;
    }
    if (!rt.relaySynced || rt.relaySyncedGen !== rt.syncGeneration) {
      this.transport.wakeRelay();
    }
    await this.retryPendingOutboxAndMissingEpochs(rt);
    const toAsk = new Set<bigint>(this.autoEngine.dialogsInDoubt(ownerUid));
    for (const wCid of rt.store.listChatIds()) {
      if (rt.engine.usersInDoubt(wCid).length > 0) toAsk.add(rt.store.resolveDialogIdForWireChat(wCid));
    }
    for (const dk of Array.from(rt.pendingAdminCheckControls.keys())) {
      const heldDialogId = BigInt(dk);
      toAsk.add(heldDialogId);
      void this.transport.refreshGroupAdmins?.(ownerUid, heldDialogId).catch(() => false);
      await this.replayHeld(rt, heldDialogId);
    }
    for (const dialogId of toAsk) {
      void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
    }
    await this.onTelegramSynced(ownerUid);
  }

  private async retryPendingOutboxAndMissingEpochs(rt: AccountRuntime): Promise<void> {
    if (!rt.isActiveLeader()) return;
    const outbox: PendingOutboxDispatch[] = [];
    const tgRetry: Array<{ dialogId: bigint; wCid: bigint; item: V2TgPendingKeyPacket }> = [];
    const nowSec = this.serverNowSeconds();
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      for (const wCid of rt.store.listChatIds()) {
        const dialogId = rt.store.resolveDialogIdForWireChat(wCid);
        if (dialogId === 0n) continue;
        await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, false);
        for (const ob of rt.engine.pendingEpochPackets(wCid)) {
          outbox.push({ dialogId, wireChatId: wCid, epochId: ob.epochId, packets: ob.packets });
        }
      }
      // Also collect Telegram-unconfirmed packets whose epoch is still current & unexpired (R8)
      for (const [dk, list] of Array.from(rt.tgPendingKeyPackets.entries())) {
        let dialogId = 0n;
        try {
          dialogId = BigInt(dk);
        } catch {
          continue;
        }
        const wCid = wireChatId(rt.ownerUid, dialogId);
        const cs = rt.engine.chat(wCid);
        const active = rt.engine.activeSendEpoch(wCid);
        const kept: V2TgPendingKeyPacket[] = [];
        for (const item of list) {
          const ep = cs.epochs.get(item.epochHex);
          const expired = nowSec - item.createdAt >= 30 * 86400;
          const superseded = active !== undefined && active.epochSeq > item.epochSeq;
          if (!ep || expired || superseded) continue;
          kept.push(item);
          tgRetry.push({ dialogId, wCid, item });
        }
        if (kept.length !== list.length) {
          if (kept.length > 0) rt.tgPendingKeyPackets.set(dk, kept);
          else rt.tgPendingKeyPackets.delete(dk);
          await rt.store.saveTgPendingKeyPackets(dialogId, kept);
        }
      }
    });
    const dispatchedWires = new Set<string>();
    for (const d of outbox) {
      for (const pkt of d.packets) dispatchedWires.add(pkt);
      await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, undefined);
    }
    for (const entry of tgRetry) {
      if (dispatchedWires.has(entry.item.wire) || !rt.isActiveLeader()) continue;
      const epBytes = fromHex(entry.item.epochHex);
      if (!epBytes) continue;
      await this.trySendSingleEpochPacketTelegram(rt, entry.dialogId, entry.wCid, epBytes, entry.item.wire);
    }
  }

  async onTelegramSynced(ownerUid: bigint, serverTimeSec?: number): Promise<void> {
    if (serverTimeSec !== undefined) this.noteServerTime(serverTimeSec);
    if (this.transport.isTelegramConnected && !this.transport.isTelegramConnected()) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;

    const now = this.serverNowSeconds();
    const mono = monotonicSec();
    const lastSync = Number(rt.engine.deviceState().lastSyncedAt);
    const tgFreshForGen = rt.telegramSynced
      && rt.telegramSyncedGen === rt.syncGeneration
      && rt.telegramSyncedAtSec > 0
      && (now - rt.telegramSyncedAtSec <= SYNC_FRESHNESS_MAX_SEC)
      && (mono - rt.telegramSyncedMonoSec <= SYNC_FRESHNESS_MAX_SEC);
    const relayFreshForGen = rt.relaySynced
      && rt.relaySyncedGen === rt.syncGeneration
      && rt.relaySyncedAtSec > 0
      && (now - rt.relaySyncedAtSec <= SYNC_FRESHNESS_MAX_SEC)
      && (mono - rt.relaySyncedMonoSec <= SYNC_FRESHNESS_MAX_SEC);
    const hasPendingCursors = rt.store.listMetaByPrefix(META_CATCHUP_CURSOR_PREFIX).size > 0;

    let needsCatchup = false;
    if ((now - lastSync > CATCHUP_OFFLINE_THRESHOLD_SEC || hasPendingCursors) && !tgFreshForGen) {
      const staleTg = rt.telegramSynced && !tgFreshForGen;
      const staleRelay = rt.relaySynced && !relayFreshForGen;
      if (staleTg || staleRelay) {
        this.onTelegramDisconnected(ownerUid);
      } else if (rt.syncEpochStartedAtSec === 0) {
        rt.syncEpochStartedAtSec = relayFreshForGen ? Math.min(now, rt.relaySyncedAtSec) : now;
      }
      needsCatchup = true;
    } else if (rt.syncEpochStartedAtSec === 0) {
      rt.syncEpochStartedAtSec = relayFreshForGen ? Math.min(now, rt.relaySyncedAtSec) : now;
    }

    const gen = rt.syncGeneration;
    if (needsCatchup) {
      this.transport.wakeRelay();
      await this.runTelegramControlCatchup(rt, lastSync, gen);
    } else {
      if (rt.syncGeneration === gen) {
        rt.telegramSynced = true;
        rt.telegramSyncedGen = gen;
        rt.telegramSyncedAtSec = now;
        rt.telegramSyncedMonoSec = mono;
      }
      await this.maybeCompleteSync(rt);
    }
  }

  private async runTelegramControlCatchup(rt: AccountRuntime, sinceUnix: number, gen: number): Promise<void> {
    if (!rt.isActiveLeader() || rt.syncGeneration !== gen) return;
    if (rt.telegramCatchupRunning) {
      if (rt.telegramCatchupPromise) await rt.telegramCatchupPromise;
      return;
    }
    if (!this.transport.fetchDialogHistoryPage) {
      // No history transport bound (e.g. unit test without TG history) -> do not fabricate catch-up unless no dialogs exist
      const anyDialogs = this.autoEngine.listEnabledDialogs(rt.ownerUid).length > 0
        || rt.store.listMappedDialogIds().length > 0;
      if (!anyDialogs) {
        rt.telegramSynced = true;
        rt.telegramSyncedGen = gen;
        rt.telegramSyncedAtSec = this.serverNowSeconds();
        rt.telegramSyncedMonoSec = monotonicSec();
        await this.maybeCompleteSync(rt);
      }
      return;
    }
    rt.telegramCatchupRunning = true;
    let resolveCatchup!: () => void;
    rt.telegramCatchupPromise = new Promise<void>((r) => { resolveCatchup = r; });

    try {
      const dialogSet = new Set<bigint>();
      for (const d of this.autoEngine.listEnabledDialogs(rt.ownerUid)) dialogSet.add(d);
      for (const d of rt.store.listMappedDialogIds()) dialogSet.add(d);
      for (const k of rt.store.listMetaByPrefix(META_CATCHUP_CURSOR_PREFIX).keys()) {
        try {
          const d = BigInt(k.slice(META_CATCHUP_CURSOR_PREFIX.length));
          if (d !== 0n) dialogSet.add(d);
        } catch {
          // Ignore malformed key
        }
      }
      const dialogs = Array.from(dialogSet);
      const targetSinceDefault = sinceUnix > CATCHUP_SINCE_GRACE_SEC ? sinceUnix - CATCHUP_SINCE_GRACE_SEC : 0;
      let anyIncomplete = false;
      let transientAborted = false;

      for (const dialogId of dialogs) {
        if (!rt.isActiveLeader() || rt.syncGeneration !== gen) return;
        const dKey = dialogId.toString();
        const cursorKey = `${META_CATCHUP_CURSOR_PREFIX}${dKey}`;
        const saved = parseCatchupCursor(rt.store.getMeta(cursorKey));
        const curTargetSince = saved ? saved.targetSinceUnix : targetSinceDefault;
        let downOffsetId = saved ? saved.downOffsetId : 0;
        let highWaterId = saved ? saved.highWaterId : 0;
        let topOffsetId = saved ? saved.topOffsetId : 0;
        let topMaxId = saved ? saved.topMaxId : 0;
        const startedAtSec = saved ? saved.startedAtSec : this.serverNowSeconds();
        let totalPages = saved ? saved.totalPages : 0;

        // Resolve peer before paging: PERMANENT skips & clears cursor, TRANSIENT retries and preserves cursor/pre-keys.
        if (this.transport.ensureDialogPeerResolved) {
          let peerStatus: V2PeerResolveResult = 'TRANSIENT';
          for (let peerTry = 0; peerTry <= this.catchupMaxTransientRetries; peerTry++) {
            if (!rt.isActiveLeader() || rt.syncGeneration !== gen) return;
            peerStatus = await withTimeout(
              this.transport.ensureDialogPeerResolved(rt.ownerUid, dialogId).catch(() => 'TRANSIENT' as const),
              this.catchupRequestTimeoutMs,
              () => 'TRANSIENT' as const,
            );
            if (peerStatus !== 'TRANSIENT') break;
            if (this.transport.isTelegramConnected && !this.transport.isTelegramConnected()) break;
            if (peerTry < this.catchupMaxTransientRetries) {
              await sleepMs(Math.min(transientRetryDelayMs(undefined, peerTry + 1), this.catchupRetryBaseMs));
            }
          }
          if (peerStatus === 'PERMANENT') {
            await rt.store.deleteMeta(cursorKey);
            rt.catchupTopSweptGen.delete(dKey);
            continue;
          }
          if (peerStatus === 'TRANSIENT') {
            transientAborted = true;
            break;
          }
        }

        // Two-phase catch-up (v2-design.md §5.5):
        // When resuming a saved cursor after shutdown/reconnect (or mid-top-sweep), ALWAYS sweep
        // new messages above highWaterId (Phase 1: TOP) first, then continue downward from
        // downOffsetId (Phase 2: DOWN). Never drop on the 7-day hold deadline before making
        // a real post-wake attempt (top sweep + at least one downward continuation pass).
        let phase: 'TOP' | 'DOWN' = (saved && downOffsetId > 0 && (topOffsetId > 0 || rt.catchupTopSweptGen.get(dKey) !== gen))
          ? 'TOP'
          : 'DOWN';
        if (!saved) {
          rt.catchupTopSweptGen.set(dKey, gen);
        }

        let pagesThisPass = 0;
        let topPagesThisPass = 0;
        let downPagesThisPass = 0;
        let retries = 0;
        let dialogDone = false;

        while (!dialogDone) {
          if (!rt.isActiveLeader() || rt.syncGeneration !== gen) return;
          const reqOffsetId = phase === 'TOP' ? topOffsetId : downOffsetId;
          const res = await withTimeout(
            this.transport.fetchDialogHistoryPage(rt.ownerUid, dialogId, {
              offsetId: reqOffsetId,
              limit: CATCHUP_PAGE_SIZE,
            }).catch((err: unknown): V2HistoryPageResult => ({
              ok: false,
              errorCode: 0,
              errorText: err instanceof Error ? err.message : String(err),
            })),
            this.catchupRequestTimeoutMs,
            (): V2HistoryPageResult => ({ ok: false, errorCode: 0, errorText: 'TIMEOUT' }),
          );
          if (!res.ok) {
            if (classifyCatchupError(res.errorCode, res.errorText) === 'PERMANENT') {
              await rt.store.deleteMeta(cursorKey);
              rt.catchupTopSweptGen.delete(dKey);
              dialogDone = true;
              break;
            }
            if (retries < this.catchupMaxTransientRetries
              && (!this.transport.isTelegramConnected || this.transport.isTelegramConnected())) {
              retries++;
              const hasExplicitWait = Boolean(res.errorText && /WAIT_(\d+)/i.test(res.errorText));
              const rawDelay = transientRetryDelayMs(res.errorText, retries);
              const delayMs = hasExplicitWait ? rawDelay : Math.min(rawDelay, this.catchupRetryBaseMs);
              await sleepMs(delayMs);
              continue;
            }
            // Exhausted transient retries: do NOT set telegramSynced so pre-keys remain protected!
            transientAborted = true;
            dialogDone = true;
            break;
          }

          retries = 0;
          const msgs = res.messages ?? [];
          await this.processHistoryPageControls(rt, dialogId, msgs);
          pagesThisPass++;
          totalPages++;

          let minId = Number.MAX_SAFE_INTEGER;
          let maxId = 0;
          let minDate = Number.MAX_SAFE_INTEGER;
          for (const m of msgs) {
            if (m.id > 0 && m.id < minId) minId = m.id;
            if (m.id > maxId) maxId = m.id;
            if (m.date > 0 && m.date < minDate) minDate = m.date;
          }

          if (phase === 'TOP') {
            topPagesThisPass++;
            if (maxId > topMaxId) topMaxId = maxId;
            const topNoProgress = msgs.length === 0
              || minId === Number.MAX_SAFE_INTEGER
              || (topOffsetId > 0 && minId >= topOffsetId);
            const reachedHighWater = highWaterId > 0 && minId !== Number.MAX_SAFE_INTEGER && minId <= highWaterId;
            const hitTopCap = topPagesThisPass >= MAX_CATCHUP_TOTAL_PAGES_PER_DIALOG
              || totalPages >= MAX_CATCHUP_TOTAL_PAGES_PER_DIALOG * 2;
            if (topNoProgress || reachedHighWater || hitTopCap) {
              if (topMaxId > highWaterId) highWaterId = topMaxId;
              topOffsetId = 0;
              topMaxId = 0;
              rt.catchupTopSweptGen.set(dKey, gen);
              phase = 'DOWN';
              await rt.store.putMeta(cursorKey, serializeCatchupCursor({
                targetSinceUnix: curTargetSince,
                downOffsetId,
                highWaterId,
                topOffsetId: 0,
                topMaxId: 0,
                startedAtSec,
                totalPages,
              }));
              if (pagesThisPass >= CATCHUP_PAGES_PER_PASS) {
                anyIncomplete = true;
                dialogDone = true;
                break;
              }
              continue;
            }
            topOffsetId = minId;
            if (pagesThisPass === 1 || pagesThisPass % 10 === 0 || pagesThisPass >= CATCHUP_PAGES_PER_PASS) {
              await rt.store.putMeta(cursorKey, serializeCatchupCursor({
                targetSinceUnix: curTargetSince,
                downOffsetId,
                highWaterId,
                topOffsetId,
                topMaxId,
                startedAtSec,
                totalPages,
              }));
            }
            if (pagesThisPass >= CATCHUP_PAGES_PER_PASS) {
              anyIncomplete = true;
              dialogDone = true;
              break;
            }
            continue;
          }

          // Phase 2: DOWN (continuation from downOffsetId toward curTargetSince)
          downPagesThisPass++;
          if (highWaterId === 0 && maxId > 0) {
            highWaterId = maxId;
          }
          if (msgs.length === 0) {
            await rt.store.deleteMeta(cursorKey);
            rt.catchupTopSweptGen.delete(dKey);
            dialogDone = true;
            break;
          }

          const noProgress = minId === Number.MAX_SAFE_INTEGER || (downOffsetId > 0 && minId >= downOffsetId);
          const reachedSince = curTargetSince > 0 && minDate !== Number.MAX_SAFE_INTEGER && minDate <= curTargetSince;
          if (noProgress || reachedSince) {
            await rt.store.deleteMeta(cursorKey);
            rt.catchupTopSweptGen.delete(dKey);
            dialogDone = true;
            break;
          }

          downOffsetId = minId;
          if (pagesThisPass >= CATCHUP_PAGES_PER_PASS) {
            // Only apply 7-day / 2000-page hold deadline AFTER Phase 1 finished AND a real downward pass ran!
            if (downPagesThisPass > 0 && isCatchupHoldDeadlineExceeded(this.serverNowSeconds(), startedAtSec, totalPages)) {
              await rt.store.deleteMeta(cursorKey);
              rt.catchupTopSweptGen.delete(dKey);
              dialogDone = true;
              break;
            }
            await rt.store.putMeta(cursorKey, serializeCatchupCursor({
              targetSinceUnix: curTargetSince,
              downOffsetId,
              highWaterId,
              topOffsetId: 0,
              topMaxId: 0,
              startedAtSec,
              totalPages,
            }));
            anyIncomplete = true;
            dialogDone = true;
            break;
          }

          if (pagesThisPass === 1 || pagesThisPass % 10 === 0) {
            await rt.store.putMeta(cursorKey, serializeCatchupCursor({
              targetSinceUnix: curTargetSince,
              downOffsetId,
              highWaterId,
              topOffsetId: 0,
              topMaxId: 0,
              startedAtSec,
              totalPages,
            }));
          }
        }

        if (transientAborted) break;
      }

      if (!rt.isActiveLeader() || rt.syncGeneration !== gen) {
        return;
      }

      if (transientAborted) {
        rt.telegramCatchupRunning = false;
        await this.runSafePartialMaintenanceIfDue(rt);
        this.scheduleCatchupRetry(rt, sinceUnix, gen);
        return;
      }

      if (anyIncomplete) {
        rt.telegramCatchupRunning = false;
        await this.runSafePartialMaintenanceIfDue(rt);
        setTimeout(() => {
          if (rt.isActiveLeader() && rt.syncGeneration === gen) {
            void this.runTelegramControlCatchup(rt, sinceUnix, gen);
          }
        }, CATCHUP_CONTINUATION_DELAY_MS);
        return;
      }

      rt.catchupRetryAttempt = 0;
      if (rt.catchupRetryTimer !== undefined) {
        clearTimeout(rt.catchupRetryTimer);
        rt.catchupRetryTimer = undefined;
      }
      const now = this.serverNowSeconds();
      const mono = monotonicSec();
      if (rt.syncGeneration === gen) {
        rt.telegramSynced = true;
        rt.telegramSyncedGen = gen;
        rt.telegramSyncedAtSec = now;
        rt.telegramSyncedMonoSec = mono;
      }
      await this.maybeCompleteSync(rt);
    } finally {
      if (rt.syncGeneration === gen) {
        rt.telegramCatchupRunning = false;
        rt.telegramCatchupPromise = undefined;
      }
      resolveCatchup();
    }
  }

  private scheduleCatchupRetry(rt: AccountRuntime, sinceUnix: number, gen: number): void {
    if (!rt.isActiveLeader() || rt.syncGeneration !== gen) return;
    if (this.transport.isTelegramConnected && !this.transport.isTelegramConnected()) return;
    if (rt.catchupRetryTimer !== undefined) {
      clearTimeout(rt.catchupRetryTimer);
      rt.catchupRetryTimer = undefined;
    }
    const shift = Math.min(rt.catchupRetryAttempt, 5);
    const delayMs = Math.min(CATCHUP_RETRY_MAX_MS, this.catchupRetryBaseMs * (2 ** shift));
    rt.catchupRetryAttempt++;
    rt.catchupRetryTimer = setTimeout(() => {
      rt.catchupRetryTimer = undefined;
      if (rt.isActiveLeader() && rt.syncGeneration === gen
        && (!this.transport.isTelegramConnected || this.transport.isTelegramConnected())) {
        void this.runTelegramControlCatchup(rt, sinceUnix, gen);
      }
    }, delayMs);
  }

  private async processHistoryPageControls(rt: AccountRuntime, dialogId: bigint, msgs: readonly V2HistoryMessage[]): Promise<void> {
    for (const m of msgs) {
      if (!m.text) continue;
      if (isV2ControlWire(m.text)) {
        await this.onControlV2(rt.ownerUid, dialogId, m.senderId, m.text, m.date, false, undefined);
      }
    }
  }

  async onRelayPollFinished(ownerUid: bigint, cleanComplete: boolean): Promise<void> {
    if (ownerUid === 0n) return;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    if (!cleanComplete) {
      await this.runSafePartialMaintenanceIfDue(rt);
      return;
    }
    const now = this.serverNowSeconds();
    const mono = monotonicSec();
    if (rt.syncEpochStartedAtSec === 0) {
      rt.syncEpochStartedAtSec = now;
    }
    rt.relaySynced = true;
    rt.relaySyncedGen = rt.syncGeneration;
    rt.relaySyncedAtSec = now;
    rt.relaySyncedMonoSec = mono;
    await this.maybeCompleteSync(rt);
  }

  private hasAnyRelayBoxes(rt: AccountRuntime): boolean {
    if (this.keyStore.listChats(rt.ownerUid).length > 0) return true;
    for (const cid of rt.store.listChatIds()) {
      if (rt.engine.chat(cid).epochs.size > 0) return true;
    }
    return false;
  }

  private async maybeCompleteSync(rt: AccountRuntime): Promise<void> {
    if (!this.hasVerifiedServerTime() || !rt.isActiveLeader()) return;
    const now = this.serverNowSeconds();
    const mono = monotonicSec();
    const hasBoxes = this.hasAnyRelayBoxes(rt);
    const gen = rt.syncGeneration;

    const tgFresh = rt.telegramSynced
      && rt.telegramSyncedGen === gen
      && rt.telegramSyncedAtSec > 0
      && (now - rt.telegramSyncedAtSec <= SYNC_FRESHNESS_MAX_SEC)
      && (mono - rt.telegramSyncedMonoSec <= SYNC_FRESHNESS_MAX_SEC);

    const relayFresh = !hasBoxes || (rt.relaySynced
      && rt.relaySyncedGen === gen
      && rt.relaySyncedAtSec > 0
      && (rt.syncEpochStartedAtSec === 0 || rt.relaySyncedAtSec >= rt.syncEpochStartedAtSec)
      && (now - rt.relaySyncedAtSec <= SYNC_FRESHNESS_MAX_SEC)
      && (mono - rt.relaySyncedMonoSec <= SYNC_FRESHNESS_MAX_SEC));

    if (!tgFresh || !relayFresh) {
      if (tgFresh && hasBoxes && !relayFresh) {
        this.transport.wakeRelay();
      }
      await this.runSafePartialMaintenanceIfDue(rt);
      return;
    }

    const nowMs = monotonicMs();
    if (rt.lastMarkSyncedMs !== 0 && nowMs - rt.lastMarkSyncedMs < SYNC_MIN_INTERVAL_MS) {
      return;
    }
    rt.lastMarkSyncedMs = nowMs;
    await this.executeMarkSynced(rt);
  }

  private async executeMarkSynced(rt: AccountRuntime): Promise<void> {
    if (!rt.isActiveLeader()) return;
    let preKeyBefore = 0;
    let preKeyAfter = 0;
    const upgradedDialogs: bigint[] = [];
    const pruneV1Dialogs: bigint[] = [];
    const outboxToSend: PendingOutboxDispatch[] = [];
    const now = this.serverNowSeconds();

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      preKeyBefore = rt.engine.deviceState().currentPreKeyId;
      rt.engine.markSynced();
      await this.flushOrReload(rt);
      preKeyAfter = rt.engine.deviceState().currentPreKeyId;

      for (const wCid of rt.store.listChatIds()) {
        const dialogId = rt.store.resolveDialogIdForWireChat(wCid);
        if (dialogId === 0n) continue;
        const wasV1 = rt.engine.canSendV1(wCid);
        if (rt.engine.checkV2Upgrade(wCid)) {
          if (wasV1) upgradedDialogs.push(dialogId);
          if (rt.engine.maybePruneLegacyV1Keys(wCid)) {
            pruneV1Dialogs.push(dialogId);
          }
        }
        await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, false);
        for (const ob of rt.engine.pendingEpochPackets(wCid)) {
          outboxToSend.push({ dialogId, wireChatId: wCid, epochId: ob.epochId, packets: ob.packets });
        }
      }
      await this.flushOrReload(rt);
      await this.maybePruneLegacyIdentityLocked(rt, now);
    });

    for (const d of pruneV1Dialogs) {
      await this.keyStore.pruneAllForV2Chat(rt.ownerUid, d);
    }
    for (const d of outboxToSend) {
      await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, undefined);
    }
    if (preKeyAfter > preKeyBefore) {
      for (const dialogId of this.autoEngine.listEnabledDialogs(rt.ownerUid)) {
        await this.sendAnnounceV2(rt.ownerUid, dialogId, false);
      }
    }
    for (const d of upgradedDialogs) {
      this.transport.onV2StateChanged?.(rt.ownerUid, d);
    }
    await rt.store.pruneSentCache(now - SENT_CACHE_TTL_SEC);
    await rt.store.prunePendingWires(now - PENDING_WIRE_TTL_SEC);
  }

  private async runSafePartialMaintenanceIfDue(rt: AccountRuntime): Promise<void> {
    if (!this.hasVerifiedServerTime() || !rt.isActiveLeader()) return;
    const now = this.serverNowSeconds();
    if (now - rt.lastPartialMaintSec < 3600) return;
    rt.lastPartialMaintSec = now;
    let rotated = false;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      rotated = rt.engine.maybeRotatePreKey(false);
      for (const wCid of rt.store.listChatIds()) {
        rt.engine.maintenance(wCid);
      }
      await this.flushOrReload(rt);
    });
    if (rotated) {
      for (const dialogId of this.autoEngine.listEnabledDialogs(rt.ownerUid)) {
        await this.sendAnnounceV2(rt.ownerUid, dialogId, false);
      }
    }
  }

  private async maybePruneLegacyIdentityLocked(rt: AccountRuntime, now: number): Promise<void> {
    const enabledDialogs = this.autoEngine.listEnabledDialogs(rt.ownerUid);
    const enabledWireChats = new Set<bigint>(enabledDialogs.map((d) => wireChatId(rt.ownerUid, d)));
    const upgradedV2Chats = new Set<bigint>();
    let anyV1Left = false;
    let latestUpgradeAt = 0;
    for (const wCid of rt.store.listChatIds()) {
      const cs = rt.engine.chat(wCid);
      if (cs.protocolVersion >= 2 && cs.legacyV1Keys.size === 0) {
        upgradedV2Chats.add(wCid);
        if (Number(cs.v2UpgradedAt) > latestUpgradeAt) {
          latestUpgradeAt = Number(cs.v2UpgradedAt);
        }
      } else if (enabledWireChats.has(wCid) || (cs.protocolVersion >= 2 && cs.legacyV1Keys.size > 0)) {
        anyV1Left = true;
        break;
      }
    }
    if (!anyV1Left) {
      for (const dialogId of enabledDialogs) {
        if (!upgradedV2Chats.has(wireChatId(rt.ownerUid, dialogId))) {
          anyV1Left = true;
          break;
        }
      }
    }
    if (!anyV1Left && latestUpgradeAt > 0 && now - latestUpgradeAt >= LEGACY_IDENTITY_PRUNE_GRACE_SEC) {
      await this.autoEngine.eraseLegacyV1StaticKemPair(rt.ownerUid, upgradedV2Chats);
    }
  }

  // ---- Chat opened & control messaging --------------------------------------------------------

  async onChatOpened(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;

    const wCid = wireChatId(ownerUid, dialogId);
    const outbox: PendingOutboxDispatch[] = [];
    let justUpgraded = false;
    let createdFirst = false;
    let pruneV1 = false;
    let needInitialAnnounce = false;

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      const wasV1 = rt.engine.canSendV1(wCid);
      if (rt.engine.checkV2Upgrade(wCid)) {
        justUpgraded = wasV1;
        if (rt.engine.maybePruneLegacyV1Keys(wCid)) {
          pruneV1 = true;
        }
      }
      createdFirst = await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, false);
      await this.flushOrReload(rt);
      for (const ob of rt.engine.pendingEpochPackets(wCid)) {
        outbox.push({ dialogId, wireChatId: wCid, epochId: ob.epochId, packets: ob.packets });
      }
      const before = rt.announcedAtMs.get(dialogId); // done when Telegram has taken it, see sendAnnounceV2
      if (!Number(rt.store.getMeta(`ann_v2:${wCid.toString()}`)) && this.autoEngine.isAutoEnabled(ownerUid, dialogId)
        && (before === undefined || monotonicMs() - before > ANNOUNCE_AGAIN_MS)) {
        needInitialAnnounce = true;
      }
    });

    if (pruneV1) {
      await this.keyStore.pruneAllForV2Chat(ownerUid, dialogId);
    }
    for (const d of outbox) {
      await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, undefined);
    }
    if (needInitialAnnounce) {
      await this.sendAnnounceV2(ownerUid, dialogId, false);
    }
    await this.replayHeld(rt, dialogId);
    void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
    if (justUpgraded || createdFirst) {
      this.transport.onV2StateChanged?.(ownerUid, dialogId);
    }
  }

  async sendAnnounceV2(ownerUid: bigint, dialogId: bigint, needEpoch = false): Promise<string | undefined> {
    if (ownerUid === 0n || dialogId === 0n) return undefined;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return undefined;
    const wCid = wireChatId(ownerUid, dialogId);
    let wire: string | undefined;
    const sentAt = this.serverNowSeconds();
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      wire = rt.engine.buildAnnounce(wCid, needEpoch);
    });
    if (wire) {
      rt.announcedAtMs.set(dialogId, monotonicMs());
      void Promise.resolve(this.transport.postControlRelay(ownerUid, dialogId, wire)).catch(() => undefined);
      // Only Telegram says whose device this is, so an announcement that is in the mailbox alone does not count
      if (await this.transport.sendControlTelegram(ownerUid, dialogId, wire).catch(() => false)) {
        await rt.enqueue(async () => {
          if (!rt.isActiveLeader()) return;
          await rt.store.putMeta(`ann_v2:${wCid.toString()}`, String(sentAt));
        });
      } else {
        rt.announcedAtMs.delete(dialogId);
      }
    }
    return wire;
  }

  async initFreshV2Chat(ownerUid: bigint, dialogId: bigint, confirmNewDevices = false): Promise<void> {
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const wCid = wireChatId(ownerUid, dialogId);
      await rt.store.rememberDialogMapping(wCid, dialogId);
      rt.engine.initFreshV2Chat(wCid, confirmNewDevices);
      await this.flushOrReload(rt);
    });
  }

  async onControlV2(
    ownerUid: bigint,
    dialogId: bigint,
    senderId: bigint,
    wire: string,
    messageDate: number,
    fromRelay: boolean,
    sourceRelayKey?: Uint8Array,
    /** Set for a packet that is looked at again: called if it still has to wait. */
    onWaits?: VoidFunction,
  ): Promise<string | undefined> {
    if (ownerUid === 0n || dialogId === 0n || !wire) return undefined;
    const raw = unwrapBytes(wire);
    if (!raw || raw.length < 2 || raw[0] !== SPIDER_CONTROL) return undefined;
    const type = raw[1];
    if (type !== TYPE_ANNOUNCE_V2 && type !== TYPE_KEYS_V2 && type !== TYPE_VOUCH_V2 && type !== TYPE_MEMBERS_V2) {
      return undefined;
    }
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) {
      onWaits?.();
      if (fromRelay) {
        throw new Error('standby window cannot accept relay control');
      }
      return undefined;
    }

    const wCid = wireChatId(ownerUid, dialogId);
    const dm = dialogId > 0n;
    const adminsKnown = dm || (this.transport.areGroupAdminsKnown ? this.transport.areGroupAdminsKnown(ownerUid, dialogId) : true);

    let triggerRotate = false;
    let justUpgraded = false;
    let epochInstalled = false;
    let pruneV1 = false;
    let preKeyExpired = false;
    let needAdminRefresh = false;
    let notSaved = false;
    let notifyStateChanged = false;
    let sendableEpochSeq = 0;
    const installedEpochIds: Uint8Array[] = [];
    let shown: string | undefined;
    const immediateOutbox: PendingOutboxDispatch[] = [];
    let bufferedKeysToReplay: V2HeldAdminControl[] | undefined;

    let needAsk = false;
    let trustChanged = false;

    const hold = async () => {
      onWaits?.();
      if (!onWaits && !await this.holdLocked(rt, dialogId, { senderId, wire, messageDate, fromRelay, sourceRelayKey })) {
        notSaved = true;
      }
    };
    const holdForAdminCheck = async () => {
      await hold();
      needAdminRefresh = true;
    };

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) {
        notSaved = true;
        return;
      }
      await rt.store.rememberDialogMapping(wCid, dialogId);

      if (type === TYPE_ANNOUNCE_V2) {
        const ann = parseAnnounceV2(wire);
        if (!ann || ann.chatId !== wCid || (senderId > 0n && ann.userId !== senderId)) {
          shown = '⚠️ Spidergram: служебное сообщение не прошло проверку подписи и проигнорировано';
          return;
        }
        const epochsBefore = new Set(rt.engine.chat(wCid).epochs.keys());
        const res = rt.engine.onAnnounceV2(wCid, wire, dm, { transportSenderUid: senderId, fromRelay, messageDate: BigInt(messageDate) });
        if (res.reason === V2_NOT_SAVED) {
          notSaved = true;
          return;
        }
        await this.flushOrReload(rt);
        if (res.hold) {
          await hold();
          needAsk = true;
          shown = '🔑 Spidergram: проверяем, в группе ли этот участник';
          return;
        }
        if (res.reason === V2_UNPROVEN) return; // Telegram brings the same and says who it is from
        if (!res.accepted) {
          if (res.reason === 'ed25519_pin_mismatch') {
            shown = '⚠️ Spidergram: у этого устройства сменились ключи, сообщение проигнорировано. Если участник не переустанавливал Spidergram, сверьте коды устройств.';
          } else if (res.reason === 'device_rejected') {
            shown = `⛔ Spidergram: отклонённое устройство снова просит ключ, ему не ответят. Код ${v2SafetyCode16(ann.ed25519Pub)}`;
          } else {
            shown = '⚠️ Spidergram: служебное сообщение не прошло проверку подписи и проигнорировано';
          }
          return;
        }
        trustChanged = true;
        if (this.applyRestoredVerifiedIfMatchedLocked(rt, dialogId, wCid)) {
          await this.flushOrReload(rt);
        }
        for (const [epHex, ep] of rt.engine.chat(wCid).epochs.entries()) {
          if (!epochsBefore.has(epHex)) {
            rt.epochToDialog.set(epHex, dialogId);
            installedEpochIds.push(ep.epochId.slice());
            epochInstalled = true;
          }
        }
        await this.autoEngine.noteV2PeerDevice(
          ownerUid, dialogId, ann.userId, ann.deviceId, ann.ed25519Pub, ann.x25519Pub, ann.mlkemPub, ann.capsLevel,
        );
        if (res.reason !== 'self') {
          await this.autoEngine.clearPeerLegacyV1Incompatible(ownerUid, dialogId);
        }
        const isSelf = res.reason === 'self';
        const needsEp = (ann.flags & ANNOUNCE_FLAG_NEED_EPOCH) !== 0;
        const wasV1 = rt.engine.canSendV1(wCid);
        if (rt.engine.checkV2Upgrade(wCid)) {
          justUpgraded = wasV1;
        }
        const createdFirst = await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, true, immediateOutbox);
        await this.flushOrReload(rt);
        if (!createdFirst && !isSelf && !rt.engine.canSendV1(wCid) && (res.needRotation || needsEp)) {
          triggerRotate = true;
        }
        const code16 = v2SafetyCode16(ann.ed25519Pub);
        shown = isSelf
          ? '🔑 Spidergram: это устройство подключилось к шифрованию'
          : dm
            ? `🔑 Spidergram: устройство подключилось к шифрованию. Код ${code16}`
            : `🔑 Spidergram: подтверждённое устройство подключилось к шифрованию. Код ${code16}`;
      } else if (type === TYPE_VOUCH_V2) {
        const v = parseVouchV2(wire);
        if (!v || v.chatId !== wCid || (senderId > 0n && v.userId !== senderId)) {
          shown = '⚠️ Spidergram: служебное сообщение не прошло проверку подписи и проигнорировано';
          return;
        }
        const authorIsAdmin = !dm && adminsKnown && Boolean(this.transport.isGroupAdmin?.(ownerUid, dialogId, v.userId));
        const targetIsAdmin = !dm && adminsKnown && Boolean(this.transport.isGroupAdmin?.(ownerUid, dialogId, v.targetUserId));
        const epochsBefore = new Set(rt.engine.chat(wCid).epochs.keys());
        const res = rt.engine.onVouchV2(wCid, wire, {
          transportSenderUid: senderId,
          isDm: dm,
          dmPeerUid: dm ? dialogId : undefined,
          adminsKnown,
          authorIsAdmin,
          targetIsAdmin,
          fromRelay,
          messageDate: BigInt(messageDate),
        });
        if (res.reason === V2_NOT_SAVED) {
          notSaved = true;
          return;
        }
        if (res.reason === 'need_admin_role') {
          await holdForAdminCheck();
          shown = '🔑 Spidergram: проверяем права администратора группы';
          return;
        }
        await this.flushOrReload(rt);
        if (res.hold) {
          await hold();
          needAsk = true;
          shown = '🔑 Spidergram: служебное сообщение ждёт проверки участника';
          return;
        }
        if (!res.accepted) {
          shown = '⚠️ Spidergram: служебное сообщение не прошло проверку подписи и проигнорировано';
          return;
        }
        for (const [epHex, ep] of rt.engine.chat(wCid).epochs.entries()) {
          if (!epochsBefore.has(epHex)) {
            rt.epochToDialog.set(epHex, dialogId);
            installedEpochIds.push(ep.epochId.slice());
            epochInstalled = true;
          }
        }
        trustChanged = true;
        if (v.verdict === VERDICT_REJECT && !rt.engine.canSendV1(wCid)) {
          triggerRotate = true;
        } else {
          const active = rt.engine.activeSendEpoch(wCid);
          if (active) {
            await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
            sendableEpochSeq = active.epochSeq;
          }
        }
        shown = v.verdict === VERDICT_APPROVE
          ? `✅ Spidergram: подтверждено устройство: ${v.targetUserId.toString()}`
          : `⛔ Spidergram: отклонено устройство: ${v.targetUserId.toString()}.`;
      } else if (type === TYPE_MEMBERS_V2) {
        const senderIsAdmin = !dm && adminsKnown && senderId > 0n
          && Boolean(this.transport.isGroupAdmin?.(ownerUid, dialogId, senderId));
        const hasExternalV1Keys = this.keyStore.keysForChat(ownerUid, dialogId).length > 0;
        const res = rt.engine.onMembersV2(wCid, wire, {
          transportSenderUid: senderId,
          isDm: dm,
          dmPeerUid: dm ? dialogId : undefined,
          adminsKnown,
          senderIsAdmin,
          hasExternalV1Keys,
          fromRelay,
        });
        if (res.reason === V2_NOT_SAVED) {
          notSaved = true;
          return;
        }
        if (res.reason === 'need_admin_role') {
          await holdForAdminCheck();
          shown = '🔑 Spidergram: проверяем права администратора группы';
          return;
        }
        await this.flushOrReload(rt);
        if (res.hold) {
          await hold();
          needAsk = true;
          shown = '🔑 Spidergram: служебное сообщение ждёт проверки участника';
          return;
        }
        if (!res.accepted) {
          shown = '⚠️ Spidergram: служебное сообщение не прошло проверку подписи и проигнорировано';
          return;
        }
        bufferedKeysToReplay = rt.pendingKeysAwaitingMembers.get(dialogId.toString());
        rt.pendingKeysAwaitingMembers.delete(dialogId.toString());
        shown = '🔑 Spidergram: обновлён список устройств чата';
      } else if (type === TYPE_KEYS_V2) {
        const senderIsAdmin = !dm && adminsKnown && senderId > 0n
          && Boolean(this.transport.isGroupAdmin?.(ownerUid, dialogId, senderId));
        const hasExternalV1Keys = this.keyStore.keysForChat(ownerUid, dialogId).length > 0;
        const res = rt.engine.onKeysV2(wCid, wire, {
          transportSenderUid: senderId,
          isDm: dm,
          dmPeerUid: dm ? dialogId : undefined,
          adminsKnown,
          senderIsAdmin,
          hasExternalV1Keys,
          fromRelay,
        });
        if (res.reason === V2_NOT_SAVED) {
          notSaved = true;
          return;
        }
        if (res.reason === 'need_admin_role') {
          await holdForAdminCheck();
          shown = '🔑 Spidergram: проверяем права администратора группы';
          return;
        }
        await this.flushOrReload(rt);
        if (res.hold) {
          await hold();
          needAsk = true;
          shown = '🔑 Spidergram: служебное сообщение ждёт проверки участника';
          return;
        }
        if (res.accepted) {
          this.applyRestoredVerifiedIfMatchedLocked(rt, dialogId, wCid);
          await this.flushOrReload(rt);
          await this.autoEngine.clearPeerLegacyV1Incompatible(ownerUid, dialogId);
          epochInstalled = true;
          if (res.epochId) {
            installedEpochIds.push(res.epochId);
            rt.epochToDialog.set(toHex(res.epochId), dialogId);
          }
          const active = rt.engine.activeSendEpoch(wCid);
          if (active) {
            await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
            sendableEpochSeq = active.epochSeq;
          }
          if (res.needRotation && !rt.engine.canSendV1(wCid)) {
            triggerRotate = true;
          }
          if (!rt.engine.canSendV1(wCid) && rt.engine.maybePruneLegacyV1Keys(wCid)) {
            await this.flushOrReload(rt);
            pruneV1 = true;
          }
          shown = dm ? '🔑 Spidergram: получен ключ шифрования' : '🔑 Spidergram: получен ключ чата';
        } else {
          preKeyExpired = res.preKeyExpired;
          if (res.reason === 'missing_members_list') {
            const dk = dialogId.toString();
            const buf = rt.pendingKeysAwaitingMembers.get(dk) ?? [];
            if (buf.length < 16 && !buf.some((it) => it.wire === wire)) {
              buf.push({ senderId, wire, messageDate, fromRelay, sourceRelayKey: sourceRelayKey?.slice() });
            }
            rt.pendingKeysAwaitingMembers.set(dk, buf);
            shown = '🔑 Spidergram: ключ чата обновлён';
          } else if (res.reason === 'held_untrusted_sender') {
            notifyStateChanged = true;
            shown = '🔑 Spidergram: ключ чата ждёт подтверждения устройства';
          } else if (res.reason === 'not_for_me' || res.reason === 'epoch_replay' || res.reason === 'epoch_expired' || preKeyExpired) {
            shown = '🔑 Spidergram: ключ чата обновлён';
          } else {
            shown = '⚠️ Spidergram: служебное сообщение не прошло проверку подписи и проигнорировано';
          }
        }
      }
    });

    if (notSaved) {
      onWaits?.();
      if (fromRelay) {
        throw new Error('key packet could not be saved');
      }
      return '🔑 Spidergram: ключ чата обновлён';
    }
    if (pruneV1) {
      await this.keyStore.pruneAllForV2Chat(ownerUid, dialogId);
    }
    if (preKeyExpired) {
      await this.sendAnnounceV2(ownerUid, dialogId, true);
    }
    const extraBoxes = sourceRelayKey ? [sourceRelayKey.slice()] : undefined;
    for (const d of immediateOutbox) {
      await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, extraBoxes);
    }
    if (triggerRotate || (justUpgraded && immediateOutbox.length === 0)) {
      await this.rotateEpoch(ownerUid, dialogId, justUpgraded, extraBoxes);
    }
    if (bufferedKeysToReplay && bufferedKeysToReplay.length > 0) {
      for (const item of bufferedKeysToReplay) {
        await this.onControlV2(
          ownerUid, dialogId, item.senderId, item.wire, item.messageDate, item.fromRelay, item.sourceRelayKey,
        );
      }
    }
    if (sendableEpochSeq > 0) {
      await this.notifySendableEpochReady(rt, dialogId, sendableEpochSeq);
    }
    if (epochInstalled && installedEpochIds.length > 0) {
      for (const epId of installedEpochIds) {
        await this.onEpochInstalled(rt, dialogId, epId);
      }
      if (sendableEpochSeq <= 0) {
        this.transport.onV2StateChanged?.(ownerUid, dialogId);
      }
    } else if ((justUpgraded || immediateOutbox.length > 0 || notifyStateChanged) && sendableEpochSeq <= 0) {
      this.transport.onV2StateChanged?.(ownerUid, dialogId);
    }
    if (needAdminRefresh && this.transport.refreshGroupAdmins) {
      void this.transport.refreshGroupAdmins(ownerUid, dialogId).catch(() => false);
    }
    if (!onWaits) {
      if (needAsk) void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
      if (trustChanged) await this.replayHeld(rt, dialogId);
    }
    return shown;
  }

  /** Re-evaluates held group KEYS_V2 / VOUCH_V2 packets once fresh Telegram admin data arrives. */
  async onGroupAdminsUpdated(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n || dialogId >= 0n) return;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.isActiveLeader()) return;
    if (this.transport.areGroupAdminsKnown && !this.transport.areGroupAdminsKnown(ownerUid, dialogId)) return;
    await this.replayHeld(rt, dialogId);
  }

  // ---- Packets that wait: for the admins, for the word of the server or for the trust of their author -----

  /** Caller is in the queue of the account. False if it could not be written down. */
  private async holdLocked(rt: AccountRuntime, dialogId: bigint, item: V2HeldAdminControl): Promise<boolean> {
    const dk = dialogId.toString();
    const now = this.serverNowSeconds();
    let list = (rt.pendingAdminCheckControls.get(dk) ?? []).filter((x) => now - (x.heldAt ?? now) <= HELD_CONTROL_KEEP_SEC);
    const same = list.find((x) => x.wire === item.wire);
    if (same && (item.fromRelay || !same.fromRelay)) return true;
    list = list.filter((x) => x !== same); // Telegram says more about it than the mailbox did
    list.push({ ...item, sourceRelayKey: item.sourceRelayKey?.slice(), heldAt: now });
    while (list.length > MAX_HELD_CONTROLS) {
      // Whoever sends the most gives way first, so that one person cannot push out what others sent
      const count = new Map<bigint, number>();
      for (const x of list) count.set(x.senderId, (count.get(x.senderId) ?? 0) + 1);
      const most = Array.from(count.entries()).reduce((a, b) => (b[1] > a[1] ? b : a))[0];
      list.splice(list.findIndex((x) => x.senderId === most), 1);
    }
    try {
      await rt.store.saveHeldAdminControls(dialogId, list);
    } catch {
      return false;
    }
    rt.pendingAdminCheckControls.set(dk, list);
    return true;
  }

  /** A packet of the older key exchange that has to wait. */
  async holdControl(ownerUid: bigint, dialogId: bigint, item: V2HeldAdminControl): Promise<boolean> {
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    let saved = false;
    await rt.enqueue(async () => {
      saved = rt.isActiveLeader() && await this.holdLocked(rt, dialogId, item);
    });
    return saved;
  }

  /** Something has changed in the older key exchange: what waits is looked at again. */
  async lookAgain(ownerUid: bigint, dialogId: bigint): Promise<void> {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    await this.replayHeld(rt, dialogId);
    await this.askWhoIsHere(rt, dialogId);
  }

  /** Something has changed (a decision, the list of admins, who is in the group): the waiting packets are looked at again. */
  private async replayHeld(rt: AccountRuntime, dialogId: bigint): Promise<void> {
    const dk = dialogId.toString();
    for (let pass = 0; pass < 4; pass++) {
      const held = rt.pendingAdminCheckControls.get(dk);
      if (!held?.length) return;
      const done = new Set<string>();
      for (const item of held) {
        if (!rt.isActiveLeader()) return;
        let waits = false;
        const raw = unwrapBytes(item.wire);
        try {
          if (raw && raw.length >= 2 && raw[1] !== TYPE_ANNOUNCE_V2 && raw[1] !== TYPE_KEYS_V2 && raw[1] !== TYPE_VOUCH_V2
            && raw[1] !== TYPE_MEMBERS_V2) {
            waits = !await this.autoEngine.onHeldControl(rt.ownerUid, dialogId, item);
          } else {
            await this.onControlV2(
              rt.ownerUid, dialogId, item.senderId, item.wire, item.messageDate, item.fromRelay, item.sourceRelayKey,
              () => {
                waits = true;
              },
            );
          }
        } catch {
          waits = true;
        }
        if (!waits) done.add(item.wire);
      }
      if (done.size === 0) return;
      await rt.enqueue(async () => {
        if (!rt.isActiveLeader()) return;
        const left = (rt.pendingAdminCheckControls.get(dk) ?? []).filter((x) => !done.has(x.wire));
        if (left.length > 0) rt.pendingAdminCheckControls.set(dk, left);
        else rt.pendingAdminCheckControls.delete(dk);
        await rt.store.saveHeldAdminControls(dialogId, left);
      });
    }
  }

  // ---- Who is in the group --------------------------------------------------------------------

  /** Telegram says that this person left the group or was taken out. */
  async onUserLeft(ownerUid: bigint, dialogId: bigint, userId: bigint, at: number, msgId = 0): Promise<void> {
    const rt = await this.presenceRuntime(ownerUid, dialogId, userId, at);
    if (!rt || userId === ownerUid) return;
    const v1 = await this.autoEngine.noteLeft(ownerUid, dialogId, userId, BigInt(at));
    const v2 = await this.changePresence(rt, dialogId, (wCid) => rt.engine.noteLeft(wCid, userId, BigInt(at)));
    if ((v1.ask || v2.ask) && msgId > 0) {
      await rt.enqueue(() => rt.store.putMeta(`${META_LEFT_IN_PREFIX}${dialogId}:${userId}`, String(msgId)));
    }
    await this.onPresence(rt, dialogId, v1, v2);
  }

  /** Something other than a dated message says that they left: worth a question if they have anything here to lose. */
  async onUserMaybeLeft(ownerUid: bigint, dialogId: bigint, userId: bigint): Promise<void> {
    const now = this.serverNowSeconds();
    const rt = await this.presenceRuntime(ownerUid, dialogId, userId, now);
    if (!rt) return;
    const cs = rt.engine.chat(wireChatId(ownerUid, dialogId));
    if (Array.from(cs.knownDevices.values()).some((p) => p.userId === userId)
      || this.autoEngine.listDevices(ownerUid, dialogId).some((d) => d.userId === userId)) {
      await this.onUserLeft(ownerUid, dialogId, userId, now);
    }
  }

  async onUserJoined(ownerUid: bigint, dialogId: bigint, userId: bigint, at: number): Promise<void> {
    const rt = await this.presenceRuntime(ownerUid, dialogId, userId, at);
    if (!rt) return;
    const v1 = await this.autoEngine.noteJoined(ownerUid, dialogId, userId, BigInt(at));
    const v2 = await this.changePresence(rt, dialogId, (wCid) => rt.engine.noteJoined(wCid, userId, BigInt(at)));
    if (userId === ownerUid) {
      // For the others this device went with its owner: it introduces itself again
      const key = `ann_v2:${wireChatId(ownerUid, dialogId).toString()}`;
      const told = rt.store.getMeta(key);
      if (told !== undefined && at > Number(told)) {
        await rt.enqueue(() => rt.store.putMeta(key, '0'));
        await this.sendAnnounceV2(ownerUid, dialogId, false);
      }
      await this.autoEngine.announceAfterReturn(ownerUid, dialogId, BigInt(at));
    }
    await this.onPresence(rt, dialogId, v1, v2);
  }

  /** Nothing is written down about groups without encryption. */
  private async presenceRuntime(
    ownerUid: bigint, dialogId: bigint, userId: bigint, at: number,
  ): Promise<AccountRuntime | undefined> {
    if (ownerUid === 0n || dialogId >= 0n || userId <= 0n || at <= 0) return undefined;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return undefined;
    return rt.store.listChatIds().includes(wireChatId(ownerUid, dialogId)) || this.autoEngine.isAutoEnabled(ownerUid, dialogId)
      ? rt : undefined;
  }

  private async changePresence(
    rt: AccountRuntime, dialogId: bigint, change: (wCid: bigint) => V2PresenceTodo,
  ): Promise<V2PresenceTodo> {
    let todo: V2PresenceTodo = { ask: false, newKey: false, cleared: false };
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const wCid = wireChatId(rt.ownerUid, dialogId);
      await rt.store.rememberDialogMapping(wCid, dialogId);
      todo = change(wCid);
      await this.flushOrReload(rt);
    });
    return todo;
  }

  /** What Telegram has said about a person has changed something. */
  private async onPresence(rt: AccountRuntime, dialogId: bigint, v1: V2PresenceTodo, v2: V2PresenceTodo): Promise<void> {
    if (!v1.ask && !v1.newKey && !v1.cleared && !v2.ask && !v2.newKey && !v2.cleared) return;
    if (v1.cleared || v2.cleared) await this.replayHeld(rt, dialogId);
    const wCid = wireChatId(rt.ownerUid, dialogId);
    if (!rt.engine.canSendV1(wCid)) {
      if (rt.engine.usersInDoubt(wCid).length === 0) {
        const cs = rt.engine.chat(wCid);
        const isDue = (v2.newKey || rt.engine.needsNewEpoch(wCid)) && this.hasTrustedV2PeerWithPreKey(cs, rt.ownerUid, false);
        if (!isDue || !await this.rotateEpoch(rt.ownerUid, dialogId, true)) {
          const active = rt.engine.activeSendEpoch(wCid);
          if (active) await this.notifySendableEpochReady(rt, dialogId, active.epochSeq);
        }
      }
    } else if (this.autoEngine.usersInDoubt(rt.ownerUid, dialogId).length === 0) {
      await this.autoEngine.rotateIfWaiting(rt.ownerUid, dialogId);
      this.transport.onSendableEpochReady?.(rt.ownerUid, dialogId, 0);
    }
    this.transport.onV2StateChanged?.(rt.ownerUid, dialogId);
    if (v1.ask || v2.ask) void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
  }

  /** People whose departure is to be checked, and those who are out here but have sent something since. */
  private peopleToAskAbout(rt: AccountRuntime, dialogId: bigint): Set<bigint> {
    const wCid = wireChatId(rt.ownerUid, dialogId);
    const out = new Set<bigint>([...this.autoEngine.usersInDoubt(rt.ownerUid, dialogId), ...rt.engine.usersInDoubt(wCid)]);
    for (const item of rt.pendingAdminCheckControls.get(dialogId.toString()) ?? []) {
      const userId = subjectOfControl(item.wire);
      if (userId > 0n && (rt.engine.isUserExcluded(wCid, userId) !== undefined
        || this.autoEngine.isUserExcluded(rt.ownerUid, dialogId, userId) !== undefined)) {
        out.add(userId);
      }
    }
    return out;
  }

  /**
   * True while nothing is sent to this group because the server has not said yet who is in it. Asks once more.
   */
  isMemberCheck(ownerUid: bigint, dialogId: bigint): boolean {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || dialogId >= 0n) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    const people = rt.engine.canSendV1(wCid) ? this.autoEngine.usersInDoubt(ownerUid, dialogId) : rt.engine.usersInDoubt(wCid);
    if (people.length === 0) return false;
    if (rt.isActiveLeader()) void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
    return true;
  }

  /**
   * Asks the server about everybody of `peopleToAskAbout`. While somebody is in doubt this is done again and again as long
   * as the chat is open or a message waits; otherwise when it is opened or Telegram is back.
   */
  private async askWhoIsHere(rt: AccountRuntime, dialogId: bigint): Promise<void> {
    if (dialogId >= 0n || rt.forgotten || !rt.isActiveLeader() || !this.transport.askMembers) return;
    clearTimeout(rt.askTimers.get(dialogId));
    rt.askTimers.delete(dialogId);
    const wCid = wireChatId(rt.ownerUid, dialogId);
    const askedAt = this.serverNowSeconds();
    const about = new Map<bigint, number>();
    let clockDelay = 0;
    const waitClock = (ms: number) => {
      if (ms > 0 && (clockDelay === 0 || ms < clockDelay)) clockDelay = ms;
    };
    for (const userId of this.peopleToAskAbout(rt, dialogId)) {
      const p = rt.engine.chat(wCid).presence.get(userId);
      const since = [this.autoEngine.leftAt(rt.ownerUid, dialogId, userId), p?.removedAt ?? 0n, p?.doubtAt ?? 0n]
        .reduce((a, b) => (b > a ? b : a));
      if (BigInt(askedAt) <= since) { // an answer of the same second would not tell what came first
        waitClock((Number(since) - askedAt + 1) * 1000);
      } else {
        about.set(userId, Number(rt.store.getMeta(`${META_LEFT_IN_PREFIX}${dialogId}:${userId}`)) || 0);
      }
    }
    if (about.size === 0 && clockDelay === 0) return;
    let retryDelay = 0;
    if (about.size > 0) {
      const res = await this.transport.askMembers(rt.ownerUid, dialogId, about)
        .catch(() => ({ answers: new Map<bigint, V2ServerAnswer>(), againInMs: ASK_WHO_IS_HERE_MS }));
      retryDelay = res.againInMs;
      for (const [userId, answer] of res.answers) {
        await this.onServerSays(rt, dialogId, userId, answer, askedAt);
      }
    }
    if (rt.forgotten || !rt.isActiveLeader() || this.peopleToAskAbout(rt, dialogId).size === 0) return;
    const waits = Boolean(this.transport.isDialogWaiting?.(rt.ownerUid, dialogId));
    let delay = clockDelay;
    if (waits) {
      const nextWait = retryDelay > 0 ? retryDelay : ASK_WHO_IS_HERE_MS;
      delay = delay === 0 ? nextWait : Math.min(delay, nextWait);
    }
    if (delay === 0) return;
    clearTimeout(rt.askTimers.get(dialogId));
    rt.askTimers.set(dialogId, setTimeout(() => {
      void this.askWhoIsHere(rt, dialogId).catch(() => undefined);
    }, delay));
  }

  private async onServerSays(
    rt: AccountRuntime, dialogId: bigint, userId: bigint, said: V2ServerAnswer, askedAt: number,
  ): Promise<void> {
    if (rt.forgotten || !rt.isActiveLeader()) return;
    const hasWritten = said === 'nothing' && (rt.pendingAdminCheckControls.get(dialogId.toString()) ?? [])
      .some((x) => !x.fromRelay && x.senderId === userId && subjectOfControl(x.wire) === userId);
    const answer = hasWritten ? 'nothing_but_wrote' : said;
    const v1 = await this.autoEngine.onServerSays(rt.ownerUid, dialogId, userId, answer, BigInt(askedAt));
    const v2 = await this.changePresence(
      rt, dialogId, (wCid) => rt.engine.onServerSays(wCid, userId, answer, BigInt(askedAt)),
    );
    await this.onPresence(rt, dialogId, { ...v1, ask: false }, { ...v2, ask: false });
  }

  async rotateEpoch(
    ownerUid: bigint,
    dialogId: bigint,
    bypassRateLimit = false,
    extraRelayKeys?: Uint8Array[],
  ): Promise<boolean> {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    let res: V2RotateResult | undefined;
    let sendableSeq = 0;

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      res = rt.engine.rotateEpoch(wCid, bypassRateLimit, dialogId === ownerUid);
      await this.flushOrReload(rt);
      if (res.ok && res.epochId) {
        rt.epochToDialog.set(toHex(res.epochId), dialogId);
        const active = rt.engine.activeSendEpoch(wCid);
        if (active) {
          await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
          sendableSeq = active.epochSeq;
        }
      }
    });

    if (!res?.ok || !res.epochId) return false;
    if (sendableSeq > 0) {
      await this.notifySendableEpochReady(rt, dialogId, sendableSeq);
    }
    await this.dispatchEpochPackets(rt, dialogId, wCid, res.epochId, res.packets, extraRelayKeys);
    return true;
  }

  /**
   * Per-packet confirmation (R8): confirms EACH packet individually ONLY after
   * (a) real HTTP 200 delivery via backup channel, OR (b) error-free Telegram server ack.
   * Each channel tracks its own unconfirmed packets independently (Telegram retries until ack, supersede, or expiry).
   */
  private async dispatchEpochPackets(
    rt: AccountRuntime,
    dialogId: bigint,
    wCid: bigint,
    epochId: Uint8Array,
    packets: readonly string[],
    extraRelayKeys?: Uint8Array[],
  ): Promise<void> {
    if (packets.length === 0 || !rt.isActiveLeader()) return;
    const epCopy = epochId.slice();
    const epHex = toHex(epCopy);

    // Record packets in persistent Telegram channel outbox before trying channels
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const ep = rt.engine.chat(wCid).epochs.get(epHex);
      if (!ep) return;
      const dk = dialogId.toString();
      const list = rt.tgPendingKeyPackets.get(dk) ?? [];
      let changed = false;
      for (const pkt of packets) {
        if (!pkt || list.some((x) => x.wire === pkt)) continue;
        list.push({ epochHex: epHex, epochSeq: ep.epochSeq, createdAt: Number(ep.createdAt), wire: pkt });
        changed = true;
      }
      if (changed) {
        rt.tgPendingKeyPackets.set(dk, list);
        await rt.store.saveTgPendingKeyPackets(dialogId, list);
      }
    });

    // Neither channel waits for the other: one of them may hang for a long time
    const overRelay = async () => {
      for (const pkt of packets) {
        if (!pkt || !rt.isActiveLeader()) continue;
        // Returns true ONLY on real HTTP 200 (never on local queue write!)
        const relayDelivered = await this.transport.postControlRelayDurable(
          rt.ownerUid, dialogId, pkt, extraRelayKeys, epHex,
        ).catch(() => false);
        if (relayDelivered) {
          await this.confirmSingleEpochPacket(rt, dialogId, wCid, epCopy, pkt);
        }
      }
    };
    const overTelegram = async () => {
      for (const pkt of packets) {
        if (!pkt || !rt.isActiveLeader()) continue;
        // Tracked independently via tgPendingKeyPackets until real Telegram ack
        await this.trySendSingleEpochPacketTelegram(rt, dialogId, wCid, epCopy, pkt);
      }
    };
    await Promise.all([overRelay(), overTelegram()]);
  }

  private async trySendSingleEpochPacketTelegram(
    rt: AccountRuntime,
    dialogId: bigint,
    wCid: bigint,
    epochId: Uint8Array,
    pkt: string,
  ): Promise<boolean> {
    if (!pkt || !rt.isActiveLeader()) return false;
    const pktKey = wireIdHex(pkt);
    const nowMs = monotonicMs();
    const prevSent = rt.inFlightKeyPackets.get(pktKey);
    if (prevSent !== undefined && nowMs - prevSent < INFLIGHT_KEY_PACKET_TTL_MS) {
      return false;
    }
    rt.inFlightKeyPackets.set(pktKey, nowMs);
    try {
      const tgAck = await this.transport.sendControlTelegram(rt.ownerUid, dialogId, pkt).catch(() => false);
      if (tgAck) {
        await rt.enqueue(async () => {
          if (!rt.isActiveLeader()) return;
          const dk = dialogId.toString();
          const list = rt.tgPendingKeyPackets.get(dk);
          if (list) {
            const next = list.filter((x) => x.wire !== pkt);
            if (next.length !== list.length) {
              if (next.length > 0) rt.tgPendingKeyPackets.set(dk, next);
              else rt.tgPendingKeyPackets.delete(dk);
              await rt.store.saveTgPendingKeyPackets(dialogId, next);
            }
          }
        });
        await this.confirmSingleEpochPacket(rt, dialogId, wCid, epochId, pkt);
        return true;
      }
      return false;
    } finally {
      rt.inFlightKeyPackets.delete(pktKey);
    }
  }

  /** Called by SpiderRelayEngine when a previously queued v2 control packet achieves HTTP 200 delivery. */
  async onRelayControlDelivered(ownerUid: bigint, dialogId: bigint, wire: string): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || !wire) return;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    const wCid = wireChatId(ownerUid, dialogId);
    const matchingEpochs: Uint8Array[] = [];
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      for (const ob of rt.engine.pendingEpochPackets(wCid)) {
        if (ob.packets.includes(wire)) matchingEpochs.push(ob.epochId);
      }
    });
    for (const epId of matchingEpochs) {
      await this.confirmSingleEpochPacket(rt, dialogId, wCid, epId, wire);
    }
  }

  private async confirmSingleEpochPacket(
    rt: AccountRuntime,
    dialogId: bigint,
    wCid: bigint,
    epochId: Uint8Array,
    pkt: string,
  ): Promise<void> {
    let sendableSeq = 0;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      if (rt.engine.confirmEpochPacketSent(wCid, epochId, pkt)) {
        await this.flushOrReload(rt);
        const active = rt.engine.activeSendEpoch(wCid);
        if (active) {
          await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
          await this.autoEngine.clearPlainOk(rt.ownerUid, dialogId);
          sendableSeq = active.epochSeq;
        }
      }
    });
    if (sendableSeq > 0) {
      await this.notifySendableEpochReady(rt, dialogId, sendableSeq);
    }
  }

  // ---- Trust mutations (approve / reject / remove / confirmNewDevices / caps / supergroup) ----

  async approveDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Pub?: Uint8Array,
  ): Promise<boolean> {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    let vouchWire: string | undefined;
    let onV2 = false;
    let saved = false;
    let sendableSeq = 0;
    const newlyInstalledEpochs: Uint8Array[] = [];

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      const epochsBefore = new Set(rt.engine.chat(wCid).epochs.keys());
      if (!rt.engine.approveDevice(wCid, userId, deviceId, ed25519Pub)) {
        return;
      }
      try {
        await this.flushOrReload(rt);
      } catch {
        return;
      }
      saved = true;
      for (const [epHex, ep] of rt.engine.chat(wCid).epochs.entries()) {
        if (!epochsBefore.has(epHex)) {
          rt.epochToDialog.set(epHex, dialogId);
          newlyInstalledEpochs.push(ep.epochId.slice());
        }
      }
      onV2 = !rt.engine.canSendV1(wCid);
      if (onV2) {
        const active = rt.engine.activeSendEpoch(wCid);
        if (active) {
          await this.recordSendableEpochSeqLocked(rt, wCid, active.epochSeq);
          sendableSeq = active.epochSeq;
        }
        const pinnedEd = ed25519Pub ?? this.getPinnedEd25519Sync(ownerUid, dialogId, userId, deviceId);
        if (pinnedEd) {
          vouchWire = rt.engine.buildVouch(wCid, VERDICT_APPROVE, userId, deviceId, pinnedEd);
        }
      }
    });

    if (!saved) return false;
    if (onV2 && dialogId < 0n && !this.isUserExcludedSync(ownerUid, dialogId, userId)) {
      await this.autoEngine.clearStaleExclusionForV2(ownerUid, dialogId, userId);
    }
    for (const epId of newlyInstalledEpochs) {
      await this.onEpochInstalled(rt, dialogId, epId);
    }
    if (sendableSeq > 0) {
      await this.notifySendableEpochReady(rt, dialogId, sendableSeq);
    }
    if (vouchWire) {
      await Promise.all([
        this.transport.sendControlTelegram(ownerUid, dialogId, vouchWire).catch(() => false),
        this.transport.postControlRelay(ownerUid, dialogId, vouchWire).catch(() => undefined),
      ]);
    }
    if (onV2) {
      await this.rotateEpoch(ownerUid, dialogId, true);
    }
    await this.replayHeld(rt, dialogId);
    return true;
  }

  async rejectDevice(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    ed25519Pub?: Uint8Array,
    broadcast = true,
  ): Promise<boolean> {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    const wCid = wireChatId(ownerUid, dialogId);
    let vouchWire: string | undefined;
    let onV2 = false;
    let justUpgraded = false;
    let saved = false;
    const immediateOutbox: PendingOutboxDispatch[] = [];

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      if (!rt.engine.rejectDevice(wCid, userId, deviceId)) {
        return;
      }
      const wasV1 = rt.engine.canSendV1(wCid);
      if (rt.engine.checkV2Upgrade(wCid)) {
        justUpgraded = wasV1;
      }
      onV2 = !rt.engine.canSendV1(wCid);
      if (onV2) {
        await this.maybeEnsureSendableEpochLocked(rt, dialogId, wCid, true, immediateOutbox);
      }
      try {
        await this.flushOrReload(rt);
      } catch {
        return;
      }
      saved = true;
      if (broadcast && onV2) {
        const pinnedEd = ed25519Pub ?? this.getPinnedEd25519Sync(ownerUid, dialogId, userId, deviceId);
        if (pinnedEd) {
          vouchWire = rt.engine.buildVouch(wCid, VERDICT_REJECT, userId, deviceId, pinnedEd);
        }
      }
    });

    if (!saved) return false;
    if (vouchWire) {
      await Promise.all([
        this.transport.sendControlTelegram(ownerUid, dialogId, vouchWire).catch(() => false),
        this.transport.postControlRelay(ownerUid, dialogId, vouchWire).catch(() => undefined),
      ]);
    }
    if (immediateOutbox.length > 0) {
      for (const d of immediateOutbox) {
        await this.dispatchEpochPackets(rt, d.dialogId, d.wireChatId, d.epochId, d.packets, undefined);
      }
    } else if (onV2 || justUpgraded) {
      await this.rotateEpoch(ownerUid, dialogId, true);
    }
    this.transport.onV2StateChanged?.(ownerUid, dialogId);
    return true;
  }

  async disableSilentDevice(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): Promise<boolean> {
    if (ownerUid === 0n || dialogId === 0n || userId <= 0n || deviceId === 0n) return false;
    const ed = this.getPinnedEd25519Sync(ownerUid, dialogId, userId, deviceId);
    if (!ed) return false;
    return this.rejectDevice(ownerUid, dialogId, userId, deviceId, ed, false);
  }

  isUserExcludedSync(ownerUid: bigint, dialogId: bigint, userId: bigint): bigint | undefined {
    if (ownerUid === 0n || dialogId >= 0n || userId <= 0n) return undefined;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    return rt.engine.isUserExcluded(wireChatId(ownerUid, dialogId), userId);
  }

  /** True if the newer exchange has devices or approvals of this person in the group, or cannot say now. */
  hasSomethingOfSync(ownerUid: bigint, dialogId: bigint, userId: bigint): boolean {
    if (ownerUid === 0n || dialogId >= 0n || userId <= 0n) return false;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return true;
    return rt.engine.hasSomethingOf(wireChatId(ownerUid, dialogId), userId);
  }

  async setConfirmNewDevices(ownerUid: bigint, dialogId: bigint, enabled: boolean): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const wCid = wireChatId(ownerUid, dialogId);
      await rt.store.rememberDialogMapping(wCid, dialogId);
      rt.engine.setConfirmNewDevices(wCid, enabled);
      await this.flushOrReload(rt);
    });
  }

  async notePeerCapsLevel(
    ownerUid: bigint,
    dialogId: bigint,
    userId: bigint,
    deviceId: bigint,
    capsLevel: number,
    ed25519Pub?: Uint8Array,
    trusted = true,
  ): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const wCid = wireChatId(ownerUid, dialogId);
      await rt.store.rememberDialogMapping(wCid, dialogId);
      rt.engine.notePeerCapsLevel(wCid, userId, deviceId, capsLevel, ed25519Pub, trusted);
      await this.flushOrReload(rt);
    });
  }

  /** Basic group -> supergroup migration on v2: one-time atomic move, preserves traces/decisions, keeps stricter trust. */
  async migrateGroupToSupergroup(ownerUid: bigint, fromDialogId: bigint, toDialogId: bigint): Promise<boolean> {
    if (ownerUid === 0n || fromDialogId >= 0n || toDialogId >= 0n || fromDialogId === toDialogId) return false;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    const fromWire = wireChatId(ownerUid, fromDialogId);
    const toWire = wireChatId(ownerUid, toDialogId);
    let migrated = false;
    let shouldRotate = false;

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const res = rt.engine.migrateGroupToSupergroup(fromWire, toWire);
      if (!res.migrated) return;
      await rt.store.rememberDialogMapping(toWire, toDialogId);
      await this.flushOrReload(rt);
      migrated = true;
      shouldRotate = res.shouldRotate;
    });

    if (migrated && shouldRotate) {
      await this.rotateEpoch(ownerUid, toDialogId, true);
    }
    if (migrated) {
      this.transport.onV2StateChanged?.(ownerUid, toDialogId);
    }
    return migrated;
  }

  // ---- Sending v2 messages (idempotent v2_sent_cache + single FULL IDB transaction) -----------

  lookupCachedSentWireSync(ownerUid: bigint, cacheKey: string): string | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !cacheKey) return undefined;
    const mem = rt.sentWireLru.get(cacheKey);
    if (mem) return mem;
    const disk = rt.store.getSentCache(cacheKey);
    if (disk) {
      putLru(rt.sentWireLru, cacheKey, disk, 256);
    }
    return disk;
  }

  async clearSentCache(ownerUid: bigint, cacheKey: string): Promise<void> {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !cacheKey) return;
    rt.sentWireLru.delete(cacheKey);
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.removeSentCache(cacheKey);
    });
  }

  async sendMessage(
    ownerUid: bigint,
    sourceDialogId: bigint,
    context: number,
    body: Uint8Array,
    isMedia: boolean,
    viewOnce: boolean,
    cacheKey?: string,
    arcCtx?: V2ArchiveWriteContext,
  ): Promise<V2SendResult | undefined> {
    if (ownerUid === 0n || sourceDialogId === 0n) return undefined;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) {
      return {
        ok: false,
        error: 'not_leader',
        senderIdx: -1,
        msgIndex: -1,
        archiveSaved: false,
        needRotation: false,
        rotationPackets: [],
      };
    }

    if (cacheKey) {
      const cached = this.lookupCachedSentWireSync(ownerUid, cacheKey);
      if (cached) {
        return {
          ok: true,
          wire: cached,
          wireId: wireIdBytes(cached),
          senderIdx: -1,
          msgIndex: -1,
          archiveSaved: true,
          needRotation: false,
          rotationPackets: [],
        };
      }
    }

    const wCid = wireChatId(ownerUid, sourceDialogId);
    let res!: V2SendResult;
    let bgRotation: PendingOutboxDispatch | undefined;
    const now = BigInt(this.serverNowSeconds());

    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) {
        res = {
          ok: false,
          error: 'not_leader',
          senderIdx: -1,
          msgIndex: -1,
          archiveSaved: false,
          needRotation: false,
          rotationPackets: [],
        };
        return;
      }
      // Re-check cache inside serialized queue
      if (cacheKey) {
        const cached = rt.sentWireLru.get(cacheKey) ?? rt.store.getSentCache(cacheKey);
        if (cached) {
          res = {
            ok: true,
            wire: cached,
            wireId: wireIdBytes(cached),
            senderIdx: -1,
            msgIndex: -1,
            archiveSaved: true,
            needRotation: false,
            rotationPackets: [],
          };
          return;
        }
      }

      await rt.store.rememberDialogMapping(wCid, sourceDialogId);

      // Background rotation when confirmed epoch hits 4096 msgs / 7d (autoRotate=false guarantees KEYS_V2 precedes data)
      const cur = rt.engine.activeSendEpoch(wCid);
      if (cur
        && (cur.sendChain.nextIndex >= EPOCH_ROTATE_MESSAGES || now - cur.createdAt >= EPOCH_ROTATE_SECONDS)
        && rt.engine.pendingEpochPackets(wCid).length === 0) {
        const bg = rt.engine.rotateEpoch(wCid, true, sourceDialogId === ownerUid);
        if (bg.ok && bg.epochId && bg.packets.length > 0) {
          await this.flushOrReload(rt);
          rt.epochToDialog.set(toHex(bg.epochId), sourceDialogId);
          bgRotation = { dialogId: sourceDialogId, wireChatId: wCid, epochId: bg.epochId, packets: bg.packets };
        }
      }

      const effectiveCtx: V2ArchiveWriteContext = {
        ...(arcCtx ?? { dialogId: sourceDialogId }),
        sentCacheKey: cacheKey,
      };
      // Attach sentWire inside commitBatch via pre-hook: store needs the wire AFTER engine builds it,
      // OR for non-viewOnce store writes sentCache atomically when sentWire is populated.
      // We first let engine stage pre_send_commit, inject sentCache row directly into the SAME staged plan,
      // and THEN flush ONE single FULL IndexedDB transaction!
      rt.store.setSingleArchiveContext(effectiveCtx);
      try {
        res = rt.engine.sendMessage(wCid, context, body, isMedia, viewOnce, false);
      } finally {
        rt.store.setSingleArchiveContext(undefined);
      }

      if (res.ok && res.wire && cacheKey) {
        // Inject v2_sent_cache row into the SAME pending pre_send_commit IDB transaction BEFORE flushing!
        rt.store.attachSentCacheToLastPendingBatch(
          cacheKey,
          arcCtx && arcCtx.dialogId !== 0n ? arcCtx.dialogId : sourceDialogId,
          res.wire,
          res.epochId ? toHex(res.epochId) : undefined,
          Number(now),
        );
      }

      // CRITICAL: Flush the single FULL IndexedDB transaction BEFORE returning wire to network!
      await this.flushOrReload(rt);

      if (res.ok && res.wire) {
        if (res.epochId) {
          rt.epochToDialog.set(toHex(res.epochId), sourceDialogId);
        }
        if (cacheKey) {
          putLru(rt.sentWireLru, cacheKey, res.wire, 256);
        }
      }
    });

    if (bgRotation) {
      const bg = bgRotation;
      void this.dispatchEpochPackets(rt, bg.dialogId, bg.wireChatId, bg.epochId, bg.packets, undefined);
    }
    return res;
  }

  // ---- Receiving v2 messages (single & batch) + UNKNOWN_EPOCH resolution ----------------------

  /** Synchronous read-only archive lookup verifying sender & context (R5). */
  peekArchiveSync(
    ownerUid: bigint,
    dialogId: bigint,
    wireId: Uint8Array,
    transportSenderUid = 0n,
  ): V2RecvResult | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const cached = rt.store.getArchive(wireId);
    if (!cached || cached.chatId !== wireChatId(ownerUid, dialogId)) return undefined;
    const isForwardedRec = Boolean(cached.forwarded);
    if (!isForwardedRec && transportSenderUid > 0n && cached.senderUserId > 0n && cached.senderUserId !== transportSenderUid) {
      return {
        status: 'INVALID_SIGNATURE',
        isMedia: false,
        senderUserId: transportSenderUid,
        senderDeviceId: 0n,
        msgIndex: -1,
        archiveFailed: false,
        needRotation: false,
        snapshotRollbackDetected: false,
        duplicateIndexAnomaly: false,
        trustedLock: false,
        legacyFormat: false,
        authorUnverified: true,
      };
    }
    return {
      status: 'FROM_ARCHIVE',
      body: cached.body,
      isMedia: cached.isMedia,
      senderUserId: cached.senderUserId,
      senderDeviceId: cached.senderDeviceId,
      msgIndex: -1,
      v2Auth: cached.v2Auth,
      archiveFailed: false,
      needRotation: false,
      snapshotRollbackDetected: false,
      duplicateIndexAnomaly: false,
      trustedLock: cached.trustedLock ?? true,
      legacyFormat: cached.legacyFormat ?? false,
      forwarded: isForwardedRec,
    };
  }

  async receiveSingle(
    ownerUid: bigint,
    dialogId: bigint,
    context: number,
    wire: string,
    transportSenderUid: bigint,
    viewOnce: boolean,
    messageDate: number,
    arcCtx?: V2ArchiveWriteContext,
  ): Promise<V2RecvResult | undefined> {
    if (ownerUid === 0n || dialogId === 0n || !wire) return undefined;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || rt.forgotten) return undefined;
    if (!rt.isActiveLeader()) {
      // The leader may have archived this message after the last archive reload in this window
      await this.archive.get(ownerUid, wireIdHex(wire)).catch(() => undefined);
      return this.peekArchiveSync(ownerUid, dialogId, wireIdBytes(wire), transportSenderUid);
    }

    const wCid = wireChatId(ownerUid, dialogId);
    let res: V2RecvResult | undefined;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      rt.store.setSingleArchiveContext(arcCtx);
      try {
        res = rt.engine.receiveMessage(wCid, context, wire, transportSenderUid, viewOnce, BigInt(messageDate));
      } finally {
        rt.store.setSingleArchiveContext(undefined);
      }
      await this.flushOrReload(rt);
    });
    if (res && viewOnce && res.status === 'OK' && arcCtx?.msgId) {
      putLru(rt.viewOnceWireByMsg, `${dialogId}:${arcCtx.msgId}`, wireIdBytes(wire), 512);
    }
    return res;
  }

  async receiveBatch(
    ownerUid: bigint,
    dialogId: bigint,
    items: readonly V2BatchRecvItem[],
    ctxByWireHex?: Map<string, V2ArchiveWriteContext>,
  ): Promise<(V2RecvResult | undefined)[]> {
    if (ownerUid === 0n || dialogId === 0n || items.length === 0) return [];
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || rt.forgotten) return [];
    if (!rt.isActiveLeader()) {
      return Promise.all(items.map((item) => (
        this.receiveSingle(ownerUid, dialogId, item.context, item.wire, item.transportSenderUid, item.viewOnce, 0)
      )));
    }

    const wCid = wireChatId(ownerUid, dialogId);
    let results: V2RecvResult[] = [];
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      await rt.store.rememberDialogMapping(wCid, dialogId);
      if (ctxByWireHex) {
        for (const [k, v] of ctxByWireHex.entries()) {
          rt.store.putBatchArchiveContext(k, v);
        }
      }
      try {
        results = rt.engine.receiveMessageBatch(wCid, items);
      } finally {
        rt.store.clearBatchArchiveContexts();
      }
      await this.flushOrReload(rt);
    });
    if (ctxByWireHex) {
      for (let i = 0; i < items.length && i < results.length; i++) {
        if (items[i].viewOnce && results[i].status === 'OK') {
          const wid = wireIdBytes(items[i].wire);
          const ctx = ctxByWireHex.get(toHex(wid));
          if (ctx?.msgId) {
            putLru(rt.viewOnceWireByMsg, `${dialogId}:${ctx.msgId}`, wid, 512);
          }
        }
      }
    }
    return results;
  }

  /**
   * UNKNOWN_EPOCH resolution (Памятка п. 5):
   * 1) Persist wire in v2_pending_wire.
   * 2) Poll Yandex relay mailboxes for dialog first.
   * 3) Search Telegram history anchored near msgDate + 300 (addOffset=-10, up to 10 pages / 7 days).
   * 4) ONLY if still missing after both channels, emit ANNOUNCE_V2(NEED_EPOCH=1) (rate-limited 1/hr, never >30d old).
   */
  async onUnknownEpoch(
    ownerUid: bigint,
    dialogId: bigint,
    wire: string,
    msgId: number,
    senderId: bigint,
    msgDate: number,
    viewOnce: boolean,
  ): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n || !wire) return;
    const parsed = parseMessageV2(wire);
    if (!parsed) return;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;

    const epHex = toHex(parsed.epochId);
    const wireHex = wireIdHex(wire);
    await rt.store.putPendingWire({
      dialogId,
      msgId,
      wireHex,
      epochHex: epHex,
      senderId,
      date: msgDate,
      viewOnce,
      createdAt: this.serverNowSeconds(),
      wire,
    });
    if (rt.engine.chat(wireChatId(ownerUid, dialogId)).epochs.has(epHex)) {
      await this.onEpochInstalled(rt, dialogId, parsed.epochId);
      return;
    }
    if (!this.autoEngine.isAutoEnabled(ownerUid, dialogId) && !this.isV2ChatSync(ownerUid, dialogId)) return;

    const searchKey = `${dialogId}:${epHex}`;
    const nowMs = monotonicMs();
    const prev = rt.unknownSearchAtMs.get(searchKey);
    if (prev !== undefined && nowMs - prev < UNKNOWN_SEARCH_COOLDOWN_MS) {
      return;
    }
    rt.unknownSearchAtMs.set(searchKey, nowMs);
    void this.searchEpochKeyBeforeAsking(rt, dialogId, epHex, msgDate);
  }

  private async searchEpochKeyBeforeAsking(
    rt: AccountRuntime,
    dialogId: bigint,
    epHex: string,
    msgDate: number,
  ): Promise<void> {
    if (!rt.isActiveLeader()) return;
    const wCid = wireChatId(rt.ownerUid, dialogId);
    const hasEp = () => rt.engine.chat(wCid).epochs.has(epHex);
    const searchKey = `${dialogId}:${epHex}`;
    let hadTimeoutOrTransient = false;

    // 1. Poll relay mailboxes for this dialog with a bounded timeout so a stuck relay never stalls Telegram search
    const relayOutcome = await withTimeout(
      this.transport.pollDialogRelayForKeys(rt.ownerUid, dialogId).then(() => 'OK' as const, () => 'ERR' as const),
      this.catchupRequestTimeoutMs,
      () => 'TIMEOUT' as const,
    );
    if (relayOutcome !== 'OK') hadTimeoutOrTransient = true;
    if (hasEp() || rt.forgotten) return;

    // 2. Paginate Telegram history anchored near msgDate (bounded per-request timeout)
    if (this.transport.fetchDialogHistoryPage) {
      const peerRes: V2PeerResolveResult = this.transport.ensureDialogPeerResolved
        ? await withTimeout(
          this.transport.ensureDialogPeerResolved(rt.ownerUid, dialogId).catch(() => 'TRANSIENT' as const),
          this.catchupRequestTimeoutMs,
          () => 'TRANSIENT' as const,
        )
        : 'OK';
      if (peerRes === 'TRANSIENT') {
        hadTimeoutOrTransient = true;
      } else if (peerRes === 'OK') {
        let offsetId = 0;
        for (let page = 0; page < SEARCH_EPOCH_MAX_PAGES; page++) {
          if (hasEp() || !rt.isActiveLeader()) return;
          const res = await withTimeout(
            this.transport.fetchDialogHistoryPage(rt.ownerUid, dialogId, page === 0 && msgDate > 0
              ? { offsetDate: msgDate + 300, addOffset: -10, limit: CATCHUP_PAGE_SIZE }
              : { offsetId, limit: CATCHUP_PAGE_SIZE }).catch((err: unknown): V2HistoryPageResult => ({
              ok: false,
              errorCode: 0,
              errorText: err instanceof Error ? err.message : String(err),
            })),
            this.catchupRequestTimeoutMs,
            (): V2HistoryPageResult => ({ ok: false, errorCode: 0, errorText: 'TIMEOUT' }),
          );
          if (!res.ok) {
            if (classifyCatchupError(res.errorCode, res.errorText) === 'TRANSIENT') {
              hadTimeoutOrTransient = true;
            }
            break;
          }
          if (!res.messages || res.messages.length === 0) break;
          await this.processHistoryPageControls(rt, dialogId, res.messages);
          if (hasEp()) return;

          let minId = Number.MAX_SAFE_INTEGER;
          let minDate = Number.MAX_SAFE_INTEGER;
          for (const m of res.messages) {
            if (m.id > 0 && m.id < minId) minId = m.id;
            if (m.date > 0 && m.date < minDate) minDate = m.date;
          }
          const noProgress = minId === Number.MAX_SAFE_INTEGER || (offsetId > 0 && minId >= offsetId);
          const reachedWindow = msgDate > 0 && minDate !== Number.MAX_SAFE_INTEGER
            && minDate <= msgDate - SEARCH_EPOCH_WINDOW_BACK_SEC;
          if (noProgress || reachedWindow) break;
          offsetId = minId;
        }
      }
    }

    if (hasEp() || !rt.isActiveLeader()) return;

    // 3. Schedule bounded retry when relay or Telegram timed out / failed transiently
    if (hadTimeoutOrTransient) {
      const attempt = rt.unknownEpochRetryAttempts.get(searchKey) ?? 0;
      if (attempt < UNKNOWN_EPOCH_RETRY_MAX && !rt.unknownEpochRetryTimers.has(searchKey)) {
        rt.unknownEpochRetryAttempts.set(searchKey, attempt + 1);
        const delayMs = Math.min(CATCHUP_RETRY_MAX_MS, this.catchupRetryBaseMs * (2 ** Math.min(attempt, 4)));
        const timer = setTimeout(() => {
          rt.unknownEpochRetryTimers.delete(searchKey);
          if (rt.isActiveLeader() && !hasEp()) {
            void this.searchEpochKeyBeforeAsking(rt, dialogId, epHex, msgDate);
          }
        }, delayMs);
        rt.unknownEpochRetryTimers.set(searchKey, timer);
      }
    }

    // 4. Rate-limited NEED_EPOCH announce (never for ancient >30d history)
    const now = this.serverNowSeconds();
    if (msgDate > 0 && now - msgDate > 30 * 86400) return;
    // Nobody gives out epochs that are older than the last request
    const askedAt = Number(rt.store.getMeta(`ann_v2:${wCid.toString()}`));
    if (msgDate > 0 && msgDate <= askedAt && this.hasLiveV2EpochsSync(rt.ownerUid, dialogId)) return;
    const dKey = dialogId.toString();
    const lastAsk = rt.lastNeedEpochAtSec.get(dKey);
    if (lastAsk !== undefined && now - lastAsk < NEED_EPOCH_COOLDOWN_SEC) return;
    rt.lastNeedEpochAtSec.set(dKey, now);
    await this.sendAnnounceV2(rt.ownerUid, dialogId, true);
  }

  private async onEpochInstalled(rt: AccountRuntime, dialogId: bigint, epochId: Uint8Array): Promise<void> {
    if (!rt.isActiveLeader()) return;
    const epHex = toHex(epochId);
    const retryKey = `${dialogId}:${epHex}`;
    const pendingTimer = rt.unknownEpochRetryTimers.get(retryKey);
    if (pendingTimer !== undefined) {
      clearTimeout(pendingTimer);
      rt.unknownEpochRetryTimers.delete(retryKey);
    }
    rt.unknownEpochRetryAttempts.delete(retryKey);
    const pending = await rt.store.takePendingWiresForEpoch(dialogId, epHex);
    if (pending.length === 0) return;

    const batch: V2BatchRecvItem[] = [];
    const ctxMap = new Map<string, V2ArchiveWriteContext>();
    for (const pw of pending) {
      batch.push({
        context: CONTEXT_MESSAGE,
        wire: pw.wire,
        transportSenderUid: pw.senderId,
        viewOnce: pw.viewOnce,
        messageDate: BigInt(pw.date),
      });
      ctxMap.set(pw.wireHex, {
        dialogId,
        msgId: pw.msgId,
        date: pw.date,
        out: pw.senderId === rt.ownerUid,
        channelState: dialogId > 0n ? 0 : -1,
      });
    }
    const results = await this.receiveBatch(rt.ownerUid, dialogId, batch, ctxMap);
    const decrypted: V2DecryptedPendingItem[] = [];
    for (let i = 0; i < pending.length && i < results.length; i++) {
      const result = results[i];
      if (result?.status === 'UNKNOWN_EPOCH') {
        await rt.store.putPendingWire(pending[i]).catch(() => undefined);
      } else if (result?.status === 'OK' || result?.status === 'FROM_ARCHIVE') {
        decrypted.push({
          dialogId,
          msgId: pending[i].msgId,
          wireHex: pending[i].wireHex,
          senderId: pending[i].senderId,
          date: pending[i].date,
          viewOnce: pending[i].viewOnce,
          result,
        });
      }
    }
    if (decrypted.length > 0) {
      this.transport.onPendingMessagesDecrypted?.(rt.ownerUid, dialogId, decrypted);
    }
  }

  // ---- View-once, drafts, calls, forwards, imported auth & history transfer -------------------

  async consumeViewOnce(ownerUid: bigint, dialogId: bigint, msgId: number, explicitWireId?: Uint8Array): Promise<boolean> {
    if (ownerUid === 0n || dialogId === 0n) return false;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || !rt.isActiveLeader()) return false;
    const wireId = explicitWireId ?? rt.viewOnceWireByMsg.get(`${dialogId}:${msgId}`);
    rt.viewOnceWireByMsg.delete(`${dialogId}:${msgId}`);
    if (!wireId) return false;
    let consumed = false;
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      consumed = rt.engine.consumeViewOnce(wireChatId(ownerUid, dialogId), wireId);
      await this.flushOrReload(rt);
    });
    return consumed;
  }

  sealDraftSync(ownerUid: bigint, dialogId: bigint, body: Uint8Array): string | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    return rt.engine.sealDraft(wireChatId(ownerUid, dialogId), body);
  }

  openDraftSync(ownerUid: bigint, wire: string): Uint8Array | undefined {
    const epId = peekServiceEpochId(wire);
    if (!epId) return undefined;
    const epHex = toHex(epId);
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const mapped = rt.epochToDialog.get(epHex);
    if (mapped !== undefined) {
      const res = rt.engine.openDraft(wireChatId(ownerUid, mapped), wire);
      if (res) return res;
    }
    for (const wCid of rt.store.listChatIds()) {
      if (rt.engine.chat(wCid).epochs.has(epHex)) {
        const d = rt.store.resolveDialogIdForWireChat(wCid);
        if (d !== 0n) rt.epochToDialog.set(epHex, d);
        return rt.engine.openDraft(wCid, wire);
      }
    }
    return undefined;
  }

  sealCallMessageSync(ownerUid: bigint, dialogId: bigint, scopeId: bigint, senderId: bigint, body: Uint8Array): string | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    return rt.engine.sealCallMessage(wireChatId(ownerUid, dialogId), scopeId, senderId, body);
  }

  openCallMessageSync(
    ownerUid: bigint,
    dialogIdHint: bigint,
    scopeId: bigint,
    senderId: bigint,
    wire: string,
  ): Uint8Array | undefined {
    const epId = peekServiceEpochId(wire);
    if (!epId) return undefined;
    const epHex = toHex(epId);
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const dHint = dialogIdHint !== 0n ? dialogIdHint : rt.epochToDialog.get(epHex);
    if (dHint !== undefined && dHint !== 0n) {
      const res = rt.engine.openCallMessage(wireChatId(ownerUid, dHint), scopeId, senderId, wire);
      if (res) return res;
    }
    for (const wCid of rt.store.listChatIds()) {
      if (rt.engine.chat(wCid).epochs.has(epHex)) {
        return rt.engine.openCallMessage(wCid, scopeId, senderId, wire);
      }
    }
    return undefined;
  }

  async openForwardedV2(
    ownerUid: bigint,
    wire: string,
    targetDialogId: bigint,
    transportSenderUid: bigint,
    msgId: number,
    msgDate: number,
    viewOnce: boolean,
    channelState: 1 | 0 | -1 = -1,
  ): Promise<{ sourceDialogId: bigint; result: V2RecvResult } | undefined> {
    const parsed = parseMessageV2(wire);
    if (!parsed) return undefined;
    const rt = await this.ensureAccountLoaded(ownerUid);
    if (!rt || rt.forgotten) return undefined;
    const epHex = toHex(parsed.epochId);
    let sourceDialogId = rt.epochToDialog.get(epHex) ?? 0n;
    if (sourceDialogId === 0n) {
      for (const wCid of rt.store.listChatIds()) {
        if (rt.engine.chat(wCid).epochs.has(epHex)) {
          sourceDialogId = rt.store.resolveDialogIdForWireChat(wCid);
          if (sourceDialogId !== 0n) rt.epochToDialog.set(epHex, sourceDialogId);
          break;
        }
      }
    }
    if (sourceDialogId === 0n) return undefined;
    const res = await this.receiveSingle(
      ownerUid,
      sourceDialogId,
      CONTEXT_FORWARD,
      wire,
      transportSenderUid,
      viewOnce,
      msgDate,
      { dialogId: targetDialogId, msgId, date: msgDate, forwarded: true, channelState },
    );
    if (!res || (res.status !== 'OK' && res.status !== 'FROM_ARCHIVE')) return undefined;
    return { sourceDialogId, result: res };
  }

  verifyImportedAuthSync(
    ownerUid: bigint,
    dialogId: bigint,
    senderUserId: bigint,
    body: Uint8Array,
    isMedia: boolean,
    v2Auth: Uint8Array | undefined,
  ): V2AuthVerifyResult {
    const invalid: V2AuthVerifyResult = { status: 'INVALID', senderDeviceId: 0n, epochSeq: 0, senderIdx: -1, msgIndex: -1 };
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized || !v2Auth || v2Auth.length === 0) return invalid;
    return rt.engine.verifyImportedAuth(wireChatId(ownerUid, dialogId), senderUserId, body, isMedia, v2Auth);
  }

  encryptionTargetForDeviceSync(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): DeviceBundle | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const p = rt.engine.chat(wireChatId(ownerUid, dialogId)).knownDevices.get(`${userId}:${deviceId}`);
    if (!p || !p.x25519Pub || !p.mlkemPub) return undefined;
    return {
      userId: p.userId,
      deviceId: p.deviceId,
      ed25519: p.ed25519Pub.slice(),
      x25519: p.x25519Pub.slice(),
      mlkem: p.mlkemPub.slice(),
    };
  }

  /** Finds the newest v2 encryption target or pinned identity for (userId, deviceId) across chats (used for SPHT). */
  findEncryptionTargetAcrossChatsSync(ownerUid: bigint, userId: bigint, deviceId: bigint, dialogIdHint = 0n): DeviceBundle | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    if (dialogIdHint !== 0n) {
      const direct = this.encryptionTargetForDeviceSync(ownerUid, dialogIdHint, userId, deviceId);
      if (direct) return direct;
    }
    const dk = `${userId}:${deviceId}`;
    let best: V2PeerDevice | undefined;
    for (const wCid of rt.store.listChatIds()) {
      const p = rt.engine.chat(wCid).knownDevices.get(dk);
      if (!p || p.rejected || !p.x25519Pub || !p.mlkemPub) continue;
      if (!best || p.highestPreKeyId > best.highestPreKeyId) best = p;
    }
    if (!best || !best.x25519Pub || !best.mlkemPub) return undefined;
    return {
      userId: best.userId,
      deviceId: best.deviceId,
      ed25519: best.ed25519Pub.slice(),
      x25519: best.x25519Pub.slice(),
      mlkem: best.mlkemPub.slice(),
    };
  }

  /** Finds pinned Ed25519 for (userId, deviceId) in dialogIdHint or across v2 chats (for verifying v2-only SPHT senders). */
  findPinnedBundleForHistorySync(ownerUid: bigint, dialogId: bigint, userId: bigint, deviceId: bigint): DeviceBundle | undefined {
    const direct = this.findEncryptionTargetAcrossChatsSync(ownerUid, userId, deviceId, dialogId);
    if (direct) return direct;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || rt.forgotten || !rt.initialized) return undefined;
    const dk = `${userId}:${deviceId}`;
    const checkChat = (wCid: bigint): DeviceBundle | undefined => {
      const p = rt.engine.chat(wCid).knownDevices.get(dk);
      if (!p || p.rejected) return undefined;
      return {
        userId: p.userId,
        deviceId: p.deviceId,
        ed25519: p.ed25519Pub.slice(),
        x25519: p.x25519Pub ? p.x25519Pub.slice() : new Uint8Array(32),
        mlkem: p.mlkemPub ? p.mlkemPub.slice() : new Uint8Array(1184),
      };
    };
    if (dialogId !== 0n) {
      const hit = checkChat(wireChatId(ownerUid, dialogId));
      if (hit) return hit;
    }
    for (const wCid of rt.store.listChatIds()) {
      const hit = checkChat(wCid);
      if (hit) return hit;
    }
    return undefined;
  }

  openHistoryTransferSync(
    ownerUid: bigint,
    packet: Uint8Array,
    senderBundle: DeviceBundle,
    legacyIdentity?: DeviceIdentity,
  ): OpenedHistoryTransfer | undefined {
    const rt = this.runtimes.get(ownerUid);
    if (rt && !rt.forgotten && rt.initialized) {
      const d = rt.engine.deviceState();
      const ids = Array.from(d.preKeys.keys()).sort((a, b) => b - a);
      for (const pkId of ids) {
        const meta = d.preKeys.get(pkId);
        const blob = rt.store.loadPreKey(pkId);
        if (!meta || !blob) continue;
        const sec = decodePreKeySecret(blob, pkId, meta.x25519Pub, meta.mlkemPub);
        if (!sec) continue;
        try {
          const id: DeviceIdentity = {
            bundle: {
              userId: d.ownerUid,
              deviceId: d.deviceId,
              ed25519: d.ed25519Pub,
              x25519: sec.x25519Pub,
              mlkem: sec.mlkemPub,
            },
            ed25519Private: d.ed25519Priv,
            x25519Private: sec.x25519Priv,
            mlkemPrivate: sec.mlkemPriv,
          };
          const opened = openHistoryTransfer(packet, id, senderBundle);
          if (opened) return opened;
        } finally {
          sec.x25519Priv.fill(0);
          sec.mlkemPriv.fill(0);
        }
      }
    }
    return legacyIdentity ? openHistoryTransfer(packet, legacyIdentity, senderBundle) : undefined;
  }

  // ---- Forget chat / account logout (Памятка п. 9 & Step 1.6) ---------------------------------

  async forgetChatKeys(ownerUid: bigint, dialogId: bigint): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    const rt = this.runtimes.get(ownerUid);
    if (!rt || !rt.isActiveLeader()) return;
    const wCid = wireChatId(ownerUid, dialogId);
    await rt.enqueue(async () => {
      if (!rt.isActiveLeader()) return;
      const cs = rt.engine.chat(wCid);
      for (const epHex of Array.from(cs.epochs.keys())) {
        rt.epochToDialog.delete(epHex);
        const epId = fromHex(epHex);
        if (epId) {
          rt.store.commitBatch('delete_chat_keys', 'FULL', [
            { type: 'deleteAllEpochKeys', chatId: wCid, epochId: epId },
          ]);
        }
      }
      cs.epochs.clear();
      cs.legacyV1Keys.clear();
      rt.store.commitBatch('delete_chat_keys_meta', 'FULL', [
        { type: 'saveChatMeta', chatId: wCid, data: encodeChatState(cs) },
      ]);
      await this.flushOrReload(rt);
      await rt.store.deleteMeta(`${META_CATCHUP_CURSOR_PREFIX}${dialogId.toString()}`);
      await rt.store.deleteMeta(`${META_SENDABLE_SEQ_PREFIX}${wCid.toString()}`);
    });
  }

  /**
   * Logout cleanup: sets `forgotten = true` FIRST, cancels timers, waits briefly for the per-account queue,
   * wipes RAM & DPAPI pre-key files, and releases AccountCoreLock BEFORE archive DB deletion!
   */
  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    this.forgottenAccounts.add(ownerUid);
    const rt = this.runtimes.get(ownerUid);
    this.runtimes.delete(ownerUid);
    if (!rt) {
      const prefix = `v2_pk_${ownerUid.toString()}_`;
      if (this.secureStore.listPrefix) {
        const slots = await this.secureStore.listPrefix(prefix).catch(() => []);
        for (const s of slots) {
          await this.secureStore.remove(s).catch(() => undefined);
        }
      }
      return;
    }

    rt.forgotten = true;
    rt.leaveLeadership();
    rt.store.markForgotten();
    for (const timer of rt.scheduledEpochRefresh.values()) clearTimeout(timer);
    rt.scheduledEpochRefresh.clear();
    for (const timer of rt.askTimers.values()) clearTimeout(timer);
    rt.askTimers.clear();
    if (rt.catchupRetryTimer !== undefined) {
      clearTimeout(rt.catchupRetryTimer);
      rt.catchupRetryTimer = undefined;
    }
    for (const timer of rt.unknownEpochRetryTimers.values()) clearTimeout(timer);
    rt.unknownEpochRetryTimers.clear();
    rt.unknownEpochRetryAttempts.clear();
    rt.syncGeneration++;
    rt.telegramSynced = false;
    rt.relaySynced = false;
    rt.telegramCatchupRunning = false;

    // Wait briefly for in-flight work, but never block logout indefinitely on a long task.
    const queueTail = rt.currentQueue();
    const drained = await rt.drainQueue(this.forgetDrainTimeoutMs);

    rt.epochToDialog.clear();
    rt.unknownSearchAtMs.clear();
    rt.lastNeedEpochAtSec.clear();
    rt.viewOnceWireByMsg.clear();
    rt.sentWireLru.clear();
    rt.inFlightKeyPackets.clear();
    rt.pendingKeysAwaitingMembers.clear();
    rt.pendingAdminCheckControls.clear();
    rt.tgPendingKeyPackets.clear();
    rt.lastAutoEpochRefreshFailMs.clear();
    rt.catchupTopSweptGen.clear();

    await rt.store.wipePreKeysAndMemory();
    await rt.lock.release();

    if (!drained) {
      void queueTail.finally(() => {
        if (this.forgottenAccounts.has(ownerUid)) {
          void rt.store.wipePreKeysAndMemory().catch(() => undefined);
        }
      });
    }
  }

  /** Gracefully releases all locks (used on window close / multi-window handover tests). */
  async shutdownAll(): Promise<void> {
    this.detachSystemLifecycleListeners();
    for (const rt of Array.from(this.runtimes.values())) {
      for (const timer of rt.scheduledEpochRefresh.values()) clearTimeout(timer);
      rt.scheduledEpochRefresh.clear();
      if (rt.catchupRetryTimer !== undefined) {
        clearTimeout(rt.catchupRetryTimer);
        rt.catchupRetryTimer = undefined;
      }
      for (const timer of rt.unknownEpochRetryTimers.values()) clearTimeout(timer);
      rt.unknownEpochRetryTimers.clear();
      rt.unknownEpochRetryAttempts.clear();
      await rt.drainQueue();
      await rt.lock.release();
    }
    this.runtimes.clear();
    this.transport.onShutdown?.();
  }
}

// ---- Pure helpers -----------------------------------------------------------------------------

export function isV2ControlWire(wire: string): boolean {
  const raw = unwrapBytes(wire);
  if (!raw || raw.length < 2 || raw[0] !== SPIDER_CONTROL) return false;
  const t = raw[1];
  return t === TYPE_ANNOUNCE_V2 || t === TYPE_KEYS_V2 || t === TYPE_VOUCH_V2 || t === TYPE_MEMBERS_V2;
}

function monotonicMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function monotonicSec(): number {
  return Math.floor(monotonicMs() / 1000);
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout<T>(promise: Promise<T>, ms: number, onTimeout: () => T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutP = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(onTimeout()), ms);
  });
  return Promise.race([promise, timeoutP]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

function isCatchupHoldDeadlineExceeded(nowSec: number, startedAtSec: number, totalPages: number): boolean {
  return (startedAtSec > 0 && nowSec - startedAtSec >= CATCHUP_MAX_HOLD_SECONDS)
    || totalPages >= MAX_CATCHUP_TOTAL_PAGES_PER_DIALOG;
}

function classifyCatchupError(code?: number, text?: string): 'PERMANENT' | 'TRANSIENT' {
  const upper = (text ?? '').toUpperCase();
  if (code === 420 || upper.startsWith('FLOOD_WAIT') || upper.startsWith('SLOWMODE_WAIT')
    || (code !== undefined && (code <= 0 || code >= 500 || code === -500))) {
    return 'TRANSIENT';
  }
  const permanentTokens = [
    'CHANNEL_PRIVATE', 'CHANNEL_INVALID', 'CHANNEL_PUBLIC_GROUP_NA',
    'CHAT_ID_INVALID', 'CHAT_INVALID', 'CHAT_FORBIDDEN', 'CHAT_RESTRICTED', 'CHAT_WRITE_FORBIDDEN',
    'USER_NOT_PARTICIPANT', 'USER_BANNED_IN_CHANNEL', 'PEER_ID_INVALID',
    'INPUT_USER_DEACTIVATED', 'USER_ID_INVALID', 'USER_IS_BLOCKED', 'MIGRATED',
  ];
  for (const tok of permanentTokens) {
    if (upper.includes(tok)) return 'PERMANENT';
  }
  return 'TRANSIENT';
}

function transientRetryDelayMs(text: string | undefined, attempt: number): number {
  if (text) {
    const m = /WAIT_(\d+)/i.exec(text);
    if (m) {
      const sec = Number(m[1]);
      if (Number.isFinite(sec)) {
        return Math.min(300_000, Math.max(1000, sec * 1000 + 200));
      }
    }
  }
  return Math.min(60_000, 2000 << Math.min(Math.max(0, attempt - 1), 5));
}

function leaderScoreBytes(wCid: bigint, maxEpochSeq: number, uid: bigint, deviceId: bigint): Uint8Array {
  const buf = new Uint8Array(28);
  const dv = new DataView(buf.buffer);
  dv.setBigInt64(0, wCid, false);
  dv.setInt32(8, maxEpochSeq, false);
  dv.setBigInt64(12, uid, false);
  dv.setBigInt64(20, deviceId, false);
  return sha256(buf);
}

function compareBytesUnsigned(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = a[i] - b[i];
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

function putLru<K, V>(map: Map<K, V>, key: K, val: V, maxSize: number): void {
  if (map.has(key)) map.delete(key);
  map.set(key, val);
  if (map.size > maxSize) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
}

export { bytesEqual, utf8Encode };
