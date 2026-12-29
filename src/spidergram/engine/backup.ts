/**
 * SpiderBackupManager: A4 streaming encrypted backup management, calendar scheduling,
 * confirmed delivery (Saved Messages or folder), estimation, and two-pass restore for Desktop.
 */
import { quarantineCorruptSlot } from '../core/accountSlots';
import type { SpiderArchiveRecord } from '../core/archiveCodec';
import {
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_RELAY_ONLY,
} from '../core/archiveCodec';
import {
  applyVerifiedBackupStream,
  BACKUP_ID_BYTES,
  BACKUP_SALT_BYTES,
  type BackupChatSetting,
  type BackupErrorCode,
  type BackupFileBlob,
  type BackupFileStreamEntry,
  type BackupKdfParams,
  type BackupPartSink,
  type BackupPartSource,
  type BackupVerifiedDevice,
  bytesFileStreamEntry,
  bytesPartSource,
  CHAT_FLAG_ALWAYS_ENCRYPT,
  CHAT_FLAG_CONFIRM_DEVICES,
  CHAT_FLAG_MAX_PROTECTION,
  CHAT_FLAG_NO_COPY_ME,
  CHAT_FLAG_NO_COPY_THEM,
  CHAT_FLAG_NO_SCREENSHOTS,
  CHAT_FLAG_SEND,
  collectChunksSink,
  DEFAULT_BACKUP_KDF,
  DEFAULT_MAX_PART_BYTES,
  FILE_POLICY_ALL,
  FILE_POLICY_NONE,
  FILE_POLICY_RELAY_ONLY,
  generateRecoveryCode,
  MEDIA_CATEGORY_COUNT,
  MEDIA_DOCUMENTS,
  MEDIA_MUSIC,
  MEDIA_PHOTOS,
  MEDIA_ROUNDS,
  MEDIA_STICKERS_GIFS,
  MEDIA_VIDEOS,
  MEDIA_VOICES,
  partitionFilesForBackupParts,
  sealBackupPartStream,
  SpiderBackupError,
  verifyBackupPartsStream,
} from '../core/backupCodec';
import { concatBytes, toHex } from '../core/bytes';
import { randomBytes } from '../core/crypto';
import { paddedFileLength } from '../core/file';
import { MEDIA_KIND_PHOTO, unpackMediaDescriptor } from '../core/formats';
import type { SecureStoreBackend } from '../core/keys';
import type { SpiderArchiveStore } from './archive';

export type BackupSchedule = 'off' | 'daily' | 'weekly' | 'monthly';
export type BackupDestination = 'saved_messages' | 'folder';

export const BACKUP_FILE_EXTENSION = '.spiderbackup';
export const BACKUP_STALE_SECONDS = 30 * 24 * 3600;
export const BACKUP_KEEP_RECENT = 2;

export interface BackupSettings {
  schedule: BackupSchedule;
  scheduleHour: number;
  destination: BackupDestination;
  folderName: string;
  mediaPolicies: number[]; // length 7: 0=relay_only, 1=all, 2=none
  maxFileSizeBytes: number; // 0 = unlimited
  excludedDialogs: string[];
  lastBackupAt: number;
  lastArchivedMsgDate: number;
  lastError: string;
  recoveryCodeConfirmed: boolean;
  savedBackupMsgIds: number[];
  savedBackupBatches: number[][];
  localBackupBatches: string[][];
  backupFoundInSavedMessages: boolean;
  restorePromptDismissed: boolean;
}

export interface BackupEstimate {
  recordsCount: number;
  filesCount: number;
  estimatedBytes: number;
}

export interface BackupCreateResult {
  ok: boolean;
  skippedNoChanges?: boolean;
  recordsCount: number;
  filesCount: number;
  totalBytes: number;
  partsCount: number;
  parts: Array<{ fileName: string; bytes: Uint8Array }>;
  writtenPaths?: string[];
  deliveredMsgIds?: number[];
  error?: string;
}

export interface BackupRestoreResult {
  ok: boolean;
  errorCode?: BackupErrorCode;
  errorMessage?: string;
  recordsImported: number;
  settingsRestored: number;
  verifiedDevicesRestored: number;
  filesRestored: number;
  relayRecords: SpiderArchiveRecord[];
}

export interface FolderPartWriterHandle {
  readonly sink: BackupPartSink;
  finish(): Promise<string>;
  abort(): Promise<void>;
}

export interface BackupHostCallbacks {
  collectChatSettings(ownerUid: bigint, excluded: Set<bigint>): BackupChatSetting[];
  collectVerifiedDevices(ownerUid: bigint, excluded: Set<bigint>): BackupVerifiedDevice[];
  resolveLocalMedia?(ownerUid: bigint, record: SpiderArchiveRecord, category: number): Promise<Uint8Array | undefined>;
  resolveLocalMediaStream?(ownerUid: bigint, record: SpiderArchiveRecord, category: number): Promise<BackupFileStreamEntry | undefined>;
  applyRestoredChatSettings(ownerUid: bigint, settings: BackupChatSetting[]): Promise<void>;
  applyRestoredVerifiedDevices(ownerUid: bigint, devices: BackupVerifiedDevice[]): Promise<void>;
  storeRestoredFile?(ownerUid: bigint, blob: BackupFileBlob): Promise<void>;
  deliverToSavedMessages?(ownerUid: bigint, fileName: string, bytes: Uint8Array): Promise<number | undefined>;
  deleteOldSavedMessages?(ownerUid: bigint, msgIds: number[]): Promise<void>;
  openFolderPartSink?(ownerUid: bigint, folderPath: string, fileName: string): Promise<FolderPartWriterHandle | undefined>;
  deleteOldFolderFiles?(ownerUid: bigint, folderPath: string, fileNames: string[]): Promise<void>;
}

const CODE_SLOT_PREFIX = 'backup_code_';
const CFG_SLOT_PREFIX = 'backup_cfg_';

export function defaultBackupSettings(): BackupSettings {
  return {
    schedule: 'weekly',
    scheduleHour: 3,
    destination: 'saved_messages',
    folderName: '',
    mediaPolicies: new Array(MEDIA_CATEGORY_COUNT).fill(FILE_POLICY_RELAY_ONLY),
    maxFileSizeBytes: 50 * 1024 * 1024,
    excludedDialogs: [],
    lastBackupAt: 0,
    lastArchivedMsgDate: 0,
    lastError: '',
    recoveryCodeConfirmed: false,
    savedBackupMsgIds: [],
    savedBackupBatches: [],
    localBackupBatches: [],
    backupFoundInSavedMessages: false,
    restorePromptDismissed: false,
  };
}

/**
 * Computes the most recent scheduled backup slot (Unix seconds) at scheduleHour:00 local time
 * that is <= nowSec. Mirrors Android SpiderBackup.lastScheduledSlotUnix().
 */
export function lastScheduledSlotUnix(nowSec: number, schedule: BackupSchedule, scheduleHour: number): number {
  if (schedule === 'off') return 0;
  const hour = Math.max(0, Math.min(23, Math.floor(scheduleHour)));
  const d = new Date(nowSec * 1000);
  d.setMinutes(0, 0, 0);
  d.setHours(hour);

  if (schedule === 'daily') {
    if (Math.floor(d.getTime() / 1000) > nowSec) {
      d.setDate(d.getDate() - 1);
    }
  } else if (schedule === 'weekly') {
    // Sunday of the current week at scheduleHour:00
    d.setDate(d.getDate() - d.getDay());
    if (Math.floor(d.getTime() / 1000) > nowSec) {
      d.setDate(d.getDate() - 7);
    }
  } else if (schedule === 'monthly') {
    d.setDate(1);
    if (Math.floor(d.getTime() / 1000) > nowSec) {
      d.setMonth(d.getMonth() - 1);
    }
  } else {
    return 0;
  }
  return Math.floor(d.getTime() / 1000);
}

export function categorizeMediaFromRecord(rec: SpiderArchiveRecord): number {
  if ((rec.flags & ARCHIVE_FLAG_IS_MEDIA) === 0) return MEDIA_DOCUMENTS;
  const desc = unpackMediaDescriptor(rec.body);
  if (!desc) return MEDIA_DOCUMENTS;
  if (desc.kind === MEDIA_KIND_PHOTO) return MEDIA_PHOTOS;
  if (desc.extras?.sticker) return MEDIA_STICKERS_GIFS;
  for (const attr of desc.attributes) {
    if (attr.type === 'animated' || attr.type === 'sticker') return MEDIA_STICKERS_GIFS;
    if (attr.type === 'video') return attr.roundMessage ? MEDIA_ROUNDS : MEDIA_VIDEOS;
    if (attr.type === 'audio') return attr.voice ? MEDIA_VOICES : MEDIA_MUSIC;
  }
  if (desc.mime.startsWith('video/')) return MEDIA_VIDEOS;
  if (desc.mime.startsWith('audio/')) return MEDIA_MUSIC;
  if (desc.mime.startsWith('image/')) return MEDIA_PHOTOS;
  return MEDIA_DOCUMENTS;
}

export function friendlyBackupError(code: BackupErrorCode): string {
  switch (code) {
    case 'WRONG_CODE':
      return 'Неверный код от копии. Проверьте все 30 цифр и попробуйте снова.';
    case 'WRONG_ACCOUNT':
      return 'Эта копия создана для другого аккаунта Telegram.';
    case 'UNSUPPORTED_VERSION':
      return 'Копия создана в более новой версии Spidergram. Обновите приложение.';
    case 'INCOMPLETE_PARTS':
      return 'Выбраны не все части резервной копии. Выберите все файлы копии.';
    case 'CORRUPTED':
    default:
      return 'Файл копии повреждён или скачан не полностью.';
  }
}

export class SpiderBackupManager {
  private readonly settingsCache = new Map<string, BackupSettings>();
  private readonly codeCache = new Map<string, string>();
  private readonly inFlight = new Set<string>();
  private readonly accountGen = new Map<string, number>();
  private readonly forgottenAccounts = new Set<string>();
  private writeGuard?: (ownerUid: bigint) => boolean;

  constructor(
    private readonly store: SecureStoreBackend,
    private readonly archive: SpiderArchiveStore,
    private readonly nowFn: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  setWriteGuard(guard?: (ownerUid: bigint) => boolean): void {
    this.writeGuard = guard;
  }

  private canWrite(ownerUid: bigint): boolean {
    if (ownerUid === 0n || this.forgottenAccounts.has(ownerUid.toString())) return false;
    return !this.writeGuard || this.writeGuard(ownerUid);
  }

  private genOf(key: string): number {
    return this.accountGen.get(key) ?? 0;
  }

  allowAccount(ownerUid: bigint): void {
    if (ownerUid === 0n) return;
    const key = ownerUid.toString();
    this.forgottenAccounts.delete(key);
    this.accountGen.set(key, this.genOf(key) + 1);
  }

  async loadAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const key = ownerUid.toString();
    if (this.forgottenAccounts.has(key)) return;
    const gen = this.genOf(key);
    const rawCfg = await this.store.load(`${CFG_SLOT_PREFIX}${key}`);
    if (this.genOf(key) !== gen || this.forgottenAccounts.has(key)) return;
    if (rawCfg) {
      try {
        const parsed = JSON.parse(rawCfg) as Partial<BackupSettings>;
        const def = defaultBackupSettings();
        const savedIds = Array.isArray(parsed.savedBackupMsgIds) ? parsed.savedBackupMsgIds.slice() : [];
        const savedBatches = Array.isArray(parsed.savedBackupBatches)
          ? parsed.savedBackupBatches.map((b) => (Array.isArray(b) ? b.slice() : [])).filter((b) => b.length > 0)
          : savedIds.map((id) => [id]);
        const localBatches = Array.isArray(parsed.localBackupBatches)
          ? parsed.localBackupBatches.map((b) => (Array.isArray(b) ? b.slice() : [])).filter((b) => b.length > 0)
          : [];
        this.settingsCache.set(key, {
          ...def,
          ...parsed,
          scheduleHour: Math.max(0, Math.min(23, Number(parsed.scheduleHour ?? def.scheduleHour))),
          mediaPolicies: Array.isArray(parsed.mediaPolicies) && parsed.mediaPolicies.length === MEDIA_CATEGORY_COUNT
            ? parsed.mediaPolicies.slice()
            : def.mediaPolicies,
          excludedDialogs: Array.isArray(parsed.excludedDialogs) ? parsed.excludedDialogs.slice() : [],
          savedBackupMsgIds: savedIds,
          savedBackupBatches: savedBatches,
          localBackupBatches: localBatches,
        });
      } catch {
        this.settingsCache.set(key, defaultBackupSettings());
        if (this.canWrite(ownerUid)) {
          await quarantineCorruptSlot(this.store, `${CFG_SLOT_PREFIX}${key}`, rawCfg);
        }
      }
    } else {
      this.settingsCache.set(key, defaultBackupSettings());
    }
    const rawCode = await this.store.load(`${CODE_SLOT_PREFIX}${key}`);
    if (this.genOf(key) !== gen || this.forgottenAccounts.has(key)) {
      this.settingsCache.delete(key);
      return;
    }
    if (rawCode) {
      this.codeCache.set(key, rawCode);
    }
  }

  getSettings(ownerUid: bigint): BackupSettings {
    const s = this.settingsCache.get(ownerUid.toString());
    return s ? {
      ...s,
      mediaPolicies: s.mediaPolicies.slice(),
      excludedDialogs: s.excludedDialogs.slice(),
      savedBackupMsgIds: s.savedBackupMsgIds.slice(),
      savedBackupBatches: s.savedBackupBatches.map((b) => b.slice()),
      localBackupBatches: s.localBackupBatches.map((b) => b.slice()),
    } : defaultBackupSettings();
  }

  async saveSettings(ownerUid: bigint, next: BackupSettings): Promise<void> {
    if (!this.canWrite(ownerUid)) return;
    const key = ownerUid.toString();
    const gen = this.genOf(key);
    const flatIds = next.savedBackupBatches.length > 0
      ? next.savedBackupBatches.flat()
      : next.savedBackupMsgIds.slice();
    const copy: BackupSettings = {
      ...next,
      scheduleHour: Math.max(0, Math.min(23, Math.floor(next.scheduleHour))),
      mediaPolicies: next.mediaPolicies.slice(0, MEDIA_CATEGORY_COUNT),
      excludedDialogs: [...new Set(next.excludedDialogs)],
      savedBackupMsgIds: flatIds,
      savedBackupBatches: next.savedBackupBatches.map((b) => b.slice()),
      localBackupBatches: next.localBackupBatches.map((b) => b.slice()),
    };
    this.settingsCache.set(key, copy);
    await this.store.save(`${CFG_SLOT_PREFIX}${ownerUid}`, JSON.stringify(copy));
    if (this.genOf(key) !== gen || this.forgottenAccounts.has(key)) {
      this.settingsCache.delete(key);
      await this.store.remove(`${CFG_SLOT_PREFIX}${ownerUid}`).catch(() => undefined);
    }
  }

  hasRecoveryCode(ownerUid: bigint): boolean {
    return this.codeCache.has(ownerUid.toString());
  }

  getRecoveryCode(ownerUid: bigint): string | undefined {
    return this.codeCache.get(ownerUid.toString());
  }

  async createOrRotateRecoveryCode(ownerUid: bigint): Promise<string> {
    const key = ownerUid.toString();
    if (ownerUid === 0n || this.forgottenAccounts.has(key)) {
      throw new Error('account logged out');
    }
    if (!this.canWrite(ownerUid)) {
      throw new Error('standby');
    }
    const gen = this.genOf(key);
    const code = generateRecoveryCode();
    this.codeCache.set(key, code);
    await this.store.save(`${CODE_SLOT_PREFIX}${ownerUid}`, code);
    if (this.genOf(key) !== gen || this.forgottenAccounts.has(key)) {
      this.codeCache.delete(key);
      await this.store.remove(`${CODE_SLOT_PREFIX}${ownerUid}`).catch(() => undefined);
      throw new Error('account logged out');
    }
    const s = this.getSettings(ownerUid);
    s.recoveryCodeConfirmed = false;
    await this.saveSettings(ownerUid, s);
    return code;
  }

  async confirmRecoveryCode(ownerUid: bigint): Promise<void> {
    const s = this.getSettings(ownerUid);
    s.recoveryCodeConfirmed = true;
    await this.saveSettings(ownerUid, s);
  }

  async dismissRestorePrompt(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const s = this.getSettings(ownerUid);
    s.restorePromptDismissed = true;
    s.backupFoundInSavedMessages = false;
    await this.saveSettings(ownerUid, s);
  }

  needsQuietAttention(ownerUid: bigint): boolean {
    if (ownerUid === 0n || this.archive.countSync(ownerUid) === 0) return false;
    const s = this.getSettings(ownerUid);
    if (s.lastError) return true;
    if (s.lastBackupAt <= 0) return true;
    return this.nowFn() - s.lastBackupAt > BACKUP_STALE_SECONDS;
  }

  /** True if a scheduled backup is due at or after scheduleHour (including missed-slot catch-up). */
  isDueForScheduledBackup(ownerUid: bigint): boolean {
    if (ownerUid === 0n || !this.hasRecoveryCode(ownerUid)) return false;
    const s = this.getSettings(ownerUid);
    if (!s.recoveryCodeConfirmed || s.schedule === 'off') return false;
    const slot = lastScheduledSlotUnix(this.nowFn(), s.schedule, s.scheduleHour);
    return slot > 0 && s.lastBackupAt < slot;
  }

  async estimateBackup(ownerUid: bigint): Promise<BackupEstimate> {
    const s = this.getSettings(ownerUid);
    const excluded = new Set(s.excludedDialogs.map((d) => BigInt(d)));
    const records = await this.archive.exportRecords(ownerUid, { excludedDialogs: excluded });
    let bytes = 256;
    let filesCount = 0;
    for (const r of records) {
      bytes += 96 + r.body.length;
      if ((r.flags & ARCHIVE_FLAG_IS_MEDIA) !== 0) {
        const desc = unpackMediaDescriptor(r.body);
        if (desc && (desc.kind === MEDIA_KIND_PHOTO || desc.kind === 2)) {
          const cat = categorizeMediaFromRecord(r);
          const pol = s.mediaPolicies[cat] ?? FILE_POLICY_RELAY_ONLY;
          const isRelay = (r.flags & ARCHIVE_FLAG_RELAY_ONLY) !== 0;
          const include = pol === FILE_POLICY_ALL || (pol === FILE_POLICY_RELAY_ONLY && isRelay);
          const fSize = Number(desc.realSize >= 0n ? desc.realSize : desc.plainSize);
          if (include && (s.maxFileSizeBytes <= 0 || fSize <= s.maxFileSizeBytes)) {
            filesCount++;
            bytes += fSize;
          }
        }
      }
    }
    return {
      recordsCount: records.length,
      filesCount,
      estimatedBytes: Number(paddedFileLength(BigInt(bytes))),
    };
  }

  async createBackup(
    ownerUid: bigint,
    host: BackupHostCallbacks,
    opts?: { manual?: boolean; kdf?: BackupKdfParams; maxPartBytes?: number },
  ): Promise<BackupCreateResult> {
    const uidStr = ownerUid.toString();
    if (this.inFlight.has(uidStr)) {
      return { ok: false, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [], error: 'Копия уже создаётся' };
    }
    this.inFlight.add(uidStr);
    const s = this.getSettings(ownerUid);
    const code = this.getRecoveryCode(ownerUid);
    const resolvedEntries: BackupFileStreamEntry[] = [];
    try {
      if (!code) {
        return { ok: false, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [], error: 'Сначала создайте код от копии' };
      }
      const latestDate = this.archive.latestDateSync(ownerUid);
      if (!opts?.manual && latestDate > 0 && latestDate <= s.lastArchivedMsgDate && s.lastBackupAt > 0) {
        return { ok: true, skippedNoChanges: true, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [] };
      }

      const excluded = new Set(s.excludedDialogs.map((d) => BigInt(d)));
      const records = await this.archive.exportRecords(ownerUid, { excludedDialogs: excluded });
      const chatSettings = host.collectChatSettings(ownerUid, excluded);
      const verifiedDevices = host.collectVerifiedDevices(ownerUid, excluded);

      for (const r of records) {
        if ((r.flags & ARCHIVE_FLAG_IS_MEDIA) === 0) continue;
        const cat = categorizeMediaFromRecord(r);
        const pol = s.mediaPolicies[cat] ?? FILE_POLICY_RELAY_ONLY;
        if (pol === FILE_POLICY_NONE) continue;
        if (pol === FILE_POLICY_RELAY_ONLY && (r.flags & ARCHIVE_FLAG_RELAY_ONLY) === 0) continue;

        let entry: BackupFileStreamEntry | undefined;
        if (host.resolveLocalMediaStream) {
          entry = await host.resolveLocalMediaStream(ownerUid, r, cat);
        } else if (host.resolveLocalMedia) {
          const data = await host.resolveLocalMedia(ownerUid, r, cat);
          if (data && data.length > 0) {
            const desc = unpackMediaDescriptor(r.body);
            const fnAttr = desc?.attributes.find((a) => a.type === 'filename');
            entry = bytesFileStreamEntry(
              r.wireId.slice(0, 16),
              cat,
              fnAttr?.fileName || defaultMediaFilename(cat),
              data,
            );
          }
        }
        if (!entry || entry.size <= 0) continue;
        if (s.maxFileSizeBytes > 0 && entry.size > s.maxFileSizeBytes) continue;
        resolvedEntries.push(entry);
      }

      const estCore = 64
        + records.reduce((acc, r) => acc + 128 + r.body.length, 0)
        + chatSettings.length * 64
        + verifiedDevices.length * 128;
      const buckets = partitionFilesForBackupParts(estCore, resolvedEntries, opts?.maxPartBytes ?? DEFAULT_MAX_PART_BYTES);

      const createdAt = BigInt(this.nowFn());
      const backupId = randomBytes(BACKUP_ID_BYTES);
      const shortId = toHex(backupId.subarray(0, 4));
      const kdf = opts?.kdf ?? DEFAULT_BACKUP_KDF;

      const partFileName = (idx: number): string => (buckets.length === 1
        ? `spidergram-${shortId}${BACKUP_FILE_EXTENSION}`
        : `spidergram-${shortId}.part${idx + 1}-of-${buckets.length}${BACKUP_FILE_EXTENSION}`);

      // Destination: Folder (streaming straight to disk via Tauri Rust when available!)
      if (s.destination === 'folder') {
        if (host.openFolderPartSink) {
          if (!s.folderName.trim()) {
            throw new Error('Выберите папку на компьютере для сохранения копии');
          }
          const writtenNames: string[] = [];
          const writtenPaths: string[] = [];
          let totalBytes = 0;
          try {
            for (let idx = 0; idx < buckets.length; idx++) {
              const fn = partFileName(idx);
              const writer = await host.openFolderPartSink(ownerUid, s.folderName, fn);
              if (!writer) {
                throw new Error('Не удалось открыть файл в выбранной папке');
              }
              let partBytes = 0;
              const countingSink: BackupPartSink = {
                async write(chunk: Uint8Array): Promise<void> {
                  partBytes += chunk.length;
                  await writer.sink.write(chunk);
                },
              };
              try {
                await sealBackupPartStream(
                  ownerUid,
                  createdAt,
                  async (emitter) => {
                    if (idx === 0) {
                      for (const cs of chatSettings) await emitter.emitChatSetting(cs);
                      for (const vd of verifiedDevices) await emitter.emitVerifiedDevice(vd);
                      for (const r of records) await emitter.emitRecord(r);
                    }
                    for (const f of buckets[idx]) await emitter.emitFile(f);
                  },
                  code,
                  countingSink,
                  kdf,
                  randomBytes(BACKUP_SALT_BYTES),
                  backupId,
                  idx,
                  buckets.length,
                );
                const fullPath = await writer.finish();
                writtenNames.push(fn);
                writtenPaths.push(fullPath);
                totalBytes += partBytes;
              } catch (err) {
                await writer.abort();
                throw err;
              }
            }
          } catch (err) {
            if (writtenNames.length > 0) {
              await host.deleteOldFolderFiles?.(ownerUid, s.folderName, writtenNames);
            }
            throw err;
          }

          s.localBackupBatches.push(writtenNames);
          while (s.localBackupBatches.length > BACKUP_KEEP_RECENT) {
            const oldBatch = s.localBackupBatches.shift()!;
            await host.deleteOldFolderFiles?.(ownerUid, s.folderName, oldBatch);
          }
          s.lastBackupAt = this.nowFn();
          s.lastArchivedMsgDate = latestDate;
          s.lastError = '';
          await this.saveSettings(ownerUid, s);

          return {
            ok: true,
            recordsCount: records.length,
            filesCount: resolvedEntries.length,
            totalBytes,
            partsCount: buckets.length,
            parts: [],
            writtenPaths,
          };
        }

        // Browser-only fallback (outside Tauri): only allowed for manual downloads, never silent scheduled fake-success!
        if (!opts?.manual) {
          throw new Error('Автоматическая запись в папку доступна только в настольном приложении');
        }
      }

      // Stream parts into chunk collector (for Saved Messages upload or browser manual download)
      const parts: Array<{ fileName: string; bytes: Uint8Array }> = [];
      let totalBytes = 0;
      for (let idx = 0; idx < buckets.length; idx++) {
        const col = collectChunksSink();
        await sealBackupPartStream(
          ownerUid,
          createdAt,
          async (emitter) => {
            if (idx === 0) {
              for (const cs of chatSettings) await emitter.emitChatSetting(cs);
              for (const vd of verifiedDevices) await emitter.emitVerifiedDevice(vd);
              for (const r of records) await emitter.emitRecord(r);
            }
            for (const f of buckets[idx]) await emitter.emitFile(f);
          },
          code,
          col.sink,
          kdf,
          randomBytes(BACKUP_SALT_BYTES),
          backupId,
          idx,
          buckets.length,
        );
        const bytes = col.toUint8Array();
        totalBytes += bytes.length;
        parts.push({ fileName: partFileName(idx), bytes });
      }

      // Deliver to Saved Messages: mark success ONLY after every part gets a real server msgId > 0!
      const deliveredIds: number[] = [];
      if (s.destination === 'saved_messages') {
        if (!host.deliverToSavedMessages) {
          throw new Error('Отправка в «Избранное» недоступна');
        }
        try {
          for (const p of parts) {
            const mid = await host.deliverToSavedMessages(ownerUid, p.fileName, p.bytes);
            if (!mid || !Number.isInteger(mid) || mid <= 0) {
              throw new Error('Не удалось доставить копию в «Избранное». Проверьте подключение к Telegram.');
            }
            deliveredIds.push(mid);
          }
        } catch (deliveryErr) {
          if (deliveredIds.length > 0) {
            await host.deleteOldSavedMessages?.(ownerUid, deliveredIds);
          }
          throw deliveryErr;
        }

        s.savedBackupBatches.push(deliveredIds);
        while (s.savedBackupBatches.length > BACKUP_KEEP_RECENT) {
          const oldBatch = s.savedBackupBatches.shift()!;
          await host.deleteOldSavedMessages?.(ownerUid, oldBatch);
        }
        s.savedBackupMsgIds = s.savedBackupBatches.flat();
      }

      s.lastBackupAt = this.nowFn();
      s.lastArchivedMsgDate = latestDate;
      s.lastError = '';
      await this.saveSettings(ownerUid, s);

      return {
        ok: true,
        recordsCount: records.length,
        filesCount: resolvedEntries.length,
        totalBytes,
        partsCount: parts.length,
        parts,
        deliveredMsgIds: deliveredIds.length > 0 ? deliveredIds : undefined,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось создать копию';
      s.lastError = msg;
      await this.saveSettings(ownerUid, s);
      return { ok: false, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [], error: msg };
    } finally {
      this.inFlight.delete(uidStr);
    }
  }

  /**
   * Two-pass streaming restore from random-access sources (Browser File/Blob or Uint8Array):
   * Pass 1 verifies all parts in full before touching archive or disk;
   * Pass 2 streams files to persistent encrypted storage and atomically imports records.
   */
  async restoreFromSources(
    ownerUid: bigint,
    sources: readonly BackupPartSource[],
    recoveryCode: string,
    host: BackupHostCallbacks,
  ): Promise<BackupRestoreResult> {
    let verified;
    try {
      verified = await verifyBackupPartsStream(sources, recoveryCode, ownerUid);
    } catch (err) {
      const code: BackupErrorCode = err instanceof SpiderBackupError ? err.code : 'CORRUPTED';
      return {
        ok: false,
        errorCode: code,
        errorMessage: friendlyBackupError(code),
        recordsImported: 0,
        settingsRestored: 0,
        verifiedDevicesRestored: 0,
        filesRestored: 0,
        relayRecords: [],
      };
    }

    const allRecords: SpiderArchiveRecord[] = [];
    const allSettings: BackupChatSetting[] = [];
    const allDevices: BackupVerifiedDevice[] = [];
    let filesRestored = 0;
    let curFileChunks: Uint8Array[] = [];

    try {
      await applyVerifiedBackupStream(verified, {
        onChatSetting: (cs) => { allSettings.push(cs); },
        onVerifiedDevice: (vd) => { allDevices.push(vd); },
        onRecord: (rec) => { allRecords.push(rec); },
        onFileStart: () => { curFileChunks = []; },
        onFileChunk: (chunk) => { curFileChunks.push(chunk.slice()); },
        onFileEnd: async (id, category, name) => {
          const data = concatBytes(...curFileChunks);
          curFileChunks = [];
          if (host.storeRestoredFile) {
            await host.storeRestoredFile(ownerUid, { id, category, name, data });
            filesRestored++;
          }
        },
        onFileAbort: () => { curFileChunks = []; },
      });
    } catch (err) {
      const code: BackupErrorCode = err instanceof SpiderBackupError ? err.code : 'CORRUPTED';
      return {
        ok: false,
        errorCode: code,
        errorMessage: friendlyBackupError(code),
        recordsImported: 0,
        settingsRestored: 0,
        verifiedDevicesRestored: 0,
        filesRestored: 0,
        relayRecords: [],
      };
    } finally {
      verified.wipeKeys();
    }

    // Atomic import: fail honestly if archive keystore/storage throws!
    let recordsImported: number;
    try {
      recordsImported = await this.archive.importRecordsAtomic(ownerUid, allRecords);
    } catch (err) {
      return {
        ok: false,
        errorCode: 'CORRUPTED',
        errorMessage: err instanceof Error ? err.message : 'Не удалось записать сообщения в локальный архив',
        recordsImported: 0,
        settingsRestored: 0,
        verifiedDevicesRestored: 0,
        filesRestored,
        relayRecords: [],
      };
    }

    await host.applyRestoredChatSettings(ownerUid, allSettings);
    await host.applyRestoredVerifiedDevices(ownerUid, allDevices);

    // Filter out relay-only records that were already placed previously (prevents duplicates on repeat restore!)
    const relayRecords: SpiderArchiveRecord[] = [];
    for (const r of allRecords) {
      if ((r.flags & ARCHIVE_FLAG_RELAY_ONLY) === 0 || r.msgId > 0) continue;
      const wireHex = toHex(r.wireId);
      if (await this.archive.isRelayPlaced(ownerUid, wireHex)) continue;
      relayRecords.push(r);
    }

    // Clear fresh-install Saved Messages prompt once restore succeeds
    const s = this.getSettings(ownerUid);
    if (s.backupFoundInSavedMessages) {
      s.backupFoundInSavedMessages = false;
      await this.saveSettings(ownerUid, s);
    }

    return {
      ok: true,
      recordsImported,
      settingsRestored: allSettings.length,
      verifiedDevicesRestored: allDevices.length,
      filesRestored,
      relayRecords,
    };
  }

  /** Convenience wrapper over restoreFromSources for Uint8Array parts. */
  async restoreFromParts(
    ownerUid: bigint,
    partFiles: readonly Uint8Array[],
    recoveryCode: string,
    host: BackupHostCallbacks,
  ): Promise<BackupRestoreResult> {
    return this.restoreFromSources(ownerUid, partFiles.map(bytesPartSource), recoveryCode, host);
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const key = ownerUid.toString();
    this.forgottenAccounts.add(key);
    this.accountGen.set(key, this.genOf(key) + 1);
    this.settingsCache.delete(key);
    this.codeCache.delete(key);
    await this.store.remove(`${CODE_SLOT_PREFIX}${key}`);
    await this.store.remove(`${CFG_SLOT_PREFIX}${key}`);
  }
}

function defaultMediaFilename(cat: number): string {
  switch (cat) {
    case MEDIA_PHOTOS: return 'photo.jpg';
    case MEDIA_VIDEOS:
    case MEDIA_ROUNDS: return 'video.mp4';
    case MEDIA_VOICES: return 'voice.ogg';
    case MEDIA_MUSIC: return 'audio.mp3';
    case MEDIA_STICKERS_GIFS: return 'sticker.webp';
    default: return 'file';
  }
}

export {
  CHAT_FLAG_ALWAYS_ENCRYPT,
  CHAT_FLAG_CONFIRM_DEVICES,
  CHAT_FLAG_MAX_PROTECTION,
  CHAT_FLAG_NO_COPY_ME,
  CHAT_FLAG_NO_COPY_THEM,
  CHAT_FLAG_NO_SCREENSHOTS,
  CHAT_FLAG_SEND,
};
