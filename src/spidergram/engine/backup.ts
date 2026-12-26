/**
 * SpiderBackupManager: A4 encrypted backup management, scheduling, estimation, and restore
 * for Spidergram Desktop.
 */
import type { SpiderArchiveRecord } from '../core/archiveCodec';
import {
  ARCHIVE_FLAG_IS_MEDIA,
  ARCHIVE_FLAG_RELAY_ONLY,
} from '../core/archiveCodec';
import {
  type BackupChatSetting,
  type BackupErrorCode,
  type BackupFileBlob,
  type BackupKdfParams,
  type BackupPayload,
  type BackupVerifiedDevice,
  CHAT_FLAG_ALWAYS_ENCRYPT,
  CHAT_FLAG_CONFIRM_DEVICES,
  CHAT_FLAG_MAX_PROTECTION,
  CHAT_FLAG_NO_COPY_ME,
  CHAT_FLAG_NO_COPY_THEM,
  CHAT_FLAG_NO_SCREENSHOTS,
  CHAT_FLAG_SEND,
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
  openBackupMultiPart,
  sealBackupMultiPart,
  SpiderBackupError,
} from '../core/backupCodec';
import { toHex } from '../core/bytes';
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

export interface BackupHostCallbacks {
  collectChatSettings(ownerUid: bigint, excluded: Set<bigint>): BackupChatSetting[];
  collectVerifiedDevices(ownerUid: bigint, excluded: Set<bigint>): BackupVerifiedDevice[];
  resolveLocalMedia?(ownerUid: bigint, record: SpiderArchiveRecord, category: number): Promise<Uint8Array | undefined>;
  applyRestoredChatSettings(ownerUid: bigint, settings: BackupChatSetting[]): Promise<void>;
  applyRestoredVerifiedDevices(ownerUid: bigint, devices: BackupVerifiedDevice[]): Promise<void>;
  storeRestoredFile?(ownerUid: bigint, blob: BackupFileBlob): Promise<void>;
  deliverToSavedMessages?(ownerUid: bigint, fileName: string, bytes: Uint8Array): Promise<number | undefined>;
  deleteOldSavedMessages?(ownerUid: bigint, msgIds: number[]): Promise<void>;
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
  };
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

  constructor(
    private readonly store: SecureStoreBackend,
    private readonly archive: SpiderArchiveStore,
    private readonly nowFn: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  async loadAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const key = ownerUid.toString();
    const rawCfg = await this.store.load(`${CFG_SLOT_PREFIX}${key}`);
    if (rawCfg) {
      try {
        const parsed = JSON.parse(rawCfg) as Partial<BackupSettings>;
        const def = defaultBackupSettings();
        this.settingsCache.set(key, {
          ...def,
          ...parsed,
          mediaPolicies: Array.isArray(parsed.mediaPolicies) && parsed.mediaPolicies.length === MEDIA_CATEGORY_COUNT
            ? parsed.mediaPolicies.slice()
            : def.mediaPolicies,
          excludedDialogs: Array.isArray(parsed.excludedDialogs) ? parsed.excludedDialogs.slice() : [],
          savedBackupMsgIds: Array.isArray(parsed.savedBackupMsgIds) ? parsed.savedBackupMsgIds.slice() : [],
        });
      } catch {
        this.settingsCache.set(key, defaultBackupSettings());
      }
    } else {
      this.settingsCache.set(key, defaultBackupSettings());
    }
    const rawCode = await this.store.load(`${CODE_SLOT_PREFIX}${key}`);
    if (rawCode) {
      this.codeCache.set(key, rawCode);
    }
  }

  getSettings(ownerUid: bigint): BackupSettings {
    const s = this.settingsCache.get(ownerUid.toString());
    return s ? { ...s, mediaPolicies: s.mediaPolicies.slice(), excludedDialogs: s.excludedDialogs.slice(), savedBackupMsgIds: s.savedBackupMsgIds.slice() } : defaultBackupSettings();
  }

  async saveSettings(ownerUid: bigint, next: BackupSettings): Promise<void> {
    if (ownerUid === 0n) return;
    const copy: BackupSettings = {
      ...next,
      mediaPolicies: next.mediaPolicies.slice(0, MEDIA_CATEGORY_COUNT),
      excludedDialogs: [...new Set(next.excludedDialogs)],
      savedBackupMsgIds: next.savedBackupMsgIds.slice(),
    };
    this.settingsCache.set(ownerUid.toString(), copy);
    await this.store.save(`${CFG_SLOT_PREFIX}${ownerUid}`, JSON.stringify(copy));
  }

  hasRecoveryCode(ownerUid: bigint): boolean {
    return this.codeCache.has(ownerUid.toString());
  }

  getRecoveryCode(ownerUid: bigint): string | undefined {
    return this.codeCache.get(ownerUid.toString());
  }

  async createOrRotateRecoveryCode(ownerUid: bigint): Promise<string> {
    const code = generateRecoveryCode();
    this.codeCache.set(ownerUid.toString(), code);
    await this.store.save(`${CODE_SLOT_PREFIX}${ownerUid}`, code);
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

  needsQuietAttention(ownerUid: bigint): boolean {
    if (ownerUid === 0n || this.archive.countSync(ownerUid) === 0) return false;
    const s = this.getSettings(ownerUid);
    if (s.lastError) return true;
    if (s.lastBackupAt <= 0) return true;
    return this.nowFn() - s.lastBackupAt > BACKUP_STALE_SECONDS;
  }

  isDueForScheduledBackup(ownerUid: bigint): boolean {
    if (ownerUid === 0n || !this.hasRecoveryCode(ownerUid)) return false;
    const s = this.getSettings(ownerUid);
    if (s.schedule === 'off') return false;
    const period = s.schedule === 'daily' ? 24 * 3600
      : (s.schedule === 'weekly' ? 7 * 24 * 3600 : 30 * 24 * 3600);
    if (s.lastBackupAt <= 0) return true;
    return this.nowFn() - s.lastBackupAt >= period;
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
    const s = this.getSettings(ownerUid);
    const code = this.getRecoveryCode(ownerUid);
    if (!code) {
      return { ok: false, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [], error: 'Сначала создайте код от копии' };
    }
    const latestDate = this.archive.latestDateSync(ownerUid);
    if (!opts?.manual && latestDate > 0 && latestDate <= s.lastArchivedMsgDate && s.lastBackupAt > 0) {
      return { ok: true, skippedNoChanges: true, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [] };
    }

    try {
      const excluded = new Set(s.excludedDialogs.map((d) => BigInt(d)));
      const records = await this.archive.exportRecords(ownerUid, { excludedDialogs: excluded });
      const chatSettings = host.collectChatSettings(ownerUid, excluded);
      const verifiedDevices = host.collectVerifiedDevices(ownerUid, excluded);
      const files: BackupFileBlob[] = [];

      for (const r of records) {
        if ((r.flags & ARCHIVE_FLAG_IS_MEDIA) === 0) continue;
        const cat = categorizeMediaFromRecord(r);
        const pol = s.mediaPolicies[cat] ?? FILE_POLICY_RELAY_ONLY;
        if (pol === FILE_POLICY_NONE) continue;
        if (pol === FILE_POLICY_RELAY_ONLY && (r.flags & ARCHIVE_FLAG_RELAY_ONLY) === 0) continue;
        const data = await host.resolveLocalMedia?.(ownerUid, r, cat);
        if (!data || data.length === 0) continue;
        if (s.maxFileSizeBytes > 0 && data.length > s.maxFileSizeBytes) continue;
        const desc = unpackMediaDescriptor(r.body);
        const fnAttr = desc?.attributes.find((a) => a.type === 'filename');
        files.push({
          id: r.wireId.slice(0, 16),
          category: cat,
          name: fnAttr?.fileName || (cat === MEDIA_PHOTOS ? 'photo.jpg' : 'file'),
          data,
        });
      }

      const payload: BackupPayload = {
        ownerUid,
        createdAt: BigInt(this.nowFn()),
        records,
        chatSettings,
        verifiedDevices,
        files,
      };

      const rawParts = sealBackupMultiPart(
        payload,
        code,
        opts?.kdf ?? DEFAULT_BACKUP_KDF,
        opts?.maxPartBytes ?? DEFAULT_MAX_PART_BYTES,
      );
      const shortId = toHex(rawParts[0].subarray(32, 36));
      const parts = rawParts.map((bytes, idx) => ({
        fileName: rawParts.length === 1
          ? `spidergram-${shortId}${BACKUP_FILE_EXTENSION}`
          : `spidergram-${shortId}.part${idx + 1}-of-${rawParts.length}${BACKUP_FILE_EXTENSION}`,
        bytes,
      }));

      // Deliver to Saved Messages & enforce 2-backup retention of app-created messages
      if (s.destination === 'saved_messages' && host.deliverToSavedMessages) {
        const newIds: number[] = [];
        for (const p of parts) {
          const mid = await host.deliverToSavedMessages(ownerUid, p.fileName, p.bytes);
          if (mid && mid > 0) newIds.push(mid);
        }
        if (newIds.length > 0) {
          s.savedBackupMsgIds.push(...newIds);
          const keepCount = BACKUP_KEEP_RECENT * Math.max(1, parts.length);
          if (s.savedBackupMsgIds.length > keepCount) {
            const toDelete = s.savedBackupMsgIds.splice(0, s.savedBackupMsgIds.length - keepCount);
            await host.deleteOldSavedMessages?.(ownerUid, toDelete);
          }
        }
      }

      s.lastBackupAt = this.nowFn();
      s.lastArchivedMsgDate = latestDate;
      s.lastError = '';
      await this.saveSettings(ownerUid, s);

      return {
        ok: true,
        recordsCount: records.length,
        filesCount: files.length,
        totalBytes: parts.reduce((sum, p) => sum + p.bytes.length, 0),
        partsCount: parts.length,
        parts,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось создать копию';
      s.lastError = msg;
      await this.saveSettings(ownerUid, s);
      return { ok: false, recordsCount: 0, filesCount: 0, totalBytes: 0, partsCount: 0, parts: [], error: msg };
    }
  }

  /**
   * Verifies ALL backup parts in full before writing anything, then imports records in one atomic
   * transaction without overwriting existing messages.
   */
  async restoreFromParts(
    ownerUid: bigint,
    partFiles: readonly Uint8Array[],
    recoveryCode: string,
    host: BackupHostCallbacks,
  ): Promise<BackupRestoreResult> {
    let payload: BackupPayload;
    try {
      payload = await openBackupMultiPart(partFiles, recoveryCode, ownerUid);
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

    const recordsImported = await this.archive.importRecordsAtomic(ownerUid, payload.records);

    let filesRestored = 0;
    if (host.storeRestoredFile) {
      for (const fb of payload.files) {
        await host.storeRestoredFile(ownerUid, fb);
        filesRestored++;
      }
    }

    await host.applyRestoredChatSettings(ownerUid, payload.chatSettings);
    await host.applyRestoredVerifiedDevices(ownerUid, payload.verifiedDevices);

    const relayRecords = payload.records.filter(
      (r) => (r.flags & ARCHIVE_FLAG_RELAY_ONLY) !== 0 || r.msgId === 0,
    );

    return {
      ok: true,
      recordsImported,
      settingsRestored: payload.chatSettings.length,
      verifiedDevicesRestored: payload.verifiedDevices.length,
      filesRestored,
      relayRecords,
    };
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    const key = ownerUid.toString();
    this.settingsCache.delete(key);
    this.codeCache.delete(key);
    await this.store.remove(`${CODE_SLOT_PREFIX}${key}`);
    await this.store.remove(`${CFG_SLOT_PREFIX}${key}`);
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
