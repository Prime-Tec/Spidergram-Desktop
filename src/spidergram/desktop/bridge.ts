/**
 * Tauri v2 native desktop bridge:
 * - Windows DPAPI encrypted key storage (CryptProtectData / CryptUnprotectData)
 * - Direct HTTPS requests to Yandex Cloud backup channel (bypasses CORS and broken proxies)
 * - Windows SetWindowDisplayAffinity screenshot protection for SpiderNoCopy
 * - GitHub Releases update checker
 */
import type { BackupPartSink } from '../core/backupCodec';
import { fromBase64, toBase64 } from '../core/bytes';
import type { SecureStoreBackend } from '../core/keys';
import { UPDATE_PLATFORM_DESKTOP, verifyUpdateSignature } from '../core/updateVerify';

interface TauriInternalsWindow {
  __TAURI_INTERNALS__?: {
    invoke: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
}

function getTauriInvoke() {
  if (typeof window === 'undefined') return undefined;
  return (window as unknown as TauriInternalsWindow).__TAURI_INTERNALS__?.invoke;
}

export function isTauriRuntime(): boolean {
  return Boolean(getTauriInvoke());
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const inv = getTauriInvoke();
  if (!inv) {
    throw new Error(`Tauri runtime unavailable for command ${cmd}`);
  }
  return inv<T>(cmd, args);
}

/**
 * Windows DPAPI secure storage backend (via Rust CryptProtectData/CryptUnprotectData).
 * Falls back to session-only memory store outside Tauri (e.g. unit tests) so keys are never
 * written unencrypted to localStorage.
 */
export function createDpapiSecureStore(): SecureStoreBackend {
  const memoryFallback = new Map<string, string>();
  return {
    async load(slot: string): Promise<string | undefined> {
      if (isTauriRuntime()) {
        const res = await tauriInvoke<string | null>('spider_store_load', { slot });
        return res ?? undefined;
      }
      return memoryFallback.get(slot);
    },
    async save(slot: string, value: string): Promise<void> {
      if (isTauriRuntime()) {
        await tauriInvoke<void>('spider_store_save', { slot, value });
        return;
      }
      memoryFallback.set(slot, value);
    },
    async remove(slot: string): Promise<void> {
      if (isTauriRuntime()) {
        await tauriInvoke<void>('spider_store_remove', { slot });
        return;
      }
      memoryFallback.delete(slot);
    },
    async listPrefix(prefix: string): Promise<string[]> {
      if (isTauriRuntime()) {
        return tauriInvoke<string[]>('spider_store_list_prefix', { prefix });
      }
      const out: string[] = [];
      for (const k of memoryFallback.keys()) {
        if (k.startsWith(prefix)) out.push(k);
      }
      return out;
    },
  };
}

/** False if another process has the account; throws if Windows has refused the lock itself. */
export async function acquireAccountProcessLock(ownerUid: bigint, instanceId: string): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  return tauriInvoke<boolean>('spider_account_lock_acquire', {
    ownerUid: ownerUid.toString(),
    instanceId,
  });
}

export async function releaseAccountProcessLock(ownerUid: bigint, instanceId: string): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await tauriInvoke<void>('spider_account_lock_release', {
      ownerUid: ownerUid.toString(),
      instanceId,
    });
  } catch {
    // Best-effort release
  }
}

export interface RelayHttpResult {
  status: number;
  body: string;
  dateUnix?: number;
}

const FETCH_RELAY_TIMEOUT_MS = 30_000;

async function fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_RELAY_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function relayHttpPost(url: string, bodyJson: string): Promise<RelayHttpResult> {
  if (isTauriRuntime()) {
    return tauriInvoke<RelayHttpResult>('spider_relay_post', { url, bodyJson });
  }
  const resp = await fetchWithTimeout(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: bodyJson,
  });
  const dateHeader = resp.headers.get('date');
  const parsedMs = dateHeader ? Date.parse(dateHeader) : NaN;
  const dateUnix = Number.isFinite(parsedMs) ? Math.floor(parsedMs / 1000) : undefined;
  return { status: resp.status, body: await resp.text(), dateUnix };
}

export async function relayHttpPutBytes(url: string, data: Uint8Array): Promise<number> {
  if (isTauriRuntime()) {
    return tauriInvoke<number>('spider_relay_put_bytes', { url, dataB64: toBase64(data) });
  }
  const resp = await fetchWithTimeout(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: new Blob([data.slice().buffer]),
  });
  return resp.status;
}

export async function relayHttpGetBytes(url: string): Promise<Uint8Array> {
  if (isTauriRuntime()) {
    const b64 = await tauriInvoke<string>('spider_relay_get_bytes', { url });
    return fromBase64(b64);
  }
  const resp = await fetchWithTimeout(url, { method: 'POST' });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return new Uint8Array(await resp.arrayBuffer());
}

/** False if Windows has refused, as older builds do. */
export async function setWindowScreenProtection(enabled: boolean): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  try {
    await tauriInvoke<void>('spider_set_screen_protection', { enabled });
    return true;
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error('[Spidergram] screen protection call failed:', err);
    return false;
  }
}

export interface GithubReleaseInfo {
  tagName: string;
  name: string;
  body: string;
  htmlUrl: string;
  assets: Array<{ name: string; downloadUrl: string; size: number }>;
}

export interface DesktopUpdaterInfo {
  version: string;
  isPortable: boolean;
  canSelfUpdate: boolean;
}

export type UpdateAssetName = 'Spidergram-Setup.exe' | 'Spidergram-portable.exe';

export interface DesktopUpdateCheckResult {
  currentVersion: string;
  isPortable: boolean;
  canSelfUpdate: boolean;
  hasUpdate: boolean;
  release?: GithubReleaseInfo;
  assetName?: UpdateAssetName;
  error?: string;
}

export interface UpdateProgress {
  stage: 'checksum' | 'downloading' | 'verifying' | 'installing' | 'restarting';
  downloaded: number;
  total: number;
  percent: number;
}

let cachedUpdaterInfo: DesktopUpdaterInfo | undefined;

export async function getDesktopUpdaterInfo(): Promise<DesktopUpdaterInfo> {
  if (cachedUpdaterInfo) return cachedUpdaterInfo;
  if (isTauriRuntime()) {
    try {
      cachedUpdaterInfo = await tauriInvoke<DesktopUpdaterInfo>('spider_updater_info');
      return cachedUpdaterInfo;
    } catch {
      // Fall through to default
    }
  }
  return { version: '0.2.0', isPortable: true, canSelfUpdate: false };
}

function parseSemverParts(raw: string): { nums: [number, number, number]; prerelease: string } | undefined {
  const clean = raw.trim().replace(/^v/i, '');
  const [main, ...rest] = clean.split('-');
  const segs = main.split('.');
  if (segs.length < 2 || segs.length > 3) return undefined;
  const major = Number(segs[0]);
  const minor = Number(segs[1]);
  const patch = segs.length === 3 ? Number(segs[2]) : 0;
  if (!Number.isInteger(major) || !Number.isInteger(minor) || !Number.isInteger(patch)
    || major < 0 || minor < 0 || patch < 0) {
    return undefined;
  }
  return { nums: [major, minor, patch], prerelease: rest.join('-') };
}

/** Returns > 0 if remote is newer than local, 0 if equal, < 0 if older. */
export function compareSemver(remoteTag: string, localVersion: string): number {
  const r = parseSemverParts(remoteTag);
  const l = parseSemverParts(localVersion);
  if (!r || !l) return 0;
  for (let i = 0; i < 3; i++) {
    if (r.nums[i] !== l.nums[i]) return r.nums[i] - l.nums[i];
  }
  if (r.prerelease === l.prerelease) return 0;
  if (!r.prerelease && l.prerelease) return 1;
  if (r.prerelease && !l.prerelease) return -1;
  return r.prerelease.localeCompare(l.prerelease);
}

export async function checkDesktopUpdate(): Promise<DesktopUpdateCheckResult> {
  const info = await getDesktopUpdaterInfo();
  try {
    let res: RelayHttpResult;
    if (isTauriRuntime()) {
      res = await tauriInvoke<RelayHttpResult>('spider_check_update');
    } else {
      const mResp = await fetch('https://github.com/Prime-Tec/Spidergram-Desktop/releases/latest/download/update.json', {
        headers: { Accept: 'application/json' },
      });
      if (mResp.status !== 200) {
        res = { status: mResp.status, body: '' };
      } else {
        const jsonBytes = new Uint8Array(await mResp.arrayBuffer());
        const sResp = await fetch('https://github.com/Prime-Tec/Spidergram-Desktop/releases/latest/download/update.json.sig');
        const sigBytes = sResp.status === 200 ? new Uint8Array(await sResp.arrayBuffer()) : undefined;
        if (!sigBytes || !verifyUpdateSignature(jsonBytes, sigBytes, UPDATE_PLATFORM_DESKTOP)) {
          res = { status: 403, body: '{"error":"signature_invalid"}' };
        } else {
          res = { status: 200, body: new TextDecoder().decode(jsonBytes) };
        }
      }
    }
    if (res.status === 404 || res.status === 403) {
      // 404 = no update.json yet; 403 = missing or invalid Ed25519 signature (never offer unsigned updates).
      return {
        currentVersion: info.version,
        isPortable: info.isPortable,
        canSelfUpdate: info.canSelfUpdate,
        hasUpdate: false,
        error: res.status === 403 ? 'Не удалось проверить подпись обновления' : undefined,
      };
    }
    if (res.status !== 200) {
      return {
        currentVersion: info.version,
        isPortable: info.isPortable,
        canSelfUpdate: info.canSelfUpdate,
        hasUpdate: false,
        error: `Сервер обновлений ответил HTTP ${res.status}`,
      };
    }
    const data = JSON.parse(res.body) as {
      version?: string;
      tag?: string;
      notes?: string;
      html_url?: string;
      assets?: Record<string, { sha256?: string; size?: number }>;
    };
    if (!data.version) {
      return {
        currentVersion: info.version,
        isPortable: info.isPortable,
        canSelfUpdate: info.canSelfUpdate,
        hasUpdate: false,
      };
    }
    const tagName = data.tag && data.tag.startsWith('v')
      ? data.tag
      : (data.version.startsWith('v') ? data.version : `v${data.version}`);
    const assetMap = data.assets || {};
    const assets = Object.entries(assetMap)
      .filter(([, meta]) => Boolean(meta?.sha256))
      .map(([name, meta]) => ({
        name,
        downloadUrl: `https://github.com/Prime-Tec/Spidergram-Desktop/releases/download/${tagName}/${name}`,
        size: meta.size || 0,
      }));
    const release: GithubReleaseInfo = {
      tagName,
      name: `Spidergram ${tagName}`,
      body: data.notes || '',
      htmlUrl: data.html_url || `https://github.com/Prime-Tec/Spidergram-Desktop/releases/tag/${tagName}`,
      assets,
    };
    const hasUpdate = compareSemver(data.version, info.version) > 0;
    const preferred: UpdateAssetName = info.isPortable ? 'Spidergram-portable.exe' : 'Spidergram-Setup.exe';
    const fallback: UpdateAssetName = info.isPortable ? 'Spidergram-Setup.exe' : 'Spidergram-portable.exe';
    const chosenAsset = assets.some((a) => a.name === preferred)
      ? preferred
      : assets.some((a) => a.name === fallback) ? fallback : undefined;

    return {
      currentVersion: info.version,
      isPortable: info.isPortable,
      canSelfUpdate: info.canSelfUpdate && Boolean(chosenAsset),
      hasUpdate,
      release,
      assetName: chosenAsset,
    };
  } catch (err) {
    return {
      currentVersion: info.version,
      isPortable: info.isPortable,
      canSelfUpdate: info.canSelfUpdate,
      hasUpdate: false,
      error: err instanceof Error ? err.message : 'Не удалось проверить обновления',
    };
  }
}

export async function installDesktopUpdate(
  tag: string,
  assetName: UpdateAssetName,
  onProgress?: (progress: UpdateProgress) => void,
): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error('Автоустановка доступна только в настольном приложении Windows.');
  }
  let unlisten: (() => void) | undefined;
  if (onProgress) {
    try {
      const { listen } = await import('@tauri-apps/api/event');
      unlisten = await listen<UpdateProgress>('spider-update-progress', (ev) => {
        if (ev.payload) onProgress(ev.payload);
      });
    } catch {
      // Progress listener is best-effort
    }
  }
  try {
    await tauriInvoke<void>('spider_install_update', { tag, assetName });
  } finally {
    unlisten?.();
  }
}

export async function getDefaultBackupDir(): Promise<string> {
  if (!isTauriRuntime()) return '';
  try {
    return await tauriInvoke<string>('spider_default_backup_dir');
  } catch {
    return '';
  }
}

export interface DiskBackupWriter {
  readonly sink: BackupPartSink;
  finish(): Promise<string>;
  abort(): Promise<void>;
}

/** Opens an atomic streaming disk writer (.tmp -> fsync -> rename) via Rust Tauri commands. */
export async function openDiskBackupWriter(dirPath: string, fileName: string): Promise<DiskBackupWriter> {
  const handle = await tauriInvoke<string>('spider_backup_begin', { dirPath, fileName });
  let closed = false;
  return {
    sink: {
      async write(chunk: Uint8Array): Promise<void> {
        if (chunk.length === 0) return;
        await tauriInvoke<void>('spider_backup_write_chunk', { handle, dataB64: toBase64(chunk) });
      },
    },
    async finish(): Promise<string> {
      if (closed) return '';
      closed = true;
      return tauriInvoke<string>('spider_backup_finish', { handle });
    },
    async abort(): Promise<void> {
      if (closed) return;
      closed = true;
      await tauriInvoke<void>('spider_backup_abort', { handle }).catch(() => undefined);
    },
  };
}

export async function deleteDiskBackupFile(dirPath: string, fileName: string): Promise<void> {
  if (!isTauriRuntime()) return;
  await tauriInvoke<void>('spider_delete_backup_file', { dirPath, fileName }).catch(() => undefined);
}
