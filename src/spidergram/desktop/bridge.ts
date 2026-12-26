/**
 * Tauri v2 native desktop bridge:
 * - Windows DPAPI encrypted key storage (CryptProtectData / CryptUnprotectData)
 * - Direct HTTPS requests to Yandex Cloud backup channel (bypasses CORS and broken proxies)
 * - Windows SetWindowDisplayAffinity screenshot protection for SpiderNoCopy
 * - GitHub Releases update checker
 */
import { fromBase64, toBase64 } from '../core/bytes';
import type { SecureStoreBackend } from '../core/keys';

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
  };
}

export interface RelayHttpResult {
  status: number;
  body: string;
}

export async function relayHttpPost(url: string, bodyJson: string): Promise<RelayHttpResult> {
  if (isTauriRuntime()) {
    return tauriInvoke<RelayHttpResult>('spider_relay_post', { url, bodyJson });
  }
  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: bodyJson,
  });
  return { status: resp.status, body: await resp.text() };
}

export async function relayHttpPutBytes(url: string, data: Uint8Array): Promise<number> {
  if (isTauriRuntime()) {
    return tauriInvoke<number>('spider_relay_put_bytes', { url, dataB64: toBase64(data) });
  }
  const resp = await fetch(url, {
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
  const resp = await fetch(url, { method: 'POST' });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return new Uint8Array(await resp.arrayBuffer());
}

export async function setWindowScreenProtection(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) {
    return;
  }
  try {
    await tauriInvoke<void>('spider_set_screen_protection', { enabled });
  } catch {
    // Best-effort on older Windows builds
  }
}

export interface GithubReleaseInfo {
  tagName: string;
  name: string;
  body: string;
  htmlUrl: string;
  assets: Array<{ name: string; downloadUrl: string; size: number }>;
}

export async function checkDesktopUpdate(): Promise<GithubReleaseInfo | undefined> {
  try {
    const res = isTauriRuntime()
      ? await tauriInvoke<RelayHttpResult>('spider_check_update')
      : await (async () => {
        const r = await fetch('https://api.github.com/repos/Prime-Tec/Spidergram-Desktop/releases/latest', {
          headers: { Accept: 'application/vnd.github+json' },
        });
        return { status: r.status, body: await r.text() };
      })();
    if (res.status !== 200) return undefined;
    const data = JSON.parse(res.body) as {
      tag_name?: string;
      name?: string;
      body?: string;
      html_url?: string;
      assets?: Array<{ name?: string; browser_download_url?: string; size?: number }>;
    };
    if (!data.tag_name) return undefined;
    return {
      tagName: data.tag_name,
      name: data.name || data.tag_name,
      body: data.body || '',
      htmlUrl: data.html_url || '',
      assets: (data.assets || [])
        .filter((a) => a.name && a.browser_download_url)
        .map((a) => ({
          name: a.name!,
          downloadUrl: a.browser_download_url!,
          size: a.size || 0,
        })),
    };
  } catch {
    return undefined;
  }
}
