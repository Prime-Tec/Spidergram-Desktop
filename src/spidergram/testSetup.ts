import { vi } from 'vitest';

const originalFetch = globalThis.fetch;

/** Tests never reach the network: whoever needs a server passes its own `relayHttpClient`. */
vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
  const url = input instanceof Request ? input.url : String(input);
  if (/^(?:blob|data):/.test(url) || /^http:\/\/127\.0\.0\.1[:/]/.test(url)) return originalFetch(input, init);
  return Promise.reject(new TypeError(`Network is closed in tests: ${new URL(url).host}`));
});
