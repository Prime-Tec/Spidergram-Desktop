/** When Windows refuses something, the program says so and does not show an ordinary state. */
import {
  afterEach, beforeEach, describe, expect, it, vi,
} from 'vitest';

import { createMemorySecureStore } from '../core/keys';
import { acquireAccountProcessLock, checkDesktopUpdate } from '../desktop/bridge';
import { MemoryWalArchiveBackend } from '../engine/archive';
import { createMemoryAccountLockProvider } from '../v2';
import {
  SpidergramDesktopRuntime, V2_TEXT_ACCOUNT_UNREADABLE, V2_TEXT_STANDBY_BLOCKED,
} from './spidergramRuntime';

const UID = 797_001n;
const CHAT = '797002';

let answers: Record<string, () => unknown>;
let win: SpidergramDesktopRuntime | undefined;

async function openWindow() {
  win = new SpidergramDesktopRuntime(
    { ...createMemoryAccountLockProvider(), acquireProcessLock: acquireAccountProcessLock },
    {
      store: createMemorySecureStore(),
      archiveBackend: new MemoryWalArchiveBackend(),
      relayHttpClient: {
        post: () => Promise.reject(new Error('offline')),
        putBytes: () => Promise.resolve(503),
        getBytes: () => Promise.resolve(new Uint8Array(0)),
      },
    },
  );
  win.setCurrentUser(UID.toString());
  await win.ensureLoaded();
  await win.v2.ensureAccountLoaded(UID);
  return win;
}

beforeEach(() => {
  answers = {
    spider_account_lock_acquire: () => true,
    spider_updater_info: () => ({ version: '0.2.0', isPortable: true, canSelfUpdate: true }),
  };
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vi.stubGlobal('window', {
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    __TAURI_INTERNALS__: {
      invoke: (cmd: string) => new Promise((resolve) => {
        resolve(answers[cmd]?.());
      }),
    },
  });
});

afterEach(async () => {
  win?.relay.stop();
  await win?.v2.shutdownAll();
  win = undefined;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const refuse = () => {
  throw new Error('access denied');
};

describe('A refusal of the system', () => {
  it('the account lock that could not be taken is not another window', async () => {
    answers.spider_account_lock_acquire = refuse;
    const { standbyText, isStandbyWindow } = (await openWindow()).getSecurityStatusSummary();
    expect(isStandbyWindow).toBe(true);
    expect(standbyText).toBe(V2_TEXT_ACCOUNT_UNREADABLE);
  });

  it('the account lock of another process is another window', async () => {
    answers.spider_account_lock_acquire = () => false;
    expect((await openWindow()).getSecurityStatusSummary().standbyText).toBe(V2_TEXT_STANDBY_BLOCKED);
  });

  it('an update without a valid signature is not «the latest version»', async () => {
    answers.spider_check_update = () => ({ status: 403, body: '{"error":"signature_invalid"}' });
    const res = await checkDesktopUpdate();
    expect(res.hasUpdate).toBe(false);
    expect(res.error).toBeTruthy();
    answers.spider_check_update = () => ({ status: 404, body: '' });
    expect((await checkDesktopUpdate()).error).toBeUndefined();
  });

  it('the chat says that screenshots are not blocked', async () => {
    const opened = await openWindow();
    await opened.auto.enableChat(UID, BigInt(CHAT), true);
    await opened.setSecurityGlobal({ ...opened.getSecurityGlobal(), noScreenshots: true });
    opened.setOpenChat(CHAT);
    await vi.waitFor(() => expect(opened.getChatUiState(CHAT).isScreenExposed).toBe(false));
    answers.spider_set_screen_protection = refuse;
    opened.setOpenChat(CHAT);
    await vi.waitFor(() => expect(opened.getChatUiState(CHAT).isScreenExposed).toBe(true));
    answers.spider_set_screen_protection = () => undefined;
    opened.setOpenChat(CHAT);
    await vi.waitFor(() => expect(opened.getChatUiState(CHAT).isScreenExposed).toBe(false));
  });
});
