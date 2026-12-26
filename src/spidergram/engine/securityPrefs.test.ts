import { describe, expect, it } from 'vitest';

import { createMemorySecureStore } from '../core';
import {
  defaultChatOverride,
  defaultSecurityGlobal,
  NOTIFY_INHERIT,
  NOTIFY_NAME_AND_TEXT,
  NOTIFY_NAME_ONLY,
  NOTIFY_NOTHING,
  OVERRIDE_INHERIT,
  OVERRIDE_OFF,
  OVERRIDE_ON,
  SpiderSecurityPrefsStore,
} from './securityPrefs';

describe('A5 SpiderSecurityPrefsStore (global defaults, per-chat tri-state, Max Protection)', () => {
  it('defaults all strict switches to OFF and notifications to Name+Text', async () => {
    const store = createMemorySecureStore();
    const prefs = new SpiderSecurityPrefsStore(store);
    await prefs.load();

    const eff = prefs.effective(1001n, 2002n);
    expect(eff.maxProtection).toBe(false);
    expect(eff.alwaysEncrypt).toBe(false);
    expect(eff.noScreenshots).toBe(false);
    expect(eff.confirmNewDevices).toBe(false);
    expect(eff.notifyMode).toBe(NOTIFY_NAME_AND_TEXT);
  });

  it('Max Protection forces all switches ON and notifications to Nothing while preserving prior individual values', async () => {
    const store = createMemorySecureStore();
    const prefs = new SpiderSecurityPrefsStore(store);
    await prefs.load();

    // User sets personal preferences: alwaysEncrypt=true, noScreenshots=false, notifyMode=NAME_ONLY
    await prefs.setGlobal(1001n, {
      ...defaultSecurityGlobal(),
      alwaysEncrypt: true,
      noScreenshots: false,
      notifyMode: NOTIFY_NAME_ONLY,
      confirmNewDevices: false,
    });
    expect(prefs.effective(1001n, 2002n).alwaysEncrypt).toBe(true);
    expect(prefs.effective(1001n, 2002n).noScreenshots).toBe(false);
    expect(prefs.effective(1001n, 2002n).notifyMode).toBe(NOTIFY_NAME_ONLY);

    // Turn Max Protection ON -> everything forced ON / NOTIFY_NOTHING
    await prefs.setGlobal(1001n, {
      ...prefs.getGlobal(1001n),
      maxProtection: true,
    });
    const maxed = prefs.effective(1001n, 2002n);
    expect(maxed.maxProtection).toBe(true);
    expect(maxed.alwaysEncrypt).toBe(true);
    expect(maxed.noScreenshots).toBe(true);
    expect(maxed.confirmNewDevices).toBe(true);
    expect(maxed.notifyMode).toBe(NOTIFY_NOTHING);

    // Turn Max Protection OFF -> exact prior personal values return!
    await prefs.setGlobal(1001n, {
      ...prefs.getGlobal(1001n),
      maxProtection: false,
    });
    const restored = prefs.effective(1001n, 2002n);
    expect(restored.maxProtection).toBe(false);
    expect(restored.alwaysEncrypt).toBe(true);
    expect(restored.noScreenshots).toBe(false);
    expect(restored.confirmNewDevices).toBe(false);
    expect(restored.notifyMode).toBe(NOTIFY_NAME_ONLY);
  });

  it('supports per-chat tri-state overrides (inherit / on / off) and per-account persistence', async () => {
    const store = createMemorySecureStore();
    const prefs = new SpiderSecurityPrefsStore(store);
    await prefs.load();

    await prefs.setGlobal(1001n, {
      ...defaultSecurityGlobal(),
      alwaysEncrypt: true,
      noScreenshots: true,
      notifyMode: NOTIFY_NAME_ONLY,
    });

    // Chat 2002 overrides alwaysEncrypt=OFF, notifyMode=NOTHING
    await prefs.setChatOverride(1001n, 2002n, {
      ...defaultChatOverride(),
      alwaysEncrypt: OVERRIDE_OFF,
      noScreenshots: OVERRIDE_INHERIT,
      notifyMode: NOTIFY_NOTHING,
    });
    // Chat 3003 turns Max Protection ON locally
    await prefs.setChatOverride(1001n, 3003n, {
      ...defaultChatOverride(),
      maxProtection: OVERRIDE_ON,
      notifyMode: NOTIFY_INHERIT,
    });

    // Reload from persistence
    const prefs2 = new SpiderSecurityPrefsStore(store);
    await prefs2.load();
    expect(prefs2.effective(1001n, 2002n).alwaysEncrypt).toBe(false);
    expect(prefs2.effective(1001n, 2002n).noScreenshots).toBe(true);
    expect(prefs2.effective(1001n, 2002n).notifyMode).toBe(NOTIFY_NOTHING);

    expect(prefs2.effective(1001n, 3003n).maxProtection).toBe(true);
    expect(prefs2.effective(1001n, 3003n).notifyMode).toBe(NOTIFY_NOTHING);

    // Other account unaffected
    expect(prefs2.effective(9999n, 2002n).alwaysEncrypt).toBe(false);

    // forgetAccount wipes only that account
    await prefs2.forgetAccount(1001n);
    expect(prefs2.effective(1001n, 2002n).noScreenshots).toBe(false);
  });
});
