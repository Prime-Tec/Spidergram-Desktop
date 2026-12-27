/**
 * SpiderSecurityPrefsStore: A5 per-account global & per-chat security toggles + "Max Protection".
 * Mirrors Android SpiderSecurityPrefs.java (without Android-only keyboard learning toggle in UI).
 */
import type { SpiderNoCopyRule } from '../core/formats';
import type { SecureStoreBackend } from '../core/keys';

export const OVERRIDE_INHERIT = 0;
export const OVERRIDE_ON = 1;
export const OVERRIDE_OFF = 2;

export const NOTIFY_INHERIT = 0;
export const NOTIFY_NAME_AND_TEXT = 1; // Default per owner decision
export const NOTIFY_NAME_ONLY = 2;
export const NOTIFY_NOTHING = 3;

export interface SecurityGlobalConfig {
  maxProtection: boolean;
  alwaysEncrypt: boolean;
  noScreenshots: boolean;
  notifyMode: number; // 1..3
  confirmNewDevices: boolean;
}

export interface SecurityChatOverride {
  maxProtection: number; // 0=inherit, 1=on, 2=off
  alwaysEncrypt: number;
  noScreenshots: number;
  notifyMode: number; // 0=inherit, 1..3
  confirmNewDevices: number;
  peerConfirmOn: boolean;
  peerConfirmChanged: number;
  myConfirmChanged: number;
}

export interface EffectiveSecurityConfig {
  maxProtection: boolean;
  alwaysEncrypt: boolean;
  noScreenshots: boolean;
  notifyMode: number;
  confirmNewDevices: boolean;
  peerConfirmNewDevices: boolean;
}

const PREFS_SLOT = 'security_prefs_v1';

export function defaultSecurityGlobal(): SecurityGlobalConfig {
  return {
    maxProtection: false,
    alwaysEncrypt: false,
    noScreenshots: false,
    notifyMode: NOTIFY_NAME_AND_TEXT,
    confirmNewDevices: false,
  };
}

export function defaultChatOverride(): SecurityChatOverride {
  return {
    maxProtection: OVERRIDE_INHERIT,
    alwaysEncrypt: OVERRIDE_INHERIT,
    noScreenshots: OVERRIDE_INHERIT,
    notifyMode: NOTIFY_INHERIT,
    confirmNewDevices: OVERRIDE_INHERIT,
    peerConfirmOn: false,
    peerConfirmChanged: 0,
    myConfirmChanged: 0,
  };
}

function resolveBool(globalVal: boolean, overrideVal: number): boolean {
  if (overrideVal === OVERRIDE_ON) return true;
  if (overrideVal === OVERRIDE_OFF) return false;
  return globalVal;
}

export class SpiderSecurityPrefsStore {
  private readonly globals = new Map<string, SecurityGlobalConfig>();
  private readonly overrides = new Map<string, SecurityChatOverride>();
  private onMutated?: () => void;
  private loaded = false;

  constructor(
    private readonly backend: SecureStoreBackend,
    private readonly nowFn: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  setOnMutated(cb?: () => void): void {
    this.onMutated = cb;
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    const raw = await this.backend.load(PREFS_SLOT);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as {
          g?: Record<string, Partial<SecurityGlobalConfig>>;
          c?: Record<string, Partial<SecurityChatOverride>>;
        };
        if (parsed.g) {
          for (const [k, v] of Object.entries(parsed.g)) {
            this.globals.set(k, { ...defaultSecurityGlobal(), ...v });
          }
        }
        if (parsed.c) {
          for (const [k, v] of Object.entries(parsed.c)) {
            this.overrides.set(k, { ...defaultChatOverride(), ...v });
          }
        }
      } catch {
        // Ignore corrupted JSON
      }
    }
    this.loaded = true;
  }

  /** Reloads global & per-chat security overrides from SecureStoreBackend. */
  async reload(): Promise<void> {
    this.globals.clear();
    this.overrides.clear();
    this.loaded = false;
    await this.load();
  }

  private async persist(): Promise<void> {
    const g: Record<string, SecurityGlobalConfig> = {};
    for (const [k, v] of this.globals.entries()) g[k] = v;
    const c: Record<string, SecurityChatOverride> = {};
    for (const [k, v] of this.overrides.entries()) c[k] = v;
    await this.backend.save(PREFS_SLOT, JSON.stringify({ g, c }));
    this.onMutated?.();
  }

  private ck(ownerUid: bigint, dialogId: bigint): string {
    return `${ownerUid}:${dialogId}`;
  }

  getGlobal(ownerUid: bigint): SecurityGlobalConfig {
    return { ...(this.globals.get(ownerUid.toString()) ?? defaultSecurityGlobal()) };
  }

  async setGlobal(ownerUid: bigint, next: SecurityGlobalConfig): Promise<void> {
    if (ownerUid === 0n) return;
    await this.load();
    this.globals.set(ownerUid.toString(), { ...next });
    await this.persist();
  }

  getChatOverride(ownerUid: bigint, dialogId: bigint): SecurityChatOverride {
    return { ...(this.overrides.get(this.ck(ownerUid, dialogId)) ?? defaultChatOverride()) };
  }

  async setChatOverride(ownerUid: bigint, dialogId: bigint, next: SecurityChatOverride): Promise<void> {
    if (ownerUid === 0n || dialogId === 0n) return;
    await this.load();
    this.overrides.set(this.ck(ownerUid, dialogId), { ...next });
    await this.persist();
  }

  /** Lists all dialogIds that have explicit per-chat A5 overrides for this account (for A4 backup). */
  listOverriddenDialogs(ownerUid: bigint): bigint[] {
    if (ownerUid === 0n) return [];
    const prefix = `${ownerUid}:`;
    const out: bigint[] = [];
    for (const k of this.overrides.keys()) {
      if (k.startsWith(prefix)) {
        try {
          const did = BigInt(k.slice(prefix.length));
          if (did !== 0n) out.push(did);
        } catch {
          // Ignore malformed key
        }
      }
    }
    return out;
  }

  effective(ownerUid: bigint, dialogId: bigint): EffectiveSecurityConfig {
    const gc = this.globals.get(ownerUid.toString()) ?? defaultSecurityGlobal();
    const co = dialogId !== 0n ? (this.overrides.get(this.ck(ownerUid, dialogId)) ?? defaultChatOverride()) : defaultChatOverride();
    const maxProtection = resolveBool(gc.maxProtection, co.maxProtection);
    if (maxProtection) {
      return {
        maxProtection: true,
        alwaysEncrypt: true,
        noScreenshots: true,
        notifyMode: NOTIFY_NOTHING,
        confirmNewDevices: true,
        peerConfirmNewDevices: co.peerConfirmOn,
      };
    }
    return {
      maxProtection: false,
      alwaysEncrypt: resolveBool(gc.alwaysEncrypt, co.alwaysEncrypt),
      noScreenshots: resolveBool(gc.noScreenshots, co.noScreenshots),
      notifyMode: co.notifyMode !== NOTIFY_INHERIT ? co.notifyMode : gc.notifyMode,
      confirmNewDevices: resolveBool(gc.confirmNewDevices, co.confirmNewDevices),
      peerConfirmNewDevices: co.peerConfirmOn,
    };
  }

  myConfirmNewDevices(ownerUid: bigint, dialogId: bigint): boolean {
    return ownerUid !== 0n && dialogId > 0n && this.effective(ownerUid, dialogId).confirmNewDevices;
  }

  effectiveConfirmNewDevices(ownerUid: bigint, dialogId: bigint): boolean {
    if (ownerUid === 0n || dialogId <= 0n) return false;
    const e = this.effective(ownerUid, dialogId);
    return e.confirmNewDevices || e.peerConfirmNewDevices;
  }

  /** Returns the rule to embed inside outgoing DM encrypted messages (TAG_CONFIRM_DEVICES). */
  outgoingConfirmRule(ownerUid: bigint, dialogId: bigint): SpiderNoCopyRule | undefined {
    if (ownerUid === 0n || dialogId <= 0n) return undefined;
    const on = this.myConfirmNewDevices(ownerUid, dialogId);
    const key = this.ck(ownerUid, dialogId);
    let co = this.overrides.get(key);
    let ts = co?.myConfirmChanged ?? 0;
    if (!on && ts === 0) return undefined;
    if (ts <= 0) {
      ts = Math.max(1, this.nowFn());
      if (!co) {
        co = defaultChatOverride();
        this.overrides.set(key, co);
      }
      co.myConfirmChanged = ts;
      void this.persist();
    }
    return { on, changed: ts };
  }

  async touchMyConfirmTimestamp(ownerUid: bigint, dialogId = 0n): Promise<void> {
    if (ownerUid === 0n) return;
    await this.load();
    const now = Math.max(1, this.nowFn());
    if (dialogId > 0n) {
      const key = this.ck(ownerUid, dialogId);
      const co = this.overrides.get(key) ?? defaultChatOverride();
      co.myConfirmChanged = Math.max(now, co.myConfirmChanged + 1);
      this.overrides.set(key, co);
    } else {
      const prefix = `${ownerUid}:`;
      for (const [k, co] of this.overrides.entries()) {
        if (k.startsWith(prefix)) {
          co.myConfirmChanged = Math.max(now, co.myConfirmChanged + 1);
        }
      }
    }
    await this.persist();
  }

  async onIncomingConfirmRule(ownerUid: bigint, dialogId: bigint, mine: boolean, rule: SpiderNoCopyRule): Promise<boolean> {
    if (ownerUid === 0n || dialogId <= 0n || mine) return false;
    await this.load();
    const key = this.ck(ownerUid, dialogId);
    const co = this.overrides.get(key) ?? defaultChatOverride();
    if (rule.changed > co.peerConfirmChanged) {
      const prev = co.peerConfirmOn;
      co.peerConfirmOn = rule.on;
      co.peerConfirmChanged = rule.changed;
      this.overrides.set(key, co);
      await this.persist();
      return prev !== rule.on;
    }
    return false;
  }

  async forgetAccount(ownerUid: bigint): Promise<void> {
    if (ownerUid === 0n) return;
    await this.load();
    this.globals.delete(ownerUid.toString());
    const prefix = `${ownerUid}:`;
    for (const k of Array.from(this.overrides.keys())) {
      if (k.startsWith(prefix)) this.overrides.delete(k);
    }
    await this.persist();
  }
}
