/**
 * SpiderTrust: deterministic device trust model with DM TOFU, group VOUCH approvals,
 * admin TOFU (localTrust), seniority-ordered rejections, and cascade revocation.
 * Ported verbatim from Android SpiderTrust.java (808ec7f3).
 */
import { bytesEqual } from './bytes';
import {
  bundleHash, type DeviceBundle, VERDICT_APPROVE, vouchId, vouchKey, type VouchPacket, vouchTargetKey,
} from './control';
import { constantTimeEquals } from './crypto';

const LONG_MIN_VALUE = -(1n << 63n);

export interface TrustResult {
  readonly trusted: ReadonlySet<string>;
  readonly rejected: ReadonlySet<string>;
  readonly approvedBy: ReadonlyMap<string, string>;
}

export interface ComputeTrustOptions {
  self: string;
  pinned: ReadonlyMap<string, DeviceBundle>;
  vouches: Iterable<VouchPacket>;
  autoTrust?: boolean;
  chatMembers?: Iterable<string>;
  firstSeen?: ReadonlyMap<string, bigint>;
  localTrust?: Iterable<string>;
  localRejected?: Iterable<string>;
  groupAdmins?: ReadonlySet<bigint>;
}

export function userOfDeviceKey(dk: string): bigint {
  const at = dk.indexOf(':');
  try {
    return BigInt(at < 0 ? dk : dk.slice(0, at));
  } catch {
    return 0n;
  }
}

export function ownerHasOtherTrusted(result: TrustResult, dk: string): boolean {
  const owner = userOfDeviceKey(dk);
  for (const k of result.trusted) {
    if (k !== dk && userOfDeviceKey(k) === owner) {
      return true;
    }
  }
  return false;
}

/** Java String.compareTo (UTF-16 code unit lexicographical comparison). */
function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function closure(
  self: string,
  localTrust: Iterable<string> | undefined,
  pinned: ReadonlyMap<string, DeviceBundle>,
  approvals: readonly VouchPacket[],
  excluded: ReadonlySet<string>,
  by?: Map<string, string>,
): Set<string> {
  const t = new Set<string>([self]);
  if (localTrust) {
    for (const k of localTrust) {
      if (k && k !== self && !excluded.has(k) && pinned.has(k)) {
        t.add(k);
      }
    }
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const v of approvals) {
      const target = vouchTargetKey(v);
      const author = vouchKey(v);
      if (t.has(target) || excluded.has(target) || !t.has(author)) {
        continue;
      }
      t.add(target);
      if (by) {
        by.set(target, author);
      }
      changed = true;
    }
  }
  return t;
}

export function computeTrust(opts: ComputeTrustOptions): TrustResult {
  const {
    self,
    pinned,
    vouches,
    autoTrust = false,
    chatMembers,
    firstSeen,
    localTrust,
    localRejected,
    groupAdmins,
  } = opts;

  const hashes = new Map<string, Uint8Array>();
  const approvals: VouchPacket[] = [];
  const rejections: VouchPacket[] = [];

  for (const v of vouches) {
    const authorKey = vouchKey(v);
    const targetKey = vouchTargetKey(v);
    const author = pinned.get(authorKey);
    if (!author || !constantTimeEquals(author.ed25519, v.ed25519)) {
      continue;
    }
    if (authorKey === targetKey) {
      continue;
    }
    if (v.verdict === VERDICT_APPROVE) {
      const target = pinned.get(targetKey);
      if (!target) {
        continue;
      }
      let h = hashes.get(targetKey);
      if (!h) {
        h = bundleHash(target);
        hashes.set(targetKey, h);
      }
      if (bytesEqual(h, v.targetHash)) {
        approvals.push(v);
      }
    } else {
      rejections.push(v);
    }
  }

  approvals.sort((a, b) => {
    if (a.created !== b.created) {
      return a.created < b.created ? -1 : 1;
    }
    return compareStrings(vouchId(a), vouchId(b));
  });

  const seedRejected = new Set<string>();
  if (localRejected) {
    for (const k of localRejected) {
      if (k && k !== self) {
        seedRejected.add(k);
      }
    }
  }

  // Seniority (Bellman-Ford minimax approval time)
  const rank = new Map<string, bigint>();
  rank.set(self, LONG_MIN_VALUE);
  if (localTrust) {
    for (const k of localTrust) {
      if (k && k !== self && !seedRejected.has(k) && pinned.has(k)) {
        rank.set(k, LONG_MIN_VALUE + 1n);
      }
    }
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const a of approvals) {
      const ak = vouchKey(a);
      const tk = vouchTargetKey(a);
      if (seedRejected.has(ak) || seedRejected.has(tk)) {
        continue;
      }
      const ra = rank.get(ak);
      if (ra === undefined) {
        continue;
      }
      const candidate = ra > a.created ? ra : a.created;
      const rt = rank.get(tk);
      if (rt === undefined || candidate < rt) {
        rank.set(tk, candidate);
        changed = true;
      }
    }
  }

  const explicit = new Set<string>(rank.keys());
  if (autoTrust && chatMembers) {
    let order = 0n;
    for (const k of chatMembers) {
      if (pinned.has(k) && !rank.has(k)) {
        const seen = firstSeen?.get(k);
        if (seen !== undefined && seen > 0n) {
          rank.set(k, (1n << 60n) + seen);
        } else {
          rank.set(k, (1n << 61n) + order++);
        }
      }
    }
  }

  const applicable: VouchPacket[] = [];
  for (const v of rejections) {
    const ak = vouchKey(v);
    const tk = vouchTargetKey(v);
    const ra = rank.get(ak);
    if (ra === undefined || tk === self) {
      continue;
    }
    const rt = rank.get(tk);
    if (autoTrust && !explicit.has(ak)) {
      if (userOfDeviceKey(ak) !== userOfDeviceKey(tk) || explicit.has(tk)) {
        continue;
      }
      if (rt !== undefined && ra >= rt) {
        continue;
      }
    } else if (!autoTrust && ak !== self) {
      const authorUid = userOfDeviceKey(ak);
      const targetUid = userOfDeviceKey(tk);
      if (groupAdmins) {
        const authorAdmin = groupAdmins.has(authorUid);
        const targetAdmin = groupAdmins.has(targetUid);
        if (!authorAdmin) {
          if (authorUid !== targetUid || (rt !== undefined && ra >= rt)) {
            continue;
          }
        } else if (targetAdmin && rt !== undefined && ra >= rt) {
          continue;
        }
      } else if (rt !== undefined && ra >= rt) {
        continue;
      }
    }
    applicable.push(v);
  }

  applicable.sort((a, b) => {
    const ra = rank.get(vouchKey(a))!;
    const rb = rank.get(vouchKey(b))!;
    if (ra !== rb) {
      return ra < rb ? -1 : 1;
    }
    const ck = compareStrings(vouchKey(a), vouchKey(b));
    return ck !== 0 ? ck : compareStrings(vouchId(a), vouchId(b));
  });

  const rejected = new Set<string>(seedRejected);
  for (const v of applicable) {
    const ak = vouchKey(v);
    const tk = vouchTargetKey(v);
    if (rejected.has(ak) || rejected.has(tk)) {
      continue;
    }
    if ((!autoTrust || explicit.has(ak)) && !closure(self, localTrust, pinned, approvals, rejected).has(ak)) {
      continue;
    }
    rejected.add(tk);
  }

  const approvedBy = new Map<string, string>();
  const trusted = closure(self, localTrust, pinned, approvals, rejected, approvedBy);
  if (autoTrust && chatMembers) {
    for (const k of chatMembers) {
      if (pinned.has(k) && !rejected.has(k)) {
        trusted.add(k);
      }
    }
  }

  return { trusted, rejected, approvedBy };
}
