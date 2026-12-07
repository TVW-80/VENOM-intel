// The Scope Guard — V.E.N.O.M's single authorization chokepoint.
//
//   Default deny. Fail closed. Every decision logged.
//
// `decide` is pure: (validated config, request, nowMs) → decision.
// `createScopeGuard` wraps it with an injected clock and logger; if logging
// fails, the decision is converted to a deny. Nothing offensive in V.E.N.O.M
// may run without an ALLOW from this module.
import { parseIp, parseCidr, cidrContainsIp, cidrContainsCidr, formatIp, formatCidr } from './ip.js';
import { normalizeHostname, isSameOrSubdomain, verificationStatus } from './domain.js';
import { validateScopeConfig } from './scopeConfig.js';

export const ACTIONS = Object.freeze({
  /** reads public/passive data about a target (no packets to it) */
  PASSIVE: 'passive',
  /** sends traffic to / executes against a target */
  ACTIVE: 'active',
});

export const CODES = Object.freeze({
  ALLOW_LAB_CIDR: 'ALLOW_LAB_CIDR',
  ALLOW_LAB_RESOLUTION: 'ALLOW_LAB_RESOLUTION',
  ALLOW_VERIFIED_DOMAIN: 'ALLOW_VERIFIED_DOMAIN',
  DENY_INVALID_CONFIG: 'DENY_INVALID_CONFIG',
  DENY_UNKNOWN_ACTION: 'DENY_UNKNOWN_ACTION',
  DENY_MALFORMED_TARGET: 'DENY_MALFORMED_TARGET',
  DENY_OUT_OF_SCOPE: 'DENY_OUT_OF_SCOPE',
  DENY_DOMAIN_UNVERIFIED: 'DENY_DOMAIN_UNVERIFIED',
  DENY_VERIFICATION_EXPIRED: 'DENY_VERIFICATION_EXPIRED',
  DENY_VERIFICATION_INVALID: 'DENY_VERIFICATION_INVALID',
  DENY_NEEDS_RESOLUTION: 'DENY_NEEDS_RESOLUTION',
  DENY_RESOLVES_OUTSIDE_LAB: 'DENY_RESOLVES_OUTSIDE_LAB',
  DENY_INTERNAL_ERROR: 'DENY_INTERNAL_ERROR',
  DENY_LOG_FAILURE: 'DENY_LOG_FAILURE',
});

const DAY_MS = 86_400_000;
const MAX_RESOLVED = 64;

const allow = (code, reason, matched) => ({ allowed: true, code, reason, matched });
const deny = (code, reason) => ({ allowed: false, code, reason, matched: null });

const labMatchForIp = (config, ip) => config.labCidrs.find((c) => cidrContainsIp(c, ip));

/**
 * @param {object|null} config  output of validateScopeConfig(...).config (null = invalid)
 * @param {{action:string, target:string, resolvedAddresses?:string[]}} request
 * @param {number} nowMs
 */
export function decide(config, request, nowMs) {
  if (!config) return deny(CODES.DENY_INVALID_CONFIG, 'Scope config is missing or invalid — everything is denied until it validates.');
  const action = request?.action;
  if (action !== ACTIONS.PASSIVE && action !== ACTIONS.ACTIVE)
    return deny(CODES.DENY_UNKNOWN_ACTION, `Unknown action "${String(action)}" — must be "passive" or "active".`);
  const target = request?.target;
  if (typeof target !== 'string' || target.length === 0 || target.length > 300)
    return deny(CODES.DENY_MALFORMED_TARGET, 'Target must be a non-empty IP, CIDR, or hostname string.');

  // CIDR target (a whole subnet): every address must be inside one lab range.
  if (target.includes('/')) {
    const c = parseCidr(target);
    if (!c) return deny(CODES.DENY_MALFORMED_TARGET, `"${target}" is not a valid CIDR.`);
    const m = config.labCidrs.find((l) => cidrContainsCidr(l, c));
    return m
      ? allow(CODES.ALLOW_LAB_CIDR, `${formatCidr(c)} is inside declared lab range ${m.text}.`, m.text)
      : deny(CODES.DENY_OUT_OF_SCOPE, `${formatCidr(c)} is not fully inside any declared lab range.`);
  }

  // IP target.
  const ip = parseIp(target);
  if (ip) {
    const m = labMatchForIp(config, ip);
    return m
      ? allow(CODES.ALLOW_LAB_CIDR, `${formatIp(ip)} is inside declared lab range ${m.text}.`, m.text)
      : deny(CODES.DENY_OUT_OF_SCOPE, `${formatIp(ip)} is not inside any declared lab range. Public IPs cannot be proven yours, so they are never in scope.`);
  }

  // Hostname target.
  const host = normalizeHostname(target);
  if (!host) return deny(CODES.DENY_MALFORMED_TARGET, `"${target}" is not a canonical IP, CIDR, or hostname.`);

  if (action === ACTIONS.ACTIVE) {
    // Active work goes to addresses, not names. The caller must resolve the name
    // and every resolved address must be in the lab — this blocks DNS that points
    // (or is re-pointed) at someone else's infrastructure.
    const addrs = request.resolvedAddresses;
    if (!Array.isArray(addrs) || addrs.length === 0)
      return deny(CODES.DENY_NEEDS_RESOLUTION, `Active work against "${host}" needs its resolved addresses; none were supplied.`);
    if (addrs.length > MAX_RESOLVED) return deny(CODES.DENY_MALFORMED_TARGET, 'Too many resolved addresses.');
    const matched = [];
    for (const a of addrs) {
      const rip = parseIp(a);
      if (!rip) return deny(CODES.DENY_MALFORMED_TARGET, `Resolved address "${String(a)}" is not a canonical IP.`);
      const m = labMatchForIp(config, rip);
      if (!m) return deny(CODES.DENY_RESOLVES_OUTSIDE_LAB, `"${host}" resolves to ${formatIp(rip)}, which is outside every declared lab range.`);
      matched.push(m.text);
    }
    return allow(CODES.ALLOW_LAB_RESOLUTION, `"${host}" resolves only to lab addresses.`, [...new Set(matched)].join(', '));
  }

  // Passive work on a hostname: requires a fresh DNS-TXT ownership proof.
  const rec = config.verifiedDomains
    .filter((d) => isSameOrSubdomain(host, d.domain))
    .sort((a, b) => b.domain.length - a.domain.length)[0];
  if (!rec) return deny(CODES.DENY_DOMAIN_UNVERIFIED, `"${host}" is not under any DNS-verified domain.`);
  const status = verificationStatus(rec, nowMs, config.policy.verificationMaxAgeDays * DAY_MS);
  if (status === 'expired') return deny(CODES.DENY_VERIFICATION_EXPIRED, `Ownership proof for ${rec.domain} is older than ${config.policy.verificationMaxAgeDays} days — re-run "venom verify ${rec.domain}".`);
  if (status !== 'fresh') return deny(CODES.DENY_VERIFICATION_INVALID, `Ownership record for ${rec.domain} has an invalid timestamp.`);
  return allow(CODES.ALLOW_VERIFIED_DOMAIN, `"${host}" is under ${rec.domain}, verified ${rec.verifiedAt}.`, rec.domain);
}

export class ScopeDeniedError extends Error {
  constructor(decision) {
    super(`[${decision.code}] ${decision.reason}`);
    this.name = 'ScopeDeniedError';
    this.decision = decision;
  }
}

function snapshotRequest(r) {
  if (r === null || typeof r !== 'object') return Object.freeze({});
  const action = r.action;
  const target = r.target;
  const ra = r.resolvedAddresses;
  const resolvedAddresses = Array.isArray(ra) ? Object.freeze(Array.from(ra, (a) => (typeof a === 'string' ? a : String(a)))) : undefined;
  return Object.freeze({ action, target, resolvedAddresses });
}

function safeString(obj, key) {
  try {
    const v = obj?.[key];
    return typeof v === 'string' ? v.slice(0, 300) : null;
  } catch {
    return null;
  }
}

/**
 * @param {{config:unknown, now:()=>number, log:(decision:object)=>void}} deps
 */
export function createScopeGuard({ config, now, log }) {
  if (typeof now !== 'function' || typeof log !== 'function') throw new TypeError('createScopeGuard needs now() and log()');
  const validated = validateScopeConfig(config);
  const cfg = validated.ok ? validated.config : null;
  let seq = 0;

  function check(rawRequest) {
    let nowMs = NaN;
    let d;
    // Snapshot the request once, so what is decided is exactly what is logged
    // (a getter or Proxy cannot show one target to the guard and another to the log).
    let request = null;
    try {
      request = snapshotRequest(rawRequest);
      nowMs = now();
      d = decide(cfg, request, nowMs);
    } catch (err) {
      d = deny(CODES.DENY_INTERNAL_ERROR, `Guard error — denied: ${err?.message ?? err}`);
    }
    const decision = Object.freeze({
      seq: ++seq,
      at: Number.isFinite(nowMs) ? new Date(nowMs).toISOString() : null,
      action: safeString(request, 'action'),
      target: safeString(request, 'target'),
      ...d,
      ...(d.code === CODES.DENY_INVALID_CONFIG ? { configErrors: validated.errors } : {}),
    });
    try {
      log(decision);
    } catch (err) {
      return Object.freeze({ ...decision, ...deny(CODES.DENY_LOG_FAILURE, `Decision could not be logged, so it is denied: ${err?.message ?? err}`) });
    }
    return decision;
  }

  function assertAllowed(request) {
    const d = check(request);
    if (!d.allowed) throw new ScopeDeniedError(d);
    return d;
  }

  return Object.freeze({ check, assertAllowed, configValid: validated.ok, configErrors: validated.errors });
}
