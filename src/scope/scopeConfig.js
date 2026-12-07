// Pure validation of the scope file (venom.scope.json).
// Strict: unknown keys, malformed entries, public ranges, or over-broad ranges
// make the whole config invalid — and an invalid config denies everything.
import { parseCidr, formatCidr, isLabEligibleCidr } from './ip.js';
import { normalizeHostname, isValidToken } from './domain.js';

export const CONFIG_VERSION = 1;

// Hard limits: the scope file may tighten these, never loosen them past here.
export const HARD_LIMITS = Object.freeze({
  maxVerificationAgeDays: 90,
  minPrefixV4Floor: 8,
  minPrefixV6Floor: 32,
});

export const DEFAULT_POLICY = Object.freeze({
  verificationMaxAgeDays: 30,
  minPrefixV4: 16,
  minPrefixV6: 48,
});

const TOP_KEYS = ['version', 'labCidrs', 'verifiedDomains', 'policy'];
const DOMAIN_KEYS = ['domain', 'token', 'verifiedAt'];
const POLICY_KEYS = Object.keys(DEFAULT_POLICY);

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

function unknownKeys(obj, allowed, where, errors) {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) errors.push(`${where}: unknown key "${k}"`);
}

/**
 * @returns {{ok:true, config:object, errors:[]} | {ok:false, config:null, errors:string[]}}
 */
export function validateScopeConfig(raw) {
  const errors = [];
  if (!isPlainObject(raw)) return fail(['scope config must be a JSON object']);
  unknownKeys(raw, TOP_KEYS, 'scope', errors);
  if (raw.version !== CONFIG_VERSION) errors.push(`scope.version must be ${CONFIG_VERSION}`);

  // policy
  const policy = { ...DEFAULT_POLICY };
  if (raw.policy !== undefined) {
    if (!isPlainObject(raw.policy)) errors.push('scope.policy must be an object');
    else {
      unknownKeys(raw.policy, POLICY_KEYS, 'scope.policy', errors);
      for (const k of POLICY_KEYS) if (raw.policy[k] !== undefined) {
        if (!Number.isInteger(raw.policy[k])) errors.push(`scope.policy.${k} must be an integer`);
        else policy[k] = raw.policy[k];
      }
    }
  }
  if (policy.verificationMaxAgeDays < 1 || policy.verificationMaxAgeDays > HARD_LIMITS.maxVerificationAgeDays)
    errors.push(`scope.policy.verificationMaxAgeDays must be 1–${HARD_LIMITS.maxVerificationAgeDays}`);
  if (policy.minPrefixV4 < HARD_LIMITS.minPrefixV4Floor || policy.minPrefixV4 > 32)
    errors.push(`scope.policy.minPrefixV4 must be ${HARD_LIMITS.minPrefixV4Floor}–32`);
  if (policy.minPrefixV6 < HARD_LIMITS.minPrefixV6Floor || policy.minPrefixV6 > 128)
    errors.push(`scope.policy.minPrefixV6 must be ${HARD_LIMITS.minPrefixV6Floor}–128`);

  // labCidrs
  const labCidrs = [];
  if (!Array.isArray(raw.labCidrs)) errors.push('scope.labCidrs must be an array (may be empty)');
  else raw.labCidrs.forEach((s, i) => {
    const c = parseCidr(s);
    if (!c) return errors.push(`scope.labCidrs[${i}]: "${s}" is not a valid CIDR (host bits must be zero)`);
    if (!isLabEligibleCidr(c)) return errors.push(`scope.labCidrs[${i}]: ${s} is not private/lab address space — public ranges cannot be declared as lab`);
    const min = c.family === 4 ? policy.minPrefixV4 : policy.minPrefixV6;
    if (c.prefix < min) return errors.push(`scope.labCidrs[${i}]: ${s} is broader than /${min} — narrow it to the lab you actually run`);
    labCidrs.push(Object.freeze({ ...c, text: formatCidr(c) }));
  });

  // verifiedDomains
  const verifiedDomains = [];
  if (raw.verifiedDomains !== undefined && !Array.isArray(raw.verifiedDomains)) errors.push('scope.verifiedDomains must be an array');
  else (raw.verifiedDomains ?? []).forEach((d, i) => {
    const where = `scope.verifiedDomains[${i}]`;
    if (!isPlainObject(d)) return errors.push(`${where} must be an object`);
    unknownKeys(d, DOMAIN_KEYS, where, errors);
    const domain = normalizeHostname(d.domain);
    if (!domain) errors.push(`${where}.domain is not a valid hostname`);
    if (!isValidToken(d.token)) errors.push(`${where}.token is not a valid verification token`);
    if (typeof d.verifiedAt !== 'string') errors.push(`${where}.verifiedAt missing — run "venom verify ${d.domain ?? '<domain>'}"`);
    if (domain && isValidToken(d.token) && typeof d.verifiedAt === 'string')
      verifiedDomains.push(Object.freeze({ domain, token: d.token, verifiedAt: d.verifiedAt }));
  });
  const seen = new Set();
  for (const d of verifiedDomains) {
    if (seen.has(d.domain)) errors.push(`scope.verifiedDomains: "${d.domain}" listed twice`);
    seen.add(d.domain);
  }

  if (errors.length) return fail(errors);
  return {
    ok: true,
    errors: [],
    config: Object.freeze({
      version: CONFIG_VERSION,
      labCidrs: Object.freeze(labCidrs),
      verifiedDomains: Object.freeze(verifiedDomains),
      policy: Object.freeze(policy),
    }),
  };
}

function fail(errors) {
  return { ok: false, config: null, errors };
}
