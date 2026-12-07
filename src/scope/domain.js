// Pure domain handling for the Scope Guard: hostname normalization and
// DNS-TXT ownership proof. No DNS lookups happen here — the caller passes in
// the TXT records it resolved (see server/dnsTxt.js).

export const TOKEN_PREFIX = 'venom-verify=';
const TOKEN_RE = /^[0-9a-f]{32,128}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Plain ASCII hostname with at least two labels and a non-numeric TLD.
 * URLs, ports, credentials, wildcards, Unicode and IP literals are refused —
 * the caller must hand us exactly a hostname.
 */
export function normalizeHostname(input) {
  if (typeof input !== 'string') return null;
  let h = input.toLowerCase();
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h.length === 0 || h.length > 253) return null;
  const labels = h.split('.');
  if (labels.length < 2) return null;
  if (!labels.every((l) => LABEL_RE.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null; // also rules out dotted-quad IPs
  return h;
}

export function isSameOrSubdomain(host, domain) {
  return host === domain || host.endsWith(`.${domain}`);
}

export function isValidToken(token) {
  return typeof token === 'string' && TOKEN_RE.test(token);
}

export function expectedTxtValue(token) {
  return `${TOKEN_PREFIX}${token}`;
}

/** @param {string[][]} records — shape returned by node:dns resolveTxt (chunks per record) */
export function txtRecordsProveToken(records, token) {
  if (!isValidToken(token) || !Array.isArray(records)) return false;
  const want = expectedTxtValue(token);
  return records.some((chunks) => Array.isArray(chunks) && chunks.every((c) => typeof c === 'string') && chunks.join('') === want);
}

/** @returns {'fresh'|'expired'|'invalid'} */
export function verificationStatus(record, nowMs, maxAgeMs) {
  if (!record || typeof record.verifiedAt !== 'string') return 'invalid';
  if (!Number.isFinite(nowMs) || !Number.isFinite(maxAgeMs) || maxAgeMs <= 0) return 'invalid';
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(record.verifiedAt)) return 'invalid';
  const at = Date.parse(record.verifiedAt);
  if (!Number.isFinite(at)) return 'invalid';
  if (at > nowMs + 5 * 60_000) return 'invalid'; // more than 5 min in the future
  return nowMs - at <= maxAgeMs ? 'fresh' : 'expired';
}
