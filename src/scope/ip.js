// Pure IP / CIDR handling for the Scope Guard.
// Strict by design: anything that isn't a canonical spelling is rejected (null),
// because lenient parsers ("127.1", "0x7f000001", "010.0.0.1") are a classic
// way to smuggle a target past an allowlist.

const V4_OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]\\d|\\d)';
const V4_RE = new RegExp(`^${V4_OCTET}(?:\\.${V4_OCTET}){3}$`);
const HEXGROUP_RE = /^[0-9a-fA-F]{1,4}$/;

const V4_BITS = 32;
const V6_BITS = 128;

/** @returns {{family:4|6, value:bigint} | null} */
export function parseIp(input) {
  if (typeof input !== 'string') return null;
  if (V4_RE.test(input)) return { family: 4, value: v4ToBigInt(input) };
  const v6 = parseV6(input);
  if (v6 === null) return null;
  // Unwrap IPv4-mapped (::ffff:a.b.c.d) so it is judged by IPv4 rules.
  if (v6 >> 32n === 0xffffn) return { family: 4, value: v6 & 0xffffffffn };
  return { family: 6, value: v6 };
}

function v4ToBigInt(s) {
  return s.split('.').reduce((acc, o) => (acc << 8n) | BigInt(Number(o)), 0n);
}

function parseV6(s) {
  if (!s.includes(':')) return null;
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null; // rejects zone ids, brackets, whitespace
  const dbl = s.split('::');
  if (dbl.length > 2) return null;

  const splitSide = (side) => (side === '' ? [] : side.split(':'));
  let head = splitSide(dbl[0]);
  let tail = dbl.length === 2 ? splitSide(dbl[1]) : [];

  // Optional embedded IPv4 in the final position.
  const last = dbl.length === 2 ? tail : head;
  let v4Groups = [];
  if (last.length && last[last.length - 1].includes('.')) {
    const v4 = last.pop();
    if (!V4_RE.test(v4)) return null;
    const n = v4ToBigInt(v4);
    v4Groups = [((n >> 16n) & 0xffffn).toString(16), (n & 0xffffn).toString(16)];
    last.push(...v4Groups);
  }

  for (const g of [...head, ...tail]) if (!HEXGROUP_RE.test(g)) return null;

  let groups;
  if (dbl.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill('0'), ...tail];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n);
}

export function formatIp({ family, value }) {
  if (family === 4) {
    return [24n, 16n, 8n, 0n].map((sh) => String((value >> sh) & 0xffn)).join('.');
  }
  const groups = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  // RFC 5952: compress the longest run (len >= 2) of zero groups.
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (best === -1) return hex.join(':');
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + bestLen).join(':')}`;
}

/** @returns {{family:4|6, network:bigint, prefix:number} | null} */
export function parseCidr(input) {
  if (typeof input !== 'string') return null;
  const parts = input.split('/');
  if (parts.length > 2) return null;
  const ip = parseIp(parts[0]);
  if (!ip) return null;
  const bits = ip.family === 4 ? V4_BITS : V6_BITS;
  let prefix = bits;
  if (parts.length === 2) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(parts[1])) return null;
    prefix = Number(parts[1]);
    if (prefix > bits) return null;
    // A mapped-v6 CIDR (::ffff:a.b.c.d/n) would need prefix translation; refuse it.
    if (ip.family === 4 && parts[0].includes(':')) return null;
  }
  const mask = maskFor(bits, prefix);
  if ((ip.value & ~mask & ((1n << BigInt(bits)) - 1n)) !== 0n) return null; // host bits set → likely typo
  return { family: ip.family, network: ip.value, prefix };
}

function maskFor(bits, prefix) {
  if (prefix === 0) return 0n;
  const all = (1n << BigInt(bits)) - 1n;
  return (all << BigInt(bits - prefix)) & all;
}

export function cidrContainsIp(cidr, ip) {
  if (!cidr || !ip || cidr.family !== ip.family) return false;
  const bits = cidr.family === 4 ? V4_BITS : V6_BITS;
  return (ip.value & maskFor(bits, cidr.prefix)) === cidr.network;
}

export function cidrContainsCidr(outer, inner) {
  if (!outer || !inner || outer.family !== inner.family) return false;
  if (inner.prefix < outer.prefix) return false;
  return cidrContainsIp(outer, { family: inner.family, value: inner.network });
}

export function formatCidr(c) {
  return `${formatIp({ family: c.family, value: c.network })}/${c.prefix}`;
}

// Ranges that can never belong to someone else on the public internet.
// Deliberately excluded: 100.64.0.0/10 (carrier CGNAT — your ISP's, not yours),
// 169.254.0.0/16 (link-local), documentation ranges, and all public space.
export const LAB_ELIGIBLE_RANGES = Object.freeze(
  ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '198.18.0.0/15', 'fc00::/7', '::1/128'].map(parseCidr),
);

export function isLabEligibleCidr(cidr) {
  return LAB_ELIGIBLE_RANGES.some((r) => cidrContainsCidr(r, cidr));
}
