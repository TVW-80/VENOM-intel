// Thin I/O adapters around node:dns for the Scope Guard.
import { promises as dns } from 'node:dns';

/** TXT records for a hostname, in node's chunked shape. Missing/NXDOMAIN → []. */
export async function resolveTxt(hostname, { resolver = dns } = {}) {
  try {
    return await resolver.resolveTxt(hostname);
  } catch (err) {
    if (['ENOTFOUND', 'ENODATA', 'ENOTIMP'].includes(err?.code)) return [];
    throw err;
  }
}

/** All A + AAAA addresses for a hostname (used before any active work). */
export async function resolveAddresses(hostname, { resolver = dns } = {}) {
  const settle = async (fn) => { try { return await fn(hostname); } catch (err) { if (['ENOTFOUND', 'ENODATA'].includes(err?.code)) return []; throw err; } };
  const [v4, v6] = await Promise.all([settle((h) => resolver.resolve4(h)), settle((h) => resolver.resolve6(h))]);
  return [...v4, ...v6];
}
