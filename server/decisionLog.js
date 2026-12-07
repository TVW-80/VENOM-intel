// Append-only JSONL decision log. Each line is chained to the previous one with
// a SHA-256 hash, so editing or deleting an earlier line is detectable with
// verifyDecisionLog(). Writes are synchronous on purpose: the guard must not
// return an ALLOW before its decision is on disk.
import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname } from 'node:path';

const GENESIS = '0'.repeat(64);
const hashOf = (prev, body) => createHash('sha256').update(prev).update('\n').update(body).digest('hex');

function lastHash(path) {
  if (!existsSync(path)) return GENESIS;
  const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean);
  if (!lines.length) return GENESIS;
  return JSON.parse(lines[lines.length - 1]).hash;
}

export function createDecisionLog(path) {
  mkdirSync(dirname(path), { recursive: true });
  let prev = lastHash(path);
  return function log(decision) {
    const body = JSON.stringify(decision);
    const hash = hashOf(prev, body);
    appendFileSync(path, JSON.stringify({ prev, hash, decision }) + '\n', { encoding: 'utf8', flag: 'a' });
    prev = hash;
  };
}

/** @returns {{ok:boolean, entries:number, brokenAt?:number}} */
export function verifyDecisionLog(path) {
  if (!existsSync(path)) return { ok: true, entries: 0 };
  const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean);
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let row;
    try { row = JSON.parse(lines[i]); } catch { return { ok: false, entries: lines.length, brokenAt: i + 1 }; }
    if (row.prev !== prev || row.hash !== hashOf(prev, JSON.stringify(row.decision))) return { ok: false, entries: lines.length, brokenAt: i + 1 };
    prev = row.hash;
  }
  return { ok: true, entries: lines.length };
}
