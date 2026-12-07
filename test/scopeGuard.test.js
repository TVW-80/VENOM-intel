import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateScopeConfig } from '../src/scope/scopeConfig.js';
import { decide, createScopeGuard, CODES, ScopeDeniedError } from '../src/scope/scopeGuard.js';

const TOKEN = 'c'.repeat(32);
const NOW = Date.parse('2026-12-07T12:00:00Z');
const RAW = {
  version: 1,
  labCidrs: ['10.10.0.0/16', '192.168.56.0/24', 'fd00:1::/48'],
  verifiedDomains: [
    { domain: 'example.com', token: TOKEN, verifiedAt: '2026-12-01T00:00:00Z' },
    { domain: 'old.example.net', token: TOKEN, verifiedAt: '2026-09-01T00:00:00Z' },
  ],
};
const cfg = validateScopeConfig(RAW).config;
const run = (action, target, extra = {}) => decide(cfg, { action, target, ...extra }, NOW);

// ---------- config validation ----------

test('config: valid config validates and is frozen', () => {
  const v = validateScopeConfig(RAW);
  assert.equal(v.ok, true, v.errors.join('\n'));
  assert.ok(Object.isFrozen(v.config) && Object.isFrozen(v.config.labCidrs));
});

test('config: public, CGNAT, and over-broad lab ranges are rejected', () => {
  for (const bad of ['8.8.8.0/24', '100.64.0.0/10', '10.0.0.0/8', '0.0.0.0/0', '2001:db8::/32', 'fd00::/8']) {
    const v = validateScopeConfig({ ...RAW, labCidrs: [bad] });
    assert.equal(v.ok, false, `${bad} should be rejected`);
  }
});

test('config: unknown keys fail closed (typos never silently widen or ignore scope)', () => {
  assert.equal(validateScopeConfig({ ...RAW, labCIDRs: ['10.10.0.0/16'] }).ok, false);
  assert.equal(validateScopeConfig({ ...RAW, policy: { minPrefixv4: 8 } }).ok, false);
  assert.equal(validateScopeConfig({ ...RAW, verifiedDomains: [{ ...RAW.verifiedDomains[0], wildcard: true }] }).ok, false);
});

test('config: policy may tighten but not loosen past hard limits', () => {
  assert.equal(validateScopeConfig({ ...RAW, policy: { minPrefixV4: 24 } }).ok, false, '/16 lab now too broad');
  assert.equal(validateScopeConfig({ ...RAW, policy: { minPrefixV4: 4 } }).ok, false);
  assert.equal(validateScopeConfig({ ...RAW, policy: { verificationMaxAgeDays: 365 } }).ok, false);
});

test('config: wrong version, non-object, prototype tricks, duplicates', () => {
  assert.equal(validateScopeConfig({ ...RAW, version: 2 }).ok, false);
  assert.equal(validateScopeConfig(null).ok, false);
  assert.equal(validateScopeConfig([]).ok, false);
  assert.equal(validateScopeConfig(Object.create({ version: 1, labCidrs: [] })).ok, false);
  assert.equal(validateScopeConfig(JSON.parse('{"version":1,"labCidrs":[],"__proto__":{"x":1}}')).ok, false);
  assert.equal(validateScopeConfig({ ...RAW, verifiedDomains: [RAW.verifiedDomains[0], RAW.verifiedDomains[0]] }).ok, false);
});

// ---------- decisions ----------

test('default deny: invalid config denies everything', () => {
  assert.equal(decide(null, { action: 'passive', target: '10.10.0.1' }, NOW).code, CODES.DENY_INVALID_CONFIG);
});

test('lab IPs and subnets are allowed for both actions', () => {
  for (const a of ['passive', 'active']) {
    assert.equal(run(a, '10.10.4.20').code, CODES.ALLOW_LAB_CIDR);
    assert.equal(run(a, 'fd00:1::abcd').code, CODES.ALLOW_LAB_CIDR);
    assert.equal(run(a, '10.10.4.0/24').code, CODES.ALLOW_LAB_CIDR);
  }
});

test('anything outside the lab is denied, including private space you did not declare', () => {
  for (const t of ['8.8.8.8', '10.11.0.1', '192.168.1.1', '172.16.0.1', 'fd00:2::1', '10.10.0.0/15', '192.168.56.0/23'])
    assert.equal(run('active', t).allowed, false, t);
});

test('bypass attempts are denied', () => {
  const attempts = [
    '010.010.0.1', '0x0a0a0001', '168427521', '10.10.1', '::ffff:8.8.8.8', '::ffff:0808:0808',
    '10.10.0.1:22', 'http://10.10.0.1', '10.10.0.1 ', '[fd00:1::1]', 'fd00:1::1%eth0', '*', '0.0.0.0/0', '10.10.0.1/16',
    'example.com\u0000.evil.net', 'EXAMPLE.com:443',
  ];
  for (const t of attempts) {
    const d = run('active', t);
    assert.equal(d.allowed, false, `${JSON.stringify(t)} must be denied, got ${d.code}`);
  }
});

test('unknown or missing actions are denied', () => {
  for (const a of ['exploit', 'ACTIVE', '', undefined, null])
    assert.equal(run(a, '10.10.0.1').code, CODES.DENY_UNKNOWN_ACTION);
});

test('passive hostname: requires fresh DNS-TXT proof, label-boundary safe', () => {
  assert.equal(run('passive', 'example.com').code, CODES.ALLOW_VERIFIED_DOMAIN);
  assert.equal(run('passive', 'mail.Example.com.').code, CODES.ALLOW_VERIFIED_DOMAIN);
  assert.equal(run('passive', 'evilexample.com').code, CODES.DENY_DOMAIN_UNVERIFIED);
  assert.equal(run('passive', 'example.com.evil.net').code, CODES.DENY_DOMAIN_UNVERIFIED);
  assert.equal(run('passive', 'old.example.net').code, CODES.DENY_VERIFICATION_EXPIRED);
  assert.equal(run('passive', 'example.net').code, CODES.DENY_DOMAIN_UNVERIFIED, 'parent of a verified subdomain is not covered');
});

test('active hostname: domain verification is NOT enough — resolved IPs must all be lab', () => {
  assert.equal(run('active', 'example.com').code, CODES.DENY_NEEDS_RESOLUTION);
  assert.equal(run('active', 'example.com', { resolvedAddresses: ['93.184.216.34'] }).code, CODES.DENY_RESOLVES_OUTSIDE_LAB);
  assert.equal(run('active', 'dc01.lab.example', { resolvedAddresses: ['10.10.0.5', '8.8.8.8'] }).code, CODES.DENY_RESOLVES_OUTSIDE_LAB, 'one bad address poisons the set');
  assert.equal(run('active', 'dc01.lab.example', { resolvedAddresses: ['10.10.0.5'] }).code, CODES.ALLOW_LAB_RESOLUTION);
  assert.equal(run('active', 'dc01.lab.example', { resolvedAddresses: ['0x0a0a0005'] }).allowed, false);
  assert.equal(run('active', 'dc01.lab.example', { resolvedAddresses: 'nope' }).code, CODES.DENY_NEEDS_RESOLUTION);
});

test('malformed targets', () => {
  for (const t of ['', null, 42, {}, 'a'.repeat(301), 'not a host'])
    assert.equal(run('passive', t).allowed, false);
});

// ---------- guard wrapper ----------

test('guard: every decision is logged with a sequence number and timestamp', () => {
  const log = [];
  const g = createScopeGuard({ config: RAW, now: () => NOW, log: (d) => log.push(d) });
  g.check({ action: 'active', target: '10.10.0.1' });
  g.check({ action: 'active', target: '8.8.8.8' });
  assert.equal(log.length, 2);
  assert.deepEqual(log.map((d) => [d.seq, d.allowed]), [[1, true], [2, false]]);
  assert.equal(log[0].at, '2026-12-07T12:00:00.000Z');
  assert.ok(Object.isFrozen(log[0]));
});

test('guard: logging failure turns an allow into a deny (fail closed)', () => {
  const g = createScopeGuard({ config: RAW, now: () => NOW, log: () => { throw new Error('disk full'); } });
  const d = g.check({ action: 'active', target: '10.10.0.1' });
  assert.equal(d.allowed, false);
  assert.equal(d.code, CODES.DENY_LOG_FAILURE);
});

test('guard: clock failure denies', () => {
  const g = createScopeGuard({ config: RAW, now: () => { throw new Error('no clock'); }, log: () => {} });
  assert.equal(g.check({ action: 'active', target: '10.10.0.1' }).code, CODES.DENY_INTERNAL_ERROR);
});

test('guard: a hostile request object cannot crash it open', () => {
  const g = createScopeGuard({ config: RAW, now: () => NOW, log: () => {} });
  const evil = { action: 'active', get target() { throw new Error('boom'); } };
  assert.equal(g.check(evil).allowed, false);
  assert.equal(g.check(undefined).allowed, false);
});

test('guard: invalid config reports errors and denies', () => {
  const g = createScopeGuard({ config: { version: 1, labCidrs: ['8.8.8.0/24'] }, now: () => NOW, log: () => {} });
  assert.equal(g.configValid, false);
  const d = g.check({ action: 'passive', target: '8.8.8.8' });
  assert.equal(d.code, CODES.DENY_INVALID_CONFIG);
  assert.ok(d.configErrors.length > 0);
});

test('guard: config is snapshotted — mutating the source object later cannot widen scope', () => {
  const raw = structuredClone(RAW);
  const g = createScopeGuard({ config: raw, now: () => NOW, log: () => {} });
  raw.labCidrs.push('192.168.1.0/24');
  assert.equal(g.check({ action: 'active', target: '192.168.1.5' }).allowed, false);
});

test('assertAllowed throws ScopeDeniedError on deny', () => {
  const g = createScopeGuard({ config: RAW, now: () => NOW, log: () => {} });
  assert.throws(() => g.assertAllowed({ action: 'active', target: '1.1.1.1' }), ScopeDeniedError);
  assert.equal(g.assertAllowed({ action: 'active', target: '10.10.9.9' }).allowed, true);
});

test('guard: a target that changes between reads is decided and logged as one value', () => {
  const log = [];
  const g = createScopeGuard({ config: RAW, now: () => NOW, log: (d) => log.push(d) });
  let n = 0;
  const tricky = { action: 'active', get target() { return n++ === 0 ? '10.10.0.1' : '8.8.8.8'; } };
  const d = g.check(tricky);
  assert.equal(d.target, '10.10.0.1');
  assert.equal(log[0].target, d.target);
});
