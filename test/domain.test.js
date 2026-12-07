import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeHostname, isSameOrSubdomain, isValidToken, expectedTxtValue, txtRecordsProveToken, verificationStatus, TOKEN_PREFIX } from '../src/scope/domain.js';

test('normalizeHostname: lowercases and strips one trailing dot', () => {
  assert.equal(normalizeHostname('Lab.Example.COM.'), 'lab.example.com');
  assert.equal(normalizeHostname('a-b.example.org'), 'a-b.example.org');
});

test('normalizeHostname: rejects anything that is not a plain ASCII hostname', () => {
  for (const bad of [
    'http://example.com', 'example.com/path', 'example.com:443', 'user@example.com', 'exa mple.com',
    'éxample.com', 'example..com', '.example.com', 'example.com..', '-bad.example.com', 'bad-.example.com',
    'a'.repeat(64) + '.com', 'localhost', 'com', '10.0.0.1', '*.example.com', 'example.com\n', '', null, 42,
    'example.123',
  ]) assert.equal(normalizeHostname(bad), null, `should reject ${JSON.stringify(bad)}`);
});

test('normalizeHostname: accepts punycode labels (already-ASCII IDNs)', () => {
  assert.equal(normalizeHostname('xn--bcher-kva.example'), 'xn--bcher-kva.example');
});

test('isSameOrSubdomain respects label boundaries', () => {
  assert.ok(isSameOrSubdomain('example.com', 'example.com'));
  assert.ok(isSameOrSubdomain('lab.example.com', 'example.com'));
  assert.ok(!isSameOrSubdomain('evilexample.com', 'example.com'));
  assert.ok(!isSameOrSubdomain('example.com.evil.net', 'example.com'));
  assert.ok(!isSameOrSubdomain('example.com', 'lab.example.com'));
});

test('tokens', () => {
  const tok = 'a'.repeat(32);
  assert.ok(isValidToken(tok));
  assert.ok(!isValidToken('short'));
  assert.ok(!isValidToken('Z'.repeat(32)), 'hex only');
  assert.equal(expectedTxtValue(tok), `${TOKEN_PREFIX}${tok}`);
});

test('txtRecordsProveToken: exact match only, handles chunked TXT', () => {
  const tok = 'b'.repeat(32);
  assert.ok(txtRecordsProveToken([[`venom-verify=${tok}`]], tok));
  assert.ok(txtRecordsProveToken([['v=spf1 -all'], ['venom-verify=', tok]], tok), 'DNS splits long TXT into chunks');
  assert.ok(!txtRecordsProveToken([[`venom-verify=${tok}x`]], tok));
  assert.ok(!txtRecordsProveToken([[`xvenom-verify=${tok}`]], tok));
  assert.ok(!txtRecordsProveToken([[` venom-verify=${tok}`]], tok));
  assert.ok(!txtRecordsProveToken([], tok));
  assert.ok(!txtRecordsProveToken(null, tok));
  assert.ok(!txtRecordsProveToken([[`venom-verify=${tok}`]], 'not-a-token'));
});

test('verificationStatus: fresh, expired, future-dated, malformed', () => {
  const now = Date.parse('2026-12-07T00:00:00Z');
  const day = 86_400_000;
  assert.equal(verificationStatus({ verifiedAt: '2026-12-01T00:00:00Z' }, now, 30 * day), 'fresh');
  assert.equal(verificationStatus({ verifiedAt: '2026-10-01T00:00:00Z' }, now, 30 * day), 'expired');
  assert.equal(verificationStatus({ verifiedAt: '2027-01-01T00:00:00Z' }, now, 30 * day), 'invalid', 'future timestamps are suspicious');
  assert.equal(verificationStatus({ verifiedAt: 'yesterday' }, now, 30 * day), 'invalid');
  assert.equal(verificationStatus({}, now, 30 * day), 'invalid');
  assert.equal(verificationStatus({ verifiedAt: '2026-12-01T00:00:00Z' }, NaN, 30 * day), 'invalid');
});
