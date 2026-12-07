import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseIp, parseCidr, cidrContainsIp, cidrContainsCidr, formatIp, isLabEligibleCidr } from '../src/scope/ip.js';

test('parseIp: canonical IPv4', () => {
  const ip = parseIp('192.168.1.10');
  assert.equal(ip.family, 4);
  assert.equal(formatIp(ip), '192.168.1.10');
  assert.equal(formatIp(parseIp('0.0.0.0')), '0.0.0.0');
  assert.equal(formatIp(parseIp('255.255.255.255')), '255.255.255.255');
});

test('parseIp: rejects every non-canonical IPv4 spelling (parser-differential bypasses)', () => {
  for (const bad of [
    '010.0.0.1', '10.0.0.01', '0x7f.0.0.1', '0x7f000001', '2130706433', '127.1', '10.1',
    '256.0.0.1', '1.2.3.4.5', '1.2.3', ' 10.0.0.1', '10.0.0.1 ', '10.0.0.1\n', '1e1.0.0.1',
    '10..0.1', '+10.0.0.1', '-1.0.0.1', '10.0.0.1/32', '10.0.0.1:80', '１０.0.0.1', '',
  ]) assert.equal(parseIp(bad), null, `should reject ${JSON.stringify(bad)}`);
});

test('parseIp: rejects non-strings', () => {
  for (const bad of [null, undefined, 1, {}, [], ['10.0.0.1']]) assert.equal(parseIp(bad), null);
});

test('parseIp: IPv6 forms', () => {
  assert.equal(formatIp(parseIp('::1')), '::1');
  assert.equal(formatIp(parseIp('FD00::1')), 'fd00::1');
  assert.equal(formatIp(parseIp('fd00:0:0:0:0:0:0:1')), 'fd00::1');
  assert.equal(formatIp(parseIp('::')), '::');
  assert.equal(parseIp('2001:db8::1').family, 6);
});

test('parseIp: rejects malformed IPv6 and zone IDs', () => {
  for (const bad of ['fd00::1::2', 'fd00:::1', 'fd00::1%eth0', '12345::1', 'g::1', ':1', '1:', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7', '[::1]'])
    assert.equal(parseIp(bad), null, `should reject ${bad}`);
});

test('parseIp: IPv4-mapped IPv6 is unwrapped to IPv4 so it cannot dodge v4 rules', () => {
  const ip = parseIp('::ffff:8.8.8.8');
  assert.equal(ip.family, 4);
  assert.equal(formatIp(ip), '8.8.8.8');
  assert.equal(formatIp(parseIp('::ffff:0a00:0001')), '10.0.0.1');
});

test('parseCidr: valid and normalized', () => {
  const c = parseCidr('10.10.0.0/16');
  assert.equal(c.family, 4);
  assert.equal(c.prefix, 16);
  assert.equal(parseCidr('fd00:1::/48').prefix, 48);
  assert.equal(parseCidr('10.0.0.5').prefix, 32, 'bare IP is a host route');
});

test('parseCidr: rejects host bits set, bad prefixes', () => {
  for (const bad of ['10.10.0.1/16', '10.0.0.0/33', '10.0.0.0/-1', '10.0.0.0/08', '10.0.0.0/', '/8', '10.0.0.0/8/8', 'fd00::/129', '10.0.0.0/1e1'])
    assert.equal(parseCidr(bad), null, `should reject ${bad}`);
});

test('containment', () => {
  const lab = parseCidr('10.10.0.0/16');
  assert.ok(cidrContainsIp(lab, parseIp('10.10.255.255')));
  assert.ok(!cidrContainsIp(lab, parseIp('10.11.0.0')));
  assert.ok(!cidrContainsIp(lab, parseIp('fd00::1')), 'family mismatch never matches');
  assert.ok(cidrContainsCidr(parseCidr('10.0.0.0/8'), lab));
  assert.ok(!cidrContainsCidr(lab, parseCidr('10.0.0.0/8')));
});

test('isLabEligibleCidr: private/reserved ranges only', () => {
  for (const ok of ['10.10.0.0/16', '172.16.5.0/24', '192.168.56.0/24', '127.0.0.0/8', '198.18.0.0/15', 'fd00:1::/48', '::1/128'])
    assert.ok(isLabEligibleCidr(parseCidr(ok)), ok);
  for (const no of ['8.8.8.0/24', '100.64.0.0/10', '169.254.0.0/16', '172.32.0.0/16', '2001:db8::/32', '0.0.0.0/0', '::/0', '172.0.0.0/8'])
    assert.ok(!isLabEligibleCidr(parseCidr(no)), no);
});
