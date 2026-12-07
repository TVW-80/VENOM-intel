import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createDecisionLog, verifyDecisionLog } from '../server/decisionLog.js';
import { resolveTxt, resolveAddresses } from '../server/dnsTxt.js';

const tmp = () => mkdtempSync(join(tmpdir(), 'venom-'));

test('decision log: hash chain survives reopen and detects tampering', () => {
  const p = join(tmp(), 'd.jsonl');
  const log1 = createDecisionLog(p);
  log1({ seq: 1, allowed: true, target: '10.10.0.1' });
  log1({ seq: 2, allowed: false, target: '8.8.8.8' });
  createDecisionLog(p)({ seq: 3, allowed: false, target: '1.1.1.1' }); // reopened: chain continues
  assert.deepEqual(verifyDecisionLog(p), { ok: true, entries: 3 });

  const lines = readFileSync(p, 'utf8').split('\n');
  lines[1] = lines[1].replace('"allowed":false', '"allowed":true');
  writeFileSync(p, lines.join('\n'));
  assert.equal(verifyDecisionLog(p).ok, false);
  assert.equal(verifyDecisionLog(p).brokenAt, 2);
});

test('decision log: deleting a line is detected', () => {
  const p = join(tmp(), 'd.jsonl');
  const log = createDecisionLog(p);
  for (let i = 1; i <= 3; i++) log({ seq: i });
  const lines = readFileSync(p, 'utf8').split('\n').filter(Boolean);
  writeFileSync(p, [lines[0], lines[2]].join('\n') + '\n');
  assert.equal(verifyDecisionLog(p).ok, false);
});

test('dns adapters: NXDOMAIN → empty, real errors propagate', async () => {
  const nx = Object.assign(new Error('nx'), { code: 'ENOTFOUND' });
  const fake = { resolveTxt: async () => { throw nx; }, resolve4: async () => ['10.10.0.5'], resolve6: async () => { throw Object.assign(new Error(), { code: 'ENODATA' }); } };
  assert.deepEqual(await resolveTxt('x.example', { resolver: fake }), []);
  assert.deepEqual(await resolveAddresses('x.example', { resolver: fake }), ['10.10.0.5']);
  const broken = { resolveTxt: async () => { throw Object.assign(new Error('timeout'), { code: 'ETIMEOUT' }); } };
  await assert.rejects(resolveTxt('x.example', { resolver: broken }));
});

test('CLI: init → empty scope denies; lab range allows; log stays intact', () => {
  const dir = tmp();
  const cli = resolve('bin/venom.mjs');
  const run = (...a) => spawnSync(process.execPath, [cli, ...a], { cwd: dir, encoding: 'utf8' });

  assert.equal(run('init').status, 0);
  assert.equal(run('check', '10.10.0.1', '--active').status, 2, 'empty scope denies');

  const scopeFile = join(dir, 'venom.scope.json');
  const scope = JSON.parse(readFileSync(scopeFile, 'utf8'));
  scope.labCidrs = ['10.10.0.0/16'];
  writeFileSync(scopeFile, JSON.stringify(scope));

  assert.equal(run('scope').status, 0);
  const ok = run('check', '10.10.0.1', '--active');
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /ALLOW/);
  assert.equal(run('check', '8.8.8.8', '--active').status, 2);
  assert.equal(run('check', '0x0a0a0001', '--active').status, 2);

  const lr = run('log');
  assert.equal(lr.status, 0);
  assert.match(lr.stdout, /4 decision/);
});

test('CLI: a broken scope file denies instead of crashing open', () => {
  const dir = tmp();
  writeFileSync(join(dir, 'venom.scope.json'), '{ not json');
  const r = spawnSync(process.execPath, [resolve('bin/venom.mjs'), 'check', '10.10.0.1', '--active'], { cwd: dir, encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stdout, /DENY/);
});
