#!/usr/bin/env node
// V.E.N.O.M CLI — thin shell over the Scope Guard.
//
//   venom init                     create venom.scope.json (empty scope = deny all)
//   venom scope                    validate the scope file and summarize it
//   venom token <domain>           issue a DNS-TXT ownership challenge
//   venom verify <domain>          check the TXT record and record the proof
//   venom check <target> [--active]  ask the guard (exit 0 = allowed, 2 = denied)
//   venom log                      verify the tamper-evident decision log
//
// Files: ./venom.scope.json (override with VENOM_SCOPE), ./.venom/ (pending
// challenges + decisions.jsonl). Override the state dir with VENOM_HOME.
import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join, resolve, dirname } from 'node:path';
import { validateScopeConfig, CONFIG_VERSION } from '../src/scope/scopeConfig.js';
import { createScopeGuard, ACTIONS } from '../src/scope/scopeGuard.js';
import { normalizeHostname, expectedTxtValue, txtRecordsProveToken, isValidToken } from '../src/scope/domain.js';
import { parseIp } from '../src/scope/ip.js';
import { resolveTxt, resolveAddresses } from '../server/dnsTxt.js';
import { createDecisionLog, verifyDecisionLog } from '../server/decisionLog.js';

export const CHALLENGE_LABEL = '_venom-verify';

const scopePath = resolve(process.env.VENOM_SCOPE ?? 'venom.scope.json');
const home = resolve(process.env.VENOM_HOME ?? '.venom');
const pendingPath = join(home, 'pending.json');
const logPath = join(home, 'decisions.jsonl');

const readJson = (p, fallback) => (existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : fallback);
function writeJsonAtomic(p, obj) {
  mkdirSync(dirname(p), { recursive: true });
  const tmp = `${p}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n');
  renameSync(tmp, p);
}
const die = (msg, code = 1) => { console.error(msg); process.exit(code); };

const [cmd, ...args] = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const pos = args.filter((a) => !a.startsWith('--'));

switch (cmd) {
  case 'init': {
    if (existsSync(scopePath)) die(`${scopePath} already exists — not overwriting.`);
    writeJsonAtomic(scopePath, { version: CONFIG_VERSION, labCidrs: [], verifiedDomains: [] });
    console.log(`Created ${scopePath}. Scope is empty, so everything is denied.\nAdd your lab ranges to "labCidrs" (private space only, e.g. "10.10.0.0/16").`);
    break;
  }

  case 'scope': {
    const v = validateScopeConfig(readJson(scopePath, null));
    if (!v.ok) die(`Scope INVALID — everything is denied:\n  ${v.errors.join('\n  ')}`, 2);
    console.log(`Scope OK (${scopePath})`);
    console.log(`  lab ranges:        ${v.config.labCidrs.map((c) => c.text).join(', ') || '(none)'}`);
    console.log(`  verified domains:  ${v.config.verifiedDomains.map((d) => `${d.domain} @ ${d.verifiedAt}`).join(', ') || '(none)'}`);
    console.log(`  policy:            proofs expire after ${v.config.policy.verificationMaxAgeDays}d; lab ranges ≥ /${v.config.policy.minPrefixV4} (v4), /${v.config.policy.minPrefixV6} (v6)`);
    break;
  }

  case 'token': {
    const domain = normalizeHostname(pos[0]);
    if (!domain) die('Usage: venom token <domain>  (plain hostname, e.g. example.com)');
    const pending = readJson(pendingPath, {});
    const token = randomBytes(16).toString('hex');
    pending[domain] = { token, issuedAt: new Date().toISOString() };
    writeJsonAtomic(pendingPath, pending);
    console.log(`Add this DNS TXT record, then run "venom verify ${domain}":\n`);
    console.log(`  Name:  ${CHALLENGE_LABEL}.${domain}`);
    console.log(`  Type:  TXT`);
    console.log(`  Value: ${expectedTxtValue(token)}\n`);
    console.log('Only someone who controls DNS for this domain can publish it — that is the proof.');
    break;
  }

  case 'verify': {
    const domain = normalizeHostname(pos[0]);
    if (!domain) die('Usage: venom verify <domain>');
    const pending = readJson(pendingPath, {});
    const existing = (readJson(scopePath, { verifiedDomains: [] }).verifiedDomains ?? []).find((d) => d.domain === domain);
    const token = pending[domain]?.token ?? existing?.token;
    if (!isValidToken(token)) die(`No challenge for ${domain}. Run "venom token ${domain}" first.`);
    const records = await resolveTxt(`${CHALLENGE_LABEL}.${domain}`);
    if (!txtRecordsProveToken(records, token)) die(`TXT record not found at ${CHALLENGE_LABEL}.${domain} (DNS can take a few minutes to propagate). Not verified.`, 2);
    const scope = readJson(scopePath, null);
    if (!scope) die(`${scopePath} not found — run "venom init" first.`);
    const entry = { domain, token, verifiedAt: new Date().toISOString().replace(/\.\d+Z$/, 'Z') };
    scope.verifiedDomains = [...(scope.verifiedDomains ?? []).filter((d) => d.domain !== domain), entry];
    const v = validateScopeConfig(scope);
    if (!v.ok) die(`Verified, but the scope file would be invalid — not saved:\n  ${v.errors.join('\n  ')}`);
    writeJsonAtomic(scopePath, scope);
    delete pending[domain];
    writeJsonAtomic(pendingPath, pending);
    console.log(`Verified ${domain} at ${entry.verifiedAt}. Passive work on it and its subdomains is now in scope.`);
    break;
  }

  case 'check': {
    const target = pos[0];
    if (!target) die('Usage: venom check <ip|cidr|hostname> [--active]');
    const action = flags.has('--active') ? ACTIONS.ACTIVE : ACTIONS.PASSIVE;
    let config = null;
    try { config = readJson(scopePath, null); } catch (e) { console.error(`Could not read ${scopePath}: ${e.message}`); }
    const guard = createScopeGuard({ config, now: Date.now, log: createDecisionLog(logPath) });
    const request = { action, target };
    if (action === ACTIONS.ACTIVE && !target.includes('/') && !parseIp(target) && normalizeHostname(target)) {
      try { request.resolvedAddresses = await resolveAddresses(normalizeHostname(target)); } catch (e) { console.error(`DNS lookup failed: ${e.message}`); }
    }
    const d = guard.check(request);
    console.log(`${d.allowed ? 'ALLOW' : 'DENY '}  [${d.code}]  ${action}  ${d.target}`);
    console.log(`       ${d.reason}`);
    if (d.configErrors) console.log(`       config errors:\n         ${d.configErrors.join('\n         ')}`);
    process.exit(d.allowed ? 0 : 2);
  }

  case 'log': {
    const r = verifyDecisionLog(logPath);
    if (!r.ok) die(`Decision log TAMPERED or corrupt at line ${r.brokenAt} of ${r.entries}.`, 2);
    console.log(`Decision log intact — ${r.entries} decision(s) in ${logPath}.`);
    break;
  }

  default:
    console.log(`V.E.N.O.M — Validated Emulation & Network Offense Modeling

  venom init                       create venom.scope.json (empty = deny all)
  venom scope                      validate + summarize the scope
  venom token <domain>             issue a DNS-TXT ownership challenge
  venom verify <domain>            confirm the TXT record, record the proof
  venom check <target> [--active]  ask the Scope Guard (exit 0 allow, 2 deny)
  venom log                        verify the tamper-evident decision log`);
    if (cmd && cmd !== 'help' && cmd !== '--help') process.exit(1);
}
