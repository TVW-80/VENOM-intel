#!/usr/bin/env node
// Gate: every module under src/ must be registered in package-boundaries.json,
// and may only import modules from groups its own group allows.
// src/ modules must stay pure: no node: built-ins, no bare package imports.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cfg = JSON.parse(readFileSync(join(root, 'package-boundaries.json'), 'utf8'));

const owner = new Map();
for (const [group, def] of Object.entries(cfg.groups)) {
  for (const m of def.modules) {
    if (owner.has(m)) fail(`${m} is registered in two groups`);
    owner.set(m, group);
  }
}

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (/\.(m?js)$/.test(name)) out.push(relative(root, p).split('\\').join('/'));
  }
  return out;
}

const errors = [];
function fail(msg) { errors.push(msg); }

const files = walk(join(root, 'src'));
for (const f of files) {
  const group = owner.get(f);
  if (!group) { fail(`${f} is not registered in package-boundaries.json`); continue; }
  const src = readFileSync(join(root, f), 'utf8');
  const re = /\bimport\s[^'"]*?['"]([^'"]+)['"]|\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;
  let m;
  while ((m = re.exec(src))) {
    const spec = m[1] ?? m[2];
    if (!spec.startsWith('.')) { fail(`${f} imports "${spec}" — src/ modules must be pure (relative imports only)`); continue; }
    const target = relative(root, resolve(root, dirname(f), spec)).split('\\').join('/');
    const tGroup = owner.get(target);
    if (!tGroup) { fail(`${f} imports unregistered module ${target}`); continue; }
    const allowed = cfg.groups[group].mayImport ?? [];
    if (tGroup !== group && !allowed.includes(tGroup)) fail(`${f} (${group}) may not import ${target} (${tGroup})`);
  }
}
for (const m of owner.keys()) if (!files.includes(m)) fail(`${m} is registered but does not exist`);

if (errors.length) {
  console.error('check:boundaries FAILED\n  ' + errors.join('\n  '));
  process.exit(1);
}
console.log(`check:boundaries OK — ${files.length} modules in ${Object.keys(cfg.groups).length} group(s)`);
