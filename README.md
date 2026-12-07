# V.E.N.O.M — app source (`venom-0.1.0`)

**Validated Emulation & Network Offense Modeling.** The authorized, scope-locked
adversary-emulation companion to **F.A.N.G.S** (the Ananzi series).

> This branch is the application. `main` is the separate GitHub Pages site — two
> unrelated histories, same pattern as Ananzi. Never merge them.

## Status: Phase 0 + Scope Guard

Built first, because every offensive capability is gated behind it.

**Authorized by construction:** default deny · fail closed · every decision logged.

| Rule | How it's enforced |
|---|---|
| Only proven-owned targets | Lab ranges must be private space (RFC 1918, ULA, loopback, 198.18/15). Public IPs can't be proven yours, so they are never in scope. |
| No over-broad "lab" | v4 ranges must be /16 or narrower, v6 /48 (tightenable, never loosenable past hard limits). |
| Domains need proof | `venom token` → TXT at `_venom-verify.<domain>` → `venom verify`. Proofs expire (30 days default, 90 max). |
| Domain proof ≠ license to attack | Verified domains allow **passive** work only. **Active** work on a hostname requires every resolved address to be inside a lab range. |
| No parser tricks | Only canonical IPs: `127.1`, `0x7f000001`, `010.0.0.1`, zone IDs, ports, URLs and `::ffff:` mapped addresses are refused or unwrapped. |
| Typos fail closed | Unknown keys, bad entries or a broken file invalidate the whole scope → deny all. |
| Every decision logged | Append-only, SHA-256 hash-chained JSONL. If the log write fails, the decision becomes a deny. `venom log` detects edits and deletions. |
| Decided = logged | The request is snapshotted once, so a changing getter can't show one target to the guard and another to the log. |

## Quick start

```bash
node bin/venom.mjs init            # empty scope → everything denied
# edit venom.scope.json → "labCidrs": ["10.10.0.0/16"]
node bin/venom.mjs scope           # validate
node bin/venom.mjs check 10.10.0.5 --active   # ALLOW  (exit 0)
node bin/venom.mjs check 8.8.8.8 --active     # DENY   (exit 2)
node bin/venom.mjs log             # verify the decision chain
```

See `venom.scope.example.json`. Code that does anything offensive calls
`guard.assertAllowed({ action, target, resolvedAddresses })` first. That one call is the only way in.

## Layout

- `src/scope/` — pure modules (no I/O, no clock): `ip.js`, `domain.js`, `scopeConfig.js`, `scopeGuard.js`
- `server/` — thin adapters: `dnsTxt.js` (DNS lookups), `decisionLog.js` (hash-chained log)
- `bin/venom.mjs` — CLI
- `tools/check-boundaries.mjs` — every `src` module registered; `src` stays pure

## Gates (all green before commit)

```bash
npm run check:boundaries
npm test
```

## Boundary

V.E.N.O.M builds scope enforcement, orchestration, planning, governance and
detection scoring. It does not author exploit code, payloads, malware, C2 or
evasion. Attack content comes from curated public frameworks (Atomic Red Team
etc.), and it only runs inside a verified scope. For authorized testing in
environments you own or have written permission to test.

## Next

1. "Would we see it?": KEV CVE → ATT&CK → Sigma/Suricata coverage verdicts
2. Emulation Studio: intel → Atomic Red Team plan → `assertAllowed` → lab run → detection scored
3. Next-Move Predictor + Attacker Voice
