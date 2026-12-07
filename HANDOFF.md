# V.E.N.O.M — PROJECT HANDOFF

Paste this whole file into a new chat to continue. It is self-contained.

---

## What this is
**V.E.N.O.M — Validated Emulation & Network Offense Modeling.** The authorized,
scope-locked **adversary-emulation companion to F.A.N.G.S**, part of the **Ananzi**
series. Tagline: *"Fangs deliver venom."* F.A.N.G.S shows what attackers did to you;
V.E.N.O.M shows what they'd do next and whether you'd catch it.

It is a **defensive / purple-team** project. All offense is authorized, scope-locked,
lab-only, and built from curated public frameworks (Atomic Red Team, etc.) — never
hand-rolled exploits.

## Current status (as of handoff)
- A full **GitHub Pages site** has been built in the Ananzi-3.0 style and is staged
  in this zip. Previews were approved.
- **Not yet on GitHub.** The repo still needs to be created and the site pushed.
- The brand logo is the **chrome spider-skull** with red "ACCESS GRANTED" / red eyes /
  magenta electric jaw (included as a background-removed PNG). Palette shifted to
  **chrome + red + magenta** on near-black to match it.

## Immediate next steps (do these first in the new chat)
1. **Create the repo** — Claude cannot create GitHub repos from a session, so the
   human does this once: github.com/new → owner **TVW-80**, name **`VENOM-intel`**,
   **Public**, no README/.gitignore/license (empty).
2. **Push the site** — attach the new repo to the session (add_repo, push access) and
   push the contents of this zip to `main`.
3. **Enable Pages** — Settings → Pages → Deploy from branch → `main` / root.
   Live URL: `https://tvw-80.github.io/VENOM-intel/` (root redirects to `venom-1.0/`).

## File structure (in this zip)
```
VENOM-intel/
├─ index.html                      # redirect → venom-1.0/
├─ README.md
├─ HANDOFF.md                      # this file
└─ venom-1.0/
   ├─ index.html                   # opening splash (logo, chrome wordmark, binary rain)
   ├─ media/venom-logo.png         # chrome logo, white bg removed (transparent)
   └─ debrief/index.html           # concept/brief page (sections 00–04)
```
Convention mirrors Ananzi (`anansi-3.0/` + `debrief/`), versioned folder `venom-1.0/`,
Pages served from `main`. Fonts: Orbitron (display) + Share Tech Mono (body), Google Fonts.
Palette tokens live in each file's `:root` (--chrome, --red #ff2b3a, --magenta #ff2f9a).

## The build roadmap (after the site is live)
Scope-guard first; everything offensive is gated behind it.

- **Phase 0** — scaffold the app repo/branch, green baseline.
- **Scope Guard** ("authorized by construction") — pure, heavily-tested chokepoint;
  allows only proven-owned targets (declared lab CIDRs + DNS-TXT-verified domains),
  refuses all else in code; default-deny, fail-closed, every decision logged.
- **"Would we see it?"** — KEV CVE → ATT&CK → your Sigma/Suricata coverage: detected/blind/partial.
- **Next-Move Predictor** + **Attacker Voice** (3rd popup) — technique-transition stats
  from honeypot sessions, as labeled leads.
- **Emulation Studio** — intel → Atomic Red Team plan → scoped lab run → detection scored.
- **Engagement Planner** — ROE, scope docs, deconfliction log, PTES report + CVSS.
- **Lab Range Launcher** — one-click vulnerable-by-design targets, scope-verified only.
- **Inverted Pyramid of Pain** — per detection, how cheaply an attacker evades it.
- **Ghost Arcs** — emulation drawn on the globe beside the live threat picture.

## The boundary (for any AI helping build this)
Build the scope enforcement, orchestration, planning, governance, and detection-scoring.
Do NOT author exploit code, payloads, malware, C2, or evasion — the attack content comes
from curated public frameworks. This is the standard purple-team model.

## Context: the sibling project (F.A.N.G.S / Ananzi)
- Repo: `TVW-80/Ananzi-intel`. App branch: `anansi-0.3.0`. Pages (debrief site) served
  from `main` (an unrelated static-site history — do not merge the two histories).
- F.A.N.G.S: live OSINT globe + cyber attack map on 25+ free public feeds + honeypot,
  "honest by construction," ~9,200 tests, gates: check:boundaries / i18n (es/ru/zh-CN) /
  npm test / build.
- There is a parallel F.A.N.G.S Phase-1 plan ("store it, score it, ship defenses":
  observation store, consensus scoring, blocklist/rule exports, activity rhythm +
  regional index, retro-hunting + CVE weaponization timeline). Outward IOC publishing
  and training/CTF mode were deferred.

---
*A companion to F.A.N.G.S · the Ananzi series.*
