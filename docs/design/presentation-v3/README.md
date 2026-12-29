# Presentation Layer v3 — Design Spec & Interactive Prototype

`presentation-v3` evolves `attest`'s existing hairline, zero-card "instrument" design system into a cohesive **precision security instrument** covering every surface: Sign-In (`/`), User Self-Service Portal (`/enroll`), Admin/Operator Console (`/console/`), and First-Run Setup.

Open [`index.html`](index.html) directly in any browser. It is one completely self-contained HTML file (inline CSS, JS, and SVG — zero network requests, zero npm, zero build step), matching `attest`'s `go:embed` architecture.

## How to inspect the prototype

The top **36 px switcher bar** (toggle visibility anytime with `Shift+P`) lets you jump across:
- **Sign-In (`/`)** — states: `Default (OIDC Ready)`, `IdP Degraded`, `403 No Console Role`, `Signed Out`.
- **User Portal (`/enroll`)** — states: `Manage (Returning)`, `Step 1 Identity`, `Step 2 Voice`, `Step 3 Delegations`, `Voice Studio (Live)`.
- **Admin Console (`/console`)** — all 8 domains: `Presence`, `Decisions`, `Policy` (+ dedicated RBAC/FGA Permission Rule Editor), `Identities`, `Sensors & Integrations` (`Native Integrations` for **UniFi Protect**, **Frigate NVR**, and **`attest-voice` Bolt-on**, plus `Producers & Coverage`, `Transports & Protocols`, and `+ Connect integration` wizard), `Agents`, `Governance`, `Connections`.
- **First-Run Setup** — 4-step wizard (`Setup Code → Public URL → Provider → Complete`).

Keyboard shortcuts:
- `⌘K` / `Ctrl+K` — command palette across surfaces, domains, identities, decisions, permissions, sensors, and agents
- `g` then `p / d / o / i / s / a / v / c` — jump directly to a console domain
- `j` / `k` — move selection down / up in the active master list
- `Shift+P` — hide / restore the prototype switcher bar
- `Esc` — close overlays, band picker, or Decision Simulator

## Key shifts from v2 (`docs/design/console/mockup.html`)

| Area | v2 (consumer smart-home) | v3 (IT, security & self-hosted operator) |
|---|---|---|
| **Default theme** | Light-first (`#fbfbfa` / `#0c0c0d`) | Dark-first (`#0b0c0e` / `#121417`) with full light parity (`#fafaf9` / `#ffffff`) |
| **Assurance labels** | Softened (`Anyone / Likely / Sure / Confirmed`) | Engine band names first-class (`floor`, `presumed`, `confident`, `corroborated`) with inline thresholds and the 3-bar split-top Level Glyph |
| **Telemetry visibility** | LLRs, posteriors, calibration IDs hidden behind disclosure | Posterior, LLR, calibration profile, TTL countdowns, OIDC `sub`, and `clientId` surfaced cleanly using tabular monospace numerals |
| **Front door (`/`)** | Open-source brochure copy on dark panel | Access portal with live IdP discovery probe, explicit role-routing contract (`attest-admin → /console`, others → `/enroll`), and 403/outage recovery states |
| **Policy workflow** | Matrix with horizontal role columns | Scalable fixed-column table (`Permission`, `Min Band`, `Authorization`, `Agents`, `Reachable`) + click-in dedicated **Permission Rule Editor** for searchable RBAC groups, OpenFGA/SpiceDB/Ory Keto relation rules with context pushdown preview, guardrails, and **Decision Simulator** |
| **Sensors & Integrations** | Static sensor list | Multi-protocol hub (`HTTP/OIDC`, `MQTT`, `Signed Webhooks`, `gRPC`) with `Producers & Coverage` and `Transports & Protocols` sub-tabs plus a 3-step **Register Producer** wizard (`Protocol → Calibration & Shadow Gate → Handshake`) |
| **Operator ergonomics** | Read/inspect focused | Inline copyable `curl`, `POST /v1/evidence`, `gateway.json`, and bootstrap snippets; hover-scrubbing Belief Trace; coordinated per-node Forget workflow |
| **User Portal (`/enroll`)** | Separate consumer styling | Shared instrument tokens, explicit privacy boundary box (audio stays on `voice-node-01`), live multi-take Voice Studio with `422 too_quiet` simulation, per-action revoke, and locked admin guardrails |

## Color & Typography Tokens

Dark default (`:root[data-theme="dark"]`) and light (`:root[data-theme="light"]`):

| Token | Dark | Light | Purpose |
|---|---|---|---|
| `--bg` | `#0b0c0e` | `#fafaf9` | App background, rail, master list |
| `--pane` | `#121417` | `#ffffff` | Single raised detail pane, modals, menus |
| `--sunk` | `#181b20` | `#f2f2ef` | Active rows, code boxes, inputs, switcher bar |
| `--ink` / `--ink-2` / `--ink-3` | `#eef0f3` / `#9ca3af` / `#6b7280` | `#111317` / `#4b5058` / `#6b7280` | Primary / secondary / muted ink |
| `--rule` / `--rule-2` / `--faint` | `#22252b` / `#2f333c` / `#3b404b` | `#e5e6e2` / `#d2d4ce` / `#c6c8c1` | Hairline dividers and inactive glyphs |
| `--live` | `#8f7dff` | `#4f35e8` | Reserved strictly for *now*, active focus, staged diffs, and `corroborated` split-bar accent |
| `--ok` / `--no` / `--warn` | `#3ecf8e` / `#f87171` / `#eab308` | `#15803d` / `#c8332b` / `#a16207` | Allow / Deny / Degraded & guardrail warnings (always paired with glyph + label) |

Typography uses system sans + system monospace stacks with `font-feature-settings: "tnum" 1, "cv11" 1` so timestamps, LLRs, posteriors, and TTL countdowns stay aligned across updates.

## Signature Components

1. **Level Glyph** — three ascending bars, top bar split into two halves to denote 2-modality corroboration (`corroborated` lights the second half in `--live`). Always paired with the band name.
2. **Belief Trace** — 10-minute history + 4-minute dashed decay forecast aligned to band TTL windows (`presumed` 15m, `confident` 5m, `corroborated` 2m), voice/face event lane, and interactive pointer hover scrubbing.
3. **5-Step Decision Chain** — `Subject → Evidence → Belief → Delegation → Policy` with failing link highlighted in `--no` and downstream steps dimmed as skipped.
4. **Policy Table + Dedicated Permission Rule Editor + Simulator** — fixed-column table avoiding wide horizontal role matrices, click-in full-page rule editor (band cards, searchable RBAC group checklist, FGA/ReBAC engine + relation + context pushdown + live `Check(...)` preview, agent allowlist, admin guardrails, effective access preview), staged blast-radius diff bar, and dry-run Decision Simulator.
5. **Sensors & Integrations + Registration Lifecycle** — zone coverage matrix computed from **active** producers only (`shadow` producers verify schema/calibration without altering live authz), multi-protocol transport configs (`HTTP/OIDC`, `MQTT`, `Signed Webhooks`, `gRPC`), custody hooks (`enrollUrl` + outbound `erasure.requested` webhook), and a 3-step external producer registration wizard.

## Glue architecture: UniFi Protect, Frigate & `attest-voice`

`attest` does not replace your NVR or identity provider — it acts as the identity-assurance glue layer between them:

- **UniFi Protect (starter native integration):**
  - Connects to the official local Integration API (`wss://<nvr>/proxy/protect/integration/v1/subscribe/events` and `/v1/subscribe/devices` with `X-API-Key`).
  - Because the official WebSocket emits `smartDetectTypes: ["face"]` without always embedding the resolved person name, named face matches forward from **Protect Alarm Manager webhooks** into `POST /v1/ingest/webhooks/protect-alarms`.
  - Optional camera audio streams (`RTSPS`) feed straight into `attest-voice`.
- **Frigate NVR (starter native integration):**
  - Subscribes to `MQTT frigate/events` (`label: "person"`, `sub_label`, `sub_label_score`), calibrated through `frigate-arcface-v1`.
  - Optional `go2rtc` RTSP audio streams feed straight into `attest-voice`.
- **Identity Alignment (source → Keycloak / Ory):**
  - Camera face labels (for example `"Natalie"` in Protect or `"natalie"` in Frigate) map directly to synced **Keycloak** or **Ory** principals in the integration detail pane, unlocking their existing RBAC groups and FGA relations inside each camera's zone.
  - Aligned aliases are also surfaced read-only under **Identities**.
- **`attest-voice` Bolt-on:**
  - Flipping **Voice bolt-on** on any Protect or Frigate camera automatically routes its audio stream to `attest-voice` (Silero VAD → pyannote → ERes2Net) and contributes `voice` modality to that zone's coverage, enabling `corroborated` (2-modality) assurance without extra hardware.

## Registering external biometric integrations

External diarization, voiceprint, and facial recognition services plug into `attest` without sending raw audio, video, or embeddings:

1. **Identity & Protocol** — choose transport (`HTTP Push + OIDC`, `MQTT Subscribe`, `Signed Webhook`, or `gRPC Stream`), assign modality (`voice`, `face`, or `associator`) and zone(s), and attach optional custody hooks (`enrollUrl` for browser ticket-based enrollment; `erasureHook` for outbound `erasure.requested` webhooks).
2. **Score Calibration & Shadow Gate** — emit pre-calibrated `llr` values directly or send raw cosine similarities mapped through a versioned server-side calibration profile (`eres2net-cosine-v2`, `insightface-arcface-v1`). New producers start in **`shadow`** mode so they can be validated against live traffic before affecting authorization decisions.
3. **Handshake & Promotion** — fire a synthetic test event (`202 Accepted · shadow`), confirm calibration drift is nominal, then promote to **`active`** so the producer contributes to beliefs and zone reachability.

## Mapping to existing `go:embed` files

No framework or build step is needed to adopt v3 in production:
- **Sign-In (`/`) & User Portal (`/enroll`)** → `internal/server/enroll/enroll.html`, `internal/server/enroll/static/enroll.css`, `internal/server/enroll/static/enroll.js`.
- **Admin Console (`/console/`) & Setup** → `internal/server/console/static/console.css`, `internal/server/console/static/lib/{shell,ui,level}.js`, and `internal/server/console/static/screens/{signin,setup,connections,policy,identities}.js` (plus new screen modules for `presence`, `decisions`, `sensors`, `agents`, `governance` as their APIs land).
- **Strict CSP compliance** — keep all styles, scripts, and SVGs external/embedded with zero inline event handlers when porting from the single-file prototype into the Go templates and ES modules.

## Fictional fixture note

All hosts, users, zones, and sensors in `index.html` (`attest.lab.example`, `idp.lab.example`, `maya@lab.example`, `vault-door`, `rack-a`, `ops-mcp`, etc.) are fictional lab fixtures for design review.
