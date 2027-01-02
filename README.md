# attest

An evidence-driven identity assurance layer for AI agents operating in the physical world. `attest` fuses perishable sensor signals (like face and voice recognition) into short-lived beliefs, maps those beliefs into assurance bands, and checks them against your existing identity provider and authorization stack before an agent acts.

**Status:** Early alpha (`v0.1.0`). The core server, LLR fusion engine, assurance bands, built-in RBAC, optional OpenFGA and Ory Keto checks, embedded zero-build admin console (`/console/`), self-service enrollment portal (`/enroll`), bundled Ory sidecars, UniFi Protect live connector, CPU-only `attest-voice` and `attest-face` reference producers, `attest-gateway` MCP proxy, and Helm chart all work today. Still early or unbuilt: Postgres persistence (state currently lives in a single JSON file), multi-tenancy, OpenAPI spec and generated SDKs, presentation/replay anti-spoofing, and producer-signed subject keys.

**Jump to:** [Why attest?](#why-attest) | [Vision and Scope](#vision-and-scope) | [Quickstart](#quickstart) | [Deploying](#deploying-with-docker-and-kubernetes) | [Identity Providers & Enrollment](#identity-providers-users-groups-and-enrollment) | [Security](#security-and-privacy) | [Roadmap](#roadmap) | [Contributing](#development-contributing-and-support) | [License](#license)

---

## Why attest?

Identity providers answer "who logged in?" with a token or session cookie. An assistant or agent operating in a home, vehicle, clinic, or shared workspace rarely gets a login prompt. It has perishable signals: a face crop from a doorway camera, a voiceprint from a microphone, or a tracked person across frames. Those signals decay, conflict, and can be wrong.

`attest` sits between perception and authorization. It keeps track of how confident the system actually is about who is present right now, and combines that live belief with existing roles, relationships, and explicit user delegations. When evidence is stale, missing, or contested, `attest` fails closed and explains which check did not pass.

```text
  NVRs / cameras / mics
          │
          ▼  (raw video, audio, and biometric templates stay here)
  External producers (attest-face, attest-voice, UniFi Protect webhooks)
          │
          ▼  identity UUIDs + calibrated log-likelihood ratios (LLRs)
  ┌──────────────────────────────────────────────────────────────────┐
  │ attest                                                           │
  │  fusion & beliefs  ->  assurance bands  ->  three-party decision │
  │  (resolved | unknown   (floor, presumed,    (agent + belief +    │
  │   ambiguous | conflict) confident,           revocable user      │
  │                         corroborated)        delegation)         │
  └──────────────────────┬──────────────────────────┬────────────────┘
                         │                          │
                         ▼                          ▼
        Identity provider & FGA            AI agents & MCP servers
        (bundled Ory, or BYO               (gated by attest-gateway)
         Keycloak / Ory / OIDC;
         RBAC, OpenFGA, Ory Keto)
```

---

## Vision and Scope

`attest` solves one specific problem for builders of agentic systems, smart spaces, and self-hosted infrastructure: turning noisy, real-world recognition signals into explainable authorization inputs without storing biometric data inside the policy engine.

### What `attest` does

- **Calibrated evidence fusion:** Combines independent modalities using log-likelihood ratios (LLRs) into explicit belief states (`resolved`, `unknown`, `ambiguous`, `conflicted`). Ambiguity always resolves to no leader.
- **Assurance bands with spatial posture:** Evaluates configurable bands (`floor`, `presumed`, `confident`, `corroborated`) with freshness limits, independent modality counts, line-of-sight modality anchors, and same-zone-by-default scoping.
- **Three-party decisions:** Checks the authenticated agent, the live belief about the human subject, and a revocable delegation. Every response includes causal `reasons` and a `validUntil` timestamp.
- **Zero-build web UIs:** Ships an embedded admin console (`/console/`), sign-in front door (`/`), and self-service enrollment portal (`/enroll`) straight out of the Go binary with a strict Content Security Policy.
- **Durable unrecognized identities and local profiles:** Tracks unique unrecognized people across visits in a deny-by-default `unknown` group so admins can promote them to passwordless local profiles, merge them, or delete them.
- **Pluggable integrations in Shadow Mode:** Connects to external NVR/perception systems (starting with UniFi Protect) behind a narrow `Connector` interface, starting in observe-only Shadow Mode before affecting live beliefs.
- **MCP tool gating:** Includes [`attest-gateway`](internal/gateway/README.md) to check `tools/call` requests against `attest` before forwarding them to an MCP server.

### What `attest` does not do

- Store raw audio, video, images, or biometric templates in `attest` itself (those stay strictly inside external producers).
- Act as a general-purpose OAuth2/cIAM manager for unrelated applications.
- Treat self-asserted 1:1 claims ("I am Alice") as evidence, or automatically merge identities by similarity.
- Require GPUs or commercially restricted model weights for its reference producers.

### Decision framework

We say no to proposals that:

1. Move raw media, biometric templates, or general-purpose cIAM responsibilities into the `attest` core server.
2. Break the single-binary, zero-build console property or add maintenance burden we cannot sustain.
3. Weaken privacy boundaries, Shadow Mode safety defaults, or fail-closed authorization rules.

---

## Quickstart

### Prerequisites

- **Core server and gateway:** Go `1.25+`
- **Reference producers (optional):** Python `3.12+` and `uv`
- **Kubernetes deployment (optional):** Helm 3
- **Real-browser E2E tests (optional):** Docker and Node `22+`

### First run (no config file)

```bash
go run ./cmd/attest
```

With no config file, `attest` starts unconfigured, keeps its state in `~/.local/state/attest/attest.json` (`-data` moves it), and prints a one-time setup code to its log. Open `http://localhost:8420/` and the console walks through the rest: setup code, public URL, identity provider, finish. Then sign in with the account you connected with, which holds `attest-admin`, to manage connections and policy. Nothing needs a restart.

The console calls these endpoints, which also work from a script:

```bash
A=localhost:8420
# Trade the setup code for a 30-minute setup session; note the csrf it returns.
curl -c jar -X POST $A/v1/setup/session -d '{"code":"ABCD-EFGH-JKMN-PQRS"}'
CSRF=...
curl -b jar -H "X-CSRF-Token: $CSRF" -X PUT $A/v1/settings/public-url -d '{"publicUrl":"http://localhost:8420"}'
# Keycloak: an admin's username/password (or a realm-admin service client's
# clientId/clientSecret), used once and never stored.
curl -b jar -H "X-CSRF-Token: $CSRF" -X POST $A/v1/settings/provider -d '{
  "kind": "keycloak", "url": "https://idp.example.com", "realm": "home",
  "credential": {"username": "me", "password": "..."}}'
curl -b jar -H "X-CSRF-Token: $CSRF" -X POST $A/v1/setup/complete
```

Connecting Keycloak creates what is missing (realm roles `attest-admin`, `attest-producer`, `attest-agent`, and a public enrollment client `attest-enroll` that sends people back to `{publicUrl}/enroll/callback`), grants you `attest-admin`, and reports what it created and found. For any other OIDC provider, create a public client with PKCE yourself and connect with `{"kind": "oidc", "issuer": "...", "clientId": "..."}`.

After setup the code is dead and settings require an `attest-admin` token (`GET /v1/settings`, `PUT /v1/settings/public-url`, `PUT /v1/settings/policy`, `POST /v1/settings/provider`). Changes apply immediately without a restart. Locked out? Restart once with `-reset-setup` for a new setup code.

### Config-file quickstart (static dev tokens)

For development and automation, [`attest.example.json`](attest.example.json) sets everything up front with static tokens and an in-memory store:

```bash
go run ./cmd/attest -config attest.example.json
```

In a second terminal:

```bash
A=localhost:8420
# Enroll an identity, assign a role, and let the concierge agent act for it.
curl -X PUT $A/v1/identities/ana -H 'Authorization: Bearer dev-admin-token' -d '{"displayName":"Ana"}'
curl -X PUT $A/v1/identities/ana/roles -H 'Authorization: Bearer dev-admin-token' -d '{"roles":["resident"]}'
curl -X POST $A/v1/delegations -H 'Authorization: Bearer dev-admin-token' \
  -d '{"identityId":"ana","agent":"concierge","permissions":["*"],"grantedBy":"ana"}'

# A camera reports a face match as a log-likelihood ratio.
curl -X POST $A/v1/evidence -H 'Authorization: Bearer dev-face-token' -d '{
  "subject": {"key": "track-1", "zone": "lobby"}, "modality": "face",
  "observedAt": "'$(date -u +%FT%TZ)'", "expiresAt": "'$(date -u -d +5min +%FT%TZ)'",
  "candidates": [{"identityId": "ana", "llr": 6}], "calibration": "v1"}'

# Ask whether concierge may exercise music.control or door.unlock for track-1.
curl -X POST $A/v1/decisions -H 'Authorization: Bearer dev-agent-token' \
  -d '{"subject":"track-1","permission":"music.control"}'
curl -X POST $A/v1/decisions -H 'Authorization: Bearer dev-agent-token' \
  -d '{"subject":"track-1","permission":"door.unlock"}'
```

`music.control` is granted (`presumed` band, 1 modality required):

```json
{
  "granted": true,
  "agent": "concierge",
  "permission": "music.control",
  "identityId": "ana",
  "band": "presumed",
  "reasons": [
    "delegation: live",
    "authorization: identity holds the permission",
    "confidence 0.998 >= min 0.800",
    "age 1s <= max 15m0s"
  ],
  "validUntil": "2027-01-02T08:15:29Z"
}
```

`door.unlock` is denied until a second, independent modality corroborates `track-1`:

```json
{
  "granted": false,
  "agent": "concierge",
  "permission": "door.unlock",
  "identityId": "ana",
  "band": "corroborated",
  "reasons": [
    "delegation: live",
    "authorization: identity holds the permission",
    "confidence 0.998 >= min 0.990",
    "age 1s <= max 2m0s",
    "modalities 1 < min 2"
  ]
}
```

A decision request without a `subject` can only be granted floor permissions.

### End-to-end car assistant demo

[`demo/car/`](demo/car/README.md) runs the full pipeline in one command: `attest-voice` attributes words in a two-speaker recording, a scripted runtime stamps trigger phrases into MCP tool calls, and [`attest-gateway`](internal/gateway/README.md) asks `attest` before forwarding each call. The owner's calendar request passes; the passenger's email request and unattributed overlapped speech are refused with reasons.

```bash
demo/car/run.sh              # self-contained, static dev tokens
demo/car/run.sh --keycloak   # gateway and producer use OIDC client credentials
```

---

## Deploying with Docker and Kubernetes

Release builds publish container images for the core server and both reference producers, plus a digest-bound OCI Helm chart:

- Server image (`Dockerfile`): `ghcr.io/mad-deecent/attest`
- Voice producer (`producers/voice/Dockerfile`): `ghcr.io/mad-deecent/attest-voice`
- Face producer (`producers/face/Dockerfile`): `ghcr.io/mad-deecent/attest-face`
- Helm chart (`charts/attest/`): `oci://ghcr.io/mad-deecent/charts/attest`

The Helm chart supports single-pod greenfield installs using optional sidecars documented in [`charts/attest/values.yaml`](charts/attest/values.yaml):

- **Bundled Ory (`ory.bundled.enabled=true`):** Runs Ory Hydra and Kratos alongside `attest` with admin APIs bound strictly to `127.0.0.1` inside the pod (never exposed on the Service). Supports SQLite on the shared PVC or Postgres via `existingSecret`.
- **Bundled CPU producers (`producers.voice.bundled.enabled=true`, `producers.face.bundled.enabled=true`):** Runs `attest-voice` and `attest-face` with baked MIT/Apache-2.0 ONNX models, `readOnlyRootFilesystem: true`, pod-ephemeral RAM tokens created by `attest -init-bundled-tokens`, and same-origin `/voice-enroll` and `/face-enroll` Ingress routes so browser media goes straight to each producer.
- **Encrypted integration secrets (`attest.secrets.existingSecret`):** Supplies `ATTEST_SECRETS_KEY`, a 32-byte AES-256-GCM master key used to encrypt integration API keys and directory credentials at rest inside `attest.json`.

---

## Identity Providers, Users, Groups, and Enrollment

### Credentials from your identity provider

The config-file quickstart uses static development tokens. To accept tokens from an OIDC provider (Keycloak, Ory, Auth0, and similar) instead, connect it during [first run](#first-run-no-config-file) or add its issuer to the config:

```json
"oidc": { "issuer": "https://idp.example.com/realms/home" }
```

A token opens the endpoints its roles allow: `attest-admin`, `attest-producer`, and `attest-agent`, read from `realm_access.roles`. Set `rolesClaim` and `roles` if your provider uses different names, and `audience` to require one. An agent is known to policy by the client ID the token was issued to.

### Managing users, groups, and roles

Open **Identities** in the console to manage people and groups across the **Users** and **Groups & Roles** tabs:

- **Bundled Ory (managed in `attest`):** Add users, edit profiles, assign or remove groups and roles (`metadata_public.groups`), reset passwords, revoke sessions, delete users, and create or delete custom policy groups directly in the console. `attest` blocks removing, disabling, or deleting the last active `attest-admin`.
- **BYO identity providers (read-only hydration):** `attest` syncs users, groups, and roles on startup, periodically, and on demand. It never writes back to your external IdP.
  - **External Ory:** Reads identities and `metadata_public.groups` from your configured Kratos Admin URL.
  - **Keycloak:** Uses a dedicated read-only service client (`client_credentials`, stored encrypted via `ATTEST_SECRETS_KEY`).
  - **Generic OIDC (no admin API):** Hydrates users when they sign in at `/enroll`.
- **Unrecognized identities and local profiles:** Unrecognized people detected by producers are minted as durable `unrecognized` identities in a deny-by-default `unknown` group with deduplicated reference crops stored outside `attest.json`. Admins can promote them to passwordless local profiles (for visitors, staff, or family members who do not need an IdP account), merge them, or delete them. See [ADR-0010](docs/adr/0010-durable-unrecognized-identities-and-triage.md).

`attest` intentionally manages only its own users, groups/roles, policies, and agent grants.

### Quick best-practice guide (BYO Keycloak)

1. Create a dedicated read-only service client (for example `attest-directory`) with **Client authentication ON**, **Service accounts roles ON**, and Standard/Direct flows OFF.
2. Under **Service account roles**, assign only `realm-management` read roles: `view-users`, `view-realm`, and `query-groups`. Avoid granting write or `realm-admin` rights for directory sync.
3. Keep the permission model small:
   - Assign `attest-admin` only to people who should configure `attest`.
   - Select just the human groups you plan to gate in **Policy** (for example `resident`, `kids`, or `ops-engineer`) via the categorized import picker.
   - Map each group to room/device permissions and assurance bands in **Policy**, and use **Identities -> User -> Agent grants** for per-person delegations.

### Self-service enrollment (`/enroll`)

Once setup is complete, `/` is a single sign-in front door. "Continue with your account" routes administrators (`attest-admin`) to the console and everyone else to `/enroll`.

At `/enroll`, people sign in with the identity provider (authorization code + PKCE), optionally enroll their voice and/or face, and pick what each assistant may do for them. Returning users can re-record or delete their voice/face and revoke individual agent permissions.

For an external OIDC provider, configure a public client with redirect URI `{publicUrl}/enroll/callback`:

```json
"publicUrl": "http://localhost:8420",
"oidc": { "issuer": "https://idp.example.com/realms/home", "clientId": "attest-enroll" },
"enroll": {
  "voiceUrl": "https://voice.example.com/enroll",
  "voiceProducer": "voice-1",
  "faceUrl": "https://face.example.com/enroll",
  "faceProducer": "face-1"
}
```

When using the Helm chart's bundled producers, `ATTEST_ENROLL_VOICE_URL`, `ATTEST_ENROLL_VOICE_PRODUCER`, `ATTEST_ENROLL_FACE_URL`, and `ATTEST_ENROLL_FACE_PRODUCER` are wired automatically.

Media uploads go directly from the browser to the producer with a single-use ticket. The producer redeems the ticket at `POST /v1/enrollment-tickets/redeem` (voice) or `POST /v1/face-enrollment-tickets/redeem` (face) to learn which identity UUID it belongs to; `attest` never receives audio or images. Deletion uses separate deletion-only tickets (`POST /v1/voice-deletion-tickets/redeem` and `POST /v1/face-deletion-tickets/redeem`); see [the voice producer README](producers/voice/README.md#deleting-a-voice). Setting `voiceProducer` or `faceProducer` locks redemption to that producer's principal ID. Requests to `/enroll` on any host other than `publicUrl` redirect there so sign-in cookies stay on one host.

Choices saved at `/enroll` replace only self-granted delegations. Delegations created by an administrator (with zones, ceilings, or expiries) display read-only. `policy.labels` maps permission names to user-facing phrases (for example `{"email.send": "Send email as you"}`).

When `data` is set to a file path, identities, roles, delegations, and settings persist across restarts (and `attest` refuses to start if the parent directory is missing or unwritable). An empty `data` keeps everything in memory and disables runtime settings changes. With a data file, `oidc`, `publicUrl`, and `policy` in the config act as seeds: each applies when first seen or changed in the file, replacing the stored runtime value (and logging when it overrides a runtime edit). `policy.assignments` seeds roles on first start only.

---

## Repository Map

| Path | Description |
|---|---|
| [`GLOSSARY.md`](GLOSSARY.md) | Canonical domain language across core, integrations, and triage |
| [`docs/design/v0.md`](docs/design/v0.md) | Core v0 design document, fusion math, laws, and API surface |
| [`docs/adr/`](docs/adr/) | Architecture Decision Records (`0001` through `0010`) |
| [`internal/gateway/README.md`](internal/gateway/README.md) | `attest-gateway` MCP proxy config, `_meta` contract, and behavior |
| [`producers/voice/README.md`](producers/voice/README.md) | CPU-only voice producer (`sherpa-onnx`, live RTSP bolt-on, calibration) |
| [`producers/face/README.md`](producers/face/README.md) | CPU-only face producer (YuNet + SFace ONNX, privacy and calibration notes) |
| [`demo/car/README.md`](demo/car/README.md) | Two-speaker car assistant end-to-end demo |
| [`charts/attest/values.yaml`](charts/attest/values.yaml) | Helm chart values for standalone and bundled Ory/producer installs |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Local development setup, standards, and PR workflow |
| [`SECURITY.md`](SECURITY.md) | Private vulnerability reporting, supported versions, and alpha caveats |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Community behavior standards and enforcement |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Ownership, roles, and how decisions are made |
| [`MAINTAINERS.md`](MAINTAINERS.md) | Current maintainers, SLAs, and release cadence |

---

## Security and Privacy

### Built-in boundaries

- **No biometrics in `attest`:** Raw audio, camera frames, video streams, and biometric templates stay strictly inside external producers. `attest` stores identity UUIDs, enrollment timestamps, and transient LLRs.
- **Encrypted secrets at rest:** Integration API keys and directory credentials are stored as AES-256-GCM Secret Envelopes keyed by out-of-band `ATTEST_SECRETS_KEY`.
- **Fail-closed defaults:** New integrations start in Shadow Mode, cross-zone access is denied by default, ambiguous beliefs resolve to no leader, and unknown MCP tools are denied by `attest-gateway`.
- **Hardened delivery:** The web UIs ship with a strict CSP (no inline scripts or external assets), and the server container runs as non-root distroless (`UID 65532`) with a read-only root filesystem.

### Operational caveats to keep in mind

- **Demo calibrations only:** Both `demo-eres2net-librispeech-v1` (voice) and `demo-sface-v1` (face) are demo priors fitted on clean datasets. Refit on labeled trials from your own microphones, cameras, and lighting before trusting high-assurance bands.
- **No presentation/replay anti-spoofing yet:** The reference producers do not detect replayed recordings, loudspeakers, photos, or synthetic speech. Require multiple independent modalities (for example `corroborated`) for high-stakes actions.
- **TLS on untrusted networks:** Run `attest`, `/enroll`, and the setup flow behind TLS (or on localhost / an SSH tunnel) so cookies and bearer tokens stay protected in transit.
- **Subject-key trust boundary:** In `attest-gateway`, `params._meta["attest/subject"]` must be stamped by the trusted speech or perception runtime, never by the language model. Producer-signed subjects are planned work.

### Reporting a vulnerability

Please do not open a public GitHub issue for security vulnerabilities. See [`SECURITY.md`](SECURITY.md) for private reporting via [GitHub Security Advisories](https://github.com/Mad-Deecent/attest/security/advisories/new), supported versions, and response expectations.

---

## Roadmap

Items grounded in [`docs/design/v0.md`](docs/design/v0.md) and the current codebase:

- **Short term:** Postgres persistence backend, OpenAPI specification with generated TypeScript/Python SDKs, and Frigate NVR (`MQTT` + `go2rtc`) connector.
- **Medium term:** Producer-signed subject keys, liveness/anti-spoofing signals on evidence, and calibration drift tooling.
- **Long term:** Dynamic assurance bands, assertion tokens with revocation events, and multi-tenant support.

Have an idea or use case? Open a [GitHub Issue](https://github.com/Mad-Deecent/attest/issues) to discuss scope before building a large change.

---

## Development, Contributing, and Support

### Local development setup

Run the same checks CI executes on every pull request:

```bash
# Core Go server and attest-gateway
go build ./...
go vet ./...
go test -count=1 -race ./...

# Voice producer unit tests (no model downloads needed)
cd producers/voice && uv sync && uv run pytest -q

# Face producer unit tests (no model downloads needed)
cd producers/face && uv sync && uv run pytest -q

# Helm chart lint (from repo root)
helm lint charts/attest
```

To run the real-browser Playwright UAT against live Ory Hydra/Kratos containers and a mock UniFi Protect server (requires Docker and Node `22+`):

```bash
npm --prefix e2e ci
npx --prefix e2e playwright install --with-deps chromium
./e2e/run-bundled-ory-uat.sh
```

### Contributing and decision-making

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for coding standards, commit conventions, and the PR workflow; [`GOVERNANCE.md`](GOVERNANCE.md) for how decisions are made; [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for community expectations; and [`MAINTAINERS.md`](MAINTAINERS.md) for current maintainers and response SLAs.

- **Small changes (docs, bug fixes, tests):** Open a pull request directly with a clear explanation and passing tests.
- **Features, new connectors, or breaking changes:** Open an issue first so we can check alignment with [`GLOSSARY.md`](GLOSSARY.md), existing [ADRs](docs/adr/), and the privacy/zero-build invariants before anyone spends time coding.

### Getting help and support expectations

GitHub Discussions is disabled; please use [GitHub Issues](https://github.com/Mad-Deecent/attest/issues) for bugs, questions, and feature proposals so answers stay public and searchable.

This project is maintained on a best-effort volunteer basis (full details in [`MAINTAINERS.md`](MAINTAINERS.md)):

- **Security advisories:** Aim to acknowledge within 48 hours.
- **Issues:** Aim to respond within 1 week.
- **Community PRs:** Aim to review within 1 to 2 weeks.
- **Releases:** Cut as needed from `main` (container images and Helm chart publish automatically from CI).

---

## Acknowledgments

`attest` builds on open-source components including [Ory Hydra and Kratos](https://www.ory.sh/), [Keycloak](https://www.keycloak.org/), [OpenFGA](https://openfga.dev/), [sherpa-onnx](https://github.com/k2-fsa/sherpa-onnx), OpenCV Zoo [YuNet and SFace](https://github.com/opencv/opencv_zoo), [Silero VAD](https://github.com/snakers4/silero-vad), [3D-Speaker ERes2Net](https://github.com/modelscope/3D-Speaker), [pyannote](https://github.com/pyannote/pyannote-audio), and NVIDIA Parakeet TDT.

## License

MIT License - see [LICENSE](LICENSE).
