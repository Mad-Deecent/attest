# Security Policy

Thank you for helping keep `attest` and its users safe.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Use one of these private channels:

- **Preferred:** Open a private report through [GitHub Security Advisories](https://github.com/Mad-Deecent/attest/security/advisories/new).
- **Email fallback:** Send details to `btdeviant@proton.me` with the subject line `[SECURITY] attest: <short summary>`.

Please include:

- A clear description of the vulnerability and the affected component or commit/version.
- Steps to reproduce or a proof of concept.
- Your assessment of the impact (for example: authentication bypass, credential leak, SSRF, CSP bypass, or privacy-boundary violation).

## What to Expect

- **Acknowledgment:** Best-effort response within 48 hours.
- **Investigation and fix:** We will validate the report, work on a private fix, and coordinate disclosure timing with you before publishing.
- **Credit:** With your permission, we will credit you in the security advisory and release notes.

## Supported Versions

`attest` is in early alpha (`v0.1.0`). Security fixes target the latest state on `main` and the latest `0.1.x` build:

| Version | Supported |
| --- | --- |
| `main` / latest `0.1.x` | Yes (best effort) |
| Older pre-release commits | No |

## Security Architecture

`attest` enforces several baseline boundaries in code and deployment defaults:

- **No biometrics in core:** Raw audio, video frames, images, and biometric templates stay strictly inside external producers (`attest-voice`, `attest-face`, or your own producer). `attest` stores only identity UUIDs, enrollment timestamps, and transient LLRs.
- **Encrypted secrets at rest:** Integration API keys and directory credentials are stored as AES-256-GCM Secret Envelopes keyed by the out-of-band `ATTEST_SECRETS_KEY` environment variable and never returned over HTTP.
- **Strict Content Security Policy:** Embedded web UIs (`/`, `/enroll`, `/console/`, `/auth/`) ship with no inline scripts and no external assets.
- **Hardened container defaults:** The server container runs as non-root distroless (`UID 65532`) with `readOnlyRootFilesystem: true`. In Helm bundled-Ory mode, Hydra and Kratos admin APIs bind strictly to `127.0.0.1` inside the pod and are never exposed on the Service.
- **Zero-SSRF camera triggers:** `attest-face` accepts only configured `cameraId` values on `POST /trigger`, disables environment proxies, and refuses HTTP redirects so controller API keys cannot be forwarded elsewhere.
- **Fail-closed authorization defaults:** New integrations start in Shadow Mode, cross-zone access is denied by default, ambiguous beliefs resolve to no leader, and `attest-gateway` denies unlisted MCP tools.

## Known Alpha Limitations

Keep these limitations in mind when evaluating or deploying `attest`:

- **Demo calibrations only:** Both `demo-eres2net-librispeech-v1` (voice) and `demo-sface-v1` (face) are demo priors fitted on clean datasets. Refit on labeled trials from your own microphones, cameras, and lighting before trusting high-assurance bands.
- **No replay or presentation-attack detection yet:** The reference producers do not detect replayed audio, loudspeakers, photographs, or synthetic speech. Require multiple independent modalities (for example `corroborated`) for high-stakes actions.
- **Subject-key trust boundary:** In `attest-gateway`, `params._meta["attest/subject"]` must be stamped by the trusted speech or perception runtime, never by an LLM. Producer-signed subject keys are planned future work.
- **TLS required on untrusted networks:** Run `attest`, `/enroll`, and the first-run setup flow behind TLS (or over localhost / an SSH tunnel) so session cookies and bearer tokens stay encrypted in transit.

For broader design context, see [`docs/design/v0.md`](docs/design/v0.md) and [`docs/adr/`](docs/adr/).
