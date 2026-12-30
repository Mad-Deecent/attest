# Pluggable integration connectors, encrypted credentials, and native device discovery

Third-party NVR and sensor APIs evolve independently of `attest`. To keep vendor churn isolated and avoid hard-coding device types into the console or perception core, every external integration sits behind a narrow `Connector` seam in `internal/integration/`, with vendor-specific wire logic isolated in its own subpackage (starting with `internal/integration/protect/`). Integration credentials are encrypted at rest with AES-256-GCM using an out-of-band master key (`ATTEST_SECRETS_KEY`), and newly discovered devices require explicit operator review before tracking.

## Considered Options

- **Calling vendor REST endpoints directly from HTTP handlers and UI** — rejected because API version bumps (e.g., UniFi Protect Integration API v1 → v2) or adding Frigate/new NVRs would leak vendor schemas across server routes, storage, and frontend modals.
- **Storing integration API keys in plaintext inside `attest.json`** — rejected because operator API keys grant broad NVR access across cameras and streams; storing them encrypted under an out-of-band `ATTEST_SECRETS_KEY` (AES-256-GCM with `integrationId:field` AAD) prevents casual disclosure and fails closed when no master key is configured.
- **Auto-enrolling newly added cameras/sensors straight into active tracking** — rejected because unmapped hardware could silently land in the wrong zone or pollute beliefs; background discovery surfaces a `+N new` indicator and opens the categorized picker modal so operators assign zones or explicitly ignore devices.
- **Treating motion/entry sensors as identity anchors** — rejected because anonymous occupancy sensors carry no biometric attribution; normalized `DeviceCapabilities` keeps `motion`/`contact` distinct from line-of-sight `faceRec` anchors and acoustic `hasMic` voice bolt-on inputs.

## Consequences

- `Connector` defines `Kind()`, `Test(ctx, cfg)`, and `Discover(ctx, cfg)` returning normalized `DiscoverySnapshot` / `Device` records grouped by `DeviceCategory` (`camera`, `motion_sensor`, `entry_sensor`, `other`).
- Optional capabilities (`StreamResolver`, `DeviceWatcher`) can be added as separate interfaces without forcing every connector to implement them.
- Credentials (`apiKey`, `webhookSecret`) are write-only on the HTTP API: responses expose only boolean status flags (`apiKeyConfigured`, `webhookSecretConfigured`, `secretsKeyReady`).
- Self-signed controller certificates require explicit per-integration opt-in (`allowSelfSignedTls`, default `false`), scoped to that request's transport with redirects disabled and inherited proxies cleared (`tr.Proxy = nil`) so API keys are never forwarded.
- **Trust assumption:** `attest` currently targets a trusted single-tenant operator console; outbound HTTPS connector probes enforce scheme, hostname, port, redirect, and proxy hygiene without a mandatory destination CIDR allowlist so operators can configure private-LAN controllers directly. Multi-tenant deployments should add an explicit egress allowlist before exposing connector creation broadly.
- Syncing `camera`-category devices keeps the legacy `Integration.Cameras` slice in sync automatically so zone coverage calculations and webhook parsers remain backward compatible with existing `attest.json` files.
