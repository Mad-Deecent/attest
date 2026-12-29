# Glue-layer integrations, spatial modality defaults, and same-zone posture

`attest` acts strictly as identity-assurance glue between existing NVRs/perception services (UniFi Protect, Frigate NVR, external voice producers) and existing identity/authorization stacks (Keycloak, Ory, OpenFGA/SpiceDB/Ory Keto) — it stores no biometrics and duplicates no user directories. New integrations start in **Shadow Mode** before promotion to active, zone-scoped permissions default to requiring a line-of-sight **Modality Anchor** (`face`) with **Voice Bolt-on** strongly recommended (never voice-only by default, due to cross-zone acoustic bleed), and authorization kindly denies cross-zone requests by default until an operator explicitly grants **Origin Zone → Target** access at zone or device granularity.

## Considered Options

- **Re-implementing user groups and NVR pipelines inside `attest`** — rejected because operators already manage users/groups in Keycloak or Ory and cameras/face profiles in Protect or Frigate; duplicating them creates split-brain truth.
- **Treating `voice` and `face` as interchangeable defaults for zone actions** — rejected because sound travels through walls and doorways (hallway speech triggers kitchen microphones), whereas line-of-sight face detection anchors physical presence in the zone.
- **Permitting any recognized user to trigger any zone's devices by default** — rejected in favor of same-zone-only deny-by-default with explicit, auditable cross-zone grants (e.g., allowing a role in `living-room` to start `kitchen/dishwasher`).
- **Activating newly registered integrations immediately** — rejected because uncalibrated or mis-mapped producers can silently corrupt beliefs; **Shadow Mode** forces schema and drift verification first.

## Consequences

- UniFi Protect requires pairing its official Integration API WebSocket (`/proxy/protect/integration/v1/subscribe/events`, which emits `smartDetectTypes: ["face"]`) with an Alarm Manager webhook to capture named face-profile matches, while pulling camera audio over `RTSPS`.
- Frigate NVR integrates directly via `MQTT frigate/events` (`sub_label`, `sub_label_score`) and `go2rtc` RTSP audio streams.
- **Source Aliases** remain explicit, auditable mappings to canonical **Identity** UUIDs rather than automatic name matching.
