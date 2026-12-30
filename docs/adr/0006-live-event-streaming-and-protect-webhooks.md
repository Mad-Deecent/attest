# Live event streaming (`StreamWatcher`) and Protect Alarm Manager webhooks

Integrations need to deliver live perception events into `attest` without forcing every vendor to push outbound webhooks or exposing raw media. To keep vendor streaming protocols isolated behind ADR-0004's pluggable seam, connectors may optionally implement `StreamWatcher` (`internal/integration/stream.go`). A server-side `streamManager` supervises one reconnect-backed worker per eligible integration, starting with UniFi Protect's Integration API v1 WebSocket (`/proxy/protect/integration/v1/subscribe/events`).

## Considered Options

- **Relying solely on inbound webhooks** — rejected because Protect's Integration API v1 WebSocket connects automatically using the already-stored encrypted API key with zero controller UI setup and streams live `motion`, `entry`, `person`, and `face` events immediately.
- **Treating WebSocket `motion`/`person`/`face` detections as named identity assertions** — rejected because Protect's Integration API v1 WebSocket omits the matched person's name. Anonymous `motion`/`entry`/`person` events carry empty candidates (floor-only, never a **Modality Anchor**), and unnamed `face` events stay `unknown` until a named webhook or future face producer supplies attribution.
- **Bundling non-commercial face weights (InspireFace/InsightFace/AdaFace/EdgeFace) inside `attest`** — rejected because their pretrained weights restrict commercial use and embedding biometrics inside `attest` breaks our privacy boundary.

## Consequences

- `StreamWatcher` (`Watch(ctx, cfg, cb)`) is an optional capability implemented by `internal/integration/protect`; the same seam supports Frigate MQTT next without changing server routes or UI.
- **Shadow Mode stays airtight:** streamed events on `ModeShadow` integrations log exclusively to `ShadowLog` (with `transport: "stream"`, `eventKind`, and `modality`) and never enter `perception.Fusion` until promoted. Unselected/ignored devices are filtered via `TracksDevice`.
- **Supervised lifecycle:** each worker is bound to a monotonic generation and target fingerprint (`kind`, `host`, `allowSelfSignedTls`, `apiKeyEncrypted`, `createdAt`). Updating or deleting an integration cancels the old worker and drops any late frames. WebSocket dial clients use `Timeout: 0`, explicit dial contexts, `tr.Proxy = nil`, disabled redirects, and `sanitizeErr`.
- **Protect Alarm Manager webhook ergonomics:** `POST /v1/ingest/webhooks/{id}` continues accepting HMAC-SHA256 (`X-Attest-Signature` + replay cache) and now also accepts constant-time static token auth (`Authorization: Bearer` or `X-Attest-Token`, never query parameters) against the encrypted `webhookSecret`. `ParseProtectAlarmWebhook` reads `alarm.sources[].device`, `triggers[].label`, and non-generic `triggers[].value` (ignoring `"known"`, `"unknown"`, `"face"`, `"person"`, `"motion"`, `"true"`, `"false"`), and auto-surfaces unseen personal names as unaligned `SourceAliases` (capped at 100, persisting only when adding a new label).
- **Roadmap:** Wave 2 connects the existing CPU-only `producers/voice` (`sherpa-onnx`, permissive weights) to live RTSPS/go2rtc camera audio streams; Wave 3 adds a separate event-triggered CPU face producer (`producers/face`) using permissive ONNX weights (**YuNet** MIT + **SFace** Apache-2.0) consuming single snapshots from Wave 1 events.
