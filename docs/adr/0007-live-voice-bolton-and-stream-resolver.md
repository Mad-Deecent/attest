# Live Voice Bolt-on and `StreamResolver`

`attest-voice` (`producers/voice`) already provides CPU-only, commercially permissive voice verification (`sherpa-onnx` with Silero VAD, pyannote segmentation-3.0, 3D-Speaker ERes2Net, and Parakeet TDT int8) plus browser enrollment (`POST /enroll`). To turn on **Voice Bolt-on** against real camera microphones without copying RTSPS stream tokens into `attest.json` or exposing them to browsers, connectors may optionally implement `StreamResolver` (`internal/integration/connector.go`), and `attest` exposes a producer-only discovery route (`GET /v1/producers/voice/streams`).

## Considered Options

- **Storing resolved RTSPS URLs inside `attest.json` or returning them from `GET /v1/integrations`** — rejected because Protect RTSPS stream URLs embed bearer-like stream tokens. Persisting them in settings or returning them to browser consoles expands the blast radius unnecessarily.
- **Decoding camera audio inside the `attest` Go binary** — rejected because it breaks our core privacy boundary: raw audio, video frames, and biometric embeddings stay strictly inside separate producer processes (`producers/voice`, `producers/face`).
- **Requiring operators to hand-copy RTSPS URLs for every camera** — rejected for Protect deployments where `GET /proxy/protect/integration/v1/cameras/{id}/rtsps-stream` can resolve streams on demand behind the existing encrypted API key, while still supporting explicit `rtsp://`/`rtsps://` URLs (such as an in-cluster `go2rtc` bridge) with no embedded credentials.

## Consequences

- `StreamResolver` (`ResolveAudioStream(ctx, cfg, deviceID)`) is an optional capability implemented by `internal/integration/protect` (`low` → `medium` → `high` quality preference to minimize audio-only bandwidth). Error messages never include API keys or stream tokens.
- Explicit camera `audioStream` values are validated via `integration.ValidateAudioStreamURL` (allowing only non-secret `rtsp://` relay URLs with no embedded `user:pass`, query string, or fragment; vendor `rtsps://` streams carrying tokens are resolved dynamically via `StreamResolver` only).
- `GET /v1/producers/voice/streams` requires `KindProducer` bearer authentication (and enforces `enroll.voiceProducer` when configured), sets `Cache-Control: no-store`, caches resolved RTSPS URLs briefly in memory only (5-minute TTL, invalidated on integration edits/deletes/shadow moves), and **only** returns cameras belonging to `ModeActive` integrations with `voiceBolton: true`.
- `producers/voice` adds a live RTSP/RTSPS streaming front-end (`src/attest_voice/stream.py`) using PyAV (`av.open` with TCP transport, bounded timeouts, optional `tls_verify=0` for self-signed local controllers), VAD-gated speech accumulation, live `Store` scoring with duration shrink, periodic `POST /v1/evidence` (`modality: "voice"`), and silence/shutdown retirement. `attest-voice serve --watch` runs both browser `/enroll` and live camera watching under a shared model lock.
- Browser admin APIs (`GET /v1/integrations`) only report the capability flag `streamResolveSupported: true` and any operator-supplied `audioStream`; dynamically resolved RTSPS tokens never reach the browser.
