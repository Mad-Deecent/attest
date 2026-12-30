# Bundled voice and face producer sidecars

Deploying `attest-voice` and `attest-face` as separate out-of-band deployments requiring manual config JSONs, extra Kubernetes Secrets, extra DNS records, and manual model downloads creates unnecessary friction for greenfield installs. Consistent with ADR-0003 (bundled Ory sidecars), `charts/attest` now supports optional **bundled producer sidecars** (`producers.voice.bundled` and `producers.face.bundled`) running inside the `attest` pod while preserving every privacy, security, and isolation boundary.

## Considered Options

- **Embedding ONNX / PyAV inference directly inside the `attest` Go binary** — rejected because raw audio, camera frames, and biometric templates must never enter `attest`'s process memory, database, or logs.
- **Requiring operators to create separate Secrets, ConfigMaps, PVCs, and DNS records for each producer** — rejected because it turns a single Helm install into a multi-step deployment project.
- **Co-located sidecars with pod-ephemeral RAM tokens, baked permissive ONNX models, and same-origin Ingress routes** — accepted:
  - An init container (`attest -init-bundled-tokens /run/attest-internal`) writes random 32-byte hex tokens (`voice.token`, `face.token`, mode `0600`) into an in-memory `emptyDir` (`medium: Memory`). Zero producer tokens are stored in ConfigMaps, Secrets, or `attest.json`.
  - Permissive ONNX models are baked read-only into `/opt/models` at image build time (Voice: Silero VAD MIT + ERes2Net Apache-2.0 ~29 MB; Face: YuNet MIT + SFace Apache-2.0 ~39 MB), enabling `readOnlyRootFilesystem: true` and offline startup.
  - Same-origin Ingress routes (`/voice-enroll` → `:8431`, `/face-enroll` → `:8432`) let browsers upload recordings and enrollment photos straight to each producer with zero extra DNS records and zero media passing through `attest`.
  - `attest-face` syncs its allowlisted camera map from `GET /v1/producers/face/cameras` (`ModeActive` integrations only, `Cache-Control: no-store`), accepts `POST /trigger` on pod loopback (`127.0.0.1:8432`) only, and receives automatic triggers from `attest` on `ModeActive` `face`/`person` stream events.

## Consequences

- `attest`'s existing privacy boundary holds identically: only identity UUIDs and calibrated LLRs enter `attest`; raw media and templates remain inside each producer container and its dedicated PVC `subPath` (`voice/`, `face/`).
- Operators who run external or GPU-accelerated producers leave `producers.<x>.bundled.enabled: false` and continue using `enroll.voiceUrl` / `enroll.faceUrl` with OIDC client credentials.
- `attest` tracks `faceEnrolledAt` alongside `voiceEnrolledAt` on `Identity`, using disjoint single-use ticket purposes (`enroll-face`, `delete-face`, `enroll`, `delete-voice`).
