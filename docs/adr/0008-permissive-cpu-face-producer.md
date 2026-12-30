# Event-triggered permissive CPU face producer (`attest-face`)

UniFi Protect's Integration API v1 WebSocket emits live `face` and `person` events without the matched person's name. While Alarm Manager webhooks can forward Protect's native matches directly, deployments that want self-hosted recognition (or cameras without native face matching) need a local face **Producer** that stays **100% commercially permissive**, runs cleanly on CPU without PyTorch or GPU slices, and preserves our strict privacy boundary.

## Considered Options

- **Bundling InspireFace / InsightFace / AdaFace / EdgeFace** — rejected because their pretrained weights restrict commercial use.
- **Continuous 24/7 video decoding inside `attest`** — rejected because decoding video continuously wastes CPU and placing raw images or biometric embeddings inside the `attest` Go binary breaks our privacy boundary.
- **Separate event-triggered CPU producer using YuNet + SFace ONNX** — accepted:
  - **Detector:** `face_detection_yunet_2023mar.onnx` (OpenCV Zoo, **MIT**, ~227 KB)
  - **Recognizer:** `face_recognition_sface_2021dec.onnx` (OpenCV Zoo, **Apache-2.0**, ~38.7 MB)
  - **Runtime:** `onnxruntime` + `numpy` + `Pillow` (pure-NumPy Umeyama 5-point similarity alignment; zero PyTorch, zero `opencv-python`, zero GPU).

## Consequences

- **Zero idle decode:** `attest-face serve` sits idle until an authenticated `POST /trigger` arrives for a configured camera ID (e.g. triggered by a `face`/`person` event). It fetches a single JPEG snapshot, runs detection + alignment + embedding in memory, posts calibrated `POST /v1/evidence` (`modality: "face"`), and immediately discards the JPEG.
- **Strict snapshot security:** `SnapshotSource` resolves only explicitly configured camera IDs (preventing SSRF), disables environment proxies, refuses HTTP redirects so controller API keys are never forwarded, enforces bounded timeouts and a 10 MiB body cap, and redacts API keys from all errors.
- **Local biometric store:** Faceprints live strictly in `{dataDir}/faceprints.json` (`0700` dir, `0600` atomic file replacement), tagged with the embedding model ID so prints from incompatible models are never compared.
- **Quality-aware LLR calibration:** Affine `score → LLR` calibration shrinks low-resolution face crops smoothly toward `0` (with negative scores shrunk less aggressively as the fail-safe direction) and clamps to `±bound`. The shipped `demo-sface-v1.json` profile is explicitly marked as a demo prior; operators should refit on real camera crops before relying on `confident`/`corroborated` gates.
