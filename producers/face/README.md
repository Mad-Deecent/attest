# attest-face

Event-triggered, CPU-only, commercially permissive face **Producer** for `attest`.
Faceprints and images stay strictly local here; `attest` receives only identity UUIDs and calibrated LLRs (`modality: "face"`).

## Models (100% commercially permissive)

| Job | Model | License | Size |
|---|---|---|---|
| Detection | `face_detection_yunet_2023mar.onnx` (OpenCV Zoo YuNet) | MIT | ~227 KB |
| Embedding | `face_recognition_sface_2021dec.onnx` (OpenCV Zoo SFace) | Apache-2.0 | ~38.7 MB |

Download from the pinned `opencv/opencv_zoo` commit:

```bash
scripts/download-models.sh
```

Runtime uses `onnxruntime` + `numpy` + `Pillow` (pure-NumPy Umeyama 5-point similarity alignment; zero PyTorch, zero `opencv-python`, zero GPU).

## Use

```bash
uv sync
scripts/download-models.sh
cp attest-face.example.json face.json   # edit
uv run attest-face -c face.json enroll --identity <uuid> photo.jpg
uv run attest-face -c face.json run snapshot.jpg --camera cam-living --zone living-room
uv run attest-face -c face.json forget --identity <uuid>
uv run attest-face -c face.json serve
```

In the container image, mount your config JSON at `/etc/attest-face/config.json` (default `CMD` runs `-c /etc/attest-face/config.json serve`).

## Security & privacy

- **Zero SSRF:** `POST /trigger` accepts only configured `cameraId` values; arbitrary URLs are never accepted.
- **No redirects / no proxies:** snapshot requests disable environment proxies and refuse HTTP redirects so controller API keys are never forwarded.
- **Local biometric store:** `{dataDir}/faceprints.json` (`0700` dir, `0600` atomic writes), tagged with the embedding model ID.
- **Demo calibration warning:** `calibrations/demo-sface-v1.json` is a demo prior. Refit on labeled crops from your own cameras before relying on high-assurance bands.

## Tests

```bash
uv run pytest
```
