"""Hermetic test doubles for attest-face (no model files or network needed)."""

from __future__ import annotations

import io
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import numpy as np
from PIL import Image

from attest_face.models import FaceDetection
from attest_face.snapshot import UnknownCameraError


def make_jpeg(width: int = 160, height: int = 160, color: tuple[int, int, int] = (128, 128, 128)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color).save(buf, format="JPEG")
    return buf.getvalue()


def make_det(x: float = 20, y: float = 20, w: float = 90, h: float = 90, score: float = 0.95) -> FaceDetection:
    kps = np.array(
        [
            [x + 0.3 * w, y + 0.35 * h],
            [x + 0.7 * w, y + 0.35 * h],
            [x + 0.5 * w, y + 0.55 * h],
            [x + 0.35 * w, y + 0.75 * h],
            [x + 0.65 * w, y + 0.75 * h],
        ],
        dtype=np.float32,
    )
    return FaceDetection(bbox=(x, y, w, h), score=score, landmarks=kps)


class FakeFaceEngine:
    """Returns configured detections and deterministic unit embeddings."""

    def __init__(self, detections: list[FaceDetection] | None = None, embedding: np.ndarray | None = None):
        self.detections = list(detections) if detections is not None else [make_det()]
        self.embedding = (
            np.asarray(embedding, dtype=np.float32)
            if embedding is not None
            else np.array([1.0, 0.0, 0.0], dtype=np.float32)
        )

    def detect(self, image: Image.Image, *, score_threshold: float = 0.6) -> list[FaceDetection]:
        return [d for d in self.detections if d.score >= score_threshold]

    def embed(self, image: Image.Image, detection: FaceDetection) -> np.ndarray:
        v = self.embedding.copy()
        return v / (float(np.linalg.norm(v)) + 1e-9)


class FakeSnapshotSource:
    def __init__(self, frames: dict[str, bytes]):
        self.frames = dict(frames)
        self.calls: list[str] = []

    def fetch(self, camera_id: str) -> bytes:
        self.calls.append(camera_id)
        if camera_id not in self.frames:
            raise UnknownCameraError(f"camera {camera_id!r} is not configured")
        return self.frames[camera_id]


class FakeAttest:
    def __init__(self, token: str = "face-token", tickets: dict[str, str] | None = None, deletions: dict[str, str] | None = None):
        self.token = token
        self.tickets = dict(tickets or {})
        self.deletions = dict(deletions or {})
        self.requests: list[tuple[str, dict[str, Any], str]] = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_POST(self) -> None:
                n = int(self.headers["Content-Length"])
                body = json.loads(self.rfile.read(n))
                auth = self.headers.get("Authorization", "")
                fake.requests.append((self.path, body, auth))
                if auth != f"Bearer {fake.token}":
                    return self._send(401, {"error": "unauthenticated"})
                if self.path == "/v1/evidence":
                    return self._send(202, None)
                if self.path == "/v1/retirements":
                    return self._send(204, None)
                if self.path == "/v1/producers/face/unrecognized":
                    n = sum(1 for p, _, _ in fake.requests if p == "/v1/producers/face/unrecognized")
                    return self._send(201, {"id": f"unknown-{n}", "displayName": f"Unknown #{n}", "status": "unrecognized"})
                if self.path == "/v1/producers/face/sightings":
                    return self._send(200, {"ok": True})
                if self.path == "/v1/face-enrollment-tickets/redeem":
                    ident = fake.tickets.pop(body.get("ticket", ""), None)
                    return self._send(200, {"identityId": ident}) if ident else self._send(404, {"error": "unknown ticket"})
                if self.path == "/v1/face-deletion-tickets/redeem":
                    ident = fake.deletions.pop(body.get("ticket", ""), None)
                    return self._send(200, {"identityId": ident, "hadFace": True}) if ident else self._send(404, {"error": "unknown ticket"})
                self._send(404, {"error": "not found"})

            def _send(self, code: int, body: Any) -> None:
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
