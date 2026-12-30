"""Face enrollment and event-triggered snapshot scoring pipeline."""

from __future__ import annotations

import io
import math
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

import numpy as np
from PIL import Image, UnidentifiedImageError

from .attest_client import Attest, evidence_payload
from .calibration import Calibration
from .models import FaceDetection
from .store import Faceprint, Store


class FaceEngine(Protocol):
    def detect(self, image: Image.Image, *, score_threshold: float = 0.6) -> list[FaceDetection]: ...
    def embed(self, image: Image.Image, detection: FaceDetection) -> np.ndarray: ...


class Refused(ValueError):
    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def decode_image(raw: bytes) -> Image.Image:
    try:
        with Image.open(io.BytesIO(raw)) as im:
            im.load()
            return im.convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError) as e:
        raise ValueError(f"invalid image: {e}") from None


def score_all(
    emb: np.ndarray,
    face_px: float,
    prints: Sequence[Faceprint],
    cal: Calibration,
    *,
    active_model: str = "",
) -> dict[str, tuple[float, float]]:
    """identity -> (cosine score, calibrated size-shrunk LLR).

    Skips faceprints created with a different embedding model than the active
    embedding model (or calibration model when ``active_model`` is unset).
    """
    expected_model = active_model or cal.model
    norm_e = float(np.linalg.norm(emb)) + 1e-9
    out: dict[str, tuple[float, float]] = {}
    for p in prints:
        if expected_model and p.model != expected_model:
            continue
        score = float(np.dot(emb, p.embedding) / (norm_e * (float(np.linalg.norm(p.embedding)) + 1e-9)))
        if math.isnan(score) or math.isinf(score):
            out[p.identity] = (0.0, 0.0)
        else:
            out[p.identity] = (score, cal.llr(score, face_px))
    return out


def enroll(
    identity: str,
    images_bytes: Sequence[bytes],
    engine: FaceEngine,
    store: Store,
    *,
    model: str,
    min_score: float = 0.7,
    min_enroll_face_px: float = 64.0,
) -> int:
    """Enroll an identity from one or more single-face images.

    Refuses ``no_face``, ``multiple_faces``, or ``low_quality`` (face too small).
    Raw images are decoded in memory and discarded immediately.
    """
    if not images_bytes:
        raise Refused("no_images", "at least one image is required")
    embs: list[np.ndarray] = []
    for raw in images_bytes:
        img = decode_image(raw)
        dets = engine.detect(img, score_threshold=min_score)
        if not dets:
            raise Refused("no_face", "no face detected above threshold")
        if len(dets) > 1:
            raise Refused("multiple_faces", f"expected 1 face per enrollment image, found {len(dets)}")
        d = dets[0]
        if d.min_side < min_enroll_face_px:
            raise Refused("low_quality", f"face too small ({d.min_side:.0f}px < {min_enroll_face_px:.0f}px)")
        embs.append(engine.embed(img, d))
    mean_vec = np.mean(np.stack(embs, axis=0), axis=0)
    store.put(identity, mean_vec, model, sample_count=len(embs))
    return len(embs)


@dataclass(frozen=True)
class SnapshotResult:
    camera_id: str
    zone: str
    event_id: str
    faces_detected: int
    evidence_posted: int
    subjects: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "cameraId": self.camera_id,
            "zone": self.zone,
            "eventId": self.event_id,
            "facesDetected": self.faces_detected,
            "evidencePosted": self.evidence_posted,
            "subjects": self.subjects,
        }


class FaceProcessor:
    def __init__(
        self,
        engine: FaceEngine,
        store: Store,
        cal: Calibration,
        *,
        active_model: str = "",
        attest: Attest | None = None,
        ttl: float = 30.0,
        min_score: float = 0.6,
    ):
        if active_model and cal.model and cal.model != active_model:
            raise ValueError(
                f"calibration model {cal.model!r} does not match active embedding model {active_model!r}"
            )
        self.engine = engine
        self.store = store
        self.cal = cal
        self.active_model = active_model
        self.attest = attest
        self.ttl = ttl
        self.min_score = min_score

    def process_snapshot(
        self,
        camera_id: str,
        zone: str,
        event_id: str,
        jpeg_bytes: bytes,
    ) -> SnapshotResult:
        """Detect faces in one snapshot and post calibrated ``modality: 'face'`` evidence.

        If zero faces are detected, posts nothing. If faces are detected and the
        store is empty, posts empty ``candidates: []`` (unknown face in zone).
        """
        img = decode_image(jpeg_bytes)
        dets = self.engine.detect(img, score_threshold=self.min_score)
        if not dets:
            return SnapshotResult(camera_id, zone, event_id, 0, 0, [])

        prints = self.store.all()
        subjects: list[str] = []
        posted = 0
        for idx, det in enumerate(dets):
            emb = self.engine.embed(img, det)
            scored = score_all(emb, det.min_side, prints, self.cal, active_model=self.active_model)
            key = f"face/{camera_id}/{event_id}/{idx}"
            payload = evidence_payload(
                key,
                zone,
                {i: llr for i, (_, llr) in scored.items()},
                self.cal.id,
                ttl=self.ttl,
            )
            if self.attest is not None:
                self.attest.post_evidence(payload)
                posted += 1
            subjects.append(key)
        return SnapshotResult(camera_id, zone, event_id, len(dets), posted, subjects)
