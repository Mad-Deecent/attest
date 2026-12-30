"""Affine cosine-score -> LLR calibration with face-size quality shrink."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SizeShrink:
    min_face_px: float = 24.0
    full_face_px: float = 80.0
    negative_floor: float = 0.5

    def weight(self, face_px: float) -> float:
        if face_px < self.min_face_px:
            return 0.0
        span = self.full_face_px - self.min_face_px
        if span <= 0:
            return 1.0
        return max(0.0, min(1.0, (face_px - self.min_face_px) / span))


@dataclass(frozen=True)
class Calibration:
    id: str
    a: float
    b: float
    bound: float = 8.0
    model: str = ""
    shrink: SizeShrink = field(default_factory=SizeShrink)
    provenance: dict[str, Any] = field(default_factory=dict)

    def raw_llr(self, score: float) -> float:
        if math.isnan(score) or math.isinf(score):
            return 0.0
        return self.a * score + self.b

    def llr(self, score: float, face_px: float) -> float:
        raw = self.raw_llr(score)
        if face_px < self.shrink.min_face_px:
            return 0.0
        w = self.shrink.weight(face_px)
        out = raw * w if raw >= 0 else raw * max(w, self.shrink.negative_floor)
        return max(-self.bound, min(self.bound, out))

    @staticmethod
    def from_json(d: dict[str, Any]) -> "Calibration":
        s = d.get("shrink") or {}
        return Calibration(
            id=str(d["id"]),
            a=float(d["a"]),
            b=float(d["b"]),
            bound=float(d.get("bound", 8.0)),
            model=str(d.get("model", "")),
            shrink=SizeShrink(
                min_face_px=float(s.get("minFacePx", 24.0)),
                full_face_px=float(s.get("fullFacePx", 80.0)),
                negative_floor=float(s.get("negativeFloor", 0.5)),
            ),
            provenance=dict(d.get("provenance") or {}),
        )


def load(path: str | Path) -> Calibration:
    return Calibration.from_json(json.loads(Path(path).read_text()))
