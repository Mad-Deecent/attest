"""Faceprints on local disk, keyed by identity UUID.

Stored in a 0700 directory as a 0600 JSON file replaced atomically. Raw images
and embeddings never leave attest-face.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np


@dataclass(frozen=True)
class Faceprint:
    identity: str
    embedding: np.ndarray
    model: str
    sample_count: int
    enrolled_at: str


class Store:
    def __init__(self, data_dir: str | Path):
        self.dir = Path(data_dir).expanduser()
        self.path = self.dir / "faceprints.json"
        self._lock = threading.Lock()

    def _read(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}

    def _write(self, data: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.dir, 0o700)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def put(self, identity: str, embedding: np.ndarray, model: str, sample_count: int = 1) -> None:
        vec = np.asarray(embedding, dtype=np.float32)
        vec = vec / (float(np.linalg.norm(vec)) + 1e-9)
        with self._lock:
            data = self._read()
            data[identity] = {
                "embedding": [float(x) for x in vec],
                "model": model,
                "sampleCount": int(sample_count),
                "enrolledAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            self._write(data)

    def get(self, identity: str) -> Faceprint | None:
        with self._lock:
            v = self._read().get(identity)
        if v is None:
            return None
        return Faceprint(
            identity,
            np.asarray(v["embedding"], dtype=np.float32),
            str(v["model"]),
            int(v.get("sampleCount", 1)),
            str(v.get("enrolledAt", "")),
        )

    def delete(self, identity: str) -> bool:
        with self._lock:
            data = self._read()
            if identity not in data:
                return False
            del data[identity]
            self._write(data)
            return True

    def all(self) -> list[Faceprint]:
        with self._lock:
            data = self._read()
        return [
            Faceprint(
                i,
                np.asarray(v["embedding"], dtype=np.float32),
                str(v["model"]),
                int(v.get("sampleCount", 1)),
                str(v.get("enrolledAt", "")),
            )
            for i, v in sorted(data.items())
        ]
