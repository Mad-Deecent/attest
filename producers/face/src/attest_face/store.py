"""Faceprints on local disk, keyed by identity UUID.

Stored in a 0700 directory as a 0600 JSON file replaced atomically. Raw images
and embeddings never leave attest-face.
"""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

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
        self.lock_path = self.dir / ".faceprints.lock"
        self._lock = threading.Lock()

    def _ensure_dir(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.dir, 0o700)
        except PermissionError:
            # Mounted Kubernetes subPath volumes may be root-owned with fsGroup writability.
            pass

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        self._ensure_dir()
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _read(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}

    def _write(self, data: dict) -> None:
        self._ensure_dir()
        fd, tmp_name = tempfile.mkstemp(dir=self.dir, prefix=".faceprints-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def put(self, identity: str, embedding: np.ndarray, model: str, sample_count: int = 1) -> None:
        vec = np.asarray(embedding, dtype=np.float32)
        vec = vec / (float(np.linalg.norm(vec)) + 1e-9)
        with self._lock, self._file_lock():
            data = self._read()
            data[identity] = {
                "embedding": [float(x) for x in vec],
                "model": model,
                "sampleCount": int(sample_count),
                "enrolledAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            self._write(data)

    def get(self, identity: str) -> Faceprint | None:
        with self._lock, self._file_lock():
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
        with self._lock, self._file_lock():
            data = self._read()
            if identity not in data:
                return False
            del data[identity]
            self._write(data)
            return True

    def all(self) -> list[Faceprint]:
        with self._lock, self._file_lock():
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
