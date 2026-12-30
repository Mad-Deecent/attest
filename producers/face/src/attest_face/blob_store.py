"""Storage seam for reference crops captured by attest-face.

Defaults to local disk under ``<dataDir>/refs/`` with atomic writes and strict
key validation. Keeps storage decoupled so an S3/MinIO-compatible adapter can
slot behind the same ``BlobStore`` protocol without changing face or core logic.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Protocol

_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")


def validate_key(key: str) -> str:
    """Validate a relative blob key, rejecting traversal and absolute paths."""
    k = key.strip()
    if not k or k.startswith("/") or k.endswith("/") or not _SAFE_KEY_RE.match(k):
        raise ValueError(f"invalid blob key: {key!r}")
    for part in k.split("/"):
        if part in ("", ".", ".."):
            raise ValueError(f"invalid blob key segment: {key!r}")
    return k


class BlobStore(Protocol):
    def put(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> bytes | None: ...
    def delete(self, key: str) -> bool: ...
    def delete_prefix(self, prefix: str) -> int: ...


class LocalDiskBlobStore:
    """Stores reference crop JPEGs on local disk inside a 0700 directory."""

    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir).expanduser().resolve()
        self._lock = threading.Lock()

    def _ensure_dir(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path, 0o700)
        except PermissionError:
            # Mounted Kubernetes subPath volumes may be root-owned with fsGroup writability.
            pass

    def _path(self, key: str) -> Path:
        k = validate_key(key)
        p = (self.base_dir / k).resolve()
        if p == self.base_dir or not p.is_relative_to(self.base_dir):
            raise ValueError(f"blob key escapes base directory: {key!r}")
        return p

    def put(self, key: str, data: bytes) -> None:
        target = self._path(key)
        with self._lock:
            self._ensure_dir(self.base_dir)
            self._ensure_dir(target.parent)
            fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".crop-", suffix=".tmp")
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_name, target)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    def get(self, key: str) -> bytes | None:
        target = self._path(key)
        try:
            return target.read_bytes()
        except FileNotFoundError:
            return None

    def delete(self, key: str) -> bool:
        target = self._path(key)
        with self._lock:
            try:
                target.unlink()
                return True
            except FileNotFoundError:
                return False

    def delete_prefix(self, prefix: str) -> int:
        p = validate_key(prefix.rstrip("/"))
        target = (self.base_dir / p).resolve()
        if target == self.base_dir or not target.is_relative_to(self.base_dir):
            raise ValueError(f"blob prefix escapes base directory: {prefix!r}")
        with self._lock:
            if target.is_dir():
                count = sum(1 for f in target.rglob("*") if f.is_file())
                shutil.rmtree(target)
                return count
            if target.is_file():
                target.unlink()
                return 1
            return 0

    def cleanup_tmp(self) -> int:
        """Remove abandoned ``.crop-*.tmp`` files left by crashed writes.

        Uses ``os.walk(..., onerror=...)`` so inaccessible subdirectories raise
        instead of being silently skipped by ``Path.rglob``. Callers hold the
        store's exclusive cross-process file lock so no live writer's temp file
        can be removed.
        """
        if not self.base_dir.exists():
            return 0

        def _raise_err(exc: OSError) -> None:
            raise exc

        removed = 0
        with self._lock:
            for root, _dirs, files in os.walk(self.base_dir, onerror=_raise_err):
                for fname in files:
                    if fname.startswith(".crop-") and fname.endswith(".tmp"):
                        (Path(root) / fname).unlink()
                        removed += 1
        return removed


def create_blob_store(storage_cfg: dict[str, Any] | None, data_dir: str | Path) -> BlobStore:
    """Create a BlobStore from config. Defaults to local disk under ``<dataDir>/refs``."""
    cfg = storage_cfg or {}
    backend = str(cfg.get("backend", "local")).strip().lower() or "local"
    if backend == "local":
        base = cfg.get("path") or (Path(data_dir).expanduser() / "refs")
        return LocalDiskBlobStore(base)
    if backend in ("s3", "minio"):
        raise ValueError(
            "storage backend 's3'/'minio' is not yet enabled in this build; "
            "use backend 'local' (default) or configure an S3 BlobStore adapter"
        )
    raise ValueError(f"unsupported storage backend: {backend!r}")
