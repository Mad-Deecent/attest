"""Faceprints on local disk, keyed by identity UUID.

Stored in a 0700 directory as a 0600 JSON file replaced atomically using a
versioned envelope (``{"_v": 2, "prints": ..., "merges": ..., "pendingDeletes": ...}``)
so identity IDs can never collide with metadata (while reading legacy v1 flat
dicts transparently).

Crops use immutable UUID-addressed blob keys behind ``BlobStore``. Merging
transfers ownership of crop blob keys purely in metadata inside a single
atomic ``os.replace`` — zero pre-commit blob copies, so abrupt process
termination (SIGKILL) can never orphan copied biometrics.
"""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import numpy as np

from .blob_store import BlobStore

_RESERVED_IDS = frozenset({"__meta__", "_v", "prints", "merges", "pendingDeletes"})


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


def _parse_iso(raw: str) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _unit(vec: np.ndarray) -> np.ndarray:
    arr = np.asarray(vec, dtype=np.float32)
    return arr / (float(np.linalg.norm(arr)) + 1e-9)


def _cosine(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.dot(_unit(a), _unit(b)))


def _check_identity_id(identity: str) -> None:
    if not identity or identity in _RESERVED_IDS:
        raise ValueError(f"reserved or empty identity id: {identity!r}")


@dataclass(frozen=True)
class CropRef:
    ref_id: str
    embedding: np.ndarray
    face_px: float
    score: float
    captured_at: str
    zone: str = ""
    camera_id: str = ""
    event_id: str = ""
    blob_key: str = ""

    def to_meta(self) -> dict[str, Any]:
        return {
            "refId": self.ref_id,
            "facePx": round(self.face_px, 1),
            "score": round(self.score, 3),
            "capturedAt": self.captured_at,
            "zone": self.zone,
            "cameraId": self.camera_id,
            "eventId": self.event_id,
        }

    def to_json(self) -> dict[str, Any]:
        return {
            "refId": self.ref_id,
            "embedding": [float(x) for x in _unit(self.embedding)],
            "facePx": float(self.face_px),
            "score": float(self.score),
            "capturedAt": self.captured_at,
            "zone": self.zone,
            "cameraId": self.camera_id,
            "eventId": self.event_id,
            "blobKey": self.blob_key,
        }

    @staticmethod
    def from_json(d: dict[str, Any]) -> "CropRef":
        return CropRef(
            ref_id=str(d["refId"]),
            embedding=np.asarray(d["embedding"], dtype=np.float32),
            face_px=float(d.get("facePx", 0.0)),
            score=float(d.get("score", 0.0)),
            captured_at=str(d.get("capturedAt", "")),
            zone=str(d.get("zone", "")),
            camera_id=str(d.get("cameraId", "")),
            event_id=str(d.get("eventId", "")),
            blob_key=str(d.get("blobKey", "")),
        )


@dataclass(frozen=True)
class Faceprint:
    identity: str
    embedding: np.ndarray
    model: str
    sample_count: int
    enrolled_at: str
    status: str = "known"
    refs: list[CropRef] = field(default_factory=list)


def _decode_print(identity: str, v: dict[str, Any]) -> Faceprint:
    refs = [CropRef.from_json(r) for r in v.get("refs", []) if isinstance(r, dict) and "refId" in r and "embedding" in r]
    return Faceprint(
        identity=identity,
        embedding=np.asarray(v["embedding"], dtype=np.float32),
        model=str(v["model"]),
        sample_count=int(v.get("sampleCount", 1)),
        enrolled_at=str(v.get("enrolledAt", "")),
        status=str(v.get("status", "known")),
        refs=refs,
    )


def _quality(ref: CropRef) -> float:
    return ref.face_px * max(0.1, ref.score)


def _primary_ref_obj(refs: list[CropRef]) -> CropRef | None:
    if not refs:
        return None
    return max(refs, key=_quality)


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

    def _read(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text())
            return raw if isinstance(raw, dict) else {}
        except FileNotFoundError:
            return {}

    def _split(self, data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        if data.get("_v") == 2 and isinstance(data.get("prints"), dict):
            prints = dict(data["prints"])
            merges = dict(data["merges"]) if isinstance(data.get("merges"), dict) else {}
            pending = list(data["pendingDeletes"]) if isinstance(data.get("pendingDeletes"), list) else []
            deleting = list(data["deleting"]) if isinstance(data.get("deleting"), list) else []
            return prints, {"merges": merges, "pendingDeletes": pending, "deleting": deleting}
        # Legacy v1 flat dict compatibility.
        prints = {k: v for k, v in data.items() if k != "__meta__" and isinstance(v, dict) and "embedding" in v}
        return prints, {"merges": {}, "pendingDeletes": [], "deleting": []}

    def _compose(self, prints: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
        return {
            "_v": 2,
            "prints": prints,
            "merges": meta.get("merges") or {},
            "pendingDeletes": meta.get("pendingDeletes") or [],
            "deleting": meta.get("deleting") or [],
        }

    def _cleanup_tmp_files(self, blob_store: BlobStore | None = None, *, strict: bool = False) -> None:
        """Remove abandoned ``.faceprints-*.tmp`` (and ``.crop-*.tmp``) files.

        Uses ``os.scandir`` (not ``Path.glob``) so directory enumeration errors
        propagate when ``strict`` is true. Must be called while holding
        ``self._lock`` and ``self._file_lock()``.
        """
        if self.dir.exists():
            try:
                with os.scandir(self.dir) as it:
                    entries = list(it)
            except OSError:
                if strict:
                    raise
                entries = []
            for entry in entries:
                if entry.name.startswith(".faceprints-") and entry.name.endswith(".tmp") and entry.is_file(follow_symlinks=False):
                    try:
                        os.unlink(entry.path)
                    except OSError:
                        if strict:
                            raise
        if blob_store is not None:
            cleanup = getattr(blob_store, "cleanup_tmp", None)
            if callable(cleanup):
                try:
                    cleanup()
                except OSError:
                    if strict:
                        raise

    def _write(self, data: dict[str, Any]) -> None:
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

    def _execute_cleanup(self, blob_store: BlobStore, keys: list[str], prefix: str = "") -> tuple[list[dict[str, str]], OSError | None]:
        seen: set[tuple[str, str]] = set()
        items: list[dict[str, str]] = []
        for k in keys:
            if k and ("key", k) not in seen:
                seen.add(("key", k))
                items.append({"kind": "key", "value": k})
        if prefix and ("prefix", prefix) not in seen:
            seen.add(("prefix", prefix))
            items.append({"kind": "prefix", "value": prefix})
        return self._drain_cleanup_items(blob_store, items)

    def _drain_cleanup_items(self, blob_store: BlobStore, items: list[dict[str, str]]) -> tuple[list[dict[str, str]], OSError | None]:
        remaining: list[dict[str, str]] = []
        first_err: OSError | None = None
        for item in items:
            kind = str(item.get("kind", "key"))
            val = str(item.get("value", ""))
            if not val:
                continue
            try:
                if kind == "prefix":
                    blob_store.delete_prefix(val)
                else:
                    blob_store.delete(val)
            except OSError as e:
                if first_err is None:
                    first_err = e
                remaining.append({"kind": kind, "value": val})
        return remaining, first_err

    def _drain_pending_for(self, blob_store: BlobStore, meta: dict[str, Any], pred: Any) -> tuple[bool, OSError | None]:
        """Drain matching entries from ``meta['pendingDeletes']``."""
        pending = list(meta["pendingDeletes"])
        keep: list[dict[str, str]] = []
        first_err: OSError | None = None
        matched_any = False
        for item in pending:
            if not pred(item):
                keep.append(item)
                continue
            matched_any = True
            kind = str(item.get("kind", "key"))
            val = str(item.get("value", ""))
            if not val:
                continue
            try:
                if kind == "prefix":
                    blob_store.delete_prefix(val)
                else:
                    blob_store.delete(val)
            except OSError as e:
                if first_err is None:
                    first_err = e
                keep.append(item)
        meta["pendingDeletes"] = keep
        return matched_any, first_err

    def _enqueue_pending(self, meta: dict[str, Any], keys: list[str], *, owner: str, prefix: str = "", reason: str = "evict") -> None:
        existing = {(str(p.get("kind", "key")), str(p.get("value", ""))) for p in meta["pendingDeletes"]}
        for k in keys:
            if k and ("key", k) not in existing:
                existing.add(("key", k))
                meta["pendingDeletes"].append({"kind": "key", "value": k, "owner": owner, "reason": reason})
        if prefix and ("prefix", prefix) not in existing:
            existing.add(("prefix", prefix))
            meta["pendingDeletes"].append({"kind": "prefix", "value": prefix, "owner": owner, "reason": reason})

    def _has_pending_delete(self, meta: dict[str, Any], identity: str) -> bool:
        if identity in (meta.get("deleting") or []):
            return True
        return any(
            p.get("owner") == identity and p.get("reason") == "delete"
            for p in meta["pendingDeletes"]
        )

    def put(self, identity: str, embedding: np.ndarray, model: str, sample_count: int = 1, *, status: str = "known") -> None:
        _check_identity_id(identity)
        vec = _unit(embedding)
        with self._lock, self._file_lock():
            self._cleanup_tmp_files()
            prints, meta = self._split(self._read())
            if identity in meta["merges"]:
                raise ValueError(f"identity {identity!r} was already merged and cannot be written")
            if self._has_pending_delete(meta, identity):
                raise ValueError(f"identity {identity!r} has an unfinished deletion and cannot be written")
            prev = prints.get(identity) or {}
            entry: dict[str, Any] = {
                "embedding": [float(x) for x in vec],
                "model": model,
                "sampleCount": int(sample_count),
                "enrolledAt": _utc_iso(),
                "status": status,
            }
            if prev.get("refs"):
                if prev.get("model") == model:
                    entry["refs"] = prev["refs"]
                else:
                    old_keys = [str(r.get("blobKey", "")) for r in prev["refs"] if r.get("blobKey")]
                    if old_keys:
                        self._enqueue_pending(meta, old_keys, owner=identity, reason="evict")
            prints[identity] = entry
            self._write(self._compose(prints, meta))

    def add_sample(
        self,
        identity: str,
        embedding: np.ndarray,
        model: str,
        *,
        status: str | None = None,
        crop_bytes: bytes | None = None,
        blob_store: BlobStore | None = None,
        face_px: float = 0.0,
        score: float = 0.0,
        zone: str = "",
        camera_id: str = "",
        event_id: str = "",
        max_refs: int = 8,
        dedupe_cosine: float = 0.92,
        cooldown_seconds: float = 300.0,
        now: datetime | None = None,
    ) -> tuple[str | None, int, bool]:
        """Update an identity's running embedding mean and store a deduplicated crop.

        Evicted/replaced crop keys are journaled atomically inside
        ``pendingDeletes`` under ``owner=identity`` before unlinking so unlink
        failures are never silently lost.

        Returns ``(primary_ref_id, total_ref_count, crop_saved)``.
        """
        _check_identity_id(identity)
        ts = now or datetime.now(timezone.utc)
        vec = _unit(embedding)
        crop_saved = False
        to_delete: list[str] = []
        written_key = ""

        with self._lock, self._file_lock():
            self._cleanup_tmp_files(blob_store)
            prints, meta = self._split(self._read())
            if identity in meta["merges"]:
                raise ValueError(f"identity {identity!r} was already merged and cannot be written")
            if self._has_pending_delete(meta, identity):
                raise ValueError(f"identity {identity!r} has an unfinished deletion and cannot be written")
            raw = prints.get(identity)
            if raw is None or raw.get("model") != model:
                refs: list[CropRef] = []
                if raw is not None:
                    to_delete.extend(str(r.get("blobKey", "")) for r in raw.get("refs", []) if r.get("blobKey"))
                sample_count = 1
                mean_vec = vec
                eff_status = status or "known"
                enrolled_at = _utc_iso(ts)
            else:
                fp = _decode_print(identity, raw)
                refs = list(fp.refs)
                w = min(max(fp.sample_count, 1), 20)
                mean_vec = _unit((_unit(fp.embedding) * w + vec) / (w + 1))
                sample_count = fp.sample_count + 1
                eff_status = status or fp.status
                enrolled_at = fp.enrolled_at or _utc_iso(ts)

            if crop_bytes and blob_store is not None and max_refs > 0:
                save_crop = False
                replace_idx: int | None = None
                if not refs:
                    save_crop = True
                else:
                    best_i = max(range(len(refs)), key=lambda i: _cosine(vec, refs[i].embedding))
                    best_cos = _cosine(vec, refs[best_i].embedding)
                    if best_cos >= dedupe_cosine:
                        old = refs[best_i]
                        if face_px > old.face_px * 1.15 or score > old.score + 0.05:
                            save_crop = True
                            replace_idx = best_i
                    else:
                        newest = max((_parse_iso(r.captured_at) for r in refs), default=None)
                        cooldown_ok = newest is None or (ts - newest).total_seconds() >= cooldown_seconds
                        if len(refs) < 3 or cooldown_ok:
                            save_crop = True

                if save_crop:
                    ref_id = uuid.uuid4().hex[:16]
                    blob_key = f"{identity}/{ref_id}.jpg"
                    # Journal the new blob key BEFORE writing bytes so abrupt
                    # termination (SIGKILL) between put() and commit can never
                    # leave an untracked/orphaned JPEG on disk.
                    self._enqueue_pending(meta, [blob_key], owner=identity, reason="staged")
                    self._write(self._compose(prints, meta))
                    blob_store.put(blob_key, crop_bytes)
                    written_key = blob_key
                    meta["pendingDeletes"] = [
                        p for p in meta["pendingDeletes"]
                        if not (p.get("kind") == "key" and p.get("value") == blob_key and p.get("reason") == "staged")
                    ]
                    new_ref = CropRef(
                        ref_id=ref_id,
                        embedding=vec,
                        face_px=face_px,
                        score=score,
                        captured_at=_utc_iso(ts),
                        zone=zone,
                        camera_id=camera_id,
                        event_id=event_id,
                        blob_key=blob_key,
                    )
                    if replace_idx is not None:
                        old_key = refs[replace_idx].blob_key
                        if old_key:
                            to_delete.append(old_key)
                        refs[replace_idx] = new_ref
                    else:
                        refs.append(new_ref)
                        while len(refs) > max_refs:
                            worst_i = min(range(len(refs)), key=lambda i: _quality(refs[i]))
                            evicted = refs.pop(worst_i)
                            if evicted.blob_key:
                                to_delete.append(evicted.blob_key)
                    crop_saved = True

            prints[identity] = {
                "embedding": [float(x) for x in mean_vec],
                "model": model,
                "sampleCount": sample_count,
                "enrolledAt": enrolled_at,
                "status": eff_status,
                "refs": [r.to_json() for r in refs],
            }
            if to_delete:
                self._enqueue_pending(meta, to_delete, owner=identity, reason="evict")
            try:
                self._write(self._compose(prints, meta))
            except Exception:
                if written_key and blob_store is not None:
                    try:
                        blob_store.delete(written_key)
                    except OSError:
                        pass
                raise
            primary = _primary_ref_obj(refs)
            total = len(refs)

            if blob_store is not None:
                matched, _ = self._drain_pending_for(
                    blob_store,
                    meta,
                    lambda p: p.get("owner") == identity and p.get("reason", "evict") == "evict",
                )
                if matched:
                    self._write(self._compose(prints, meta))
        return (primary.ref_id if primary else None), total, crop_saved

    def merge(
        self,
        source_id: str,
        target_id: str,
        *,
        blob_store: BlobStore | None = None,
        max_refs: int = 8,
    ) -> tuple[str | None, int] | None:
        """Atomically merge ``source_id`` into ``target_id`` without copying blobs.

        Transferred crop refs keep their immutable UUID blob keys, so zero
        filesystem mutations occur before the single atomic ``faceprints.json``
        commit. Only evicted/superseded crop keys are journaled for post-commit
        cleanup. Completed merge records remain for idempotent replay and
        conflict rejection (``ValueError``).
        """
        _check_identity_id(source_id)
        _check_identity_id(target_id)
        if source_id == target_id:
            raise ValueError("cannot merge an identity into itself")

        with self._lock, self._file_lock():
            self._cleanup_tmp_files(blob_store)
            prints, meta = self._split(self._read())
            merges: dict[str, Any] = meta["merges"]

            if source_id in merges:
                rec = merges[source_id]
                if rec.get("targetId") != target_id:
                    raise ValueError(
                        f"source {source_id!r} was already merged into a different target {rec.get('targetId')!r}"
                    )
                if blob_store is not None:
                    matched, err = self._drain_pending_for(
                        blob_store,
                        meta,
                        lambda p: (p.get("owner") == source_id or p.get("owner") == target_id) and p.get("reason", "evict") == "evict",
                    )
                    if matched:
                        self._write(self._compose(prints, meta))
                    if err is not None:
                        raise err
                pref = str(rec.get("primaryRef") or "")
                return (pref or None), int(rec.get("snapshotCount", 0))

            if target_id in merges:
                raise ValueError(f"target {target_id!r} was already merged and cannot receive merges")
            if self._has_pending_delete(meta, source_id) or self._has_pending_delete(meta, target_id):
                raise ValueError("cannot merge an identity with an unfinished deletion")

            src_raw = prints.get(source_id)
            if src_raw is None:
                # An abrupt crash during a first-sample write can leave
                # owner=source_id staged/evict entries with no committed
                # faceprint. Transfer ownership to target_id atomically (and
                # drain immediately when a backend is supplied) so merging and
                # later deleting target_id can never strand those JPEGs.
                transferred = False
                moved_vals: set[str] = set()
                for p in meta["pendingDeletes"]:
                    if p.get("owner") == source_id and p.get("reason") in ("evict", "staged"):
                        p["owner"] = target_id
                        transferred = True
                        if p.get("value"):
                            moved_vals.add(str(p["value"]))
                if transferred:
                    self._write(self._compose(prints, meta))
                    if blob_store is not None and moved_vals:
                        matched, err = self._drain_pending_for(
                            blob_store,
                            meta,
                            lambda p: p.get("owner") == target_id and p.get("value") in moved_vals and p.get("reason") in ("evict", "staged"),
                        )
                        if matched:
                            self._write(self._compose(prints, meta))
                        if err is not None:
                            raise err
                return None

            src = _decode_print(source_id, src_raw)
            tgt_raw = prints.get(target_id)
            to_delete: list[str] = []
            if tgt_raw is not None and tgt_raw.get("model") == src.model:
                tgt = _decode_print(target_id, tgt_raw)
                sw = max(src.sample_count, 1)
                tw = max(tgt.sample_count, 1)
                merged_vec = _unit((_unit(tgt.embedding) * tw + _unit(src.embedding) * sw) / (tw + sw))
                merged_count = tgt.sample_count + src.sample_count
                enrolled_at = tgt.enrolled_at or src.enrolled_at
                combined_refs = list(tgt.refs)
            else:
                merged_vec = _unit(src.embedding)
                merged_count = src.sample_count
                enrolled_at = src.enrolled_at or _utc_iso()
                combined_refs = []
                if tgt_raw is not None:
                    to_delete.extend(str(r.get("blobKey", "")) for r in tgt_raw.get("refs", []) if r.get("blobKey"))

            combined_refs.extend(src.refs)
            combined_refs.sort(key=_quality, reverse=True)
            kept = combined_refs[:max_refs]
            kept_keys = {r.blob_key for r in kept if r.blob_key}
            for evicted in combined_refs[max_refs:]:
                if evicted.blob_key and evicted.blob_key not in kept_keys:
                    to_delete.append(evicted.blob_key)

            prints[target_id] = {
                "embedding": [float(x) for x in merged_vec],
                "model": src.model,
                "sampleCount": merged_count,
                "enrolledAt": enrolled_at,
                "status": "known",
                "refs": [r.to_json() for r in kept],
            }
            del prints[source_id]
            primary = _primary_ref_obj(kept)
            total = len(kept)

            evict_keys = [k for k in to_delete if k and k not in kept_keys]
            # Transfer ownership of any pending evictions/staged blobs from source to target
            # atomically so delete(target) cleans them up even if source was retired first.
            for p in meta["pendingDeletes"]:
                if p.get("owner") == source_id and p.get("reason") in ("evict", "staged"):
                    p["owner"] = target_id
            if evict_keys:
                self._enqueue_pending(meta, evict_keys, owner=target_id, reason="evict")
            merges[source_id] = {
                "targetId": target_id,
                "primaryRef": primary.ref_id if primary else "",
                "snapshotCount": total,
            }
            # Single atomic write: zero blob writes/copies occur beforehand.
            self._write(self._compose(prints, meta))

            if blob_store is not None:
                matched, err = self._drain_pending_for(
                    blob_store,
                    meta,
                    lambda p: p.get("owner") == target_id and p.get("reason", "evict") == "evict",
                )
                if matched:
                    self._write(self._compose(prints, meta))
                if err is not None:
                    raise err
            return (primary.ref_id if primary else None), total

    def get(self, identity: str) -> Faceprint | None:
        if not identity or identity in _RESERVED_IDS:
            return None
        with self._lock, self._file_lock():
            prints, meta = self._split(self._read())
            if self._has_pending_delete(meta, identity):
                return None
            v = prints.get(identity)
        if v is None:
            return None
        return _decode_print(identity, v)

    def list_refs(self, identity: str) -> list[CropRef] | None:
        fp = self.get(identity)
        if fp is None:
            return None
        return sorted(fp.refs, key=_quality, reverse=True)

    def primary_ref(self, identity: str) -> CropRef | None:
        fp = self.get(identity)
        if fp is None:
            return None
        return _primary_ref_obj(fp.refs)

    def delete(self, identity: str, *, blob_store: BlobStore | None = None) -> bool:
        _check_identity_id(identity)
        with self._lock, self._file_lock():
            self._cleanup_tmp_files(blob_store, strict=True)
            prints, meta = self._split(self._read())
            raw = prints.get(identity)
            raw_keys = [str(r.get("blobKey", "")) for r in (raw or {}).get("refs", []) if r.get("blobKey")]
            raw_key_set = set(raw_keys)
            deleting: list[str] = list(meta.get("deleting") or [])

            def _is_mine(p: dict[str, Any]) -> bool:
                owner = p.get("owner")
                # Explicit journal ownership is authoritative so a retired source
                # can never clear a live target's deletion journal via key prefix.
                if owner is not None and owner != "":
                    return owner == identity
                val = str(p.get("value", ""))
                return (
                    val == identity
                    or val.startswith(f"{identity}/")
                    or val in raw_key_set
                )

            has_pending = (identity in deleting) or any(_is_mine(p) for p in meta["pendingDeletes"])
            if raw is None and not has_pending:
                return False
            if blob_store is None and (raw_keys or has_pending):
                raise ValueError("blob_store is required to delete an identity with stored crops or pending cleanup")

            if blob_store is not None:
                if identity not in deleting:
                    deleting.append(identity)
                    meta["deleting"] = deleting
                if raw is not None:
                    other_keys = {
                        str(r.get("blobKey", ""))
                        for pid, pv in prints.items()
                        if pid != identity
                        for r in pv.get("refs", [])
                        if r.get("blobKey")
                    }
                    keys = [k for k in raw_keys if k not in other_keys]
                    sweep_prefix = identity
                    if other_keys and any(k.startswith(f"{identity}/") for k in other_keys):
                        sweep_prefix = ""
                    self._enqueue_pending(meta, keys, owner=identity, prefix=sweep_prefix, reason="delete")
                # Persist durable identity-level deletion marker BEFORE unlinking any blob
                # so partial cleanup or SIGKILL always blocks merges until fully drained.
                self._write(self._compose(prints, meta))
                _, err = self._drain_pending_for(blob_store, meta, _is_mine)
                if err is not None:
                    self._write(self._compose(prints, meta))
                    raise err

            if raw is not None:
                del prints[identity]
            meta["deleting"] = [d for d in deleting if d != identity]
            self._write(self._compose(prints, meta))
            return True

    def all(self) -> list[Faceprint]:
        with self._lock, self._file_lock():
            prints, meta = self._split(self._read())
        return [
            _decode_print(i, v)
            for i, v in sorted(prints.items())
            if not self._has_pending_delete(meta, i)
        ]
