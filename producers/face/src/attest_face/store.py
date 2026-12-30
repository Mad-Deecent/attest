"""Faceprints on local disk, keyed by identity UUID.

Stored in a 0700 directory as a 0600 JSON file replaced atomically. Raw images
and embeddings never leave attest-face; optional head-and-shoulders reference
crops live behind ``BlobStore`` and are deduplicated in embedding space plus
quality/time window.

Merge records and pending blob cleanups are committed atomically inside the
same ``faceprints.json`` file under a reserved ``__meta__`` key so crashes at
any write boundary cannot lose source crops, orphan evicted blobs, or lose
idempotency/conflict protection.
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

_META_KEY = "__meta__"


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


def _empty_meta() -> dict[str, Any]:
    return {"merges": {}, "pendingDeletes": []}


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
        meta_raw = data.get(_META_KEY)
        if isinstance(meta_raw, dict):
            merges = meta_raw.get("merges") if isinstance(meta_raw.get("merges"), dict) else {}
            pending = meta_raw.get("pendingDeletes") if isinstance(meta_raw.get("pendingDeletes"), list) else []
            meta = {"merges": dict(merges), "pendingDeletes": list(pending)}
        else:
            meta = _empty_meta()
        prints = {k: v for k, v in data.items() if k != _META_KEY}
        return prints, meta

    def _compose(self, prints: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
        out = dict(prints)
        if meta.get("merges") or meta.get("pendingDeletes"):
            out[_META_KEY] = meta
        return out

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
        remaining: list[dict[str, str]] = []
        first_err: OSError | None = None
        for item in items:
            try:
                if item["kind"] == "prefix":
                    blob_store.delete_prefix(item["value"])
                else:
                    blob_store.delete(item["value"])
            except OSError as e:
                if first_err is None:
                    first_err = e
                remaining.append(item)
        return remaining, first_err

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

    def put(self, identity: str, embedding: np.ndarray, model: str, sample_count: int = 1, *, status: str = "known") -> None:
        vec = _unit(embedding)
        with self._lock, self._file_lock():
            prints, meta = self._split(self._read())
            prev = prints.get(identity) or {}
            entry: dict[str, Any] = {
                "embedding": [float(x) for x in vec],
                "model": model,
                "sampleCount": int(sample_count),
                "enrolledAt": _utc_iso(),
                "status": status,
            }
            if prev.get("refs"):
                entry["refs"] = prev["refs"]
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

        Returns ``(primary_ref_id, total_ref_count, crop_saved)``.
        """
        ts = now or datetime.now(timezone.utc)
        vec = _unit(embedding)
        crop_saved = False
        to_delete: list[str] = []
        written_key = ""

        with self._lock, self._file_lock():
            prints, meta = self._split(self._read())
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
                    blob_store.put(blob_key, crop_bytes)
                    written_key = blob_key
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

        if blob_store is not None and to_delete:
            for k in to_delete:
                if k:
                    try:
                        blob_store.delete(k)
                    except OSError:
                        pass
        return (primary.ref_id if primary else None), total, crop_saved

    def merge(
        self,
        source_id: str,
        target_id: str,
        *,
        blob_store: BlobStore | None = None,
        max_refs: int = 8,
    ) -> tuple[str | None, int] | None:
        """Atomically merge ``source_id`` into ``target_id``.

        Merge outcome and cleanup list commit inside the same ``faceprints.json``
        write. Completed merge records are retained for idempotent same-target
        replay and conflicting-target rejection (``ValueError``).
        """
        written_keys: list[str] = []
        with self._lock, self._file_lock():
            prints, meta = self._split(self._read())
            merges: dict[str, Any] = meta["merges"]

            if source_id in merges:
                rec = merges[source_id]
                if rec.get("targetId") != target_id:
                    raise ValueError(
                        f"source {source_id!r} was already merged into a different target {rec.get('targetId')!r}"
                    )
                pending = list(rec.get("cleanup") or [])
                if pending and blob_store is not None:
                    remaining, err = self._drain_cleanup_items(blob_store, pending)
                    rec["cleanup"] = remaining
                    merges[source_id] = rec
                    self._write(self._compose(prints, meta))
                    if err is not None:
                        raise err
                pref = str(rec.get("primaryRef") or "")
                return (pref or None), int(rec.get("snapshotCount", 0))

            src_raw = prints.get(source_id)
            if src_raw is None:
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

            try:
                for r in src.refs:
                    new_key = r.blob_key
                    if blob_store is not None and r.blob_key:
                        blob_data = blob_store.get(r.blob_key)
                        if blob_data is not None:
                            new_key = f"{target_id}/{r.ref_id}.jpg"
                            blob_store.put(new_key, blob_data)
                            written_keys.append(new_key)
                        to_delete.append(r.blob_key)
                    combined_refs.append(
                        CropRef(
                            ref_id=r.ref_id,
                            embedding=r.embedding,
                            face_px=r.face_px,
                            score=r.score,
                            captured_at=r.captured_at,
                            zone=r.zone,
                            camera_id=r.camera_id,
                            event_id=r.event_id,
                            blob_key=new_key,
                        )
                    )

                combined_refs.sort(key=_quality, reverse=True)
                kept = combined_refs[:max_refs]
                for evicted in combined_refs[max_refs:]:
                    if evicted.blob_key:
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

                cleanup_items: list[dict[str, str]] = []
                if blob_store is not None:
                    seen: set[tuple[str, str]] = set()
                    for k in to_delete:
                        if k and ("key", k) not in seen:
                            seen.add(("key", k))
                            cleanup_items.append({"kind": "key", "value": k})
                    cleanup_items.append({"kind": "prefix", "value": source_id})

                merges[source_id] = {
                    "targetId": target_id,
                    "primaryRef": primary.ref_id if primary else "",
                    "snapshotCount": total,
                    "cleanup": cleanup_items,
                }
                # Single atomic write commits target, removes source, and journals
                # the merge record + full cleanup list together.
                self._write(self._compose(prints, meta))
            except Exception:
                if blob_store is not None:
                    for wk in written_keys:
                        try:
                            blob_store.delete(wk)
                        except OSError:
                            pass
                raise

            if blob_store is not None and merges[source_id]["cleanup"]:
                remaining, err = self._drain_cleanup_items(blob_store, merges[source_id]["cleanup"])
                merges[source_id]["cleanup"] = remaining
                self._write(self._compose(prints, meta))
                if err is not None:
                    raise err
            return (primary.ref_id if primary else None), total

    def get(self, identity: str) -> Faceprint | None:
        with self._lock, self._file_lock():
            prints, _ = self._split(self._read())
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
        with self._lock, self._file_lock():
            prints, meta = self._split(self._read())
            raw = prints.get(identity)
            pending = list(meta["pendingDeletes"])
            matching_pending = [
                p for p in pending
                if p.get("value") == identity or str(p.get("value", "")).startswith(f"{identity}/")
            ]
            if raw is None and not matching_pending:
                return False
            keys = [str(r.get("blobKey", "")) for r in (raw or {}).get("refs", []) if r.get("blobKey")]
            if blob_store is not None:
                remaining_new, err = self._execute_cleanup(blob_store, keys, prefix=identity)
                other_pending = [p for p in pending if p not in matching_pending]
                merged_pending = other_pending + remaining_new
                meta["pendingDeletes"] = merged_pending
                self._write(self._compose(prints, meta))
                if err is not None:
                    raise err
            if raw is not None:
                del prints[identity]
            self._write(self._compose(prints, meta))
            return True

    def all(self) -> list[Faceprint]:
        with self._lock, self._file_lock():
            prints, _ = self._split(self._read())
        return [_decode_print(i, v) for i, v in sorted(prints.items())]
