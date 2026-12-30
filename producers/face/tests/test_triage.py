"""Tests for durable unknown clustering, BlobStore, embedding dedupe, and admin triage endpoints."""

from __future__ import annotations

import io
import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from PIL import Image

from attest_face.blob_store import LocalDiskBlobStore, create_blob_store, validate_key
from attest_face.calibration import Calibration
from attest_face.models import FaceDetection
from attest_face.pipeline import FaceProcessor, crop_head_and_shoulders
from attest_face.server import TriggerService, make_handler
from attest_face.store import Store


def _jpeg_bytes(w: int = 320, h: int = 240) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), color=(90, 120, 150)).save(buf, format="JPEG", quality=85)
    return buf.getvalue()


def _cal() -> Calibration:
    return Calibration.from_json({
        "id": "test-cal",
        "a": 14.0,
        "b": -5.5,
        "bound": 8.0,
        "model": "test-model",
    })


class _StubEngine:
    def __init__(self, vecs: list[np.ndarray], *, score: float = 0.9, box: tuple[float, float, float, float] = (100, 60, 80, 80)):
        self._vecs = vecs
        self._idx = 0
        self.score = score
        self.box = box

    def detect(self, image: Image.Image, *, score_threshold: float = 0.6) -> list[FaceDetection]:
        if self.score < score_threshold:
            return []
        lm = np.zeros((5, 2), dtype=np.float32)
        return [FaceDetection(bbox=self.box, score=self.score, landmarks=lm)]

    def embed(self, image: Image.Image, detection: FaceDetection) -> np.ndarray:
        v = self._vecs[min(self._idx, len(self._vecs) - 1)]
        self._idx += 1
        return v


class _FakeAttest:
    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []
        self.sightings: list[dict[str, Any]] = []
        self.evidence: list[dict[str, Any]] = []

    def create_unrecognized(self, **kwargs: Any) -> dict[str, Any]:
        nid = f"unk-{len(self.created) + 1}"
        self.created.append({"id": nid, **kwargs})
        return {"id": nid, "displayName": f"Unknown #{len(self.created)}", "status": "unrecognized"}

    def report_sighting(self, identity_id: str, **kwargs: Any) -> None:
        self.sightings.append({"identityId": identity_id, **kwargs})

    def post_evidence(self, payload: dict[str, Any]) -> None:
        self.evidence.append(payload)


def test_blob_store_validation_and_crud(tmp_path: Path) -> None:
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    blobs.put("id1/ref1.jpg", b"jpeg-data")
    assert blobs.get("id1/ref1.jpg") == b"jpeg-data"
    assert blobs.delete("id1/ref1.jpg") is True
    assert blobs.get("id1/ref1.jpg") is None

    for bad in ("", "/abs.jpg", "../escape.jpg", "id1/../escape.jpg", "id1//ref.jpg", "id1/"):
        with pytest.raises(ValueError):
            validate_key(bad)

    blobs.put("id2/a.jpg", b"a")
    blobs.put("id2/b.jpg", b"b")
    assert blobs.delete_prefix("id2") == 2
    assert blobs.get("id2/a.jpg") is None

    with pytest.raises(ValueError, match="s3"):
        create_blob_store({"backend": "s3"}, tmp_path)


def test_head_and_shoulders_crop_and_dedupe(tmp_path: Path) -> None:
    img = Image.new("RGB", (640, 480), color=(40, 60, 80))
    # bbox is (x, y, w, h) — 80x80 face centered at (300, 160).
    det = FaceDetection(bbox=(260, 120, 80, 80), score=0.92, landmarks=np.zeros((5, 2), dtype=np.float32))
    crop = crop_head_and_shoulders(img, det)
    with Image.open(io.BytesIO(crop)) as out:
        assert out.format == "JPEG"
        assert max(out.size) <= 320
        assert 180 <= out.width <= 200 and 180 <= out.height <= 200

    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    t0 = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    # First sample saves crop.
    ref1, count1, saved1 = store.add_sample(
        "id-a", v1, "test-model", status="unrecognized", crop_bytes=crop, blob_store=blobs,
        face_px=60, score=0.80, zone="kitchen", now=t0,
    )
    assert ref1 and count1 == 1 and saved1 is True

    # Identical embedding & lower quality -> deduped (not saved).
    _, count2, saved2 = store.add_sample(
        "id-a", v1, "test-model", crop_bytes=crop, blob_store=blobs,
        face_px=58, score=0.79, zone="kitchen", now=t0 + timedelta(seconds=10),
    )
    assert count2 == 1 and saved2 is False

    # Identical embedding & much higher quality -> replaces existing ref in place.
    ref3, count3, saved3 = store.add_sample(
        "id-a", v1, "test-model", crop_bytes=crop, blob_store=blobs,
        face_px=96, score=0.92, zone="kitchen", now=t0 + timedelta(seconds=20),
    )
    assert count3 == 1 and saved3 is True and ref3 != ref1
    assert blobs.get(f"id-a/{ref1}.jpg") is None

    # Distinct embedding saves new angle up to max_refs.
    v2 = np.array([0.0, 1.0, 0.0, 0.0], dtype=np.float32)
    _, count4, saved4 = store.add_sample(
        "id-a", v2, "test-model", crop_bytes=crop, blob_store=blobs,
        face_px=75, score=0.88, zone="hallway", now=t0 + timedelta(seconds=30),
    )
    assert count4 == 2 and saved4 is True


def test_cluster_unknowns_then_match_existing(tmp_path: Path) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    attest = _FakeAttest()
    v_maria = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    v_maria_2 = np.array([0.96, 0.28, 0.0, 0.0], dtype=np.float32)
    engine = _StubEngine([v_maria, v_maria_2])
    proc = FaceProcessor(engine, store, _cal(), active_model="test-model", attest=attest, blob_store=blobs)

    jpeg = _jpeg_bytes()
    proc.process_snapshot("cam1", "kitchen", "ev1", jpeg)
    assert len(attest.created) == 1
    assert attest.evidence[0]["candidates"] == [{"identityId": "unk-1", "llr": pytest.approx(proc.cal.llr(1.0, 80.0), abs=0.01)}]
    assert store.get("unk-1") is not None

    # Second sighting in another room collapses onto unk-1 instead of creating unk-2.
    assert attest.sightings[0].get("attach_only") is True
    proc.process_snapshot("cam2", "dining-room", "ev2", jpeg)
    assert len(attest.created) == 1
    assert any(s["identityId"] == "unk-1" and s["zone"] == "dining-room" and not s.get("attach_only") for s in attest.sightings)


def test_merge_rolls_back_copied_blobs_on_write_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    ref_id, _, _ = store.add_sample("src-rb", v1, "test-model", status="unrecognized", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    assert ref_id

    def _boom(data: dict[str, Any]) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(store, "_write", _boom)
    with pytest.raises(OSError, match="disk full"):
        store.merge("src-rb", "tgt-rb", blob_store=blobs)
    # Copied target blob must have been rolled back, source blob intact.
    assert blobs.get(f"tgt-rb/{ref_id}.jpg") is None
    assert blobs.get(f"src-rb/{ref_id}.jpg") is not None


def test_delete_and_prefix_failure_remain_retryable_until_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    ref_id, _, _ = store.add_sample("del-1", v1, "test-model", status="unrecognized", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    assert ref_id

    orig_delete = blobs.delete
    orig_prefix = blobs.delete_prefix

    def _fail_delete(key: str) -> bool:
        raise OSError("temp unlink error")

    def _fail_prefix(prefix: str) -> int:
        raise OSError("temp rmdir error")

    # Inject delete() failure: raises, records pending cleanup in v2 envelope, keeps metadata intact.
    monkeypatch.setattr(blobs, "delete", _fail_delete)
    with pytest.raises(OSError, match="temp unlink error"):
        store.delete("del-1", blob_store=blobs)
    # Pending-deletion identity is hidden from recognition/get() until deletion completes.
    assert store.get("del-1") is None
    assert all(fp.identity != "del-1" for fp in store.all())
    assert json.loads(store.path.read_text())["pendingDeletes"]

    # Restore delete(), inject delete_prefix() failure: still raises and retryable.
    monkeypatch.setattr(blobs, "delete", orig_delete)
    monkeypatch.setattr(blobs, "delete_prefix", _fail_prefix)
    with pytest.raises(OSError, match="temp rmdir error"):
        store.delete("del-1", blob_store=blobs)
    assert "del-1" in json.loads(store.path.read_text())["deleting"]

    # Restore delete_prefix(): retry succeeds and clears pending cleanup.
    monkeypatch.setattr(blobs, "delete_prefix", orig_prefix)
    assert store.delete("del-1", blob_store=blobs) is True
    assert store.get("del-1") is None
    assert blobs.get(f"del-1/{ref_id}.jpg") is None
    env = json.loads(store.path.read_text())
    assert env["_v"] == 2 and env["pendingDeletes"] == []


def test_merge_zero_copy_crash_boundaries_delete_drain_and_reserved_ids(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    # Reserved metadata keys are rejected across all identity-writing paths.
    for bad in ("__meta__", "_v", "prints", "merges", "pendingDeletes"):
        with pytest.raises(ValueError, match="reserved"):
            store.put(bad, v1, "test-model")
        with pytest.raises(ValueError, match="reserved"):
            store.merge("src-m", bad, blob_store=blobs)
        with pytest.raises(ValueError, match="reserved"):
            store.delete(bad, blob_store=blobs)

    src_ref, _, _ = store.add_sample("src-m", v1, "test-model", status="unrecognized", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    # Target uses an incompatible model so its old crop MUST be evicted and cleaned up on merge.
    tgt_ref, _, _ = store.add_sample("tgt-orig", v1, "old-model", status="known", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=80, score=0.9)
    assert src_ref and tgt_ref

    # Zero-copy merge writes NO blobs before atomic commit (even abrupt SIGKILL cannot orphan copied crops).
    put_calls: list[str] = []
    orig_put = blobs.put
    monkeypatch.setattr(blobs, "put", lambda k, d: (put_calls.append(k), orig_put(k, d))[1])

    # Boundary 1: Crash before atomic faceprints.json write -> zero blob writes, source untouched.
    orig_write = store._write
    monkeypatch.setattr(store, "_write", lambda d: (_ for _ in ()).throw(OSError("crash before commit")))
    with pytest.raises(OSError, match="crash before commit"):
        store.merge("src-m", "tgt-orig", blob_store=blobs)
    assert put_calls == []
    reopened1 = Store(tmp_path)
    assert reopened1.get("src-m") is not None
    assert blobs.get(f"src-m/{src_ref}.jpg") is not None
    assert json.loads(store.path.read_text())["merges"] == {}

    # Boundary 2: Crash right after metadata commit (before evicted target cleanup completes).
    def _fail_delete(key: str) -> bool:
        raise OSError("delete boom")

    monkeypatch.setattr(store, "_write", orig_write)
    monkeypatch.setattr(blobs, "delete", _fail_delete)
    with pytest.raises(OSError, match="delete boom"):
        store.merge("src-m", "tgt-orig", blob_store=blobs)
    assert put_calls == []
    assert blobs.get(f"tgt-orig/{tgt_ref}.jpg") is not None
    assert blobs.get(f"src-m/{src_ref}.jpg") is not None

    # Deleting source while target's merge cleanup is still pending drains it (propagating errors, never returning False!).
    reopened2 = Store(tmp_path)
    with pytest.raises(OSError, match="delete boom"):
        reopened2.delete("tgt-orig", blob_store=blobs)

    # Fresh BlobStore (cleanup recovered): conflicting merge rejected; same-target replays and cleans evicted target crop.
    fresh_blobs = LocalDiskBlobStore(tmp_path / "refs")
    with pytest.raises(ValueError, match="already merged into a different target"):
        reopened2.merge("src-m", "tgt-other", blob_store=fresh_blobs)

    assert reopened2.merge("src-m", "tgt-orig", blob_store=fresh_blobs) == (src_ref, 1)
    assert fresh_blobs.get(f"tgt-orig/{tgt_ref}.jpg") is None
    # Transferred immutable crop remains intact while tgt-orig is pending deletion, and
    # list_refs hides tgt-orig until deletion completes.
    assert reopened2.list_refs("tgt-orig") is None
    assert fresh_blobs.get(f"src-m/{src_ref}.jpg") is not None

    # Boundary 3: Lost success response AFTER cleanup finished -> idempotent replay & conflict rejection.
    reopened3 = Store(tmp_path)
    assert reopened3.merge("src-m", "tgt-orig", blob_store=fresh_blobs) == (src_ref, 1)
    with pytest.raises(ValueError, match="already merged into a different target"):
        reopened3.merge("src-m", "tgt-other", blob_store=fresh_blobs)

    # Completing delete(tgt-orig) removes its transferred immutable crop too.
    assert reopened3.delete("tgt-orig", blob_store=fresh_blobs) is True
    assert fresh_blobs.get(f"src-m/{src_ref}.jpg") is None


def test_evicted_transferred_crop_target_cleanup_and_no_resurrection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    # 1. A -> B, then replacing A's transferred crop under B with failing unlink journals it for delete(B).
    a_ref, _, _ = store.add_sample("A", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert a_ref
    store.merge("A", "B", blob_store=blobs)
    orig_delete = blobs.delete
    monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("unlink fail")))
    store.add_sample("B", v1, "m", crop_bytes=_jpeg_bytes(160, 160), blob_store=blobs, face_px=120, score=0.95)
    assert blobs.get(f"A/{a_ref}.jpg") is not None
    with pytest.raises(OSError, match="unlink fail"):
        store.delete("B", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", orig_delete)
    assert Store(tmp_path).delete("B", blob_store=blobs) is True
    assert blobs.get(f"A/{a_ref}.jpg") is None

    # 2. Retired source A cannot be resurrected via put, add_sample, or merge target.
    with pytest.raises(ValueError, match="already merged"):
        store.put("A", v1, "m")
    with pytest.raises(ValueError, match="already merged"):
        store.add_sample("A", v1, "m")
    store.add_sample("C", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    with pytest.raises(ValueError, match="already merged"):
        store.merge("C", "A", blob_store=blobs)

    # 3. D -> E then F -> E evicting D's crop with failing cleanup: delete(E) fails until drained.
    d_ref, _, _ = store.add_sample("D", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert d_ref
    store.merge("D", "E", blob_store=blobs)
    store.add_sample("F", v1, "m", crop_bytes=_jpeg_bytes(140, 140), blob_store=blobs, face_px=100, score=0.95)
    monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("evict fail")))
    with pytest.raises(OSError, match="evict fail"):
        store.merge("F", "E", blob_store=blobs, max_refs=1)
    assert blobs.get(f"D/{d_ref}.jpg") is not None
    with pytest.raises(OSError, match="evict fail"):
        Store(tmp_path).delete("E", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", orig_delete)
    assert Store(tmp_path).delete("E", blob_store=blobs) is True
    assert blobs.get(f"D/{d_ref}.jpg") is None


def test_pending_delete_blocks_merge_eviction_transfers_and_staged_crash_cleans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    orig_delete = blobs.delete
    orig_prefix = blobs.delete_prefix
    orig_write = store._write

    # 1. Failed deletion on A blocks merging A -> B (so retrying delete(A) can never wipe B's live crop).
    a_ref, _, _ = store.add_sample("G", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert a_ref
    monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("del key fail")))
    monkeypatch.setattr(blobs, "delete_prefix", lambda p: (_ for _ in ()).throw(OSError("del prefix fail")))
    with pytest.raises(OSError):
        store.delete("G", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", orig_delete)
    monkeypatch.setattr(blobs, "delete_prefix", orig_prefix)
    with pytest.raises(ValueError, match="unfinished deletion"):
        store.merge("G", "H", blob_store=blobs)
    assert Store(tmp_path).delete("G", blob_store=blobs) is True

    # 2. Failed unlink during replacement under I transfers pending eviction ownership to J on merge I -> J.
    i_ref, _, _ = store.add_sample("I", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert i_ref
    monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("evict fail")))
    store.add_sample("I", v1, "m", crop_bytes=_jpeg_bytes(160, 160), blob_store=blobs, face_px=120, score=0.95)
    assert blobs.get(f"I/{i_ref}.jpg") is not None
    with pytest.raises(OSError, match="evict fail"):
        store.merge("I", "J", blob_store=blobs)
    with pytest.raises(OSError, match="evict fail"):
        Store(tmp_path).delete("J", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", orig_delete)
    assert Store(tmp_path).delete("J", blob_store=blobs) is True
    assert blobs.get(f"I/{i_ref}.jpg") is None

    # 3. Abrupt termination (no rollback runs) right after blob_store.put() in add_sample():
    #    the staged blob key was already journaled under owner K, so merging K -> L and
    #    deleting L removes the uncommitted JPEG.
    k_ref, _, _ = store.add_sample("K", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert k_ref
    write_calls = {"n": 0}
    def _crash_on_second_write(d: dict[str, Any]) -> None:
        write_calls["n"] += 1
        if write_calls["n"] == 2:
            raise BaseException("simulated SIGKILL")
        orig_write(d)
    monkeypatch.setattr(store, "_write", _crash_on_second_write)
    with pytest.raises(BaseException, match="simulated SIGKILL"):
        store.add_sample("K", v1, "m", crop_bytes=_jpeg_bytes(160, 160), blob_store=blobs, face_px=120, score=0.95)
    monkeypatch.setattr(store, "_write", orig_write)
    staged_entries = [p for p in json.loads(store.path.read_text())["pendingDeletes"] if p.get("reason") == "staged"]
    assert len(staged_entries) == 1
    staged_key = staged_entries[0]["value"]
    assert blobs.get(staged_key) is not None
    reopened = Store(tmp_path)
    reopened.merge("K", "L", blob_store=blobs)
    assert reopened.delete("L", blob_store=blobs) is True
    assert blobs.get(staged_key) is None

    # 4. Same first-sample crash WITHOUT pre-enrolling the source: merge() returns None
    #    after transferring/draining staged cleanup so target deletion never strands the JPEG.
    for idx, use_store_on_merge in enumerate((False, True)):
        src_u = f"K0_{idx}"
        tgt_u = f"L0_{idx}"
        write_calls["n"] = 0
        monkeypatch.setattr(store, "_write", _crash_on_second_write)
        with pytest.raises(BaseException, match="simulated SIGKILL"):
            store.add_sample(src_u, v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
        monkeypatch.setattr(store, "_write", orig_write)
        u_staged = [p for p in json.loads(store.path.read_text())["pendingDeletes"] if p.get("owner") == src_u and p.get("reason") == "staged"]
        assert len(u_staged) == 1
        u_key = u_staged[0]["value"]
        assert blobs.get(u_key) is not None
        reopened_u = Store(tmp_path)
        assert reopened_u.merge(src_u, tgt_u, blob_store=blobs if use_store_on_merge else None) is None
        if not use_store_on_merge:
            assert reopened_u.delete(tgt_u, blob_store=blobs) is True
        else:
            assert reopened_u.delete(tgt_u, blob_store=blobs) is False
        assert blobs.get(u_key) is None
        assert [p for p in json.loads(store.path.read_text())["pendingDeletes"] if p.get("value") == u_key] == []

    # 5. Failed unlink during missing-source merge preserves source ownership so
    #    delete(source), retry merge(source, same_target), and merge(source, other_target)
    #    all recover cleanly once the backend returns.
    for recovery in ("delete_source", "retry_same_target", "alternate_target"):
        src_f = f"KF_{recovery}"
        tgt_f = f"LF_{recovery}"
        write_calls["n"] = 0
        monkeypatch.setattr(store, "_write", _crash_on_second_write)
        with pytest.raises(BaseException, match="simulated SIGKILL"):
            store.add_sample(src_f, v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
        monkeypatch.setattr(store, "_write", orig_write)
        f_staged = [p for p in json.loads(store.path.read_text())["pendingDeletes"] if p.get("owner") == src_f and p.get("reason") == "staged"]
        assert len(f_staged) == 1
        f_key = f_staged[0]["value"]
        monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("unlink fail")))
        with pytest.raises(OSError, match="unlink fail"):
            Store(tmp_path).merge(src_f, tgt_f, blob_store=blobs)
        monkeypatch.setattr(blobs, "delete", orig_delete)
        # Ownership stays on src_f until unlink actually succeeds.
        assert any(p.get("owner") == src_f and p.get("value") == f_key for p in json.loads(store.path.read_text())["pendingDeletes"])
        assert blobs.get(f_key) is not None
        reopened_f = Store(tmp_path)
        if recovery == "delete_source":
            assert reopened_f.delete(src_f, blob_store=blobs) is True
        elif recovery == "retry_same_target":
            assert reopened_f.merge(src_f, tgt_f, blob_store=blobs) is None
        else:
            assert reopened_f.merge(src_f, f"ALT_{recovery}", blob_store=blobs) is None
        assert blobs.get(f_key) is None
        assert [p for p in json.loads(store.path.read_text())["pendingDeletes"] if p.get("value") == f_key] == []


def test_abandoned_tmp_recovery_and_delete_intent_before_unlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    # 1. Abandoned .crop-*.tmp and .faceprints-*.tmp left by SIGKILL before rename are swept under lock.
    crop_dir = blobs.base_dir / "M"
    crop_dir.mkdir(parents=True, exist_ok=True)
    abandoned_crop = crop_dir / ".crop-abandoned.tmp"
    abandoned_crop.write_bytes(b"biometric-bytes")
    abandoned_meta = tmp_path / ".faceprints-abandoned.tmp"
    abandoned_meta.write_text('{"leaked": true}')
    store.add_sample("M", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    assert not abandoned_crop.exists()
    assert not abandoned_meta.exists()

    # 2. SIGKILL after delete unlinks crop but before final _write(): deletion intent is ALREADY durable,
    #    so reopening blocks merge(M, N) and retry delete(M) completes cleanly.
    orig_write = store._write
    writes = {"n": 0}
    def _sigkill_after_unlink(d: dict[str, Any]) -> None:
        writes["n"] += 1
        if writes["n"] == 2:
            raise BaseException("simulated SIGKILL before finalize")
        orig_write(d)
    monkeypatch.setattr(store, "_write", _sigkill_after_unlink)
    with pytest.raises(BaseException, match="simulated SIGKILL"):
        store.delete("M", blob_store=blobs)
    monkeypatch.setattr(store, "_write", orig_write)

    reopened = Store(tmp_path)
    with pytest.raises(ValueError, match="unfinished deletion"):
        reopened.merge("M", "N", blob_store=blobs)
    assert reopened.delete("M", blob_store=blobs) is True
    assert reopened.get("M") is None
    assert list(blobs.base_dir.rglob(".crop-*.tmp")) == []
    assert list(tmp_path.glob(".faceprints-*.tmp")) == []


def test_tmp_unlink_permission_error_owner_authority_and_deleting_marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    orig_delete = blobs.delete

    # 1. PermissionError when unlinking .faceprints-*.tmp during delete() MUST propagate.
    import os as _os
    store.put("P", v1, "m")
    stuck_tmp = tmp_path / ".faceprints-stuck.tmp"
    stuck_tmp.write_text('{"embedding":[1,0]}')
    orig_unlink = _os.unlink
    def _deny_stuck(path: Any) -> None:
        if Path(path) == stuck_tmp:
            raise PermissionError("denied")
        orig_unlink(path)
    monkeypatch.setattr(_os, "unlink", _deny_stuck)
    with pytest.raises(PermissionError, match="denied"):
        store.delete("P", blob_store=blobs)
    assert stuck_tmp.exists()
    monkeypatch.setattr(_os, "unlink", orig_unlink)
    assert Store(tmp_path).delete("P", blob_store=blobs) is True
    assert not stuck_tmp.exists()

    # 2. Retired source A cannot clear B's deletion journal entry for transferred A/<ref>.jpg.
    a_ref, _, _ = store.add_sample("AA", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert a_ref
    store.merge("AA", "BB", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("fail transferred")) if k == f"AA/{a_ref}.jpg" else orig_delete(k))
    with pytest.raises(OSError, match="fail transferred"):
        store.delete("BB", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", orig_delete)
    # Deleting retired AA must return False and leave BB's pending delete intact!
    assert Store(tmp_path).delete("AA", blob_store=blobs) is False
    with pytest.raises(ValueError, match="unfinished deletion"):
        Store(tmp_path).merge("BB", "CC", blob_store=blobs)
    assert Store(tmp_path).delete("BB", blob_store=blobs) is True

    # 3. Partial cleanup where only reason="evict" remains still keeps identity in meta["deleting"] blocking merges.
    x_ref, _, _ = store.add_sample("XX", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.8)
    assert x_ref
    store.merge("XX", "YY", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete", lambda k: (_ for _ in ()).throw(OSError("evict stuck")) if k == f"XX/{x_ref}.jpg" else orig_delete(k))
    store.add_sample("YY", v1, "m", crop_bytes=_jpeg_bytes(160, 160), blob_store=blobs, face_px=120, score=0.95)
    with pytest.raises(OSError, match="evict stuck"):
        store.delete("YY", blob_store=blobs)
    env = json.loads(store.path.read_text())
    assert "YY" in env["deleting"]
    monkeypatch.setattr(blobs, "delete", orig_delete)
    with pytest.raises(ValueError, match="unfinished deletion"):
        Store(tmp_path).merge("YY", "ZZ", blob_store=blobs)
    assert Store(tmp_path).delete("YY", blob_store=blobs) is True
    assert "YY" not in json.loads(store.path.read_text())["deleting"]

    # 4. Inaccessible directories during cleanup_tmp / scandir raise instead of silently skipping.
    import os as _os
    store.put("ENUM", v1, "m")
    orig_scandir = _os.scandir
    monkeypatch.setattr(_os, "scandir", lambda path: (_ for _ in ()).throw(PermissionError("scandir denied")))
    with pytest.raises(PermissionError, match="scandir denied"):
        store.delete("ENUM", blob_store=blobs)
    monkeypatch.setattr(_os, "scandir", orig_scandir)
    assert Store(tmp_path).delete("ENUM", blob_store=blobs) is True

    # Inaccessible blob subdirectory raises during cleanup_tmp (using os.walk onerror).
    sub = blobs.base_dir / "SUB"
    sub.mkdir(parents=True, exist_ok=True)
    tmp_crop = sub / ".crop-hidden.tmp"
    tmp_crop.write_bytes(b"secret")
    orig_walk = _os.walk
    def _deny_walk(top: Any, **kwargs: Any) -> Any:
        err = PermissionError("walk denied")
        if "onerror" in kwargs and kwargs["onerror"] is not None:
            kwargs["onerror"](err)
        return iter(())
    monkeypatch.setattr(_os, "walk", _deny_walk)
    with pytest.raises(PermissionError, match="walk denied"):
        blobs.cleanup_tmp()
    monkeypatch.setattr(_os, "walk", orig_walk)
    assert blobs.cleanup_tmp() >= 1 and not tmp_crop.exists()

    # 5. Deleting an identity with stored crops without blob_store raises ValueError.
    store.add_sample("NOBLOB", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    with pytest.raises(ValueError, match="blob_store is required"):
        store.delete("NOBLOB")
    assert Store(tmp_path).delete("NOBLOB", blob_store=blobs) is True

    # 6. Pending deletion excludes identity from all() and rejects put()/add_sample().
    store.add_sample("ACT", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    orig_prefix = blobs.delete_prefix
    monkeypatch.setattr(blobs, "delete_prefix", lambda p: (_ for _ in ()).throw(OSError("prefix stuck")))
    with pytest.raises(OSError, match="prefix stuck"):
        store.delete("ACT", blob_store=blobs)
    monkeypatch.setattr(blobs, "delete_prefix", orig_prefix)
    reopened = Store(tmp_path)
    assert all(fp.identity != "ACT" for fp in reopened.all())
    assert reopened.get("ACT") is None
    with pytest.raises(ValueError, match="unfinished deletion"):
        reopened.put("ACT", v1, "m")
    with pytest.raises(ValueError, match="unfinished deletion"):
        reopened.add_sample("ACT", v1, "m", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.9)
    assert reopened.delete("ACT", blob_store=blobs) is True


def test_merge_eviction_without_blob_store_journals_evicted_crop(tmp_path: Path) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    a_ref, _, _ = store.add_sample("A", v1, "m1", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=60, score=0.80)
    b_ref, _, _ = store.add_sample("B", v1, "m1", crop_bytes=_jpeg_bytes(160, 160), blob_store=blobs, face_px=120, score=0.95)
    assert a_ref and b_ref
    a_key = f"A/{a_ref}.jpg"
    b_key = f"B/{b_ref}.jpg"

    # Merge without blob_store retaining B's higher-quality crop must still journal A's evicted key.
    store.merge("A", "B", max_refs=1)
    env = json.loads(store.path.read_text())
    assert any(
        p.get("kind") == "key" and p.get("value") == a_key and p.get("owner") == "B" and p.get("reason") == "evict"
        for p in env["pendingDeletes"]
    )

    reopened = Store(tmp_path)
    assert reopened.delete("B", blob_store=blobs) is True
    assert reopened.delete("A", blob_store=blobs) is False
    assert blobs.get(a_key) is None
    assert blobs.get(b_key) is None
    assert json.loads(store.path.read_text())["pendingDeletes"] == []


def test_model_replacement_without_blob_store_journals_transferred_crop(tmp_path: Path) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    a_ref, _, _ = store.add_sample("A", v1, "m1", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.90)
    assert a_ref
    a_key = f"A/{a_ref}.jpg"
    store.merge("A", "B", blob_store=blobs)

    # Model change via add_sample without blob_store must still journal the transferred A crop.
    store.add_sample("B", v1, "m2")
    env = json.loads(store.path.read_text())
    assert any(
        p.get("kind") == "key" and p.get("value") == a_key and p.get("owner") == "B" and p.get("reason") == "evict"
        for p in env["pendingDeletes"]
    )

    reopened = Store(tmp_path)
    assert reopened.delete("B", blob_store=blobs) is True
    assert reopened.delete("A", blob_store=blobs) is False
    assert blobs.get(a_key) is None
    assert json.loads(store.path.read_text())["pendingDeletes"] == []


def test_put_model_replacement_without_blob_store_journals_crop(tmp_path: Path) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

    a_ref, _, _ = store.add_sample("A", v1, "m1", crop_bytes=_jpeg_bytes(120, 120), blob_store=blobs, face_px=70, score=0.90)
    assert a_ref
    a_key = f"A/{a_ref}.jpg"
    store.merge("A", "B", blob_store=blobs)

    # Model change via put() must drop stale refs and journal them under B.
    store.put("B", v1, "m2")
    reopened = Store(tmp_path)
    assert reopened.list_refs("B") == []
    env = json.loads(store.path.read_text())
    assert any(
        p.get("kind") == "key" and p.get("value") == a_key and p.get("owner") == "B" and p.get("reason") == "evict"
        for p in env["pendingDeletes"]
    )
    assert reopened.delete("B", blob_store=blobs) is True
    assert blobs.get(a_key) is None
    assert json.loads(store.path.read_text())["pendingDeletes"] == []


def test_admin_http_endpoints_merge_crops_and_delete(tmp_path: Path) -> None:
    store = Store(tmp_path)
    blobs = LocalDiskBlobStore(tmp_path / "refs")
    v1 = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)
    v2 = np.array([0.0, 1.0, 0.0, 0.0], dtype=np.float32)
    jpeg = _jpeg_bytes(160, 160)
    store.add_sample("src-1", v1, "test-model", status="unrecognized", crop_bytes=jpeg, blob_store=blobs, face_px=80, score=0.9)
    store.add_sample("tgt-1", v2, "test-model", status="known", crop_bytes=jpeg, blob_store=blobs, face_px=90, score=0.95)

    class _NoopSnapshots:
        def fetch(self, camera_id: str) -> bytes:
            raise AssertionError("unused")

    proc = FaceProcessor(_StubEngine([v1]), store, _cal(), active_model="test-model", blob_store=blobs)
    svc = TriggerService(proc, _NoopSnapshots(), trigger_token="secret-tok", trigger_loopback_only=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # Unauthorized fails closed.
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{base}/admin/crops/src-1", timeout=5)
        assert exc.value.code == 401

        # Authorized crop fetch returns JPEG with nosniff.
        req = urllib.request.Request(f"{base}/admin/crops/src-1", headers={"Authorization": "Bearer secret-tok"})
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
            assert r.headers["Content-Type"] == "image/jpeg"
            assert r.headers["X-Content-Type-Options"] == "nosniff"
            assert r.read().startswith(b"\xff\xd8")

        # Merge src-1 into tgt-1.
        req = urllib.request.Request(
            f"{base}/admin/identities/merge",
            data=json.dumps({"sourceId": "src-1", "targetId": "tgt-1"}).encode(),
            method="POST",
            headers={"Authorization": "Bearer secret-tok", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read())
            assert body["snapshotCount"] == 2
            assert body["primaryRef"]
        assert store.get("src-1") is None
        assert len(store.list_refs("tgt-1") or []) == 2

        # Delete tgt-1 removes faceprint + blobs.
        req = urllib.request.Request(
            f"{base}/admin/identities/tgt-1",
            method="DELETE",
            headers={"Authorization": "Bearer secret-tok"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
        assert store.get("tgt-1") is None
    finally:
        httpd.shutdown()
        httpd.server_close()
