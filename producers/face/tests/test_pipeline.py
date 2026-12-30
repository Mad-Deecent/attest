import os
import stat

import numpy as np
import pytest

from attest_face.attest_client import Attest, StaticToken
from attest_face.calibration import Calibration
from attest_face.pipeline import FaceProcessor, Refused, enroll
from attest_face.store import Store

from .fakes import FakeAttest, FakeFaceEngine, make_det, make_jpeg

CAL = Calibration(id="cal-face", a=10.0, b=-5.0, bound=8.0, model="fake-face")


def test_enroll_refusals_and_atomic_store_modes(tmp_path):
    store = Store(tmp_path)
    jpg = make_jpeg()

    with pytest.raises(Refused) as exc:
        enroll("id-1", [jpg], FakeFaceEngine([]), store, model="fake-face")
    assert exc.value.reason == "no_face"

    with pytest.raises(Refused) as exc:
        enroll("id-1", [jpg], FakeFaceEngine([make_det(), make_det(x=100)]), store, model="fake-face")
    assert exc.value.reason == "multiple_faces"

    with pytest.raises(Refused) as exc:
        enroll("id-1", [jpg], FakeFaceEngine([make_det(w=32, h=32)]), store, model="fake-face", min_enroll_face_px=64)
    assert exc.value.reason == "low_quality"

    assert enroll("id-1", [jpg, jpg], FakeFaceEngine(), store, model="fake-face") == 2
    assert stat.S_IMODE(os.stat(tmp_path).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    fp = store.get("id-1")
    assert fp is not None and fp.sample_count == 2 and fp.model == "fake-face"


def test_store_ignores_existing_tmp_and_serializes_concurrent_processes(tmp_path):
    from concurrent.futures import ProcessPoolExecutor

    # Pre-existing world-readable faceprints.tmp must never become faceprints.json.
    stale_tmp = tmp_path / "faceprints.tmp"
    stale_tmp.write_text("{}")
    os.chmod(stale_tmp, 0o644)

    store = Store(tmp_path)
    store.put("seed", np.array([1.0, 0.0, 0.0], np.float32), "m1")
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600

    # Concurrent multi-process puts must preserve every identity without lost updates.
    ids = [f"user-{i}" for i in range(12)]
    with ProcessPoolExecutor(max_workers=4) as ex:
        list(ex.map(_store_put_worker, [(str(tmp_path), uid) for uid in ids]))
    stored_ids = {p.identity for p in store.all()}
    assert {"seed", *ids}.issubset(stored_ids)
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600


def _store_put_worker(args: tuple[str, str]) -> None:
    data_dir, uid = args
    Store(data_dir).put(uid, np.array([0.0, 1.0, 0.0], np.float32), "m1")


def test_face_processor_rejects_mismatched_active_and_calibration_models(tmp_path):
    store = Store(tmp_path)
    with pytest.raises(ValueError, match="does not match active embedding model"):
        FaceProcessor(FakeFaceEngine([]), store, CAL, active_model="other-model")
    empty_model_cal = Calibration(id="cal-empty", a=10.0, b=-5.0, bound=8.0, model="")
    with pytest.raises(ValueError, match="does not match active embedding model"):
        FaceProcessor(FakeFaceEngine([]), store, empty_model_cal, active_model="fake-face")


def test_process_snapshot_end_to_end(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        jpg = make_jpeg()
        attest = Attest(fake.url, StaticToken("face-token"))

        # 0 faces: posts nothing.
        res0 = FaceProcessor(FakeFaceEngine([]), store, CAL, attest=attest).process_snapshot("cam-1", "living", "e0", jpg)
        assert res0.faces_detected == 0 and res0.evidence_posted == 0
        assert fake.requests == []

        # Empty store + 1 face with clustering disabled: posts empty candidates ("unknown").
        res1 = FaceProcessor(FakeFaceEngine([make_det()]), store, CAL, attest=attest, cluster_unknowns=False).process_snapshot("cam-1", "living", "e1", jpg)
        assert res1.faces_detected == 1 and res1.evidence_posted == 1
        assert fake.requests[-1][1]["modality"] == "face"
        assert fake.requests[-1][1]["subject"] == {"key": "face/cam-1/e1/0", "zone": "living"}
        assert fake.requests[-1][1]["candidates"] == []

        # Enroll matching + non-matching + stale-model faceprint.
        store.put("owner", np.array([1.0, 0.0, 0.0], np.float32), "fake-face")
        store.put("other", np.array([0.0, 1.0, 0.0], np.float32), "fake-face")
        store.put("stale", np.array([1.0, 0.0, 0.0], np.float32), "other-model")

        res2 = FaceProcessor(FakeFaceEngine([make_det()]), store, CAL, attest=attest).process_snapshot("cam-1", "living", "e2", jpg)
        assert res2.evidence_posted == 1
        cands = {c["identityId"]: c["llr"] for c in fake.requests[-1][1]["candidates"]}
        assert sorted(cands.keys()) == ["other", "owner"]
        assert cands["owner"] == pytest.approx(5.0)
        assert cands["other"] == pytest.approx(-5.0)
    finally:
        fake.close()
