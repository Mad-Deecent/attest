import pytest

from attest_face.calibration import Calibration, SizeShrink
from attest_face.models import decode_yunet_outputs
import numpy as np


CAL = Calibration(
    id="test-sface",
    a=14.0,
    b=-5.5,
    bound=8.0,
    model="face_recognition_sface_2021dec",
    shrink=SizeShrink(min_face_px=24.0, full_face_px=80.0, negative_floor=0.5),
)


def test_calibration_clamps_and_shrinks_by_face_size():
    # Below min_face_px: returns 0 in both directions.
    assert CAL.llr(0.9, 20.0) == 0.0
    assert CAL.llr(0.0, 20.0) == 0.0

    # At full_face_px: full affine LLR clamped to +-8.
    assert CAL.llr(1.0, 80.0) == pytest.approx(8.0)
    assert CAL.llr(-1.0, 80.0) == pytest.approx(-8.0)

    # Halfway size (52px => weight 0.5): positive shrunk by 0.5; negative floored at 0.5.
    raw_pos = CAL.raw_llr(0.7)
    assert CAL.llr(0.7, 52.0) == pytest.approx(raw_pos * 0.5)
    raw_neg = CAL.raw_llr(0.1)
    assert CAL.llr(0.1, 30.0) == pytest.approx(raw_neg * 0.5)  # floor preserves fail-safe negative weight

    # NaN / Inf are neutral.
    assert CAL.llr(float("nan"), 90.0) == 0.0
    assert CAL.llr(float("inf"), 90.0) == 0.0


def test_decode_yunet_outputs_single_detection():
    outs = {}
    for s in (8, 16, 32):
        w, h = 64 // s, 64 // s
        n = w * h
        outs[f"cls_{s}"] = np.zeros((1, n, 1), dtype=np.float32)
        outs[f"obj_{s}"] = np.zeros((1, n, 1), dtype=np.float32)
        outs[f"bbox_{s}"] = np.zeros((1, n, 4), dtype=np.float32)
        outs[f"kps_{s}"] = np.zeros((1, n, 10), dtype=np.float32)
    # Place one strong detection at stride 16, row=1, col=2.
    idx = 1 * 4 + 2
    outs["cls_16"][0, idx, 0] = 0.9
    outs["obj_16"][0, idx, 0] = 0.9
    outs["bbox_16"][0, idx, :] = [0.5, 0.5, np.log(2.0), np.log(2.0)]
    dets = decode_yunet_outputs(outs, 64, 64, scale_x=2.0, scale_y=2.0, score_threshold=0.5)
    assert len(dets) == 1
    assert dets[0].score == pytest.approx(0.9)
    # center = (40, 24), w=h=32 in input -> x=24, y=8 -> scaled by 2 => (48, 16, 64, 64)
    assert dets[0].bbox == pytest.approx((48.0, 16.0, 64.0, 64.0))
