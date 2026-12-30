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


def test_models_detect_pads_rectangular_and_embed_keeps_rgb():
    from PIL import Image
    from attest_face.models import FaceDetection, Models

    class _IO:
        def __init__(self, name, shape):
            self.name = name
            self.shape = shape

    class _FakeDetSession:
        def __init__(self):
            self.seen_shapes = []

        def get_inputs(self):
            return [_IO("input", [1, 3, 64, 64])]

        def get_outputs(self):
            outs = []
            for s in (8, 16, 32):
                n = (64 // s) ** 2
                outs.extend([_IO(f"cls_{s}", [1, n, 1]), _IO(f"obj_{s}", [1, n, 1]),
                             _IO(f"bbox_{s}", [1, n, 4]), _IO(f"kps_{s}", [1, n, 10])])
            return outs

        def run(self, out_names, feed):
            arr = feed["input"]
            self.seen_shapes.append(arr.shape)
            return [np.zeros((1, (64 // int(name.split("_")[1])) ** 2, 4 if name.startswith("bbox") else 10 if name.startswith("kps") else 1), dtype=np.float32) for name in out_names]

    class _FakeRecSession:
        def __init__(self):
            self.seen_inputs = []

        def get_inputs(self):
            return [_IO("data", [1, 3, 112, 112])]

        def run(self, _out, feed):
            self.seen_inputs.append(feed["data"])
            return [np.ones((1, 128), dtype=np.float32)]

    m = Models("/unused")
    m._det = _FakeDetSession()
    m._rec = _FakeRecSession()

    for size in [(192, 108), (32, 24), (48, 96)]:
        assert m.detect(Image.new("RGB", size, (10, 20, 30))) == []
    assert m._det.seen_shapes == [(1, 3, 64, 64), (1, 3, 64, 64), (1, 3, 64, 64)]

    # Solid RGB=(200, 100, 50) must arrive in channel order R=200, G=100, B=50 (no swapRB reversal).
    kps = np.array([[38.3, 51.7], [73.5, 51.5], [56.0, 71.7], [41.5, 92.4], [70.7, 92.2]], dtype=np.float32)
    vec = m.embed(Image.new("RGB", (112, 112), (200, 100, 50)), FaceDetection((0, 0, 112, 112), 0.99, kps))
    assert vec.shape == (128,)
    center_rgb = m._rec.seen_inputs[0][0, :, 56, 56]
    assert np.allclose(center_rgb, [200.0, 100.0, 50.0])
