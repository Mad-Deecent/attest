import numpy as np
import pytest
from PIL import Image

from attest_face.align import (
    REF_LANDMARKS_112,
    align_face_112,
    apply_transform,
    estimate_similarity_transform,
)


def test_similarity_transform_recovers_rotation_scale_translation():
    theta = np.deg2rad(27.0)
    scale = 1.85
    rot = np.array([[np.cos(theta), -np.sin(theta)], [np.sin(theta), np.cos(theta)]])
    trans = np.array([42.5, -19.25])
    src = (REF_LANDMARKS_112 @ rot.T) * scale + trans

    m = estimate_similarity_transform(src, REF_LANDMARKS_112)
    recovered = apply_transform(m, src)
    assert np.allclose(recovered, REF_LANDMARKS_112, atol=1e-6)


def test_similarity_transform_rejects_degenerate_points():
    pts = np.ones((5, 2), dtype=np.float64)
    with pytest.raises(ValueError, match="degenerate"):
        estimate_similarity_transform(pts, REF_LANDMARKS_112)


def test_align_face_112_output_shape_and_dtype():
    img = Image.new("RGB", (320, 240), (100, 150, 200))
    landmarks = REF_LANDMARKS_112 * 1.5 + np.array([30.0, 20.0])
    crop = align_face_112(img, landmarks)
    assert crop.shape == (112, 112, 3)
    assert crop.dtype == np.uint8
