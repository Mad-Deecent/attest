"""Pure-NumPy 5-point Umeyama similarity alignment into SFace's 112x112 frame."""

from __future__ import annotations

import numpy as np
from PIL import Image

# Standard ArcFace / SFace 5-point reference landmarks in a 112x112 crop:
# right eye, left eye, nose tip, right mouth corner, left mouth corner.
REF_LANDMARKS_112 = np.array(
    [
        [38.2946, 51.6963],
        [73.5318, 51.5014],
        [56.0252, 71.7366],
        [41.5493, 92.3655],
        [70.7299, 92.2041],
    ],
    dtype=np.float64,
)


def estimate_similarity_transform(src: np.ndarray, dst: np.ndarray) -> np.ndarray:
    """Estimate the 2x3 least-squares similarity transform mapping ``src`` -> ``dst``.

    Uses Umeyama's (1991) SVD method so scale, rotation, and translation are
    recovered without reflection.
    """
    s = np.asarray(src, dtype=np.float64)
    d = np.asarray(dst, dtype=np.float64)
    if s.shape != d.shape or s.ndim != 2 or s.shape[1] != 2 or s.shape[0] < 2:
        raise ValueError("src and dst must have shape (N, 2) with N >= 2")

    s_mean = s.mean(axis=0)
    d_mean = d.mean(axis=0)
    s_c = s - s_mean
    d_c = d - d_mean

    var_s = float(np.sum(s_c * s_c) / s.shape[0])
    if var_s <= 1e-12:
        raise ValueError("degenerate source landmarks")

    cov = (d_c.T @ s_c) / s.shape[0]
    u, singular_vals, vt = np.linalg.svd(cov)

    sign = np.ones(2, dtype=np.float64)
    if np.linalg.det(u) * np.linalg.det(vt) < 0:
        sign[-1] = -1.0

    rot = u @ np.diag(sign) @ vt
    scale = float(np.sum(singular_vals * sign) / var_s)
    if scale <= 1e-12:
        raise ValueError("degenerate scale in similarity transform")

    t = d_mean - scale * (rot @ s_mean)
    m = np.zeros((2, 3), dtype=np.float64)
    m[:, :2] = scale * rot
    m[:, 2] = t
    return m


def apply_transform(m: np.ndarray, pts: np.ndarray) -> np.ndarray:
    p = np.asarray(pts, dtype=np.float64)
    return (p @ m[:, :2].T) + m[:, 2]


def align_face_112(image: Image.Image | np.ndarray, landmarks: np.ndarray) -> np.ndarray:
    """Warp an RGB image so the 5 facial ``landmarks`` match ``REF_LANDMARKS_112``.

    Returns a contiguous ``(112, 112, 3)`` ``uint8`` RGB numpy array.
    """
    pil = image if isinstance(image, Image.Image) else Image.fromarray(np.asarray(image, dtype=np.uint8))
    if pil.mode != "RGB":
        pil = pil.convert("RGB")

    # PIL AFFINE expects destination (112x112) -> source (image) coefficients.
    dst_to_src = estimate_similarity_transform(REF_LANDMARKS_112, landmarks)
    a, b, c = float(dst_to_src[0, 0]), float(dst_to_src[0, 1]), float(dst_to_src[0, 2])
    d, e, f = float(dst_to_src[1, 0]), float(dst_to_src[1, 1]), float(dst_to_src[1, 2])
    warped = pil.transform((112, 112), Image.Transform.AFFINE, data=(a, b, c, d, e, f), resample=Image.Resampling.BILINEAR)
    return np.ascontiguousarray(np.asarray(warped, dtype=np.uint8))
