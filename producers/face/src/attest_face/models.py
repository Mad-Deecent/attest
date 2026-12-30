"""ONNX Runtime wrappers for YuNet (MIT) detection and SFace (Apache-2.0) embedding.

onnxruntime is imported lazily so unit tests run cleanly without model files.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image

from .align import align_face_112

DETECTOR_FILE = "face_detection_yunet_2023mar.onnx"
RECOGNIZER_FILE = "face_recognition_sface_2021dec.onnx"
EMBEDDING_MODEL = RECOGNIZER_FILE.removesuffix(".onnx")

STRIDES = (8, 16, 32)


@dataclass(frozen=True)
class FaceDetection:
    bbox: tuple[float, float, float, float]  # x, y, w, h in source image pixels
    score: float
    landmarks: np.ndarray  # shape (5, 2) in source image pixels

    @property
    def min_side(self) -> float:
        return min(self.bbox[2], self.bbox[3])


def _nms(boxes: np.ndarray, scores: np.ndarray, iou_threshold: float) -> list[int]:
    if len(boxes) == 0:
        return []
    x1 = boxes[:, 0]
    y1 = boxes[:, 1]
    x2 = boxes[:, 0] + boxes[:, 2]
    y2 = boxes[:, 1] + boxes[:, 3]
    areas = np.maximum(0.0, boxes[:, 2]) * np.maximum(0.0, boxes[:, 3])
    order = scores.argsort()[::-1]
    keep: list[int] = []
    while order.size > 0:
        i = int(order[0])
        keep.append(i)
        if order.size == 1:
            break
        xx1 = np.maximum(x1[i], x1[order[1:]])
        yy1 = np.maximum(y1[i], y1[order[1:]])
        xx2 = np.minimum(x2[i], x2[order[1:]])
        yy2 = np.minimum(y2[i], y2[order[1:]])
        w = np.maximum(0.0, xx2 - xx1)
        h = np.maximum(0.0, yy2 - yy1)
        inter = w * h
        union = areas[i] + areas[order[1:]] - inter + 1e-9
        iou = inter / union
        order = order[1:][iou <= iou_threshold]
    return keep


def decode_yunet_outputs(
    outputs: dict[str, np.ndarray],
    input_w: int,
    input_h: int,
    scale_x: float,
    scale_y: float,
    *,
    score_threshold: float = 0.6,
    nms_threshold: float = 0.3,
) -> list[FaceDetection]:
    """Decode YuNet stride 8/16/32 head tensors into source-pixel detections."""
    boxes_list: list[np.ndarray] = []
    scores_list: list[np.ndarray] = []
    kps_list: list[np.ndarray] = []

    for stride in STRIDES:
        cls = outputs[f"cls_{stride}"].reshape(-1)
        obj = outputs[f"obj_{stride}"].reshape(-1)
        bbox = outputs[f"bbox_{stride}"].reshape(-1, 4)
        kps = outputs[f"kps_{stride}"].reshape(-1, 10)

        cols = input_w // stride
        rows = input_h // stride
        if cols * rows != cls.size:
            raise ValueError(f"unexpected YuNet output shape at stride {stride}: {cls.size} != {cols}*{rows}")

        scores = np.sqrt(np.clip(cls, 0.0, 1.0) * np.clip(obj, 0.0, 1.0))
        mask = scores >= score_threshold
        if not np.any(mask):
            continue

        idxs = np.nonzero(mask)[0]
        r = (idxs // cols).astype(np.float32)
        c = (idxs % cols).astype(np.float32)

        bb = bbox[idxs]
        cx = (c + bb[:, 0]) * stride
        cy = (r + bb[:, 1]) * stride
        w = np.exp(np.clip(bb[:, 2], -10.0, 10.0)) * stride
        h = np.exp(np.clip(bb[:, 3], -10.0, 10.0)) * stride
        x = (cx - 0.5 * w) * scale_x
        y = (cy - 0.5 * h) * scale_y
        w = w * scale_x
        h = h * scale_y

        kp = kps[idxs].reshape(-1, 5, 2).copy()
        kp[:, :, 0] = (c[:, None] + kp[:, :, 0]) * stride * scale_x
        kp[:, :, 1] = (r[:, None] + kp[:, :, 1]) * stride * scale_y

        boxes_list.append(np.stack([x, y, w, h], axis=1))
        scores_list.append(scores[idxs])
        kps_list.append(kp)

    if not boxes_list:
        return []

    all_boxes = np.concatenate(boxes_list, axis=0)
    all_scores = np.concatenate(scores_list, axis=0)
    all_kps = np.concatenate(kps_list, axis=0)

    keep = _nms(all_boxes, all_scores, nms_threshold)
    return [
        FaceDetection(
            bbox=(float(all_boxes[i, 0]), float(all_boxes[i, 1]), float(all_boxes[i, 2]), float(all_boxes[i, 3])),
            score=float(all_scores[i]),
            landmarks=np.ascontiguousarray(all_kps[i], dtype=np.float32),
        )
        for i in keep
    ]


class Models:
    def __init__(self, models_dir: str | Path, *, threads: int = 2, det_size: tuple[int, int] = (640, 640)):
        self.dir = Path(models_dir).expanduser()
        self.threads = threads
        self.det_size = det_size
        self._det: Any = None
        self._rec: Any = None

    def _path(self, name: str) -> str:
        p = self.dir / name
        if not p.exists():
            raise FileNotFoundError(f"model file missing: {p} (run scripts/download-models.sh)")
        return str(p)

    def _session(self, name: str) -> Any:
        import onnxruntime as ort

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = self.threads
        opts.inter_op_num_threads = 1
        return ort.InferenceSession(self._path(name), sess_options=opts, providers=["CPUExecutionProvider"])

    def _detector_input_size(self) -> tuple[int, int]:
        shape = self._det.get_inputs()[0].shape
        if len(shape) == 4 and isinstance(shape[2], int) and isinstance(shape[3], int):
            return int(shape[3]), int(shape[2])  # (width, height)
        return self.det_size

    def detect(self, image: Image.Image, *, score_threshold: float = 0.6) -> list[FaceDetection]:
        if self._det is None:
            self._det = self._session(DETECTOR_FILE)
        rgb = image.convert("RGB")
        orig_w, orig_h = rgb.size
        target_w, target_h = self._detector_input_size()

        # Letterbox/pad to the ONNX model's fixed spatial dimensions (e.g. 640x640)
        # while preserving aspect ratio.
        scale = min(target_w / orig_w, target_h / orig_h)
        new_w = max(1, min(target_w, int(round(orig_w * scale))))
        new_h = max(1, min(target_h, int(round(orig_h * scale))))

        resized = rgb.resize((new_w, new_h), Image.Resampling.BILINEAR)
        canvas = Image.new("RGB", (target_w, target_h), (0, 0, 0))
        canvas.paste(resized, (0, 0))
        bgr = np.asarray(canvas, dtype=np.float32)[:, :, ::-1]
        inp = np.ascontiguousarray(bgr.transpose(2, 0, 1)[None, :, :, :])

        in_name = self._det.get_inputs()[0].name
        out_names = [o.name for o in self._det.get_outputs()]
        raw = self._det.run(out_names, {in_name: inp})
        outputs = dict(zip(out_names, raw))
        dets = decode_yunet_outputs(
            outputs, target_w, target_h, orig_w / new_w, orig_h / new_h,
            score_threshold=score_threshold,
        )
        clamped: list[FaceDetection] = []
        for d in dets:
            x1 = max(0.0, min(float(orig_w), d.bbox[0]))
            y1 = max(0.0, min(float(orig_h), d.bbox[1]))
            x2 = max(0.0, min(float(orig_w), d.bbox[0] + d.bbox[2]))
            y2 = max(0.0, min(float(orig_h), d.bbox[1] + d.bbox[3]))
            if x2 <= x1 or y2 <= y1:
                continue
            clamped.append(FaceDetection((x1, y1, x2 - x1, y2 - y1), d.score, d.landmarks))
        return clamped

    def embed(self, image: Image.Image, detection: FaceDetection) -> np.ndarray:
        if self._rec is None:
            self._rec = self._session(RECOGNIZER_FILE)
        # OpenCV FaceRecognizerSF passes swapRB=true on BGR input, so the ONNX
        # model expects RGB channel order in [0, 255]. align_face_112 returns RGB.
        aligned_rgb = align_face_112(image, detection.landmarks)
        inp = np.ascontiguousarray(aligned_rgb.astype(np.float32).transpose(2, 0, 1)[None, :, :, :])
        in_name = self._rec.get_inputs()[0].name
        vec = np.asarray(self._rec.run(None, {in_name: inp})[0], dtype=np.float32).reshape(-1)
        return vec / (float(np.linalg.norm(vec)) + 1e-9)
