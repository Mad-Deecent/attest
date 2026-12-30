#!/usr/bin/env bash
# Download commercially permissive ONNX face models from a pinned opencv/opencv_zoo commit.
#   - YuNet detector (MIT): ~227 KB
#   - SFace recognizer (Apache-2.0): ~38.7 MB
set -euo pipefail
MODELS=${MODELS:-$HOME/.cache/attest-face-models}
COMMIT="48b10fa505aeb51fbd127fc60a5c660040e823b7"
BASE="https://media.githubusercontent.com/media/opencv/opencv_zoo/${COMMIT}"

mkdir -p "$MODELS"
cd "$MODELS"

get() {
  local src="$1"
  local dst="$2"
  if [ ! -e "$dst" ]; then
    echo "fetching $dst" >&2
    curl -fsSL "$BASE/$src" -o "$dst.part" && mv "$dst.part" "$dst"
  fi
}

get "models/face_detection_yunet/face_detection_yunet_2023mar.onnx" "face_detection_yunet_2023mar.onnx"
get "models/face_recognition_sface/face_recognition_sface_2021dec.onnx" "face_recognition_sface_2021dec.onnx"
ls -lh "$MODELS"
