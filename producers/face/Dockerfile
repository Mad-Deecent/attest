FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/models \
    && curl -fsSL "https://media.githubusercontent.com/media/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_detection_yunet/face_detection_yunet_2023mar.onnx" -o /opt/models/face_detection_yunet_2023mar.onnx \
    && curl -fsSL "https://media.githubusercontent.com/media/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_recognition_sface/face_recognition_sface_2021dec.onnx" -o /opt/models/face_recognition_sface_2021dec.onnx \
    && chmod 0644 /opt/models/*.onnx

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src

RUN uv sync --frozen --no-dev \
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot \
    && mkdir -p /var/lib/attest-face \
    && chown -R 65532:65532 /var/lib/attest-face

ENV HOME=/tmp
USER 65532:65532

# Mount config JSON at /etc/attest-face/config.json (see attest-face.example.json)
# or override CMD with ["-c", "/path/to/config.json", ...].
# Permissive ONNX weights (YuNet MIT, SFace Apache-2.0) are baked into /opt/models.
ENTRYPOINT ["/app/.venv/bin/attest-face"]
CMD ["-c", "/etc/attest-face/config.json", "serve"]
