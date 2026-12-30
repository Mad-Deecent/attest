FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/models \
    && curl -fsSL "https://github.com/k2-fsa/sherpa-onnx/releases/download/asr-models/silero_vad.onnx" -o /opt/models/silero_vad.onnx \
    && curl -fsSL "https://github.com/k2-fsa/sherpa-onnx/releases/download/speaker-recongition-models/3dspeaker_speech_eres2net_sv_en_voxceleb_16k.onnx" -o /opt/models/3dspeaker_speech_eres2net_sv_en_voxceleb_16k.onnx \
    && chmod 0644 /opt/models/*.onnx

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src

RUN uv sync --frozen --no-dev \
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot \
    && mkdir -p /var/lib/attest-voice \
    && chown -R 65532:65532 /var/lib/attest-voice

ENV HOME=/tmp
USER 65532:65532

# Mount config JSON at /etc/attest-voice/config.json (see attest-voice.example.json)
# or override CMD with ["-c", "/path/to/config.json", ...].
# Permissive ONNX weights (Silero VAD MIT, 3D-Speaker ERes2Net Apache-2.0) are baked into /opt/models.
ENTRYPOINT ["/app/.venv/bin/attest-voice"]
CMD ["-c", "/etc/attest-voice/config.json", "serve", "--watch"]
