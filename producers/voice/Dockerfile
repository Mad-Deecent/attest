FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src

RUN uv sync --frozen --no-dev \
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot \
    && mkdir -p /var/lib/attest-voice /var/cache/sherpa-onnx-models \
    && chown -R 65532:65532 /var/lib/attest-voice /var/cache/sherpa-onnx-models

ENV HOME=/tmp
USER 65532:65532

ENTRYPOINT ["/app/.venv/bin/attest-voice"]
CMD ["serve", "--watch"]
