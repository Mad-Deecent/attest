"""HTTP trigger server for event-triggered CPU face recognition.

Routes:
  GET  /healthz   -> 204 No Content
  POST /trigger   -> authenticated JSON {"cameraId": "...", "zone"?: "...", "eventId"?: "..."}
"""

from __future__ import annotations

import hmac
import json
import logging
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .pipeline import FaceProcessor
from .snapshot import SnapshotError, SnapshotSource, UnknownCameraError

log = logging.getLogger("attest_face.server")

MAX_TRIGGER_BODY = 64 * 1024


class TriggerService:
    def __init__(
        self,
        processor: FaceProcessor,
        snapshots: SnapshotSource,
        *,
        trigger_token: str,
        camera_zones: dict[str, str] | None = None,
        model_lock: threading.Lock | None = None,
    ):
        if not trigger_token:
            raise ValueError("trigger_token is required")
        self.processor = processor
        self.snapshots = snapshots
        self.trigger_token = trigger_token
        self.camera_zones = dict(camera_zones or {})
        self._lock = model_lock if model_lock is not None else threading.Lock()

    def authorized(self, auth_header: str, token_header: str) -> bool:
        tok = token_header.strip()
        if not tok and auth_header.lower().startswith("bearer "):
            tok = auth_header[7:].strip()
        return bool(tok) and hmac.compare_digest(tok, self.trigger_token)

    def handle_trigger(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        camera_id = str(payload.get("cameraId") or "").strip()
        if not camera_id:
            return 400, {"error": "cameraId is required"}
        event_id = str(payload.get("eventId") or uuid.uuid4().hex[:12]).strip()
        zone = str(payload.get("zone") or self.camera_zones.get(camera_id) or "").strip()
        if not zone:
            return 400, {"error": "zone is required for camera"}

        try:
            jpeg = self.snapshots.fetch(camera_id)
        except UnknownCameraError:
            return 404, {"error": "camera is not configured"}
        except SnapshotError as e:
            log.warning("snapshot fetch failed: %s", e)
            return 502, {"error": "snapshot fetch failed"}

        with self._lock:
            try:
                res = self.processor.process_snapshot(camera_id, zone, event_id, jpeg)
            except ValueError as e:
                return 422, {"error": str(e)}
            except Exception as e:
                log.error("face inference failed for %s: %s", camera_id, type(e).__name__)
                return 500, {"error": "face inference failed"}
        return 200, res.to_json()


def make_handler(svc: TriggerService) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "attest-face"

        def log_message(self, fmt: str, *args: Any) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

        def _reply(self, status: int, body: dict[str, Any] | None) -> None:
            raw = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                return self._reply(204, None)
            self._reply(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/trigger":
                return self._reply(404, {"error": "not found"})
            if not svc.authorized(self.headers.get("Authorization", ""), self.headers.get("X-Face-Trigger-Token", "")):
                return self._reply(401, {"error": "missing or invalid trigger token"})
            try:
                n = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._reply(411, {"error": "Content-Length required"})
            if n < 0 or n > MAX_TRIGGER_BODY:
                return self._reply(413, {"error": "request body too large"})
            try:
                payload = json.loads(self.rfile.read(n))
            except ValueError:
                return self._reply(400, {"error": "invalid JSON"})
            if not isinstance(payload, dict):
                return self._reply(400, {"error": "JSON object required"})
            self._reply(*svc.handle_trigger(payload))

    return Handler


class DrainingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that tracks accepted requests and drains them with a bounded timeout."""

    # Use daemon_threads=True and block_on_close=False so server_close() never
    # overrides wait_drained(timeout=...) by joining wedged handlers forever.
    daemon_threads = True
    block_on_close = False

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], *, request_timeout: float = 30.0):
        self._drain_lock = threading.Lock()
        self._drain_cond = threading.Condition(self._drain_lock)
        self._draining = False
        self._in_flight = 0
        self._request_timeout = request_timeout
        super().__init__(server_address, handler_cls)

    def process_request(self, request: Any, client_address: Any) -> None:
        with self._drain_lock:
            if self._draining:
                self.shutdown_request(request)
                return
            self._in_flight += 1
        try:
            request.settimeout(self._request_timeout)
        except OSError:
            pass
        try:
            super().process_request(request, client_address)
        except Exception:
            with self._drain_lock:
                self._in_flight -= 1
                if self._in_flight == 0:
                    self._drain_cond.notify_all()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._drain_lock:
                self._in_flight -= 1
                if self._in_flight == 0:
                    self._drain_cond.notify_all()

    def begin_drain(self) -> None:
        with self._drain_lock:
            self._draining = True

    def wait_drained(self, timeout: float = 15.0) -> bool:
        import time

        deadline = time.monotonic() + timeout
        with self._drain_cond:
            while self._in_flight > 0:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._drain_cond.wait(timeout=left)
            return True


def serve(
    svc: TriggerService,
    listen: str,
    stop_event: threading.Event | None = None,
    *,
    drain_timeout: float = 15.0,
) -> None:
    host, _, port = listen.rpartition(":")
    httpd = DrainingHTTPServer((host or "127.0.0.1", int(port)), make_handler(svc))
    log.info("attest-face trigger server listening on http://%s:%s/trigger", host or "127.0.0.1", port)
    if stop_event is not None:
        def _watch_stop() -> None:
            stop_event.wait()
            httpd.begin_drain()
            httpd.shutdown()
        threading.Thread(target=_watch_stop, name="face-shutdown", daemon=True).start()
    try:
        httpd.serve_forever()
    finally:
        httpd.begin_drain()
        if not httpd.wait_drained(timeout=drain_timeout):
            log.warning("shutdown drain timed out after %.1fs; closing listener socket", drain_timeout)
        httpd.server_close()
