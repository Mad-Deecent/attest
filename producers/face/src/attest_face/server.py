"""HTTP server for event-triggered face inference and browser face enrollment.

Routes:
  GET    /healthz                      -> 204 No Content
  POST   /trigger                      -> authenticated JSON {"cameraId", "zone"?, "eventId"?}
  GET    /enroll | /face-enroll        -> {"minFacePx", "maxBodyBytes"}
  POST   /enroll | /face-enroll        -> raw image upload with Bearer enrollment ticket
  DELETE /enroll | /face-enroll        -> delete faceprint with Bearer deletion ticket
  OPTIONS /enroll | /face-enroll       -> CORS preflight for configured cors_origin
"""

from __future__ import annotations

import hmac
import json
import logging
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .attest_client import RedeemUnavailable
from .pipeline import FaceProcessor, decode_image
from .snapshot import SnapshotError, SnapshotSource, UnknownCameraError

log = logging.getLogger("attest_face.server")

MAX_TRIGGER_BODY = 64 * 1024
ENROLL_PATHS = ("/enroll", "/face-enroll")
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")


class TriggerService:
    def __init__(
        self,
        processor: FaceProcessor,
        snapshots: SnapshotSource,
        *,
        trigger_token: str,
        camera_zones: dict[str, str] | None = None,
        model_lock: threading.Lock | None = None,
        trigger_loopback_only: bool = False,
        cors_origin: str = "",
        max_enroll_body: int = 10 * 1024 * 1024,
        min_enroll_score: float = 0.7,
        min_enroll_face_px: float = 64.0,
        embedding_model: str = "",
        sync_callback: Callable[[], None] | None = None,
    ):
        if not trigger_token:
            raise ValueError("trigger_token is required")
        self.processor = processor
        self.snapshots = snapshots
        self.trigger_token = trigger_token
        self.camera_zones = dict(camera_zones or {})
        self._zones_lock = threading.Lock()
        self._lock = model_lock if model_lock is not None else threading.Lock()
        self.trigger_loopback_only = trigger_loopback_only
        self.cors_origin = cors_origin
        self.max_enroll_body = max_enroll_body
        self.min_enroll_score = min_enroll_score
        self.min_enroll_face_px = min_enroll_face_px
        self.embedding_model = embedding_model or processor.active_model or processor.cal.model
        self._sync_callback = sync_callback
        self._last_sync_attempt = 0.0
        self._sync_lock = threading.Lock()

    def set_camera_zones(self, zones: dict[str, str]) -> None:
        with self._zones_lock:
            self.camera_zones = dict(zones)

    def _zone_for(self, camera_id: str) -> str:
        with self._zones_lock:
            return self.camera_zones.get(camera_id, "")

    def _maybe_sync_unknown_camera(self) -> bool:
        if self._sync_callback is None:
            return False
        with self._sync_lock:
            now = time.monotonic()
            if now - self._last_sync_attempt < 5.0:
                return False
            self._last_sync_attempt = now
        try:
            self._sync_callback()
            return True
        except Exception as e:
            log.warning("on-demand camera sync failed: %s", type(e).__name__)
            return False

    def authorized(self, auth_header: str, token_header: str) -> bool:
        tok = token_header.strip()
        if not tok and auth_header.lower().startswith("bearer "):
            tok = auth_header[7:].strip()
        return bool(tok) and hmac.compare_digest(tok, self.trigger_token)

    def enroll_requirements(self) -> dict[str, Any]:
        return {"minFacePx": self.min_enroll_face_px, "maxBodyBytes": self.max_enroll_body}

    def handle_enroll(self, ticket: str, body: bytes) -> tuple[int, dict[str, Any]]:
        if not ticket:
            return 401, {"error": "missing face enrollment ticket"}
        if self.processor.attest is None:
            return 502, {"error": "face service is not configured to redeem tickets"}
        try:
            img = decode_image(body)
        except ValueError as e:
            return 415, {"error": str(e)}
        with self._lock:
            dets = self.processor.engine.detect(img, score_threshold=self.min_enroll_score)
            if not dets:
                return 422, {"error": "no face detected above threshold", "reason": "no_face"}
            if len(dets) > 1:
                return 422, {"error": f"expected 1 face, found {len(dets)}", "reason": "multiple_faces"}
            d = dets[0]
            if d.min_side < self.min_enroll_face_px:
                return 422, {
                    "error": f"face too small ({d.min_side:.0f}px < {self.min_enroll_face_px:.0f}px)",
                    "reason": "low_quality",
                }
            # Redeem ticket only after the photo passes every check.
            try:
                identity = self.processor.attest.redeem_face_ticket(ticket)
            except RedeemUnavailable as e:
                log.error("face ticket redemption failed: %s", e)
                return 502, {"error": "The face service could not verify your enrollment ticket with attest."}
            except OSError as e:
                log.error("face ticket redemption failed, attest unreachable: %s", e)
                return 502, {"error": "The face service could not reach attest. Please try again shortly."}
            if identity is None:
                return 401, {"error": "face enrollment ticket is invalid, used, or expired"}
            emb = self.processor.engine.embed(img, d)
            replaced = self.processor.store.get(identity) is not None
            self.processor.store.put(identity, emb, self.embedding_model, sample_count=1)
        log.info("enrolled face for an identity%s", " (replaced)" if replaced else "")
        return 201, {"identityId": identity, "samples": 1, "replaced": replaced}

    def handle_delete_face(self, ticket: str) -> tuple[int, dict[str, Any]]:
        if not ticket:
            return 401, {"error": "missing face deletion ticket"}
        if self.processor.attest is None:
            return 502, {"error": "face service is not configured to redeem tickets"}
        with self._lock:
            try:
                identity = self.processor.attest.redeem_face_deletion_ticket(ticket)
            except RedeemUnavailable as e:
                log.error("face deletion ticket redemption failed: %s", e)
                return 502, {"error": "The face service could not verify your deletion ticket with attest."}
            except OSError as e:
                log.error("face deletion ticket redemption failed, attest unreachable: %s", e)
                return 502, {"error": "The face service could not reach attest. Please try again shortly."}
            if identity is None:
                return 401, {"error": "face deletion ticket is invalid, used, or expired"}
            try:
                held = self.processor.store.delete(identity)
            except OSError as e:
                log.error("could not delete faceprint after attest released it: %s", e)
                return 500, {"error": "attest no longer lists your face, but deletion failed here. Please try again.", "deleted": False}
        return 200, {"identityId": identity, "deleted": True, "held": held}

    def handle_trigger(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        integration_id = str(payload.get("integrationId") or "").strip()
        camera_id = str(payload.get("cameraId") or "").strip()
        if not camera_id:
            return 400, {"error": "cameraId is required"}
        cam_key = f"{integration_id}/{camera_id}" if integration_id else camera_id
        event_id = str(payload.get("eventId") or uuid.uuid4().hex[:12]).strip()
        zone = str(payload.get("zone") or self._zone_for(cam_key) or "").strip()
        if not zone:
            return 400, {"error": "zone is required for camera"}

        try:
            jpeg = self.snapshots.fetch(cam_key)
        except UnknownCameraError:
            if not self._maybe_sync_unknown_camera():
                return 404, {"error": "camera is not configured"}
            try:
                jpeg = self.snapshots.fetch(cam_key)
            except UnknownCameraError:
                return 404, {"error": "camera is not configured"}
            except SnapshotError as e:
                log.warning("snapshot fetch failed: %s", e)
                return 502, {"error": "snapshot fetch failed"}
        except SnapshotError as e:
            log.warning("snapshot fetch failed: %s", e)
            return 502, {"error": "snapshot fetch failed"}

        with self._lock:
            try:
                res = self.processor.process_snapshot(cam_key, zone, event_id, jpeg)
            except ValueError as e:
                return 422, {"error": str(e)}
            except Exception as e:
                log.error("face inference failed for %s: %s", cam_key, type(e).__name__)
                return 500, {"error": "face inference failed"}
        return 200, res.to_json()


def make_handler(svc: TriggerService) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "attest-face"

        def log_message(self, fmt: str, *args: Any) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

        def _cors(self) -> None:
            origin = self.headers.get("Origin")
            if svc.cors_origin and origin == svc.cors_origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                self.send_header("Access-Control-Max-Age", "600")

        def _reply(self, status: int, body: dict[str, Any] | None) -> None:
            raw = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            self._cors()
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _enroll_ticket(self) -> str | None:
            origin = self.headers.get("Origin")
            if origin is not None and svc.cors_origin and origin != svc.cors_origin:
                self._reply(403, {"error": "origin not allowed"})
                return None
            if origin is not None and not svc.cors_origin:
                self._reply(403, {"error": "origin not allowed"})
                return None
            auth = self.headers.get("Authorization", "")
            return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

        def do_OPTIONS(self) -> None:
            if self.path not in ENROLL_PATHS:
                return self._reply(404, {"error": "not found"})
            origin = self.headers.get("Origin")
            if not svc.cors_origin or origin != svc.cors_origin:
                return self._reply(403, {"error": "origin not allowed"})
            self._reply(204, None)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                return self._reply(204, None)
            if self.path in ENROLL_PATHS:
                return self._reply(200, svc.enroll_requirements())
            self._reply(404, {"error": "not found"})

        def do_DELETE(self) -> None:
            if self.path not in ENROLL_PATHS:
                return self._reply(404, {"error": "not found"})
            ticket = self._enroll_ticket()
            if ticket is None:
                return
            self._reply(*svc.handle_delete_face(ticket))

        def do_POST(self) -> None:
            if self.path in ENROLL_PATHS:
                ticket = self._enroll_ticket()
                if ticket is None:
                    return
                try:
                    n = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._reply(411, {"error": "Content-Length required"})
                if n < 0 or n > svc.max_enroll_body:
                    return self._reply(413, {"error": "image too large"})
                self._reply(*svc.handle_enroll(ticket, self.rfile.read(n)))
                return

            if self.path != "/trigger":
                return self._reply(404, {"error": "not found"})
            if svc.trigger_loopback_only and self.client_address[0] not in LOOPBACK_HOSTS:
                return self._reply(403, {"error": "trigger endpoint is restricted to loopback"})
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
    log.info("attest-face listening on http://%s:%s (/trigger, /face-enroll)", host or "127.0.0.1", port)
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
