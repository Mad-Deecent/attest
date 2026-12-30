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
import re
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .attest_client import RedeemUnavailable
from .pipeline import FaceProcessor, crop_head_and_shoulders, decode_image
from .snapshot import SnapshotError, SnapshotSource, UnknownCameraError

log = logging.getLogger("attest_face.server")

MAX_TRIGGER_BODY = 64 * 1024
ENROLL_PATHS = ("/enroll", "/face-enroll")
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RESERVED_IDS = frozenset({"__meta__", "_v", "prints", "merges", "pendingDeletes"})


def _valid_id(val: str) -> bool:
    return bool(val) and val not in _RESERVED_IDS and bool(_SAFE_ID_RE.match(val))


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
            if self.processor.blob_store is not None:
                crop = crop_head_and_shoulders(img, d)
                self.processor.store.add_sample(
                    identity,
                    emb,
                    self.embedding_model,
                    status="known",
                    crop_bytes=crop,
                    blob_store=self.processor.blob_store,
                    face_px=d.min_side,
                    score=d.score,
                    zone="enroll",
                    max_refs=self.processor.max_refs_per_identity,
                    dedupe_cosine=self.processor.ref_dedupe_cosine,
                    cooldown_seconds=self.processor.ref_cooldown_seconds,
                )
            else:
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
                held = self.processor.store.delete(identity, blob_store=self.processor.blob_store)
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

    def handle_admin_get_crop(self, identity_id: str, ref_id: str = "") -> tuple[int, bytes | dict[str, Any]]:
        if not _valid_id(identity_id) or (ref_id and not _SAFE_ID_RE.match(ref_id)):
            return 400, {"error": "invalid id"}
        if self.processor.blob_store is None:
            return 404, {"error": "crop storage is not enabled"}
        refs = self.processor.store.list_refs(identity_id)
        if not refs:
            return 404, {"error": "no crops found"}
        target = next((r for r in refs if r.ref_id == ref_id), None) if ref_id else refs[0]
        if target is None or not target.blob_key:
            return 404, {"error": "crop not found"}
        data = self.processor.blob_store.get(target.blob_key)
        if data is None:
            return 404, {"error": "crop blob missing"}
        return 200, data

    def handle_admin_list_refs(self, identity_id: str) -> tuple[int, dict[str, Any]]:
        if not _valid_id(identity_id):
            return 400, {"error": "invalid id"}
        refs = self.processor.store.list_refs(identity_id)
        if refs is None:
            return 404, {"error": "identity not found"}
        return 200, {"refs": [r.to_meta() for r in refs]}

    def handle_admin_merge(self, source_id: str, target_id: str) -> tuple[int, dict[str, Any]]:
        if not _valid_id(source_id) or not _valid_id(target_id) or source_id == target_id:
            return 400, {"error": "invalid sourceId or targetId"}
        try:
            with self._lock:
                res = self.processor.store.merge(
                    source_id,
                    target_id,
                    blob_store=self.processor.blob_store,
                    max_refs=self.processor.max_refs_per_identity,
                )
        except ValueError as e:
            return 409, {"error": str(e)}
        except OSError as e:
            log.error("merge failed for %s -> %s: %s", source_id, target_id, e)
            return 500, {"error": "merge cleanup failed; retry to finish removing old crops"}
        if res is None:
            return 404, {"error": "source identity not found", "code": "identity_not_found"}
        primary_ref, total = res
        return 200, {"primaryRef": primary_ref or "", "snapshotCount": total}

    def handle_admin_delete(self, identity_id: str) -> tuple[int, dict[str, Any]]:
        if not _valid_id(identity_id):
            return 400, {"error": "invalid id"}
        try:
            with self._lock:
                deleted = self.processor.store.delete(identity_id, blob_store=self.processor.blob_store)
        except OSError as e:
            log.error("delete failed for %s: %s", identity_id, e)
            return 500, {"error": "could not remove stored crops; retry deletion"}
        if not deleted:
            return 404, {"error": "identity not found", "code": "identity_not_found"}
        return 200, {"deleted": True}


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

        def _require_admin(self) -> bool:
            if self.client_address[0] not in LOOPBACK_HOSTS:
                self._reply(403, {"error": "admin endpoint is restricted to loopback"})
                return False
            if not svc.authorized(self.headers.get("Authorization", ""), self.headers.get("X-Face-Trigger-Token", "")):
                self._reply(401, {"error": "missing or invalid token"})
                return False
            return True

        def _reply_jpeg(self, data: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "private, max-age=30")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/healthz":
                return self._reply(204, None)
            if path in ENROLL_PATHS:
                return self._reply(200, svc.enroll_requirements())
            if path.startswith("/admin/crops/"):
                if not self._require_admin():
                    return
                parts = [urllib.parse.unquote(p) for p in path[len("/admin/crops/"):].split("/") if p]
                if len(parts) not in (1, 2):
                    return self._reply(404, {"error": "not found"})
                status, payload = svc.handle_admin_get_crop(parts[0], parts[1] if len(parts) == 2 else "")
                if status == 200 and isinstance(payload, bytes):
                    return self._reply_jpeg(payload)
                return self._reply(status, payload if isinstance(payload, dict) else {"error": "not found"})
            if path.startswith("/admin/identities/") and path.endswith("/refs"):
                if not self._require_admin():
                    return
                ident_id = urllib.parse.unquote(path[len("/admin/identities/"):-len("/refs")])
                return self._reply(*svc.handle_admin_list_refs(ident_id))
            self._reply(404, {"error": "not found"})

        def do_DELETE(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/admin/identities/"):
                if not self._require_admin():
                    return
                ident_id = urllib.parse.unquote(path[len("/admin/identities/"):])
                return self._reply(*svc.handle_admin_delete(ident_id))
            if path not in ENROLL_PATHS:
                return self._reply(404, {"error": "not found"})
            ticket = self._enroll_ticket()
            if ticket is None:
                return
            self._reply(*svc.handle_delete_face(ticket))

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/admin/identities/merge":
                if not self._require_admin():
                    return
                try:
                    n = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._reply(411, {"error": "Content-Length required"})
                if n < 0 or n > MAX_TRIGGER_BODY:
                    return self._reply(413, {"error": "request body too large"})
                try:
                    body = json.loads(self.rfile.read(n))
                except ValueError:
                    return self._reply(400, {"error": "invalid JSON"})
                if not isinstance(body, dict):
                    return self._reply(400, {"error": "JSON object required"})
                return self._reply(*svc.handle_admin_merge(str(body.get("sourceId") or ""), str(body.get("targetId") or "")))
            if path in ENROLL_PATHS:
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
