import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from attest_face.attest_client import Attest, StaticToken
from attest_face.calibration import Calibration
from attest_face.pipeline import FaceProcessor
from attest_face.server import TriggerService, serve
from attest_face.snapshot import AllowlistedSnapshotSource, CameraTarget, SnapshotError, UnknownCameraError
from attest_face.store import Store

from .fakes import FakeAttest, FakeFaceEngine, FakeSnapshotSource, make_det, make_jpeg

CAL = Calibration(id="cal-face", a=10.0, b=-5.0, bound=8.0, model="fake-face")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_trigger_server_auth_ssrf_guard_and_shutdown(tmp_path):
    fake = FakeAttest()
    store = Store(tmp_path)
    snaps = FakeSnapshotSource({"cam-living": make_jpeg()})
    proc = FaceProcessor(FakeFaceEngine([make_det()]), store, CAL, attest=Attest(fake.url, StaticToken("face-token")))
    svc = TriggerService(proc, snaps, trigger_token="trig-secret", camera_zones={"cam-living": "living-room"})

    port = _free_port()
    stop = threading.Event()
    th = threading.Thread(target=serve, args=(svc, f"127.0.0.1:{port}"), kwargs={"stop_event": stop}, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 2.0
        while True:
            try:
                with urllib.request.urlopen(f"{base}/healthz", timeout=1) as r:
                    assert r.status == 204
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

        def post_trigger(body: dict, token: str = ""):
            hdrs = {"Content-Type": "application/json"}
            if token:
                hdrs["Authorization"] = f"Bearer {token}"
            req = urllib.request.Request(f"{base}/trigger", data=json.dumps(body).encode(), headers=hdrs, method="POST")
            return urllib.request.urlopen(req, timeout=2)

        # Missing or wrong bearer token -> 401.
        with pytest.raises(urllib.error.HTTPError) as exc:
            post_trigger({"cameraId": "cam-living"}, token="wrong")
        assert exc.value.code == 401

        # Unknown camera -> 404 (never fetches arbitrary URLs).
        with pytest.raises(urllib.error.HTTPError) as exc:
            post_trigger({"cameraId": "http://169.254.169.254/latest", "zone": "evil"}, token="trig-secret")
        assert exc.value.code == 404

        # Valid trigger -> fetches allowlisted snapshot and posts face evidence.
        with post_trigger({"cameraId": "cam-living", "eventId": "ev-9"}, token="trig-secret") as r:
            assert r.status == 200
            data = json.loads(r.read())
        assert data == {
            "cameraId": "cam-living",
            "zone": "living-room",
            "eventId": "ev-9",
            "facesDetected": 1,
            "evidencePosted": 1,
            "subjects": ["face/cam-living/ev-9/0"],
        }
        assert snaps.calls == ["http://169.254.169.254/latest", "cam-living"]
        assert fake.requests[-1][1]["subject"] == {"key": "face/cam-living/ev-9/0", "zone": "living-room"}

        # Graceful shutdown via stop_event.
        stop.set()
        th.join(timeout=2.0)
        assert not th.is_alive()
    finally:
        stop.set()
        fake.close()


def test_allowlisted_snapshot_source_blocks_redirects_and_oversize():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/evil")
                self.end_headers()
                return
            if self.path == "/big":
                data = b"x" * 8192
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if self.path == "/ok":
                data = make_jpeg()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        src = AllowlistedSnapshotSource(
            {
                "redir": CameraTarget("redir", "z", f"http://127.0.0.1:{port}/redirect", api_key="secret-key"),
                "big": CameraTarget("big", "z", f"http://127.0.0.1:{port}/big"),
                "ok": CameraTarget("ok", "z", f"http://127.0.0.1:{port}/ok"),
            },
            max_bytes=4096,
        )
        with pytest.raises(UnknownCameraError):
            src.fetch("missing")
        with pytest.raises(SnapshotError, match="redirect"):
            src.fetch("redir")
        with pytest.raises(SnapshotError, match="byte limit"):
            src.fetch("big")
        assert src.fetch("ok")[:2] == b"\xff\xd8"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_trigger_server_drains_in_flight_request_before_shutdown(tmp_path):
    fake = FakeAttest()
    store = Store(tmp_path)
    in_flight = threading.Event()
    release = threading.Event()
    completed = threading.Event()

    class GatedEngine(FakeFaceEngine):
        def detect(self, image, *, score_threshold=0.6):
            in_flight.set()
            release.wait(5.0)
            return super().detect(image, score_threshold=score_threshold)

    snaps = FakeSnapshotSource({"cam-living": make_jpeg()})
    proc = FaceProcessor(GatedEngine([make_det()]), store, CAL, attest=Attest(fake.url, StaticToken("face-token")))
    svc = TriggerService(proc, snaps, trigger_token="trig-secret", camera_zones={"cam-living": "living-room"})

    port = _free_port()
    stop = threading.Event()
    serve_done = threading.Event()

    def run_serve():
        serve(svc, f"127.0.0.1:{port}", stop_event=stop, drain_timeout=3.0)
        serve_done.set()

    th = threading.Thread(target=run_serve, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 2.0
        while True:
            try:
                with urllib.request.urlopen(f"{base}/healthz", timeout=1) as r:
                    assert r.status == 204
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

        client_status: list[int] = []

        def send_req():
            req = urllib.request.Request(
                f"{base}/trigger",
                data=json.dumps({"cameraId": "cam-living", "eventId": "drain-1"}).encode(),
                headers={"Content-Type": "application/json", "Authorization": "Bearer trig-secret"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                client_status.append(r.status)
            completed.set()

        req_th = threading.Thread(target=send_req)
        req_th.start()
        assert in_flight.wait(2.0)

        # Trigger shutdown while inference is still running: serve() MUST wait.
        stop.set()
        assert not serve_done.wait(0.25), "serve() returned while trigger request was still in flight"

        release.set()
        assert completed.wait(2.0)
        assert serve_done.wait(2.0)
        req_th.join(timeout=2.0)
        assert client_status == [200]
    finally:
        release.set()
        stop.set()
        fake.close()


def test_trigger_server_drain_timeout_bounds_shutdown(tmp_path):
    fake = FakeAttest()
    store = Store(tmp_path)
    in_flight = threading.Event()
    release = threading.Event()

    class StuckEngine(FakeFaceEngine):
        def detect(self, image, *, score_threshold=0.6):
            in_flight.set()
            release.wait(5.0)
            return super().detect(image, score_threshold=score_threshold)

    snaps = FakeSnapshotSource({"cam-living": make_jpeg()})
    proc = FaceProcessor(StuckEngine([make_det()]), store, CAL, attest=Attest(fake.url, StaticToken("face-token")))
    svc = TriggerService(proc, snaps, trigger_token="trig-secret", camera_zones={"cam-living": "living-room"})

    port = _free_port()
    stop = threading.Event()
    serve_done = threading.Event()

    def run_serve():
        serve(svc, f"127.0.0.1:{port}", stop_event=stop, drain_timeout=0.15)
        serve_done.set()

    threading.Thread(target=run_serve, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 2.0
        while True:
            try:
                with urllib.request.urlopen(f"{base}/healthz", timeout=1) as r:
                    assert r.status == 204
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

        def send_stuck():
            req = urllib.request.Request(
                f"{base}/trigger",
                data=json.dumps({"cameraId": "cam-living", "eventId": "stuck-1"}).encode(),
                headers={"Content-Type": "application/json", "Authorization": "Bearer trig-secret"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=3).read()
            except Exception:
                pass

        threading.Thread(target=send_stuck, daemon=True).start()
        assert in_flight.wait(2.0)

        t0 = time.monotonic()
        stop.set()
        assert serve_done.wait(1.5), "serve() hung past drain_timeout"
        assert time.monotonic() - t0 < 1.5
    finally:
        release.set()
        stop.set()
        fake.close()
