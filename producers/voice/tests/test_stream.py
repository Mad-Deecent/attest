from __future__ import annotations

import socket
import threading
import time
import urllib.request
import wave
from http.server import ThreadingHTTPServer

import av

import numpy as np
import pytest

from attest_voice.attest_client import Attest, StaticToken
from attest_voice.audio import SAMPLE_RATE
from attest_voice.calibration import Calibration
from attest_voice.config import Config
from attest_voice.server import EnrollService, make_handler
from attest_voice.store import Store
from attest_voice.stream import LiveVoiceTracker, StreamSupervisor, StreamTarget, iter_audio_chunks, redact_url

from .fakes import FakeAttest, FakeEngine

CAL = Calibration(id="cal-live", a=10.0, b=-5.0, model="fake")


def tone(seconds: float, amp: float) -> np.ndarray:
    return np.full(int(round(seconds * SAMPLE_RATE)), amp, dtype=np.float32)


def test_redact_url_strips_tokens_and_credentials():
    assert redact_url("rtsps://user:pass@192.0.2.10:7441/secret-token?x=1#frag") == "rtsps://192.0.2.10:7441/[redacted]"
    assert redact_url("rtsp://go2rtc:8554/living-room") == "rtsp://go2rtc:8554/[redacted]"
    assert redact_url("rtsps://[::1]:7441/abc") == "rtsps://[::1]:7441/[redacted]"
    assert redact_url("not-a-url") == "[redacted]"
    assert redact_url("") == "[redacted]"


def test_live_voice_tracker_emits_updates_retires_and_rolls_over(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        events: list[dict] = []
        tracker = LiveVoiceTracker(
            "cam-living", "living-room", CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            ttl=60.0, emit=events.append,
            silence_retire_seconds=1.0, emit_interval_seconds=0.5,
            min_emit_seconds=0.5, max_utterance_seconds=2.5,
        )

        # Empty store: emits empty candidates ("heard someone, matched nobody").
        tracker.process_chunk(tone(0.6, 0.2))
        ev1 = [b for p, b, _ in fake.requests if p == "/v1/evidence"]
        assert len(ev1) == 1
        assert ev1[0]["subject"] == {"key": "voice/cam-living/1", "zone": "living-room"}
        assert ev1[0]["modality"] == "voice"
        assert ev1[0]["candidates"] == []

        # Enroll live without restarting tracker -> next emission includes owner.
        store.put("owner", np.array([1.0, 0.0], np.float32), "fake", 20.0)
        tracker.process_chunk(tone(0.6, 0.2))
        ev2 = [b for p, b, _ in fake.requests if p == "/v1/evidence"]
        assert len(ev2) == 2
        assert ev2[1]["candidates"][0]["identityId"] == "owner"
        assert ev2[1]["candidates"][0]["llr"] > 0

        # Delete live -> next emission returns empty candidates again.
        store.delete("owner")
        tracker.process_chunk(tone(0.6, 0.2))
        ev3 = [b for p, b, _ in fake.requests if p == "/v1/evidence"]
        assert ev3[-1]["candidates"] == []

        # Exceed max_utterance_seconds (2.5s) -> retires /1 and rolls to /2.
        tracker.process_chunk(tone(1.0, 0.2))
        retired = [b["subject"] for p, b, _ in fake.requests if p == "/v1/retirements"]
        assert retired == ["voice/cam-living/1"]
        assert tracker.current_subject == "voice/cam-living/2"

        # New speech then silence retires /2.
        tracker.process_chunk(tone(0.6, -0.2))
        tracker.process_chunk(tone(0.5, 0.0))
        tracker.process_chunk(tone(0.5, 0.0))
        retired = [b["subject"] for p, b, _ in fake.requests if p == "/v1/retirements"]
        assert retired == ["voice/cam-living/1", "voice/cam-living/2"]
    finally:
        fake.close()


def test_live_voice_tracker_dry_run_and_close(tmp_path):
    store = Store(tmp_path)
    events: list[dict] = []
    tracker = LiveVoiceTracker(
        "cam-1", "kitchen", CAL, store, FakeEngine(),
        attest=None, emit=events.append,
        min_emit_seconds=0.5, emit_interval_seconds=0.5, silence_retire_seconds=10.0,
    )
    tracker.process_chunk(tone(0.6, 0.2))
    tracker.close()
    assert [e["type"] for e in events] == ["evidence", "retired"]
    assert events[0]["sent"] is False
    assert events[1]["subject"] == "voice/cam-1/1"


def test_iter_audio_chunks_resamples_wav(tmp_path):
    wav_path = tmp_path / "stereo_8k.wav"
    sr = 8000
    n = sr * 2  # 2 seconds
    pcm = (np.sin(2 * np.pi * 440 * np.arange(n) / sr) * 16000).astype(np.int16)
    stereo = np.column_stack([pcm, pcm]).reshape(-1)
    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(stereo.tobytes())

    chunks = list(iter_audio_chunks(str(wav_path), chunk_seconds=0.5))
    assert len(chunks) == 4
    assert all(c.dtype == np.float32 and c.shape == (SAMPLE_RATE // 2,) for c in chunks)

    stop = threading.Event()
    stop.set()
    assert list(iter_audio_chunks(str(wav_path), chunk_seconds=0.5, stop_event=stop)) == []


def test_stream_supervisor_sync_reconcile_and_stop(tmp_path):
    fake = FakeAttest(streams=[
        {"integrationId": "protect", "cameraId": "cam-a", "zone": "living-room", "url": "rtsp://example.invalid/a"},
    ])
    try:
        store = Store(tmp_path)
        got_chunks = threading.Event()

        def fake_source(target: StreamTarget, stop_event: threading.Event):
            yield tone(0.6, 0.2)
            got_chunks.set()
            stop_event.wait(5.0)

        sup = StreamSupervisor(
            CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            min_emit_seconds=0.5, emit_interval_seconds=0.5,
            chunk_source=fake_source,
            initial_backoff=0.05,
        )
        sup.start(sync_from_attest=True)
        assert got_chunks.wait(2.0)
        assert sup.active_camera_ids() == ["protect/cam-a"]

        # Removing cam-a from attest and syncing retires it cleanly.
        fake.streams.clear()
        sup.sync_once()
        assert sup.active_camera_ids() == []
        sup.stop()

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if any(p == "/v1/retirements" and b["subject"] == "voice/protect/cam-a/1/1" for p, b, _ in fake.requests):
                break
            time.sleep(0.02)
        assert any(p == "/v1/retirements" and b["subject"] == "voice/protect/cam-a/1/1" for p, b, _ in fake.requests)
    finally:
        fake.close()


def test_stream_supervisor_namespaces_integrations_and_serializes_replacement(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        events: list[dict] = []
        order: list[str] = []
        gate = threading.Event()

        def source(target: StreamTarget, stop_event: threading.Event):
            order.append(f"start:{target.worker_key}:{target.zone}")
            yield tone(0.6, 0.2)
            if target.zone == "old-zone":
                gate.set()
            stop_event.wait(5.0)
            order.append(f"stop:{target.worker_key}:{target.zone}")

        sup = StreamSupervisor(
            CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            min_emit_seconds=0.5, emit_interval_seconds=0.5,
            chunk_source=source, emit=events.append,
        )
        t1 = StreamTarget("cam-1", "old-zone", "rtsp://example.invalid/1", integration_id="int-a")
        t2 = StreamTarget("cam-1", "other", "rtsp://example.invalid/2", integration_id="int-b")
        sup.reconcile([t1, t2])
        assert gate.wait(2.0)
        assert sup.active_camera_ids() == ["int-a/cam-1", "int-b/cam-1"]

        # Replacing int-a/cam-1 must stop+retire generation 1 BEFORE starting generation 2.
        t1_new = StreamTarget("cam-1", "new-zone", "rtsp://example.invalid/1b", integration_id="int-a")
        sup.reconcile([t1_new, t2])
        time.sleep(0.1)
        sup.stop()

        assert order.index("stop:int-a/cam-1:old-zone") < order.index("start:int-a/cam-1:new-zone")
        retired = [b["subject"] for p, b, _ in fake.requests if p == "/v1/retirements"]
        assert "voice/int-a/cam-1/1/1" in retired
        assert "voice/int-b/cam-1/2/1" in retired
        assert "voice/int-a/cam-1/3/1" in retired
    finally:
        fake.close()


def test_stream_supervisor_defers_replacement_until_retiring_worker_exits_and_stop_joins_retiring(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        events: list[str] = []
        started_old = threading.Event()
        release_old = threading.Event()
        started_new = threading.Event()

        def record_emit(ev: dict) -> None:
            events.append(f"{ev['type']}:{ev.get('zone')}:{ev.get('subject')}")

        def gated_source(target: StreamTarget, stop_event: threading.Event):
            events.append(f"start:{target.zone}")
            yield tone(0.6, 0.2)
            if target.zone == "old-zone":
                started_old.set()
                # Ignore cancellation until explicitly released to simulate a slow RTSP exit.
                release_old.wait(5.0)
            else:
                started_new.set()
                stop_event.wait(5.0)

        sup = StreamSupervisor(
            CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            min_emit_seconds=0.5, emit_interval_seconds=0.5,
            chunk_source=gated_source, emit=record_emit,
            join_timeout=0.1,
        )
        t_old = StreamTarget("cam-1", "old-zone", "rtsp://example.invalid/old", integration_id="int-a")
        t_new = StreamTarget("cam-1", "new-zone", "rtsp://example.invalid/new", integration_id="int-a")

        sup.reconcile([t_old])
        assert started_old.wait(2.0)

        # Trigger replacement while old worker refuses to exit yet: must DEFER replacement.
        sup.reconcile([t_new])
        assert sup.active_camera_ids() == []
        assert sup.retiring_camera_ids() == ["int-a/cam-1"]
        assert "start:new-zone" not in events

        # Release old worker so it retires, then next reconcile starts replacement strictly AFTER retirement.
        release_old.set()
        sup.reconcile([t_new])
        assert started_new.wait(2.0)
        assert sup.active_camera_ids() == ["int-a/cam-1"]
        assert sup.retiring_camera_ids() == []
        assert events.index("retired:old-zone:voice/int-a/cam-1/1/1") < events.index("start:new-zone")

        sup.stop(timeout=2.0)
        assert sup.retiring_camera_ids() == []
    finally:
        release_old.set()
        fake.close()


def test_stream_supervisor_stop_joins_retiring_worker(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        started = threading.Event()
        release = threading.Event()

        def gated_source(target: StreamTarget, stop_event: threading.Event):
            yield tone(0.6, 0.2)
            started.set()
            release.wait(5.0)

        sup = StreamSupervisor(
            CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            min_emit_seconds=0.5, emit_interval_seconds=0.5,
            chunk_source=gated_source, join_timeout=0.05,
        )
        sup.reconcile([StreamTarget("cam-1", "z", "rtsp://example.invalid/1", integration_id="int-a")])
        assert started.wait(2.0)

        # Move worker into retiring state (still blocked).
        sup.reconcile([])
        assert sup.retiring_camera_ids() == ["int-a/cam-1"]

        # Release shortly after stop() starts and verify stop() waits for retiring worker to exit.
        threading.Timer(0.15, release.set).start()
        sup.stop(timeout=2.0)
        assert sup.retiring_camera_ids() == []
        assert any(p == "/v1/retirements" and b["subject"] == "voice/int-a/cam-1/1/1" for p, b, _ in fake.requests)
    finally:
        release.set()
        fake.close()


def test_stream_supervisor_concurrent_stop_during_reconcile_preserves_retiring(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        started_a = threading.Event()
        started_b = threading.Event()
        release = threading.Event()

        def gated_source(target: StreamTarget, stop_event: threading.Event):
            yield tone(0.6, 0.2)
            if target.camera_id == "cam-a":
                started_a.set()
            else:
                started_b.set()
            release.wait(5.0)

        sup = StreamSupervisor(
            CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            min_emit_seconds=0.5, emit_interval_seconds=0.5,
            chunk_source=gated_source, join_timeout=0.3,
        )
        ta = StreamTarget("cam-a", "za", "rtsp://example.invalid/a", integration_id="int-a")
        tb = StreamTarget("cam-b", "zb", "rtsp://example.invalid/b", integration_id="int-a")
        sup.reconcile([ta, tb])
        assert started_a.wait(2.0) and started_b.wait(2.0)

        # Start a reconcile that removes only cam-a (blocks in join_timeout).
        rec_th = threading.Thread(target=sup.reconcile, args=([tb],))
        rec_th.start()
        time.sleep(0.05)

        # While reconcile is blocked joining cam-a, stop() moves BOTH cam-a and cam-b into _retiring.
        sup.stop(timeout=0.05)
        rec_th.join(timeout=2.0)

        # Reconcile must NOT overwrite stop()'s _retiring bookkeeping: both survive until released.
        assert sup.retiring_camera_ids() == ["int-a/cam-a", "int-a/cam-b"]

        release.set()
        sup.stop(timeout=2.0)
        assert sup.retiring_camera_ids() == []
    finally:
        release.set()
        fake.close()


def test_stream_supervisor_retires_on_disconnect_before_reconnect(tmp_path):
    fake = FakeAttest()
    try:
        store = Store(tmp_path)
        attempts = 0
        done = threading.Event()

        def flaky_source(target: StreamTarget, stop_event: threading.Event):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                yield tone(0.6, 0.2)
                return  # EOF/disconnect mid-utterance
            yield tone(0.6, -0.2)
            done.set()
            stop_event.wait(5.0)

        sup = StreamSupervisor(
            CAL, store, FakeEngine(),
            attest=Attest(fake.url, StaticToken("producer-token")),
            min_emit_seconds=0.5, emit_interval_seconds=0.5,
            chunk_source=flaky_source, initial_backoff=0.05,
        )
        sup.reconcile([StreamTarget("cam-1", "kitchen", "rtsp://example.invalid/1", integration_id="int-a")])
        assert done.wait(2.0)
        sup.stop()

        retired = [b["subject"] for p, b, _ in fake.requests if p == "/v1/retirements"]
        # First connection retired /1/1 BEFORE second connection emitted /1/2.
        assert retired == ["voice/int-a/cam-1/1/1", "voice/int-a/cam-1/1/2"]
    finally:
        fake.close()


def test_iter_audio_chunks_times_out_on_stalled_rtsp_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    accepted = []

    def accept_and_stall() -> None:
        try:
            conn, _ = srv.accept()
            accepted.append(conn)
            time.sleep(3.0)
        except OSError:
            pass

    th = threading.Thread(target=accept_and_stall, daemon=True)
    th.start()
    t0 = time.monotonic()
    try:
        with pytest.raises((av.FFmpegError, OSError, TimeoutError, ValueError)):
            list(iter_audio_chunks(f"rtsp://127.0.0.1:{port}/stalled", open_timeout=0.5, read_timeout=0.5))
        elapsed = time.monotonic() - t0
        assert elapsed < 3.0, f"RTSP open hung for {elapsed:.2f}s"
    finally:
        for c in accepted:
            c.close()
        srv.close()


def test_server_healthz_and_stop_event(tmp_path):
    from attest_voice.server import serve

    fake = FakeAttest()
    svc = EnrollService(Attest(fake.url, StaticToken("producer-token")), FakeEngine(), Store(tmp_path),
                        model="fake", min_seconds=1.0)
    # Grab a free port then release for serve().
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    stop = threading.Event()
    th = threading.Thread(target=serve, args=(svc, f"127.0.0.1:{port}"), kwargs={"stop_event": stop}, daemon=True)
    th.start()
    try:
        deadline = time.monotonic() + 2.0
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as r:
                    assert r.status == 204
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        stop.set()
        th.join(timeout=2.0)
        assert not th.is_alive()
    finally:
        stop.set()
        fake.close()


def test_config_loads_live_stream_fields(tmp_path):
    cfg_path = tmp_path / "voice.json"
    cfg_path.write_text(
        '{"attest":{"url":"http://localhost:8420","token":"t"},"syncStreams":true,'
        '"syncIntervalSeconds":15,"silenceRetireSeconds":5,"streams":['
        '{"cameraId":"cam-1","zone":"kitchen","url":"rtsp://go2rtc:8554/kitchen","allowSelfSignedTls":true}]}'
    )
    cfg = Config.load(cfg_path)
    assert cfg.sync_streams is True
    assert cfg.sync_interval_seconds == 15.0
    assert cfg.silence_retire_seconds == 5.0
    assert len(cfg.streams) == 1
    assert cfg.streams[0].camera_id == "cam-1"
    assert cfg.streams[0].allow_self_signed_tls is True


def test_config_loads_token_file_and_voice_enroll_path(tmp_path):
    import json
    from attest_voice.server import serve

    tok_file = tmp_path / "voice.token"
    tok_file.write_text("file-tok-123\n")
    cfg_path = tmp_path / "voice.json"
    cfg_path.write_text(f'{{"attest":{{"url":"http://127.0.0.1:8420","tokenFile":"{tok_file}"}}}}')
    cfg = Config.load(cfg_path)
    assert cfg.credentials().token() == "file-tok-123"

    fake = FakeAttest()
    svc = EnrollService(Attest(fake.url, StaticToken("producer-token")), FakeEngine(), Store(tmp_path),
                        model="fake", min_seconds=15.0)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    stop = threading.Event()
    th = threading.Thread(target=serve, args=(svc, f"127.0.0.1:{port}"), kwargs={"stop_event": stop}, daemon=True)
    th.start()
    try:
        deadline = time.monotonic() + 2.0
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/voice-enroll", timeout=1) as r:
                    assert r.status == 200
                    assert json.loads(r.read())["minVoicedSeconds"] == 15.0
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
    finally:
        stop.set()
        th.join(timeout=2.0)
        fake.close()
