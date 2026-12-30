from __future__ import annotations

import threading
import time
import urllib.request
import wave
from http.server import ThreadingHTTPServer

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
        assert sup.active_camera_ids() == ["cam-a"]

        # Removing cam-a from attest and syncing retires it cleanly.
        fake.streams.clear()
        sup.sync_once()
        assert sup.active_camera_ids() == []
        sup.stop()

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if any(p == "/v1/retirements" and b["subject"] == "voice/cam-a/1" for p, b, _ in fake.requests):
                break
            time.sleep(0.02)
        assert any(p == "/v1/retirements" and b["subject"] == "voice/cam-a/1" for p, b, _ in fake.requests)
    finally:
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


def test_server_healthz(tmp_path):
    fake = FakeAttest()
    svc = EnrollService(Attest(fake.url, StaticToken("producer-token")), FakeEngine(), Store(tmp_path),
                        model="fake", min_seconds=1.0)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as r:
            assert r.status == 204
    finally:
        httpd.shutdown()
        fake.close()
