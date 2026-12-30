"""Live RTSP/RTSPS voice bolt-on stream consumer for attest-voice.

Reads camera audio streams via PyAV (TCP transport, bounded timeouts), runs
VAD-gated speech accumulation with live speaker verification against ``Store``,
posts calibrated ``POST /v1/evidence`` (``modality: "voice"``), and retires
subjects on silence or shutdown.

Raw audio, RTSPS stream tokens, and embeddings never leave this process or
appear in logs.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.parse
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Protocol

import av
import numpy as np

from .attest_client import Attest, AttestError, evidence_payload
from .audio import SAMPLE_RATE
from .calibration import Calibration
from .speaker import Accumulator, cut, score_all
from .store import Store

log = logging.getLogger("attest_voice.stream")


class LiveEngine(Protocol):
    def vad(self, audio: np.ndarray) -> list[tuple[float, float]]: ...
    def embed(self, samples: np.ndarray) -> np.ndarray: ...


@dataclass(frozen=True)
class StreamTarget:
    camera_id: str
    zone: str
    url: str
    allow_self_signed_tls: bool = False
    integration_id: str = ""

    @property
    def worker_key(self) -> str:
        return f"{self.integration_id}/{self.camera_id}" if self.integration_id else self.camera_id

    def fingerprint(self) -> tuple[str, str, str, str, bool]:
        return (self.integration_id, self.camera_id, self.zone, self.url, self.allow_self_signed_tls)


def redact_url(url: str) -> str:
    """Strip credentials, path tokens, query strings, and fragments for logging."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return "[redacted]"
    if not u.scheme or not u.hostname:
        return "[redacted]"
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    hostport = f"{host}:{u.port}" if u.port is not None else host
    return f"{u.scheme}://{hostport}/[redacted]"


def iter_audio_chunks(
    url: str,
    *,
    chunk_seconds: float = 0.5,
    allow_self_signed_tls: bool = False,
    open_timeout: float = 10.0,
    read_timeout: float = 10.0,
    stop_event: threading.Event | None = None,
) -> Iterator[np.ndarray]:
    """Decode an audio stream or file into fixed-length 16 kHz mono float32 chunks."""
    if chunk_seconds <= 0:
        raise ValueError("chunk_seconds must be positive")
    chunk_size = max(1, int(round(chunk_seconds * SAMPLE_RATE)))

    scheme = urllib.parse.urlsplit(url).scheme.lower()
    options: dict[str, str] = {}
    av_timeout: tuple[float, float] | None = None
    if scheme in ("rtsp", "rtsps"):
        options["rtsp_transport"] = "tcp"
        options["stimeout"] = str(int(open_timeout * 1_000_000))
        options["rw_timeout"] = str(int(read_timeout * 1_000_000))
        if scheme == "rtsps" and allow_self_signed_tls:
            options["tls_verify"] = "0"
        # PyAV's explicit timeout=(open, read) interrupts stalled RTSP handshakes and reads.
        av_timeout = (open_timeout, read_timeout)

    buf = np.zeros(0, dtype=np.float32)
    open_kwargs: dict[str, Any] = {"options": options}
    if av_timeout is not None:
        open_kwargs["timeout"] = av_timeout
    with av.open(url, **open_kwargs) as container:
        stream = next((s for s in container.streams if s.type == "audio"), None)
        if stream is None:
            raise ValueError("no audio stream")
        resampler = av.AudioResampler(format="flt", layout="mono", rate=SAMPLE_RATE)
        for frame in container.decode(stream):
            if stop_event is not None and stop_event.is_set():
                return
            for out in resampler.resample(frame):
                arr = np.asarray(out.to_ndarray(), dtype=np.float32).reshape(-1)
                if arr.size == 0:
                    continue
                buf = np.concatenate([buf, arr]) if buf.size else arr
                while buf.size >= chunk_size:
                    if stop_event is not None and stop_event.is_set():
                        return
                    yield np.ascontiguousarray(buf[:chunk_size], dtype=np.float32)
                    buf = buf[chunk_size:]
        for out in resampler.resample(None):
            if stop_event is not None and stop_event.is_set():
                return
            arr = np.asarray(out.to_ndarray(), dtype=np.float32).reshape(-1)
            if arr.size == 0:
                continue
            buf = np.concatenate([buf, arr]) if buf.size else arr
            while buf.size >= chunk_size:
                yield np.ascontiguousarray(buf[:chunk_size], dtype=np.float32)
                buf = buf[chunk_size:]


class LiveVoiceTracker:
    """Per-camera VAD-gated utterance tracker and calibrated evidence emitter."""

    def __init__(
        self,
        camera_id: str,
        zone: str,
        cal: Calibration,
        store: Store,
        engine: LiveEngine,
        *,
        attest: Attest | None = None,
        ttl: float = 60.0,
        emit: Callable[[dict[str, Any]], None] | None = None,
        model_lock: threading.Lock | None = None,
        silence_retire_seconds: float = 8.0,
        emit_interval_seconds: float = 1.5,
        min_emit_seconds: float = 0.8,
        max_utterance_seconds: float = 60.0,
        integration_id: str = "",
        generation: int = 0,
    ):
        self.camera_id = camera_id
        self.zone = zone
        self.cal = cal
        self.store = store
        self.engine = engine
        self.attest = attest
        self.ttl = ttl
        self.emit = emit or (lambda ev: print(json.dumps(ev), flush=True))
        self.model_lock = model_lock
        self.silence_retire_seconds = silence_retire_seconds
        self.emit_interval_seconds = emit_interval_seconds
        self.min_emit_seconds = min_emit_seconds
        self.max_utterance_seconds = max_utterance_seconds
        self.integration_id = integration_id
        self.generation = generation

        self._utterance_id = 1
        self._acc: Accumulator | None = None
        self._voiced_since_emit = 0.0
        self._silence_seconds = 0.0
        self._posted = False

    @property
    def current_subject(self) -> str:
        scope = f"{self.integration_id}/{self.camera_id}" if self.integration_id else self.camera_id
        if self.generation > 0:
            return f"voice/{scope}/{self.generation}/{self._utterance_id}"
        return f"voice/{scope}/{self._utterance_id}"

    def _guard(self) -> Any:
        return self.model_lock if self.model_lock is not None else nullcontext()

    def process_chunk(self, chunk: np.ndarray) -> None:
        if chunk.size == 0:
            return
        chunk_dur = chunk.size / SAMPLE_RATE
        with self._guard():
            voiced = self.engine.vad(chunk)

        if not voiced:
            if self._acc is not None:
                self._silence_seconds += chunk_dur
                if self._silence_seconds >= self.silence_retire_seconds:
                    self._retire_current()
            return

        samples = cut(chunk, voiced)
        if samples.size == 0:
            return

        if self._acc is None:
            self._acc = Accumulator(self.engine.embed)
            self._voiced_since_emit = 0.0
            self._posted = False
        self._silence_seconds = 0.0

        with self._guard():
            self._acc.add(samples)
        self._voiced_since_emit += samples.size / SAMPLE_RATE

        secs = self._acc.voiced_seconds
        should_emit = secs >= self.min_emit_seconds and (
            not self._posted or self._voiced_since_emit >= self.emit_interval_seconds
        )
        if should_emit:
            self._emit_current()
            self._voiced_since_emit = 0.0

        if secs >= self.max_utterance_seconds:
            self._retire_current()

    def _emit_current(self) -> None:
        if self._acc is None:
            return
        with self._guard():
            emb = self._acc.embedding()
        secs = self._acc.voiced_seconds
        prints = self.store.all()
        scored = score_all(emb, secs, prints, self.cal)
        key = self.current_subject
        payload = evidence_payload(
            key, self.zone, {i: l for i, (_, l) in scored.items()}, self.cal.id, ttl=self.ttl,
        )
        sent = False
        if self.attest is not None:
            try:
                self.attest.post_evidence(payload)
                sent = True
                self._posted = True
            except (OSError, AttestError) as e:
                log.warning("camera %s: failed to post evidence: %s", self.camera_id, e)
        else:
            self._posted = True
        self.emit({
            "type": "evidence",
            "subject": key,
            "cameraId": self.camera_id,
            "zone": self.zone,
            "voicedSeconds": round(secs, 2),
            "calibration": self.cal.id,
            "candidates": payload["candidates"],
            "sent": sent,
        })

    def _retire_current(self) -> None:
        key = self.current_subject
        was_posted = self._posted
        self._acc = None
        self._voiced_since_emit = 0.0
        self._silence_seconds = 0.0
        self._posted = False
        self._utterance_id += 1
        if not was_posted:
            return
        if self.attest is not None:
            try:
                self.attest.retire_subject(key)
            except (OSError, AttestError) as e:
                log.warning("camera %s: failed to retire subject %s: %s", self.camera_id, key, e)
        self.emit({"type": "retired", "subject": key, "cameraId": self.camera_id, "zone": self.zone})

    def close(self) -> None:
        self._retire_current()


ChunkSource = Callable[[StreamTarget, threading.Event], Iterator[np.ndarray]]


def _default_chunk_source(target: StreamTarget, stop_event: threading.Event) -> Iterator[np.ndarray]:
    return iter_audio_chunks(
        target.url,
        allow_self_signed_tls=target.allow_self_signed_tls,
        stop_event=stop_event,
    )


class _Worker:
    def __init__(self, target: StreamTarget, stop_event: threading.Event, thread: threading.Thread):
        self.target = target
        self.stop_event = stop_event
        self.thread = thread


class StreamSupervisor:
    """Supervises one reconnect-backed worker thread per active camera audio stream."""

    def __init__(
        self,
        cal: Calibration,
        store: Store,
        engine: LiveEngine,
        *,
        attest: Attest | None = None,
        static_streams: list[StreamTarget] | None = None,
        ttl: float = 60.0,
        emit: Callable[[dict[str, Any]], None] | None = None,
        model_lock: threading.Lock | None = None,
        silence_retire_seconds: float = 8.0,
        emit_interval_seconds: float = 1.5,
        min_emit_seconds: float = 0.8,
        max_utterance_seconds: float = 60.0,
        sync_interval_seconds: float = 30.0,
        initial_backoff: float = 1.0,
        max_backoff: float = 30.0,
        join_timeout: float = 12.0,
        chunk_source: ChunkSource | None = None,
    ):
        self.cal = cal
        self.store = store
        self.engine = engine
        self.attest = attest
        self.static_streams = list(static_streams or [])
        self.ttl = ttl
        self.emit = emit
        self.model_lock = model_lock
        self.silence_retire_seconds = silence_retire_seconds
        self.emit_interval_seconds = emit_interval_seconds
        self.min_emit_seconds = min_emit_seconds
        self.max_utterance_seconds = max_utterance_seconds
        self.sync_interval_seconds = sync_interval_seconds
        self.initial_backoff = initial_backoff
        self.max_backoff = max_backoff
        self.join_timeout = join_timeout
        self.chunk_source = chunk_source or _default_chunk_source

        self._reconcile_lock = threading.Lock()
        self._mu = threading.Lock()
        self._next_gen = 0
        self._workers: dict[str, _Worker] = {}
        self._retiring: dict[str, list[_Worker]] = {}
        self._stop_event = threading.Event()
        self._sync_thread: threading.Thread | None = None

    def active_camera_ids(self) -> list[str]:
        with self._mu:
            return sorted(self._workers.keys())

    def retiring_camera_ids(self) -> list[str]:
        with self._mu:
            return sorted(k for k, ws in self._retiring.items() if any(w.thread.is_alive() for w in ws))

    def reconcile(self, targets: list[StreamTarget]) -> None:
        desired: dict[str, StreamTarget] = {t.worker_key: t for t in targets}
        with self._reconcile_lock:
            with self._mu:
                if self._stop_event.is_set():
                    return
                for wk, w in list(self._workers.items()):
                    nxt = desired.get(wk)
                    if nxt is None or nxt.fingerprint() != w.target.fingerprint():
                        w.stop_event.set()
                        self._retiring.setdefault(wk, []).append(w)
                        del self._workers[wk]
                retiring_snapshot = [(wk, list(ws)) for wk, ws in self._retiring.items()]

            # Join retiring workers outside self._mu; keep any still-alive worker
            # tracked so replacement is deferred until retirement actually completes.
            deadline = time.monotonic() + self.join_timeout
            still_alive: dict[str, list[_Worker]] = {}
            for wk, ws in retiring_snapshot:
                for w in ws:
                    if w.thread.is_alive():
                        left = max(0.0, deadline - time.monotonic())
                        w.thread.join(timeout=left)
                    if w.thread.is_alive():
                        still_alive.setdefault(wk, []).append(w)

            with self._mu:
                if self._stop_event.is_set():
                    return
                self._retiring = still_alive
                for wk, t in desired.items():
                    if wk in self._workers or wk in self._retiring:
                        continue
                    self._next_gen += 1
                    gen = self._next_gen
                    ev = threading.Event()
                    th = threading.Thread(
                        target=self._run_worker,
                        args=(t, gen, ev),
                        name=f"voice-{wk}",
                        daemon=True,
                    )
                    self._workers[wk] = _Worker(t, ev, th)
                    th.start()

    def _run_worker(self, target: StreamTarget, gen: int, stop_event: threading.Event) -> None:
        safe_url = redact_url(target.url)
        backoff = self.initial_backoff
        tracker = LiveVoiceTracker(
            camera_id=target.camera_id,
            zone=target.zone,
            cal=self.cal,
            store=self.store,
            engine=self.engine,
            attest=self.attest,
            ttl=self.ttl,
            emit=self.emit,
            model_lock=self.model_lock,
            silence_retire_seconds=self.silence_retire_seconds,
            emit_interval_seconds=self.emit_interval_seconds,
            min_emit_seconds=self.min_emit_seconds,
            max_utterance_seconds=self.max_utterance_seconds,
            integration_id=target.integration_id,
            generation=gen,
        )
        log.info("stream started for %s (zone=%s, gen=%d, %s)", target.worker_key, target.zone, gen, safe_url)
        try:
            while not stop_event.is_set() and not self._stop_event.is_set():
                started = time.monotonic()
                try:
                    for chunk in self.chunk_source(target, stop_event):
                        if stop_event.is_set() or self._stop_event.is_set():
                            break
                        tracker.process_chunk(chunk)
                except Exception as e:
                    if not stop_event.is_set() and not self._stop_event.is_set():
                        log.warning("stream error for %s (%s): %s", target.worker_key, safe_url, type(e).__name__)
                finally:
                    # Never carry an unretired accumulator across reconnects or EOF.
                    tracker.close()
                if stop_event.is_set() or self._stop_event.is_set():
                    break
                if time.monotonic() - started >= 10.0:
                    backoff = self.initial_backoff
                stop_event.wait(backoff)
                backoff = min(self.max_backoff, backoff * 2.0)
        finally:
            tracker.close()
            log.info("stream stopped for %s (gen=%d)", target.worker_key, gen)

    def sync_once(self) -> None:
        merged: dict[str, StreamTarget] = {}
        if self.attest is not None:
            try:
                rows = self.attest.list_voice_streams()
                for row in rows:
                    cam_id = str(row.get("cameraId") or "").strip()
                    zone = str(row.get("zone") or "").strip()
                    url = str(row.get("url") or "").strip()
                    if not cam_id or not zone or not url:
                        continue
                    t = StreamTarget(
                        camera_id=cam_id,
                        zone=zone,
                        url=url,
                        allow_self_signed_tls=bool(row.get("allowSelfSignedTls", False)),
                        integration_id=str(row.get("integrationId") or ""),
                    )
                    merged[t.worker_key] = t
            except (OSError, AttestError, ValueError) as e:
                log.warning("voice stream sync failed: %s", e)
                return
        # Static streams take precedence over dynamic ones for the same worker_key.
        for s in self.static_streams:
            merged[s.worker_key] = s
        self.reconcile(list(merged.values()))

    def start(self, *, sync_from_attest: bool = False) -> None:
        if self.static_streams:
            self.reconcile(self.static_streams)
        if sync_from_attest and self.attest is not None:
            self.sync_once()
            self._sync_thread = threading.Thread(target=self._sync_loop, name="voice-stream-sync", daemon=True)
            self._sync_thread.start()

    def _sync_loop(self) -> None:
        while not self._stop_event.wait(self.sync_interval_seconds):
            self.sync_once()

    def stop(self, timeout: float = 12.0) -> None:
        self._stop_event.set()
        if self._sync_thread is not None:
            self._sync_thread.join(timeout=timeout)
        with self._mu:
            workers = list(self._workers.values())
            retiring = [w for ws in self._retiring.values() for w in ws]
            self._workers.clear()
        all_workers = workers + retiring
        for w in all_workers:
            w.stop_event.set()
        deadline = time.monotonic() + timeout
        for w in all_workers:
            if w.thread.is_alive():
                left = max(0.0, deadline - time.monotonic())
                w.thread.join(timeout=left)
        with self._mu:
            remaining: dict[str, list[_Worker]] = {}
            for w in all_workers:
                if w.thread.is_alive():
                    remaining.setdefault(w.target.worker_key, []).append(w)
            self._retiring = remaining
