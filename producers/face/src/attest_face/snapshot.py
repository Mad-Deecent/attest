"""Allowlisted camera snapshot fetcher with strict SSRF and redirect guards."""

from __future__ import annotations

import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Protocol

MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024  # 10 MiB


class SnapshotError(Exception):
    pass


class UnknownCameraError(SnapshotError):
    pass


class SnapshotSource(Protocol):
    def fetch(self, camera_id: str) -> bytes: ...


@dataclass(frozen=True)
class CameraTarget:
    camera_id: str
    zone: str
    snapshot_url: str
    api_key: str = ""
    api_key_header: str = "X-API-KEY"
    allow_self_signed_tls: bool = False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise SnapshotError(f"snapshot endpoint returned redirect ({code}), which attest-face does not follow")


def _sanitize(msg: str, secret: str) -> str:
    if secret:
        return msg.replace(secret, "[redacted]")
    return msg


class AllowlistedSnapshotSource:
    """Fetches single JPEG snapshots ONLY for explicitly configured camera IDs.

    Never accepts arbitrary URLs from trigger payloads (prevents SSRF), disables
    environment proxies, refuses HTTP redirects (prevents forwarding API keys),
    and enforces a 10 MiB download cap.
    """

    def __init__(
        self,
        cameras: dict[str, CameraTarget],
        *,
        timeout: float = 10.0,
        max_bytes: int = MAX_SNAPSHOT_BYTES,
    ):
        for cam_id, t in cameras.items():
            u = urllib.parse.urlsplit(t.snapshot_url)
            if u.scheme not in ("http", "https") or not u.hostname:
                raise ValueError(f"camera {cam_id}: snapshotUrl must be an http(s) URL")
        self._lock = threading.Lock()
        self.cameras = dict(cameras)
        self.timeout = timeout
        self.max_bytes = max_bytes

    def update_cameras(self, cameras: dict[str, CameraTarget]) -> None:
        validated: dict[str, CameraTarget] = {}
        for cam_id, t in cameras.items():
            u = urllib.parse.urlsplit(t.snapshot_url)
            if u.scheme not in ("http", "https") or not u.hostname:
                continue
            validated[cam_id] = t
        with self._lock:
            self.cameras = validated

    def zone_for(self, camera_id: str) -> str | None:
        with self._lock:
            t = self.cameras.get(camera_id)
        return t.zone if t else None

    def fetch(self, camera_id: str) -> bytes:
        with self._lock:
            target = self.cameras.get(camera_id)
        if target is None:
            raise UnknownCameraError(f"camera {camera_id!r} is not configured")

        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        ]
        if target.allow_self_signed_tls and target.snapshot_url.lower().startswith("https://"):
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        opener = urllib.request.build_opener(*handlers)

        headers = {"Accept": "image/jpeg, image/*"}
        if target.api_key:
            headers[target.api_key_header] = target.api_key
        req = urllib.request.Request(target.snapshot_url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(self.max_bytes + 1)
        except SnapshotError:
            raise
        except urllib.error.HTTPError as e:
            raise SnapshotError(f"snapshot for {camera_id}: HTTP {e.code}") from None
        except Exception as e:
            raise SnapshotError(f"snapshot for {camera_id}: {_sanitize(str(e), target.api_key)}") from None
        if len(data) > self.max_bytes:
            raise SnapshotError(f"snapshot for {camera_id}: exceeded {self.max_bytes} byte limit")
        if not data:
            raise SnapshotError(f"snapshot for {camera_id}: empty response")
        return data
