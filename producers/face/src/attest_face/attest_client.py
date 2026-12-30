"""Talking to attest: face evidence and subject retirements.

Only identity UUIDs and calibrated LLRs leave this process — never images or embeddings.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol


class TokenSource(Protocol):
    def token(self) -> str: ...


@dataclass
class StaticToken:
    value: str

    def token(self) -> str:
        return self.value


class ClientCredentials:
    """OIDC client-credentials grant with cached access token."""

    def __init__(self, issuer: str, client_id: str, secret: str, *, scope: str = "", audience: str = "", timeout: float = 10):
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self._secret = secret
        self.scope = scope
        self.audience = audience
        self.timeout = timeout
        self._endpoint: str | None = None
        self._token: str | None = None
        self._exp = 0.0
        self._lock = threading.Lock()

    def _token_endpoint(self) -> str:
        if self._endpoint is None:
            with urllib.request.urlopen(f"{self.issuer}/.well-known/openid-configuration", timeout=self.timeout) as r:
                doc = json.load(r)
            self._endpoint = doc["token_endpoint"]
        return self._endpoint

    def token(self) -> str:
        with self._lock:
            if self._token and time.monotonic() < self._exp:
                return self._token
            form = {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self._secret}
            if self.scope:
                form["scope"] = self.scope
            if self.audience:
                form["audience"] = self.audience
            req = urllib.request.Request(
                self._token_endpoint(),
                data=urllib.parse.urlencode(form).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = json.load(r)
            self._token = body["access_token"]
            self._exp = time.monotonic() + max(5.0, float(body.get("expires_in", 60)) - 30)
            return self._token

    def invalidate(self) -> None:
        with self._lock:
            self._token = None


def read_secret(file: str = "", env: str = "") -> str:
    if file:
        with open(os.path.expanduser(file)) as f:
            return f.read().strip()
    if env and os.environ.get(env):
        return os.environ[env]
    raise ValueError("client secret: set secretFile or secretEnv (and the variable)")


class AttestError(Exception):
    def __init__(self, status: int, message: str, *, reported: bool = False):
        super().__init__(f"attest {status}: {message}")
        self.status = status
        self.reported = reported


class RedeemUnavailable(Exception):
    """Ticket redemption failed for a reason other than a bad ticket."""


def rfc3339(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def evidence_payload(
    subject: str,
    zone: str,
    candidates: dict[str, float],
    calibration: str,
    *,
    ttl: float,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    subj: dict[str, str] = {"key": subject}
    if zone:
        subj["zone"] = zone
    return {
        "subject": subj,
        "modality": "face",
        "observedAt": rfc3339(now),
        "expiresAt": rfc3339(now + timedelta(seconds=ttl)),
        "candidates": [{"identityId": i, "llr": round(l, 4)} for i, l in sorted(candidates.items())],
        "calibration": calibration,
    }


class Attest:
    def __init__(self, base_url: str, creds: TokenSource, *, timeout: float = 10):
        self.base = base_url.rstrip("/")
        self.creds = creds
        self.timeout = timeout

    def _get(self, path: str) -> tuple[int, Any]:
        for attempt in (0, 1):
            req = urllib.request.Request(
                self.base + path,
                method="GET",
                headers={"Accept": "application/json", "Authorization": f"Bearer {self.creds.token()}"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    raw = r.read()
                    return r.status, (json.loads(raw) if raw else None)
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0 and isinstance(self.creds, ClientCredentials):
                    self.creds.invalidate()
                    continue
                raw = e.read()
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                    raise AttestError(e.code, parsed["error"], reported=True) from None
                raise AttestError(e.code, raw.decode(errors="replace")[:200]) from None
        raise AssertionError("unreachable")

    def _post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        for attempt in (0, 1):
            req = urllib.request.Request(
                self.base + path,
                data=json.dumps(body).encode(),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.creds.token()}"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    raw = r.read()
                    return r.status, (json.loads(raw) if raw else None)
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0 and isinstance(self.creds, ClientCredentials):
                    self.creds.invalidate()
                    continue
                raw = e.read()
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                    raise AttestError(e.code, parsed["error"], reported=True) from None
                raise AttestError(e.code, raw.decode(errors="replace")[:200]) from None
        raise AssertionError("unreachable")

    def list_face_cameras(self) -> list[dict[str, Any]]:
        status, body = self._get("/v1/producers/face/cameras")
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("cameras"), list):
            raise AttestError(status, "unexpected face cameras response")
        return list(body["cameras"])

    def _redeem(self, path: str, ticket: str) -> str | None:
        try:
            status, body = self._post(path, {"ticket": ticket})
        except AttestError as e:
            if e.status == 404 and e.reported:
                return None
            raise RedeemUnavailable(f"POST {path}: {e}") from None
        except ValueError as e:
            raise RedeemUnavailable(f"POST {path}: unreadable reply ({e})") from None
        ident = body.get("identityId") if isinstance(body, dict) else None
        if status != 200 or not isinstance(ident, str) or not ident:
            raise RedeemUnavailable(f"POST {path}: unexpected {status} reply without an identityId")
        return ident

    def redeem_face_ticket(self, ticket: str) -> str | None:
        return self._redeem("/v1/face-enrollment-tickets/redeem", ticket)

    def redeem_face_deletion_ticket(self, ticket: str) -> str | None:
        return self._redeem("/v1/face-deletion-tickets/redeem", ticket)

    def post_evidence(self, payload: dict[str, Any]) -> None:
        self._post("/v1/evidence", payload)

    def create_unrecognized(
        self,
        *,
        zone: str = "",
        camera_id: str = "",
        event_id: str = "",
        observed_at: datetime | None = None,
        snapshot_ref: str = "",
        snapshot_count: int = 0,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "zone": zone,
            "cameraId": camera_id,
            "eventId": event_id,
            "observedAt": rfc3339(observed_at or datetime.now(timezone.utc)),
        }
        if snapshot_ref:
            body["snapshotRef"] = snapshot_ref
        if snapshot_count > 0:
            body["snapshotCount"] = snapshot_count
        status, reply = self._post("/v1/producers/face/unrecognized", body)
        if status not in (200, 201) or not isinstance(reply, dict) or not reply.get("id"):
            raise AttestError(status, "unexpected create_unrecognized response")
        return reply

    def report_sighting(
        self,
        identity_id: str,
        *,
        zone: str = "",
        camera_id: str = "",
        event_id: str = "",
        observed_at: datetime | None = None,
        snapshot_ref: str = "",
        snapshot_count: int = 0,
        attach_only: bool = False,
    ) -> None:
        body: dict[str, Any] = {
            "identityId": identity_id,
            "zone": zone,
            "cameraId": camera_id,
            "eventId": event_id,
            "observedAt": rfc3339(observed_at or datetime.now(timezone.utc)),
        }
        if snapshot_ref:
            body["snapshotRef"] = snapshot_ref
        if snapshot_count > 0:
            body["snapshotCount"] = snapshot_count
        if attach_only:
            body["attachOnly"] = True
        self._post("/v1/producers/face/sightings", body)

    def retire_subject(self, key: str) -> None:
        self._post("/v1/retirements", {"subject": key})
