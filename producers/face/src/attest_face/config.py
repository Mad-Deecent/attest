"""Configuration for attest-face (JSON). See ``attest-face.example.json``."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from . import calibration
from .attest_client import Attest, ClientCredentials, StaticToken, TokenSource, read_secret
from .snapshot import CameraTarget

DEFAULT_CALIBRATION = "demo-sface-v1"


@dataclass
class Config:
    attest_url: str = "http://localhost:8420"
    token: str = ""
    token_file: str = ""
    token_env: str = ""
    oidc: dict[str, Any] = field(default_factory=dict)
    trigger_token: str = ""
    trigger_token_file: str = ""
    trigger_token_env: str = ""
    trigger_loopback_only: bool = False
    ttl_seconds: float = 30.0
    data_dir: str = "~/.local/share/attest-face"
    models_dir: str = "~/.cache/attest-face-models"
    calibration: str = ""
    threads: int = 2
    min_score: float = 0.6
    min_enroll_score: float = 0.7
    min_enroll_face_px: float = 64.0
    listen: str = "127.0.0.1:8432"
    cameras: dict[str, CameraTarget] = field(default_factory=dict)
    sync_cameras: bool = False
    sync_interval_seconds: float = 30.0
    cors_origin: str = ""
    max_enroll_body_bytes: int = 10 * 1024 * 1024
    cluster_unknowns: bool = True
    cluster_match_threshold: float = 0.40
    min_cluster_face_px: float = 48.0
    min_cluster_score: float = 0.65
    max_refs_per_identity: int = 8
    ref_dedupe_cosine: float = 0.92
    ref_cooldown_seconds: float = 300.0
    storage: dict[str, Any] = field(default_factory=lambda: {"backend": "local"})

    @staticmethod
    def load(path: str | Path | None) -> "Config":
        if path is None:
            return Config()
        d = json.loads(Path(path).expanduser().read_text())
        a = d.get("attest", {})
        enroll = d.get("enroll", {})
        base = Config()

        cameras: dict[str, CameraTarget] = {}
        for cam in d.get("cameras", []):
            cam_id = str(cam["id"])
            api_key = str(cam.get("apiKey", ""))
            if not api_key and cam.get("apiKeyEnv"):
                api_key = os.environ.get(str(cam["apiKeyEnv"]), "")
            cameras[cam_id] = CameraTarget(
                camera_id=cam_id,
                zone=str(cam["zone"]),
                snapshot_url=str(cam["snapshotUrl"]),
                api_key=api_key,
                api_key_header=str(cam.get("apiKeyHeader", "X-API-KEY")),
                allow_self_signed_tls=bool(cam.get("allowSelfSignedTls", False)),
            )

        trigger_token = str(d.get("triggerToken", ""))
        trigger_token_file = str(d.get("triggerTokenFile", ""))
        trigger_token_env = str(d.get("triggerTokenEnv", ""))
        if not trigger_token and (trigger_token_file or trigger_token_env):
            trigger_token = read_secret(trigger_token_file, trigger_token_env)

        return Config(
            attest_url=a.get("url", base.attest_url),
            token=a.get("token", ""),
            token_file=str(a.get("tokenFile", "")),
            token_env=str(a.get("tokenEnv", "")),
            oidc=a.get("oidc", {}),
            trigger_token=trigger_token,
            trigger_token_file=trigger_token_file,
            trigger_token_env=trigger_token_env,
            trigger_loopback_only=bool(d.get("triggerLoopbackOnly", base.trigger_loopback_only)),
            ttl_seconds=float(d.get("ttlSeconds", base.ttl_seconds)),
            data_dir=d.get("dataDir", base.data_dir),
            models_dir=d.get("modelsDir", base.models_dir),
            calibration=d.get("calibration", ""),
            threads=int(d.get("threads", base.threads)),
            min_score=float(d.get("minScore", base.min_score)),
            min_enroll_score=float(d.get("minEnrollScore", base.min_enroll_score)),
            min_enroll_face_px=float(d.get("minEnrollFacePx", base.min_enroll_face_px)),
            listen=str(d.get("listen", base.listen)),
            cameras=cameras,
            sync_cameras=bool(d.get("syncCameras", base.sync_cameras)),
            sync_interval_seconds=float(d.get("syncIntervalSeconds", base.sync_interval_seconds)),
            cors_origin=str(enroll.get("corsOrigin", "")),
            max_enroll_body_bytes=int(enroll.get("maxBodyBytes", base.max_enroll_body_bytes)),
            cluster_unknowns=bool(d.get("clusterUnknowns", base.cluster_unknowns)),
            cluster_match_threshold=float(d.get("clusterMatchThreshold", base.cluster_match_threshold)),
            min_cluster_face_px=float(d.get("minClusterFacePx", base.min_cluster_face_px)),
            min_cluster_score=float(d.get("minClusterScore", base.min_cluster_score)),
            max_refs_per_identity=int(d.get("maxRefsPerIdentity", base.max_refs_per_identity)),
            ref_dedupe_cosine=float(d.get("refDedupeCosine", base.ref_dedupe_cosine)),
            ref_cooldown_seconds=float(d.get("refCooldownSeconds", base.ref_cooldown_seconds)),
            storage=dict(d.get("storage") or {"backend": "local"}),
        )

    def load_calibration(self) -> calibration.Calibration:
        if self.calibration:
            return calibration.load(Path(self.calibration).expanduser())
        ref = resources.files("attest_face").joinpath(f"calibrations/{DEFAULT_CALIBRATION}.json")
        return calibration.Calibration.from_json(json.loads(ref.read_text()))

    def credentials(self) -> TokenSource:
        if self.oidc:
            o = self.oidc
            secret = read_secret(o.get("secretFile", ""), o.get("secretEnv", ""))
            return ClientCredentials(o["issuer"], o["clientId"], secret, scope=o.get("scope", ""), audience=o.get("audience", ""))
        if self.token_file or self.token_env:
            return StaticToken(read_secret(self.token_file, self.token_env))
        if self.token:
            return StaticToken(self.token)
        raise ValueError("config: attest.token, attest.tokenFile, attest.tokenEnv, or attest.oidc is required")

    def attest(self) -> Attest:
        return Attest(self.attest_url, self.credentials())
