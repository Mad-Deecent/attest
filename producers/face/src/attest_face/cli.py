"""attest-face: enroll | forget | run | serve"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

from .config import Config


def _models(cfg: Config):  # type: ignore[no-untyped-def]
    from .models import Models

    return Models(cfg.models_dir, threads=cfg.threads)


def cmd_enroll(cfg: Config, a: argparse.Namespace) -> int:
    from .models import EMBEDDING_MODEL
    from .pipeline import Refused, enroll
    from .store import Store

    try:
        raws = [Path(p).read_bytes() for p in a.images]
        count = enroll(
            a.identity, raws, _models(cfg), Store(cfg.data_dir),
            model=EMBEDDING_MODEL,
            min_score=cfg.min_enroll_score,
            min_enroll_face_px=cfg.min_enroll_face_px,
        )
    except (Refused, ValueError) as e:
        print(e, file=sys.stderr)
        return 2
    print(json.dumps({"identityId": a.identity, "samples": count}))
    return 0


def cmd_forget(cfg: Config, a: argparse.Namespace) -> int:
    from .blob_store import create_blob_store
    from .store import Store

    ok = Store(cfg.data_dir).delete(a.identity, blob_store=create_blob_store(cfg.storage, cfg.data_dir))
    print(json.dumps({"identityId": a.identity, "deleted": ok}))
    return 0 if ok else 1


def cmd_run(cfg: Config, a: argparse.Namespace) -> int:
    from .models import EMBEDDING_MODEL
    from .pipeline import FaceProcessor
    from .store import Store

    attest = None if a.dry_run else cfg.attest()
    proc = FaceProcessor(
        _models(cfg), Store(cfg.data_dir), cfg.load_calibration(),
        active_model=EMBEDDING_MODEL, attest=attest, ttl=cfg.ttl_seconds, min_score=cfg.min_score,
    )
    res = proc.process_snapshot(a.camera, a.zone, a.event, Path(a.image).read_bytes())
    print(json.dumps(res.to_json()))
    return 0


def _build_camera_sync(attest, static_cameras, snapshots, svc):  # type: ignore[no-untyped-def]
    from .snapshot import CameraTarget

    log = logging.getLogger("attest_face.sync")

    def sync_once() -> None:
        merged = dict(static_cameras)
        try:
            rows = attest.list_face_cameras()
        except Exception as e:
            log.warning("face camera sync failed: %s", e)
            return
        for row in rows:
            int_id = str(row.get("integrationId") or "").strip()
            cam_id = str(row.get("cameraId") or "").strip()
            zone = str(row.get("zone") or "").strip()
            snap_url = str(row.get("snapshotUrl") or "").strip()
            if not cam_id or not zone or not snap_url:
                continue
            key = f"{int_id}/{cam_id}" if int_id else cam_id
            merged[key] = CameraTarget(
                camera_id=cam_id,
                zone=zone,
                snapshot_url=snap_url,
                api_key=str(row.get("apiKey") or ""),
                api_key_header=str(row.get("apiKeyHeader") or "X-API-KEY"),
                allow_self_signed_tls=bool(row.get("allowSelfSignedTls", False)),
            )
        snapshots.update_cameras(merged)
        svc.set_camera_zones({cid: c.zone for cid, c in merged.items()})

    return sync_once


def cmd_serve(cfg: Config, a: argparse.Namespace) -> int:
    from .blob_store import create_blob_store
    from .models import EMBEDDING_MODEL
    from .pipeline import FaceProcessor
    from .server import TriggerService, serve
    from .snapshot import AllowlistedSnapshotSource
    from .store import Store

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    stop_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop_event.set())

    attest = cfg.attest()
    blobs = create_blob_store(cfg.storage, cfg.data_dir)
    proc = FaceProcessor(
        _models(cfg), Store(cfg.data_dir), cfg.load_calibration(),
        active_model=EMBEDDING_MODEL,
        attest=attest,
        blob_store=blobs,
        ttl=cfg.ttl_seconds,
        min_score=cfg.min_score,
        cluster_unknowns=cfg.cluster_unknowns,
        cluster_match_threshold=cfg.cluster_match_threshold,
        min_cluster_face_px=cfg.min_cluster_face_px,
        min_cluster_score=cfg.min_cluster_score,
        max_refs_per_identity=cfg.max_refs_per_identity,
        ref_dedupe_cosine=cfg.ref_dedupe_cosine,
        ref_cooldown_seconds=cfg.ref_cooldown_seconds,
    )
    snapshots = AllowlistedSnapshotSource(cfg.cameras)
    sync_cb = None
    svc = TriggerService(
        proc, snapshots,
        trigger_token=cfg.trigger_token,
        camera_zones={cid: c.zone for cid, c in cfg.cameras.items()},
        trigger_loopback_only=cfg.trigger_loopback_only,
        cors_origin=cfg.cors_origin,
        max_enroll_body=cfg.max_enroll_body_bytes,
        min_enroll_score=cfg.min_enroll_score,
        min_enroll_face_px=cfg.min_enroll_face_px,
        embedding_model=EMBEDDING_MODEL,
    )
    if cfg.sync_cameras:
        sync_cb = _build_camera_sync(attest, cfg.cameras, snapshots, svc)
        svc._sync_callback = sync_cb
        sync_cb()

        def _sync_loop() -> None:
            while not stop_event.wait(cfg.sync_interval_seconds):
                sync_cb()

        threading.Thread(target=_sync_loop, name="face-camera-sync", daemon=True).start()

    serve(svc, a.listen or cfg.listen, stop_event=stop_event)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="attest-face", description=__doc__)
    p.add_argument("-c", "--config", help="config JSON (see attest-face.example.json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enroll", help="store a faceprint from one or more single-face images")
    e.add_argument("--identity", required=True)
    e.add_argument("images", nargs="+")
    e.set_defaults(fn=cmd_enroll)

    f = sub.add_parser("forget", help="delete an identity's faceprint")
    f.add_argument("--identity", required=True)
    f.set_defaults(fn=cmd_forget)

    r = sub.add_parser("run", help="score one local snapshot image and report face evidence")
    r.add_argument("image")
    r.add_argument("--camera", required=True)
    r.add_argument("--zone", required=True)
    r.add_argument("--event", default="local-1")
    r.add_argument("--dry-run", action="store_true")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("serve", help="run the event-triggered snapshot inference server")
    s.add_argument("--listen", default="")
    s.set_defaults(fn=cmd_serve)

    a = p.parse_args(argv)
    return int(a.fn(Config.load(a.config), a))


if __name__ == "__main__":
    sys.exit(main())
