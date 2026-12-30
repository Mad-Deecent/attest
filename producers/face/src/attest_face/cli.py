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
    from .store import Store

    ok = Store(cfg.data_dir).delete(a.identity)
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


def cmd_serve(cfg: Config, a: argparse.Namespace) -> int:
    from .models import EMBEDDING_MODEL
    from .pipeline import FaceProcessor
    from .server import TriggerService, serve
    from .snapshot import AllowlistedSnapshotSource
    from .store import Store

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    stop_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop_event.set())

    proc = FaceProcessor(
        _models(cfg), Store(cfg.data_dir), cfg.load_calibration(),
        active_model=EMBEDDING_MODEL, attest=cfg.attest(), ttl=cfg.ttl_seconds, min_score=cfg.min_score,
    )
    snapshots = AllowlistedSnapshotSource(cfg.cameras)
    svc = TriggerService(
        proc, snapshots,
        trigger_token=cfg.trigger_token,
        camera_zones={cid: c.zone for cid, c in cfg.cameras.items()},
    )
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
