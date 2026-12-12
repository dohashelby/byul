"""Check the existing Seoul target publisher before starting a REQ-08 engine."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import time


def check(collector_path, collector_sha256, output):
    if os.name != "posix":
        raise ValueError("target feed preflight requires the Linux testbed")
    if not output.is_absolute() or not output.parent.is_dir():
        raise ValueError("supply a new directory under the private trial directory")
    parent = output.parent.stat()
    if (any(path.is_symlink() for path in output.parents)
            or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700):
        raise ValueError("target feed preflight requires a private trial directory")
    source = collector_path.read_bytes()
    if sha256(source).hexdigest() != collector_sha256:
        raise ValueError("target collector source pin mismatch")

    output.mkdir(mode=0o700)
    # Compile the same bytes that were pinned.
    scope = {"__name__": "req08_target_feed_preflight", "__file__": str(collector_path)}
    exec(compile(source, collector_path, "exec"), scope)
    selector = scope["KubernetesSelector"]("byul-aws-lab", "serving-lab", (("app", "serving-engine"),), "engine")
    previous_time = datetime.now(timezone.utc)
    records = []
    for attempt in (1, 2):
        path = output / f"target-pods-{attempt}.json"
        writer = scope["TargetPodSnapshotWriter"](path, selector, interval_s=2.0)
        report = writer.collect_once()
        if report["state"] != "ok":
            raise RuntimeError(f"Runtime target publisher failed: {report['error']['code']}")
        timestamp = datetime.fromisoformat(report["collected_at"])
        if timestamp <= previous_time:
            raise RuntimeError("Runtime target publisher returned a stale timestamp")
        previous_time = timestamp
        records.append({"captured_at": report["collected_at"], "state": "ok",
                        "engine_pods": len(report["items"]), "sha256": sha256(path.read_bytes()).hexdigest()})
        if attempt == 1:
            time.sleep(2)
    return {"schema": "guard-sglang-req08-target-feed-preflight/1", "records": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--collector-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.collector, args.collector_sha256, args.output)))


if __name__ == "__main__":
    main()
