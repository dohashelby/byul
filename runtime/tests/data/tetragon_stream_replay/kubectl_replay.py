"""Provide bounded offline Kubernetes discovery and a Tetra event transport."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

args = sys.argv[1:]
node = os.environ["BYUL_TETRAGON_ENGINE_NODE"]
pod = os.environ["BYUL_TETRAGON_ENGINE_POD"]

if "exec" in args:
    if "ps" in args:
        sys.exit(0)
    wrapper = args.index("-c", args.index("--") + 1)
    flags = args[wrapper + 3:]
    raw = Path(os.environ["BYUL_TETRAGON_RAW"]).read_bytes()
    native = os.environ.get("BYUL_TETRA_REPLAY_BIN")
    if native:
        subprocess.run([native, "getevents", *flags], input=raw, check=True)
    else:
        for row in map(json.loads, raw.splitlines()):
            kind = next(key for key in row if key.startswith("process_"))
            payload = row[kind]
            if "--policy-names" in flags:
                keep = payload.get("policy_name") in flags[flags.index("--policy-names") + 1].split(",")
            else:
                target = payload.get("process", {}).get("pod") or {}
                keep = (kind.upper() in [flags[i + 1] for i, flag in enumerate(flags[:-1]) if flag == "--event-types"]
                        and target.get("namespace") == flags[flags.index("--namespace") + 1]
                        and target.get("pod_labels", {}).get("app") == "serving-engine")
            if keep:
                print(json.dumps(row), flush=True)
    time.sleep(30)
elif "tracingpoliciesnamespaced" in args:
    print(json.dumps({"items": [
        {"metadata": {"name": f"runtime-tg-{name}", "namespace": "serving-lab"}}
        for name in ("asset-01", "cache-01", "secret-01", "health-01-sentinel-v2")
    ]}))
elif "nodes" in args:
    print(json.dumps({"items": [{"metadata": {"name": node},
        "status": {"conditions": [{"type": "Ready", "status": "True"}]}}]}))
elif "kube-system" in args:
    print(json.dumps({"items": [{"metadata": {"name": "tetra-w1", "uid": "agent-w1"},
        "spec": {"nodeName": node}, "status": {"containerStatuses": [
            {"name": "tetragon", "ready": True, "restartCount": 0}]}}]}))
else:
    print(json.dumps({"items": [{"metadata": {"name": pod}, "spec": {"nodeName": node},
        "status": {"phase": "Running"}}]}))
