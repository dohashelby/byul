"""Exercise the scoped Kubernetes CRI collector using the pack's synthetic events."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import secrets
import subprocess
import threading
import time


MOUNT = "/guard-collection/data"
# This is the probe's PID 1, so its stdout is a real CRI log. The probe owns
# the FIFO. No access to another container's process descriptors is needed.
PROBE = """import json, os, time
fifo = '/tmp/byul-obs11-source'
os.mkfifo(fifo, 0o600)
while True:
    with open(fifo) as stream:
        for line in stream:
            event = json.loads(line)
            event['clock_offset_ns'] = time.time_ns() - time.monotonic_ns()
            event['event_at_ms'] = time.time_ns() // 1000000
            print(json.dumps(event, separators=(',', ':')), flush=True)
"""
PROBE_COMMAND = ["python3", "-I", "-S", "-B", "-u", "-c", PROBE]
EMIT = """import json, sys
with open('/tmp/byul-obs11-source', 'w') as stream:
    for event in json.load(sys.stdin):
        print(json.dumps(event), file=stream, flush=True)
"""
WRITE_STATUS = """import os, pathlib, re, sys
session = sys.argv[1]
assert re.fullmatch('[a-f0-9]{32}', session)
root = pathlib.Path('/guard-collection/data') / session
root.mkdir(mode=0o700)
with (root / 'collection-status.tmp').open('xb') as out:
    out.write(sys.stdin.buffer.read())
    out.flush()
    os.fsync(out.fileno())
os.rename(root / 'collection-status.tmp', root / 'collection-status.json')
"""


def prepare_probe(probe):
    spec = probe["spec"]
    spec["securityContext"]["fsGroup"] = 2000
    spec["volumes"] = [{"name": "obs11-status", "emptyDir": {"sizeLimit": "1Mi"}}]
    container, = spec["containers"]
    container["volumeMounts"] = [{"name": "obs11-status", "mountPath": MOUNT}]
    container["command"] = PROBE_COMMAND.copy()


def validate_probe(spec, container):
    return (container.get("command") == PROBE_COMMAND
            and spec.get("securityContext", {}).get("fsGroup") == 2000
            and spec.get("volumes") == [{"name": "obs11-status", "emptyDir": {"sizeLimit": "1Mi"}}]
            and container.get("volumeMounts") == [{"name": "obs11-status", "mountPath": MOUNT}])


def now_ms():
    return time.time_ns() // 1_000_000


def close_outage(events, values, arrivals, *, clock=now_ms, sleep=time.sleep):
    """Evaluate the dependent presence check after the full policy window, before recovery."""
    end = max(event["event_at_ms"] + max(values[key][event["record"]] for key in
              ("collection_deadline_ms", "detection_deadline_ms", "alert_deadline_ms"))
              for event in events.values())
    while (remaining := end + 1 - clock()) > 0:
        sleep(min(remaining / 1000, 0.25))
    return {"policy_window_end_ms": end, "checked_at_ms": clock(),
            "results": {event_id: "PASS" if event_id in arrivals else "UNKNOWN" for event_id in events}}


class Collector:
    def __init__(self, command, session, sink):
        # Retain events emitted while the Kubernetes watch request is opening.
        since = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        self.process = subprocess.Popen([*command, "--follow", "--since-time=" + since],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.session = session
        self.sink = sink
        self.arrivals = {}
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        with self.sink.open("x") as stream, self.process.stdout as log:
            for line in log:
                event = json.loads(line)
                if event["session"] == self.session:
                    stamp = now_ms()
                    stream.write(json.dumps({"source": event, "arrival_ms": stamp}) + "\n")
                    stream.flush()
                    self.arrivals[event["id"]] = stamp

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(4)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(4)
        self.thread.join(timeout=3)
        if self.thread.is_alive():
            raise RuntimeError("OBS11_COLLECTOR_EXIT_UNVERIFIED")


def capture(kubeconfig, captured, folder, values, *, session=None):
    from guard.executors import log_collection_gap as gap
    from guard.models import canonical_json
    import stock_capture as stock

    gap.validate_policy_shape(values)
    # A campaign declares the session in its configuration before the candidate boots.
    if session is None:
        session = secrets.token_hex(16)
    elif type(session) is not str or len(session) != 32 or set(session) - set("0123456789abcdef"):
        raise ValueError("OBS11_SESSION_INVALID")
    owner = captured["target"]["kubernetes"]["probe"]
    names = values["required_records"]
    prefix = ["kubectl", "--kubeconfig", str(kubeconfig), "--context",
              captured["target"]["kubernetes"]["context"], "-n", owner["namespace"]]
    logs = [*prefix, "logs", owner["pod"], "-c", owner["container"]]
    podexec = [*prefix, "exec", "-i", owner["pod"], "-c", owner["container"], "--", "python3", "-I", "-S", "-B", "-c"]
    journal_tag = "byul-obs11-" + session
    clock_offset = time.time_ns() - time.monotonic_ns()

    def emit(phase):
        events = [{"record": name, "phase": phase, "session": session, "id": secrets.token_hex(12)} for name in names]
        stock.command(*podexec, EMIT, data=canonical_json(events), timeout=8)
        return {item["id"] for item in events}

    def history():
        raw = stock.command(*logs, limit=65536, timeout=8)
        return {item["id"]: item for item in map(json.loads, raw.splitlines()) if item["session"] == session}

    def await_ids(ids, read):
        deadline = time.monotonic() + 12
        while not ids <= read().keys():
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)
        return True

    receipts = {}
    observed_gaps = {}
    transitions = []
    normal = Collector(logs, session, folder / "obs11-normal-sink.jsonl")
    try:
        ids = emit("normal")
        delivered = await_ids(ids, lambda: normal.arrivals)
        if normal.process.poll() is not None:
            raise RuntimeError("OBS11_NORMAL_COLLECTOR_ALREADY_STOPPED")
    finally:
        normal.stop()
    receipts.update(normal.arrivals)
    transitions.append({"collector_stopped_at_ms": now_ms(), "running_before_stop": True,
                        "all_normal_events_delivered": delivered, "returncode": normal.process.returncode})
    outage = emit("outage")
    if not await_ids(outage, history):
        raise RuntimeError("OBS11_INDEPENDENT_SOURCE_UNAVAILABLE")
    # The watcher compares a second read of CRI history with the collector's
    # delivered IDs. An alert time comes only from a matching journald entry.
    for event_id in sorted(outage - receipts.keys()):
        observed_gaps[event_id] = now_ms()
        stock.command("logger", "--tag", journal_tag, "--", event_id)
    def alerts():
        lines = stock.command("journalctl", "--quiet", "--no-pager", "-o", "json", "-t", journal_tag,
                              limit=131072, timeout=5)
        return {e["MESSAGE"]: int(e["__REALTIME_TIMESTAMP"]) // 1000
                for e in map(json.loads, lines.splitlines()) if e.get("MESSAGE") in outage}

    if observed_gaps:
        await_ids(set(observed_gaps), alerts)
    reported_alerts = alerts()
    outage_events = {key: value for key, value in history().items() if key in outage}
    if set(outage_events) != outage:
        raise RuntimeError("OBS11_INDEPENDENT_SOURCE_CHANGED")
    outage_check = close_outage(outage_events, values, receipts)
    transitions.append({"outage_presence_check": outage_check})
    resumed = Collector(logs, session, folder / "obs11-recovered-sink.jsonl")
    try:
        recovered = emit("recovered")
        restored = await_ids(recovered, lambda: resumed.arrivals)
        transitions.append({"recovery_checked_at_ms": now_ms(), "all_recovery_events_delivered": restored})
    finally:
        resumed.stop()
    receipts.update(resumed.arrivals)
    events = history()
    if set(events) != ids | outage | recovered or len(events) != 3 * len(names):
        raise RuntimeError("OBS11_SOURCE_EVENT_SET_CHANGED")
    offset_after = time.time_ns() - time.monotonic_ns()
    rows = []
    decisions = {}
    for event_id, event in events.items():
        # The dependent presence check consumes only the forwarding sink.
        decisions[event_id] = (outage_check["results"][event_id] if event_id in outage
                               else "PASS" if event_id in receipts else "UNKNOWN")
        uncertainty = math.ceil(max(abs(event["clock_offset_ns"] - offset)
                                    for offset in (clock_offset, offset_after)) / 1_000_000) + 1
        rows.append({"record": event["record"], "event_at_ms": event["event_at_ms"],
                     "arrived_at_ms": receipts.get(event_id), "gap_marked_at_ms": observed_gaps.get(event_id),
                     "alert_at_ms": reported_alerts.get(event_id), "dependent_result": decisions[event_id],
                     "clock_uncertainty_ms": uncertainty})
    env_ref = captured["environment"].ref().model_dump(mode="json")
    packet = {"schema": gap.SCHEMA, "environment_ref": env_ref, "session": session, "events": rows}
    gap.validate_record(packet, environment_ref=env_ref, session=session)
    raw = canonical_json(packet)
    stock.save(folder, "obs11-producer-receipt.json", {
        "session": session, "environment_ref": env_ref, "probe_uid": owner["pod_uid"],
        "source": "synthetic events on owned probe CRI stdout", "sink": "owned kubectl logs forwarding process",
        "alert_sink": "node system journal", "dependent_test": "event ID present in the forwarding sink",
        "source_history": list(events.values()), "transitions": transitions, "arrivals": receipts,
        "marks": observed_gaps, "alerts": reported_alerts, "dependent_results": decisions,
        "packet_file_sha256": sha256(raw).hexdigest()})
    stock.command(*podexec, WRITE_STATUS, session, data=raw)
    stock.save(folder, "collection-status.json", raw)
    return session
