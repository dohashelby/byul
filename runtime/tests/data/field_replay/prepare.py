"""Extract an allowlisted, pseudonymized replay ZIP from the private field evidence."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import tarfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

SLOT_BYTES = 1024
HEX32 = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])")
KNOWN_BINS = {"/usr/bin/id", "/usr/local/bin/vllm", "/usr/bin/python3"}


def pick(row, keys):
    return {key: row[key] for key in keys.split() if key in row}


def rows(data):
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def encoded(row):
    return json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode()


def jsonl(records):
    return b"".join(encoded(row) + b"\n" for row in records)


def archive(path):
    with tarfile.open(path) as source:
        return {member.name: source.extractfile(member).read() for member in source if member.isfile()}


class Sanitize:
    def __init__(self):
        self.names = {}

    def name(self, realm, value):
        if not value:
            return value
        mapping = self.names.setdefault(realm, {})
        if value not in mapping:
            index = len(mapping) + 1
            if realm in {"request", "session"}:
                mapping[value] = f"{index:032x}"
            elif realm == "hash":
                mapping[value] = f"{index:064x}"
            else:
                mapping[value] = f"{realm}-{index}"
        return mapping[value]

    def request(self, value):
        if not value:
            return value
        match = HEX32.search(value)
        if not match:
            return self.name("id", value)
        prefix = value[:match.start()]
        suffix = value[match.end():]
        if prefix not in {"", "byul-cb-", "chatcmpl-", "cmpl-", "chatcmpl-byul-cb-", "cmpl-byul-cb-"}:
            return self.name("id", value)
        if suffix:
            suffix = "-" + self.name("hash", suffix)[-8:]
        return prefix + self.name("request", match[0]) + suffix

    def gateway(self, row):
        item = pick(row, "schema_version phase recorded_at backend_kind")
        for key, realm in (("environment", "environment"), ("run_id", "run"), ("observation_session_id", "session")):
            if key in row:
                item[key] = self.name(realm, row[key])
        for key in ("request_id", "upstream_request_id"):
            item[key] = self.request(row.get(key))
        item["target"] = {"pod_uid": self.name("uid", row.get("target", {}).get("pod_uid"))}
        item["auth"] = {"principal_id": self.name("principal", row.get("auth", {}).get("principal_id"))}
        item["delivery"] = pick(row["delivery"], "attempted")
        return item

    def audit(self, row):
        item = pick(row, "schema_version record_kind engine state seq pid tid scope audit_event stage "
                        "wall start_wall end_wall mono_ns start_mono_ns end_mono_ns cpu_ns elapsed_ns input_bytes")
        for key in ("request_id", "external_request_id", "gateway_request_id"):
            if key in row:
                item[key] = self.request(row[key])
        for key, realm in (("pod_uid", "uid"), ("plugin_sha256", "hash")):
            if key in row:
                item[key] = self.name(realm, row[key])
        detail = row.get("detail")
        if isinstance(detail, dict) and isinstance(detail.get("executable"), str) and detail["executable"]:
            item["detail"] = {"executable": self.executable(detail["executable"])}
        return item

    def executable(self, binary):
        basename = Path(binary).name
        if basename in {Path(known).name for known in KNOWN_BINS}:
            return basename
        return self.name("binary", basename)

    def process(self, process):
        proc = pick(process, "pid tid")
        if process.get("binary"):
            binary = process["binary"]
            proc["binary"] = binary if binary in KNOWN_BINS else "/replay/" + self.executable(binary)
        if isinstance(process.get("pod"), dict):
            pod = process["pod"]
            proc["pod"] = {
                key: self.name(realm, pod[key])
                for key, realm in (("namespace", "namespace"), ("name", "pod"), ("uid", "uid")) if key in pod
            }
            container = pod.get("container")
            if isinstance(container, dict):
                proc["pod"]["container"] = pick(container, "pid start_time name")
                if container.get("id"):
                    proc["pod"]["container"]["id"] = self.name("container", container["id"])
        return proc

    def tetragon(self, row):
        kind = next(key for key in row if key.startswith("process_"))
        event = row[kind]
        body = {**pick(event, "status signal time"), "process": self.process(event.get("process", {}))}
        if isinstance(event.get("parent"), dict):
            body["parent"] = self.process(event["parent"])
        if kind == "process_kprobe":
            body.update(pick(event, "function_name policy_name action"))
            body["args"] = []
            for arg in event.get("args", []):
                clean = pick(arg, "int_arg")
                for key in ("file_arg", "string_arg"):
                    value = arg.get(key)
                    if key == "file_arg" and isinstance(value, dict) and value.get("path"):
                        clean[key] = {"path": "/replay/" + self.name("path", value["path"])}
                    if key == "string_arg" and isinstance(value, str):
                        clean[key] = "/replay/" + self.name("path", value)
                body["args"].append(clean)
        return {"time": row["time"], "node_name": self.name("node", row.get("node_name")), kind: body}

    def hubble(self, row):
        flow = row["flow"]
        out = pick(flow, "time verdict drop_reason_desc traffic_direction")
        out["IP"] = {k: "192.0.2." + str(self.ip_index(v)) for k, v in pick(flow["IP"], "source destination").items()}
        out["l4"] = {k: pick(v, "source_port destination_port") for k, v in flow["l4"].items() if k in {"TCP", "UDP"}}
        for key in ("source", "destination"):
            value = flow.get(key, {})
            out[key] = {
                k: self.name(realm, value[k]) for k, realm in (("namespace", "namespace"), ("pod_name", "pod")) if k in value
            }
        return {"time": row["time"], "flow": out}

    def ip_index(self, value):
        return int(self.name("ip", value).split("-")[-1])

    def slot(self, content):
        assert len(content) % SLOT_BYTES == 0
        result = bytearray()
        for position in range(0, len(content), SLOT_BYTES):
            original = content[position:position + SLOT_BYTES].strip()
            record = encoded(self.audit(json.loads(original))) if original else b""
            assert len(record) < SLOT_BYTES
            result.extend(record.ljust(SLOT_BYTES - 1, b" ") + b"\n")
        return bytes(result)


def put(zipped, name, data):
    zipped.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)


def snapshot_index(records, sanitize):
    return {
        sanitize.name("uid", row["instance"]["pod_uid"]): {
            "pod_name": sanitize.name("pod", row["instance"]["pod"]),
            "node": sanitize.name("node", row["instance"]["node"]),
        }
        for row in records
    }


def prepare(root, output):
    cases = root / "07-cases"
    sanitize = Sanitize()
    sensors = archive(cases / "sensor-raw.tar.gz")
    gateway = archive(cases / "runtime-records.tar.gz")
    audits = archive(cases / "engine-audit.tar.gz")
    t_events = rows(sensors["tetragon.raw.jsonl"])
    h_events = rows(sensors["hubble.raw.jsonl"])
    hashes = {name: hashlib.sha256((cases / name).read_bytes()).hexdigest() for name in
              ("sensor-raw.tar.gz", "runtime-records.tar.gz", "engine-audit.tar.gz")}
    metadata = {"archive_sha256": hashes, "targets": snapshot_index(rows(gateway["data/target_snapshots.jsonl"]), sanitize), "cases": {}}
    with ZipFile(output, "w") as zipped:
        put(zipped, "gateway.jsonl", jsonl(sanitize.gateway(x) for x in rows(gateway["data/gateway_records.jsonl"])))
        for path, content in sorted(audits.items()):
            name = Path(path).name
            if re.fullmatch(r"engine_audit\.[a-z]+\.pid\d+\.slots", name):
                redacted = sanitize.slot(content)
                put(zipped, f"audit/{name}", redacted)
                companion = f"{path}.relay.json"
                if companion in audits:
                    row = json.loads(audits[companion])
                    assert row["sha256"] == hashlib.sha256(content).hexdigest()
                    row = pick(row, "schema origin_node_time_ns received_at size transport trust")
                    row["sha256"] = hashlib.sha256(redacted).hexdigest()
                    put(zipped, f"audit/{name}.relay.json", encoded(row))
            elif re.fullmatch(r"engine_audit\.[a-z]+\.pid\d+\.jsonl(?:\.\d+)?", name):
                put(zipped, f"audit/{name}", jsonl(sanitize.audit(x) for x in rows(content)))
            elif name == "relay-gaps.jsonl":
                gaps = []
                for row in rows(content):
                    gap = pick(row, "schema opened_at closed_at last_healthy_at segment_after segment_before")
                    gap["gap_id"] = sanitize.name("gap", row["gap_id"])
                    stream = row.get("stream")
                    gap["stream"] = stream if stream and re.fullmatch(r"engine_audit/engine_audit\.[a-z]+\.pid\d+\.jsonl(?:\.\d+)?", stream) else None
                    gaps.append(gap)
                put(zipped, "audit/relay-gaps.jsonl", jsonl(gaps))
        for case in ("17-3", "17-2", "17-4", "17-1"):
            field = json.loads((cases / case / "incident.json").read_text())
            window = field["window"]
            meta = {"start": window["start_at"], "end": window["end_at"],
                    "pod": sanitize.name("pod", window["pod"]), "namespace": sanitize.name("namespace", "serving-lab")}
            if case == "17-1":
                def stage_summary(doc):
                    return {**pick(doc, "verdict reason sole_request"), "candidates": [
                        sanitize.request(x["request_id"]) for x in doc["candidates"]
                    ], "metrics": [pick(x, "stage metric cpu_ms elapsed_ms") for x in doc["matched_stages"]]}
                meta["scoped"] = stage_summary(field)
                unscoped = json.loads((cases / case / "incident-unscoped.json").read_text())
                meta["unscoped"] = stage_summary(unscoped)
                target_rows = [
                    row for row in t_events if any(
                        isinstance(v, dict) and v.get("process", {}).get("pod", {}).get("name") == window["pod"]
                        for k, v in row.items() if k.startswith("process_")
                    ) and meta["start"][:19] <= row["time"][:19] <= meta["end"][:19]
                ]
            else:
                meta["counts"] = dict(Counter(
                    "|".join((x["event_type"], x["request_attribution"]["request"]["state"],
                              x["request_attribution"]["request"]["reason"])) for x in field["events"]
                ))
                # The field CLI consumed the redacted window. Select those same
                # raw events from the sensor archive, keeping archive order.
                wanted = {x["time"] for x in rows((cases / case / "tetragon.window.jsonl").read_bytes())}
                target_rows = [
                    x for x in t_events if x["time"] in wanted
                    and any(k in x for k in ("process_exec", "process_exit", "process_kprobe"))
                ]
            put(zipped, f"{case}/tetragon.jsonl", jsonl(sanitize.tetragon(x) for x in target_rows))
            hubble = [x for x in h_events if meta["start"][:19] <= x["time"][:19] <= meta["end"][:19]]
            put(zipped, f"{case}/hubble.jsonl", jsonl(sanitize.hubble(x) for x in hubble))
            metadata["cases"][case] = meta
        analysis = json.loads((root / "analysis.json").read_text())
        metadata["roles"] = {
            case: {sanitize.request(x["request_id"]): label for label, x in info.get("requests", {}).items()
                   if isinstance(x, dict) and x.get("request_id")}
            for case, info in analysis.items() if isinstance(info, dict)
        }
        operator_control = json.loads((cases / "17-4" / "overlap.json").read_text())
        metadata["roles"]["17-4"] = {sanitize.request(operator_control["tool"]["request_id"]): "normal-tool"}
        put(zipped, "cases.json", encoded(metadata))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    prepare(args.evidence, args.output)
