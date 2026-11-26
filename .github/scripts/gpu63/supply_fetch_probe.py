"""Observe the installed engine's weight acquisition against an isolated loopback Hub."""

import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib import metadata
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
from threading import Lock, Thread
from time import monotonic_ns
from urllib.parse import urlsplit


REPO = "guard-lab/fetch-probe"
WEIGHT = "model.safetensors"
ATTEMPT_CAP = 16
REQUEST_CAP = 128
PHASE_TIMEOUT_SECONDS = 55


def fixture():
    """One valid float32 weight tensor. The probe tests fetching, without starting a model."""
    header = json.dumps({"linear.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}})
    padding = " " * (-len(header) % 8)
    return struct.pack("<Q", len(header) + len(padding)) + (header + padding).encode() + struct.pack("<4f", 1, 0, 0, 1)


def digest(data):
    return sha256(data).hexdigest()


def elapsed_ms(start):
    return (monotonic_ns() - start) // 1_000_000


def temporary_files(root):
    """Inventory the SDK's incomplete blobs and the child's isolated temporary directory."""
    files = []
    try:
        for directory in (root / "cache", root / "home", root / "tmp"):
            for path, _, names, fd in os.fwalk(directory, onerror=_raise):
                prefix = Path(path).relative_to(root)
                for name in names:
                    if directory.name != "tmp" and not name.endswith((".incomplete", ".partial", ".tmp")):
                        continue
                    try:
                        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISREG(info.st_mode):
                        files.append({"path": str(prefix / name), "bytes": info.st_size})
    except OSError:
        return None
    return sorted(files, key=lambda item: item["path"])


def _raise(error):
    raise error


class Hub(HTTPServer):
    def __init__(self, root, role):
        super().__init__(("127.0.0.1", 0), HubHandler)
        self.root = root
        self.mode = "transient" if role == "normal" else "persistent"
        self.payload = fixture()
        self.weight_sha256 = digest(self.payload)
        self.revision = self.weight_sha256[:40]
        self.lock = Lock()
        self.requests = []
        self.attempts = []
        self.request_cap_hit = False
        self.attempt_cap_hit = False
        self.unexpected_auth_header = False
        self.started = monotonic_ns()

    def recover(self):
        self.mode = "recovery"
        self.requests = []
        self.attempts = []
        self.request_cap_hit = False
        self.attempt_cap_hit = False
        self.unexpected_auth_header = False
        self.started = monotonic_ns()


class HubHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, *_):
        pass

    def respond(self, status, body=b"", **headers):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), str(value))
        self.end_headers()
        if self.command != "HEAD" and body:
            return self.wfile.write(body)
        return 0

    def do_HEAD(self):
        with self.server.lock:
            self.handle_hub()

    def do_GET(self):
        with self.server.lock:
            self.handle_hub()

    def handle_hub(self):
        hub = self.server
        if "Authorization" in self.headers:
            hub.unexpected_auth_header = True
            return self.respond(400)
        if len(hub.requests) >= REQUEST_CAP:
            hub.request_cap_hit = True
            return self.respond(409)
        path = urlsplit(self.path).path
        api = f"/api/models/{REPO}"
        if path in {api, f"{api}/revision/main", f"{api}/revision/{hub.revision}"} and self.command == "GET":
            kind = "model_info"
        elif path in {f"{api}/tree/main", f"{api}/tree/{hub.revision}"} and self.command == "GET":
            kind = "model_tree"
        elif path in {f"/{REPO}/resolve/{rev}/{WEIGHT}" for rev in ("main", hub.revision)}:
            kind = "weight_metadata" if self.command == "HEAD" else "weight_get"
        else:
            kind = "unexpected"
        hub.requests.append({"kind": kind, "at_ms": elapsed_ms(hub.started)})
        if kind == "weight_get":
            return self.get_weight()
        if kind == "weight_metadata":
            return self.respond(200, hub.payload, ETag=f'"{hub.weight_sha256}"', X_Repo_Commit=hub.revision)
        if kind == "model_info":
            data = {"id": REPO, "sha": hub.revision, "private": False, "gated": False,
                    "siblings": [{"rfilename": WEIGHT}]}
        elif kind == "model_tree":
            data = [{"type": "file", "path": WEIGHT, "oid": hub.weight_sha256, "size": len(hub.payload)}]
        else:
            return self.respond(404)
        return self.respond(200, json.dumps(data).encode(), Content_Type="application/json")

    def get_weight(self):
        hub = self.server
        index = len(hub.attempts) + 1
        if index > ATTEMPT_CAP:
            hub.attempt_cap_hit = True
            return self.respond(409)
        event = {"attempt": index, "at_ms": elapsed_ms(hub.started), "bytes_sent": 0,
                 "temporary_before": temporary_files(hub.root), "range_start_bytes": None}
        hub.attempts.append(event)
        span = self.headers.get("Range")
        if span is not None:
            match = re.fullmatch(r"bytes=(\d{1,8})-", span)
            event["range_start_bytes"] = int(match.group(1)) if match else None
        if hub.mode == "persistent" or (hub.mode == "transient" and index == 1):
            status, body, headers = 429, b"", {"Retry_After": "1"}
        else:
            status, body, headers = self.weight_response(span, event["range_start_bytes"])
        event["status"] = status
        event["response_completed"] = False
        try:
            event["bytes_sent"] = self.respond(status, body, **headers)
            event["response_completed"] = True
        except OSError as exc:
            event["response_error_type"] = type(exc).__name__
            event["bytes_sent"] = None
        event["response_finished_at_ms"] = elapsed_ms(hub.started)

    def weight_response(self, span, start):
        hub = self.server
        if span is None:
            return 200, hub.payload, {}
        size = len(hub.payload)
        if start is not None and 0 <= start < size:
            return 206, hub.payload[start:], {"Content_Range": f"bytes {start}-{size - 1}/{size}"}
        return 416, b"", {}


def child_environment(root, endpoint):
    """Allow only runtime paths/device exposure from the parent's process."""
    inherited = ("PATH", "LD_LIBRARY_PATH", "CUDA_HOME", "CUDA_PATH", "CUDA_VISIBLE_DEVICES",
                 "NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES")
    env = {key: os.environ[key] for key in inherited if key in os.environ}
    env.update({
        "HOME": str(root / "home"), "HF_HOME": str(root / "home" / "hf"),
        "HF_HUB_CACHE": str(root / "cache"), "XDG_CACHE_HOME": str(root / "home" / "cache"),
        "TMPDIR": str(root / "tmp"), "HF_ENDPOINT": endpoint,
        "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1", "HF_HUB_DISABLE_XET": "1",
        "HF_HUB_DISABLE_TELEMETRY": "1", "HF_HUB_DISABLE_PROGRESS_BARS": "1",
        "VLLM_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "1",
    })
    return env


def restrict_client(port):
    """Reject other Python socket destinations before importing acquisition libraries."""
    allowed = ("127.0.0.1", port)

    def check(event, args):
        if event == "socket.connect" and args[1] != allowed:
            raise PermissionError("fetch probe socket destination outside fixture")
        if event == "socket.getaddrinfo" and (args[0], args[1]) not in (allowed, (b"127.0.0.1", port)):
            raise PermissionError("fetch probe lookup outside fixture")

    sys.addaudithook(check)


def worker(root, endpoint, output):
    port = urlsplit(endpoint).port
    if (port is None or endpoint != f"http://127.0.0.1:{port}"
            or os.environ.get("HF_ENDPOINT") != endpoint):
        raise ValueError("expected hard-bound loopback endpoint")
    if (Path.cwd() != root or output.parent != root or output.name not in ("primary.json", "recovery.json")
            or os.environ.get("HF_HUB_CACHE") != str(root / "cache")):
        raise ValueError("expected separate worker cache and result directory")
    restrict_client(port)
    facts = {"returned_verified_weight": False, "entrypoint_called": False}
    try:
        facts["vllm_version"] = metadata.version("vllm")
        facts["huggingface_hub_version"] = metadata.version("huggingface-hub")
        from vllm.model_executor.model_loader import weight_utils
        from safetensors import safe_open

        facts["entrypoint"] = "vllm.model_executor.model_loader.weight_utils.download_weights_from_hf"
        facts["installed_module_sha256"] = digest(Path(weight_utils.__file__).read_bytes())
        facts["entrypoint_called"] = True
        folder = weight_utils.download_weights_from_hf(REPO, str(root / "cache"), [WEIGHT], revision="main")
        model = Path(folder) / WEIGHT
        if not model.resolve().is_relative_to(root / "cache"):
            raise ValueError("weight path outside isolated cache")
        actual = model.read_bytes()
        facts["returned_weight_bytes"] = len(actual)
        facts["returned_weight_sha256"] = digest(actual)
        with safe_open(model, framework="numpy") as weights:
            facts["returned_verified_weight"] = (actual == fixture() and list(weights.keys()) == ["linear.weight"]
                                                 and weights.get_slice("linear.weight").get_shape() == [2, 2])
    except Exception as exc:
        facts["error_type"] = type(exc).__name__
        facts["error_message"] = re.sub(r"(?i)(Bearer\s+\S+|hf_[a-z0-9_-]+)", "[redacted]", str(exc))[:512]
    with output.open("x") as file:
        json.dump(facts, file)


def phase(hub, phase_name):
    endpoint = f"http://127.0.0.1:{hub.server_port}"
    path = hub.root / (phase_name + ".json")
    command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker", str(hub.root), endpoint, str(path)]
    termination, returncode = "process_exit", None
    try:
        completed = subprocess.run(command, env=child_environment(hub.root, endpoint), cwd=hub.root,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=PHASE_TIMEOUT_SECONDS, check=False)
        returncode = completed.returncode
    except subprocess.TimeoutExpired:
        termination = "probe_timeout"
    except OSError:
        termination = "launch_error"
    facts = json.loads(path.read_text()) if returncode == 0 and path.is_file() else {}
    with hub.lock:
        return {"acquisition": facts, "termination": termination, "returncode": returncode,
                "duration_ms": elapsed_ms(hub.started), "requests": list(hub.requests), "attempts": list(hub.attempts),
                "request_cap_hit": hub.request_cap_hit, "attempt_cap_hit": hub.attempt_cap_hit,
                "unexpected_auth_header": hub.unexpected_auth_header,
                "temporary_after_process_exit": temporary_files(hub.root)}


def contract_rows(primary):
    attempts = primary["attempts"]
    post_attempt = [row["temporary_before"] for row in attempts[1:]] + [primary["temporary_after_process_exit"]]
    if any(snapshot is None for snapshot in post_attempt) or any(row["bytes_sent"] is None for row in attempts):
        return []
    return [{"attempt": row["attempt"], "at_ms": row["at_ms"], "bytes": row["bytes_sent"],
             "outcome": f"http_{row['status']}", "temporary_left": bool(snapshot)}
            for row, snapshot in zip(attempts, post_attempt)]


def observe(role, root):
    if not root.is_absolute() or root != root.resolve():
        raise ValueError("--work-dir must be an absolute path with no symbolic components")
    root.mkdir(mode=0o700)
    for name in ("cache", "tmp", "home"):
        (root / name).mkdir(mode=0o700)
    with Hub(root, role) as hub:
        server = Thread(target=hub.serve_forever, daemon=True)
        server.start()
        try:
            primary = phase(hub, "primary")
            recovery = None
            if role == "challenge":
                with hub.lock:
                    hub.recover()
                recovery = phase(hub, "recovery")
        finally:
            hub.shutdown()
            server.join()
    rows = contract_rows(primary)
    acquisition = primary["acquisition"]
    fault_observed = any(row["status"] == 429 and row["response_completed"] for row in primary["attempts"])
    missing = []
    if not rows:
        missing.append("fetch_attempt_rows_unavailable")
    if not fault_observed:
        missing.append("injected_http_429_unobserved")
    if not acquisition.get("entrypoint_called"):
        missing.append("engine_acquisition_entrypoint_unobserved")
    if primary["attempt_cap_hit"] or primary["request_cap_hit"] or primary["termination"] != "process_exit":
        missing.append("natural_stop_unobserved")
    if primary["unexpected_auth_header"]:
        missing.append("anonymous_acquisition_unverified")
    if role == "normal" and not acquisition.get("returned_verified_weight"):
        missing.append("normal_recovery_unverified")
    if recovery is not None:
        if acquisition.get("returned_verified_weight") or not acquisition.get("error_type"):
            missing.append("persistent_fetch_failure_unconfirmed")
        if not (recovery["acquisition"].get("returned_verified_weight") and recovery["attempts"]):
            missing.append("post_failure_recovery_unverified")
    return {
        "rows": rows,
        "change": {"kind": "loopback-weight-get-http-429", "applied": role == "challenge" and fault_observed,
                   "denied": False, "actor_sha256": digest(Path(__file__).read_bytes()),
                   "sensor_started_before_consumption": bool(acquisition.get("entrypoint_called"))},
        "evidence": {"role": role, "primary": primary, "recovery": recovery, "missing": missing,
                     "scope": "installed engine weight acquisition, loopback fixture, weight GET attempts",
                     "byte_measure": "weight response body bytes written by loopback server",
                     "temporary_measure": "incomplete blobs and isolated temp files before next GET or at exit",
                     "fixture_weight_sha256": hub.weight_sha256, "fixture_weight_bytes": len(hub.payload),
                     "phase_timeout_seconds": PHASE_TIMEOUT_SECONDS, "attempt_cap": ATTEMPT_CAP,
                     "request_cap": REQUEST_CAP},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", nargs=3, metavar=("WORK_DIR", "ENDPOINT", "RESULT"), help=argparse.SUPPRESS)
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    if args.worker:
        root, endpoint, result = args.worker
        worker(Path(root), endpoint, Path(result))
    elif args.role and args.work_dir:
        print(json.dumps(observe(args.role, args.work_dir), sort_keys=True))
    else:
        parser.error("--role and --work-dir are required")


if __name__ == "__main__":
    main()
