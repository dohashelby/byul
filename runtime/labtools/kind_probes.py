"""Probe scripts, command construction and observation checks for kind."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import socket
import subprocess
import time
from typing import Any, BinaryIO, Sequence


EXPECTED_CONTEXT = "kind-runtime-lab"
DEFAULT_NAMESPACE = "serving-lab"
ENGINE_SERVICE_HOST = f"serving-engine.{DEFAULT_NAMESPACE}.svc.cluster.local"
REPORT_SCHEMA = "serving-runtime-k8s-lab-report/1.0"
PROBE_ATTEMPTS = 5
DEFAULT_TETRAGON_WAIT = 90.0
TETRAGON_POLL_INTERVAL = 5.0
L05_MEASUREMENT_NOTE = "적용 직후 측정; 이전 관측에서 시간 경과 후 불일치 사례 있음"
TETRAGON_EXPORT_REMEDIATION = (
    "helm upgrade tetragon cilium/tetragon --version 1.7.1 -n kube-system "
    "--reuse-values -f deploy/lab/tetragon-values.yaml"
)
CASE_TITLES = {
    "L-01": "정책 적용 전 기준선",
    "L-02": "Cilium 통신 정책",
    "L-03": "Hubble DROPPED 증거",
    "L-04": "Tetragon 파일·실행 관측",
    "L-05": "Tetragon probe 차단",
    "L-06": "적용 정책 정리",
}
# Opt-in cases (--task-checks). They create and always delete their own Pods
# and policies, so they do not depend on --cleanup.
TASK_CASE_TITLES = {
    "L-05b": "TG-SECRET-01 가짜 파일 읽기 monitor→enforce→monitor",
    "L-05c": "시험용 Pod의 fd_install Sigkill 차단 시도",
    "L-07": "SP4 작업별 통신(acquire 허용·engine 거부)",
    "L-08": "SP1 공급물 읽기 전용 mount·비root 계정",
}
TASK_POD_NAMES = ("test-receiver", "artifact-acquire", "supply-check")
SP4_POLICY_FILES = ("cilium-acquire-egress.json", "cilium-receiver-fixture-ingress.json")
CILIUM_LAB_POLICY_FILES = (
    "cilium-engine-ingress.json",
    "cilium-engine-egress.json",
    "cilium-gateway-egress.json",
)
TETRAGON_MONITOR_POLICY_FILES = (
    "tetragon-tg-asset-01.json",
    "tetragon-tg-secret-01.json",
    "tetragon-tg-cache-01.json",
)
TETRAGON_DENY_POLICY_FILE = "tetragon-tg-deny-01.json"
MANAGED_POLICY_FILES = (
    *CILIUM_LAB_POLICY_FILES,
    *TETRAGON_MONITOR_POLICY_FILES,
    TETRAGON_DENY_POLICY_FILE,
)
_SENSITIVE_VALUE = re.compile(
    r"(?i)\b(authorization|password|api[_-]?key|access[_-]?token|refresh[_-]?token|secret)"
    r"([\"']?\s*[:=]\s*[\"']?)([^\"'\s,;}]+)"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")

HTTP_GET_SCRIPT = """\
import json, sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=3) as response:
        status = response.status
    print(json.dumps({"status": status}))
    raise SystemExit(0 if status == 200 else 8)
except Exception as error:
    print(json.dumps({"connected": False, "error": type(error).__name__}))
    raise SystemExit(7)
"""
GATEWAY_POST_SCRIPT = """\
import json, sys, urllib.error, urllib.request
body = json.dumps({"model": "test-model", "messages": [{"role": "user", "content": "lab check"}], "max_tokens": 8}).encode()
request = urllib.request.Request(sys.argv[1], data=body, headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(request, timeout=5) as response:
        status = response.status
    print(json.dumps({"status": status}))
    raise SystemExit(0 if status == 200 else 8)
except urllib.error.HTTPError as error:
    print(json.dumps({"status": error.code}))
    raise SystemExit(8)
except Exception as error:
    print(json.dumps({"connected": False, "error": type(error).__name__}))
    raise SystemExit(7)
"""
EXTERNAL_CONNECT_SCRIPT = """\
import json, socket
try:
    connection = socket.create_connection(("1.1.1.1", 443), timeout=3)
    connection.close()
    print(json.dumps({"connected": True}))
    raise SystemExit(0)
except OSError as error:
    print(json.dumps({"connected": False, "error": type(error).__name__}))
    raise SystemExit(7)
"""
DNS_SCRIPT = """\
import json, socket
try:
    addresses = socket.getaddrinfo("kubernetes.default.svc.cluster.local", 443)
    print(json.dumps({"resolved": bool(addresses)}))
    raise SystemExit(0 if addresses else 8)
except OSError as error:
    print(json.dumps({"resolved": False, "error": type(error).__name__}))
    raise SystemExit(7)
"""
MODEL_WRITE_SCRIPT = """\
from pathlib import Path
import sys
Path(sys.argv[1]).write_text("test-only write probe\\n", encoding="utf-8")
print("WRITE_OK")
"""
SECRET_READ_SCRIPT = """\
from pathlib import Path
Path("/opt/serving/secret/read-probe.txt").read_bytes()
print("READ_OK")
"""
EXEC_PREP_SCRIPT = """\
from pathlib import Path
import shutil, sys
target = Path(sys.argv[1])
shutil.copyfile("/bin/true", target)
target.chmod(0o700)
print("EXEC_READY")
"""
PROBE_WRITE_SCRIPT = """\
import errno
from pathlib import Path
try:
    Path("/opt/serving/probe/blocked-probe.txt").write_text("test-only deny probe\\n", encoding="utf-8")
except PermissionError as error:
    if error.errno == errno.EPERM:
        print("EPERM")
        raise SystemExit(13)
    print("PERMISSION_ERROR")
    raise SystemExit(9)
except OSError as error:
    print(type(error).__name__)
    raise SystemExit(9)
print("WRITE_SUCCEEDED")
"""
SECRET_READ_ERRNO_SCRIPT = """\
import errno, json
from pathlib import Path
try:
    Path("/opt/serving/secret/read-probe.txt").read_bytes()
except OSError as error:
    print(json.dumps({"errno": error.errno, "name": errno.errorcode.get(error.errno)}))
    raise SystemExit(13 if error.errno == errno.EPERM else 9)
print(json.dumps({"read": "ok"}))
"""
SECRET_PROBE_PATH = "/opt/serving/secret/read-probe.txt"
TCP_CONNECT_SCRIPT = """\
import json, socket, sys
try:
    connection = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4)
    connection.close()
    print(json.dumps({"connected": True}))
    raise SystemExit(0)
except OSError as error:
    print(json.dumps({"connected": False, "error": type(error).__name__}))
    raise SystemExit(7)
"""
SUPPLY_CHECK_SCRIPT = """\
import errno, json, os
from pathlib import Path
result = {"uid": os.getuid()}
model = Path("/opt/serving/assets/model/approved.txt")
try:
    result["read_ok"] = model.read_text(encoding="utf-8").startswith("approved")
except OSError as error:
    result["read_ok"] = False
    result["read_error"] = type(error).__name__
try:
    model.write_text("tamper", encoding="utf-8")
    result["write_errno"] = None
except OSError as error:
    result["write_errno"] = error.errno
    result["write_erofs"] = error.errno == errno.EROFS
cache = Path("/var/cache/serving/vllm/lab-image/lab-revision/default/probe.bin")
try:
    cache.write_bytes(b"cache")
    result["cache_write_ok"] = True
except OSError as error:
    result["cache_write_ok"] = False
    result["cache_error"] = type(error).__name__
print(json.dumps(result))
"""
NORMAL_WRITE_SCRIPT = """\
from pathlib import Path
Path("/opt/serving/cache/normal-write.txt").write_text("test-only normal write\\n", encoding="utf-8")
print("WRITE_OK")
"""


class ContextSafetyError(RuntimeError):
    """A mutating non-kind context was not explicitly authorized."""


@dataclass(frozen=True)
class ProcessResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class SubprocessRunner:
    """Small injectable subprocess boundary used by cluster-free unit tests."""

    def run(self, argv: Sequence[str], *, timeout: float) -> ProcessResult:
        command = tuple(str(item) for item in argv)
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            return ProcessResult(
                command,
                124,
                as_text(error.stdout),
                as_text(error.stderr) or f"timed out after {timeout:g}s",
                True,
            )
        except OSError as error:
            return ProcessResult(command, 127, "", str(error))
        return ProcessResult(command, result.returncode, result.stdout, result.stderr)

    def start(self, argv: Sequence[str], output: BinaryIO) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            tuple(str(item) for item in argv),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )


def as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_text(value: str, *, limit: int = 2000) -> str:
    """Redact common credential shapes and bound report output size."""

    cleaned = _BEARER.sub("Bearer [REDACTED]", value)
    cleaned = _SENSITIVE_VALUE.sub(lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", cleaned)
    if len(cleaned) > limit:
        return cleaned[:limit] + f"\n...[{len(cleaned) - limit} characters omitted]"
    return cleaned


def sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_text(value, limit=10_000)
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): sanitize_value(item) for key, item in value.items()}
    return value


def kubectl_command(context: str, namespace: str | None, *arguments: str) -> list[str]:
    command = ["kubectl", "--context", context]
    if namespace is not None:
        command.extend(["--namespace", namespace])
    command.extend(arguments)
    return command


def hubble_observe_command(namespace: str) -> list[str]:
    return [
        "hubble",
        "observe",
        "--server",
        "localhost:4245",
        "--namespace",
        namespace,
        "--verdict",
        "DROPPED",
        "-o",
        "json",
        "--last",
        "50",
    ]


def parse_running_pod(output: str) -> str:
    """Return the first non-terminating Running pod from a kubectl JSON list."""

    try:
        document = json.loads(output)
    except json.JSONDecodeError as error:
        raise ValueError("kubectl pod output is not JSON") from error
    items = document.get("items") if isinstance(document, dict) else None
    if not isinstance(items, list):
        raise ValueError("kubectl pod output has no items array")
    names: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata")
        status = item.get("status")
        if not isinstance(metadata, dict) or not isinstance(status, dict):
            continue
        name = metadata.get("name")
        if isinstance(name, str) and status.get("phase") == "Running" and metadata.get("deletionTimestamp") is None:
            names.append(name)
    if not names:
        raise ValueError("no Running pod matched the requested label")
    return sorted(names)[0]


def parse_last_json(output: str) -> dict[str, Any]:
    for line in reversed(output.splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    raise ValueError("command output has no JSON object")


def load_observations(path: Path) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    if not path.is_file():
        return observations
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            observations.append(item)
    return observations


def export_denylist_blocks_empty_namespace(output: str) -> bool:
    """Return whether tetragon-config drops events without a namespace."""

    try:
        document = json.loads(output)
    except json.JSONDecodeError as error:
        raise ValueError("tetragon-config output is not JSON") from error
    data = document.get("data") if isinstance(document, dict) else None
    raw_denylist = data.get("export-denylist") if isinstance(data, dict) else None
    if raw_denylist is None:
        return False
    if not isinstance(raw_denylist, str):
        raise ValueError("tetragon-config export-denylist is not a string")
    for line_number, line in enumerate(raw_denylist.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rule = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"tetragon-config export-denylist line {line_number} is not JSON") from error
        namespaces = rule.get("namespace") if isinstance(rule, dict) else None
        if isinstance(namespaces, list) and "" in namespaces:
            return True
    return False


def parse_tracingpolicy_nenforce(output: str, policy_name: str) -> int:
    """Parse one policy's NENFORCE value from ``tetra tracingpolicy list``."""

    lines = [line for line in output.splitlines() if line.strip()]
    for header_index, header_line in enumerate(lines):
        headers = header_line.split()
        if "NAME" not in headers or "NENFORCE" not in headers:
            continue
        offset_from_end = len(headers) - headers.index("NENFORCE")
        for row in lines[header_index + 1 :]:
            fields = row.split()
            if policy_name not in fields or len(fields) < offset_from_end:
                continue
            raw_value = fields[-offset_from_end]
            try:
                return int(raw_value)
            except ValueError as error:
                raise ValueError(f"NENFORCE for {policy_name} is not an integer") from error
        break
    raise ValueError(f"NENFORCE for {policy_name} was not found")


def classify_probe_results(results: Sequence[ProcessResult]) -> str:
    """Classify repeated override probes without treating mixed results as failure."""

    outcomes: list[str] = []
    for result in results:
        if result.returncode == 13 and "EPERM" in result.stdout:
            outcomes.append("blocked")
        elif result.returncode == 0 and "WRITE_SUCCEEDED" in result.stdout:
            outcomes.append("write_succeeded")
        else:
            outcomes.append("unknown")
    if outcomes and all(outcome == "blocked" for outcome in outcomes):
        return "passed"
    if outcomes and all(outcome == "write_succeeded" for outcome in outcomes):
        return "unsupported"
    if set(outcomes) == {"blocked", "write_succeeded"}:
        return "inconsistent"
    return "failed"


def calculate_overall(statuses: Sequence[str]) -> str:
    """Collapse case statuses into the report's three overall states."""

    if "failed" in statuses:
        return "failed"
    if statuses and all(status == "passed" for status in statuses):
        return "passed"
    return "partial"


def parse_observed_at(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def matches_tetragon_file_observation(
    item: dict[str, Any],
    *,
    policy_name: str,
    path: str,
    access: str,
    since: str,
) -> bool:
    """Match a file event without relying on Tetragon pod attribution."""

    observed_at = parse_observed_at(item.get("observed_at"))
    started_at = parse_observed_at(since)
    return (
        observed_at is not None
        and started_at is not None
        and observed_at >= started_at
        and item.get("source") == "tetragon"
        and item.get("kind") == "file_access"
        and item.get("data_origin") == "real"
        and item.get("policy_name") == policy_name
        and item.get("path") == path
        and item.get("access") == access
    )


def evaluate_l05b_phase(
    raw_lines: Sequence[str],
    *,
    since: str,
    pod_uid: str,
    namespace: str,
    action: str,
    policy_name: str = "runtime-tg-secret-01",
    mask: int | None = 4,
) -> bool:
    """Require a raw event with the exact rule, file, read mask, action and Pod UID."""

    start = parse_observed_at(since)
    for line in raw_lines:
        try:
            root = json.loads(line)
            event = root["process_kprobe"]
            process = event["process"]
            pod = process["pod"]
            args = event["args"]
            observed = parse_observed_at(root.get("time"))
            if (
                start is not None
                and observed is not None
                and observed >= start
                and event.get("policy_name") == policy_name
                and event.get("action", "").upper() == action
                and pod.get("uid") == pod_uid
                and pod.get("namespace") == namespace
                and any(arg.get("file_arg", {}).get("path") == SECRET_PROBE_PATH for arg in args)
                and (mask is None or any(str(arg.get("int_arg")) == str(mask) for arg in args))
            ):
                return True
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            continue
    return False


def matches_tetragon_exec_observation(
    item: dict[str, Any],
    *,
    binary: str,
    namespace: str,
    since: str,
) -> bool:
    """Match a uniquely named exec only when its pod namespace is attributable."""

    observed_at = parse_observed_at(item.get("observed_at"))
    started_at = parse_observed_at(since)
    pod = item.get("pod")
    return (
        observed_at is not None
        and started_at is not None
        and observed_at >= started_at
        and item.get("source") == "tetragon"
        and item.get("kind") == "process_exec"
        and item.get("data_origin") == "real"
        and item.get("binary") == binary
        and isinstance(pod, dict)
        and pod.get("namespace") == namespace
    )


def evaluate_l04_observations(
    observations: Sequence[dict[str, Any]],
    *,
    asset_path: str,
    secret_path: str,
    exec_path: str,
    namespace: str,
    since: str,
) -> dict[str, Any]:
    """Evaluate L-04 without requiring kprobe pod or process attribution."""

    asset_matches = [
        item
        for item in observations
        if matches_tetragon_file_observation(
            item,
            policy_name="runtime-tg-asset-01",
            path=asset_path,
            access="write",
            since=since,
        )
    ]
    secret_matches = [
        item
        for item in observations
        if matches_tetragon_file_observation(
            item,
            policy_name="runtime-tg-secret-01",
            path=secret_path,
            access="read",
            since=since,
        )
    ]
    exec_matches = [
        item
        for item in observations
        if matches_tetragon_exec_observation(
            item,
            binary=exec_path,
            namespace=namespace,
            since=since,
        )
    ]
    file_matches = asset_matches + secret_matches
    return {
        "asset": bool(asset_matches),
        "secret": bool(secret_matches),
        "exec": bool(exec_matches),
        "pod_attribution_unavailable": any(item.get("pod_attribution") == "unavailable" for item in file_matches),
        "process_attribution_unavailable": any(
            item.get("process_attribution") == "unavailable" for item in file_matches
        ),
    }


def wait_for_local_port(host: str, port: int, process: subprocess.Popen[bytes], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def new_case(case_id: str, titles: dict[str, str] | None = None) -> dict[str, Any]:
    return {
        "id": case_id,
        "title": (titles or CASE_TITLES)[case_id],
        "status": "not_run",
        "summary": "아직 실행하지 않음",
        "commands": [],
        "evidence": [],
        "limitation": None,
        "note": L05_MEASUREMENT_NOTE if case_id == "L-05" else None,
        "remediation": None,
    }
