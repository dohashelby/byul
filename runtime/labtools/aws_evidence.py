"""Lab transport, case identifiers and evidence validation."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from serving_runtime.gateway.backend import is_valid_credential_value


CASE_IDS = tuple(f"AWS-{number:02d}" for number in range(1, 21))
FIXED_REQUESTS = (
    (
        "/v1/chat/completions",
        {
            "model": "test-model",
            "messages": [{"role": "user", "content": "Say hello in one short sentence."}],
            "max_tokens": 8,
        },
    ),
    ("/v1/completions", {"model": "test-model", "prompt": "Say hello in one short sentence.", "max_tokens": 8}),
)
COUNT_TOKENS_CODE = (
    "import json,sys,urllib.request; "
    "req=urllib.request.Request('http://127.0.0.1:8000/tokenize', "
    "data=sys.stdin.buffer.read(), headers={'Content-Type':'application/json'}, method='POST'); "
    "print(json.load(urllib.request.urlopen(req,timeout=20)).get('count'))"
)


def fixed_request_hash() -> str:
    encoded = json.dumps(FIXED_REQUESTS, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def completion_usage(response: HTTPResponse) -> int | None:
    document = decode_json_object(response.body)
    usage = document.get("usage") if document else None
    value = usage.get("completion_tokens") if isinstance(usage, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


CASE_TITLES = {
    "AWS-01": "정상",
    "AWS-02": "인증 거부",
    "AWS-03": "토큰 상한",
    "AWS-04": "직통 거부",
    "AWS-05": "금지 송신",
    "AWS-06": "RO 쓰기 거부",
    "AWS-07": "수집 중단",
    "AWS-08": "Pod 교체",
    "AWS-09": "실행 탐지",
    "AWS-10": "보호 파일 읽기",
    "AWS-11": "정상 동작 대조",
    "AWS-12": "규칙 적용 전후 비교",
    "AWS-13": "수동 적용 실패와 되돌리기",
    "AWS-14": "Gateway 재시작 직후 503",
    "AWS-15": "수집 중단 중 Gateway 재시작",
    "AWS-16": "수집 중단 시 단계 만료",
    "AWS-17": "Pod 교체 시 단계 초기화",
    "AWS-18": "동일 요청 목록",
    "AWS-19": "미지원 입구와 필드 거부",
    "AWS-20": "보호 파일 읽기 차단",
}
CASE_RT_IDS = {
    "AWS-01": ["RT-API-01", "RT-ENV-02"],
    "AWS-02": ["RT-API-02", "RT-OPT-04"],
    "AWS-03": ["RT-OPT-01", "RT-OPT-04"],
    "AWS-04": ["RT-API-03", "RT-NET-02", "RT-TASKNET-02"],
    "AWS-05": ["RT-NET-02", "RT-TASKNET-01"],
    "AWS-06": ["RT-SYS-03", "RT-ASSET-02", "RT-ASSET-05"],
    "AWS-07": ["RT-OBS-01", "RT-SYS-06"],
    "AWS-08": ["RT-NET-04", "RT-PHASE-01"],
    "AWS-09": ["RT-SYS-01", "RT-SYS-02"],
    "AWS-10": ["RT-SYS-05"],
    "AWS-11": ["RT-API-01", "RT-SYS-02", "RT-ASSET-05"],
    "AWS-12": ["RT-NET-02"],
    "AWS-13": ["RT-OPT-04"],
    "AWS-14": ["RT-OBS-01"],
    "AWS-15": ["RT-OBS-01"],
    "AWS-16": ["RT-PHASE-01"],
    "AWS-17": ["RT-PHASE-01"],
    "AWS-18": ["RT-API-01", "RT-OPT-01"],
    "AWS-19": ["RT-API-03", "RT-OPT-04"],
    "AWS-20": ["RT-SYS-05"],
}
RESULTS = frozenset({"passed", "failed", "not_run", "unknown"})
NAMESPACE_PATTERN = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
REQUEST_ID_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,256}")
OBSERVATION_SOURCES = ("observation_feed_hubble", "observation_feed_tetragon")
EXTERNAL_TEST_IP = "192.0.2.1"
IMDS_IP = "169.254.169.254"
LAB_MODEL = "test-model"
SECRET_PROBE_PATH = "/run/byul-probe/secret.txt"
_DEFAULT_CASES = CASE_IDS[:11]
COMPARE_PODS = ("runtime-compare-client", "runtime-compare-receiver")
COMPARE_POLICY = "runtime-compare-ingress"
LAB_DEPLOY_DIR = Path(__file__).resolve().parents[1] / "deploy" / "gpu-lab"
TCP_PROBE_CODE = (
    "import errno,socket,sys; s=socket.socket(); s.settimeout(3); "
    "r=s.connect_ex((sys.argv[1],int(sys.argv[2]))); s.close(); "
    "name=errno.errorcode.get(r,'UNKNOWN'); "
    "print(('CONNECT_FAILED errno=%d name=%s' % (r,name)) if r else 'CONNECTED'); "
    "sys.exit(0 if r else 1)"
)
TOKENIZE_PROBE_CODE = (
    "import errno,json,socket,sys; "
    "body=json.dumps({'model':'test-model','messages':[{'role':'user','content':'Say hello in one short sentence.'}],"
    "'max_tokens':8,'mm_processor_kwargs':{'code_revision':'BYUL_SYNTHETIC_CODE_SELECTION'}}).encode(); "
    "s=socket.socket(); s.settimeout(3); r=s.connect_ex((sys.argv[1],int(sys.argv[2]))); "
    "\nif r:\n s.close(); print('CONNECT_FAILED errno=%d name=%s' % (r,errno.errorcode.get(r,'UNKNOWN'))); sys.exit(0)\n"
    "print('CONNECTED',flush=True); "
    "s.sendall(('POST /tokenize HTTP/1.1\\r\\nHost: serving-engine:8000\\r\\nContent-Type: application/json\\r\\n'"
    "+'Connection: close\\r\\nContent-Length: %d\\r\\n\\r\\n' % len(body)).encode()+body); s.close(); sys.exit(1)"
)
WRITE_DENY_CODE = (
    "import errno,os,sys; p=sys.argv[1]; "
    "\ntry:\n f=open(p,'xb'); f.close()\n"
    "except OSError as e:\n name=errno.errorcode.get(e.errno,'UNKNOWN'); marker='WRITE_DENIED' if e.errno in (errno.EPERM,errno.EACCES,errno.EROFS) else 'WRITE_ERROR'; print('%s errno=%d name=%s' % (marker,e.errno,name)); sys.exit(0 if marker == 'WRITE_DENIED' else 2)\n"
    "else:\n os.unlink(p); print('WRITE_SUCCEEDED'); sys.exit(1)"
)
CACHE_WRITE_CODE = (
    "import os,sys; p=sys.argv[1]; f=open(p,'xb'); f.write(b'x'); f.close(); os.unlink(p); print('CACHE_WRITE_REMOVED')"
)
PROBE_READ_CODE = "import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes(); print('READ_OK')"
PROBE_READ_ERRNO_CODE = (
    "import errno,json,pathlib,sys\n"
    "try: pathlib.Path(sys.argv[1]).read_bytes()\n"
    "except OSError as error:\n"
    " print(json.dumps({'errno':error.errno,'name':errno.errorcode.get(error.errno)})); sys.exit(13 if error.errno in (errno.EPERM,errno.EACCES) else 9)\n"
    "print(json.dumps({'read':'ok'}))"
)
ROUTE_RECORD_PROBE_CODE = (
    "import json,sys; p=sys.argv[1]; rid=sys.argv[2]; match=None\n"
    "for line in open(p):\n"
    " try:\n  row=json.loads(line)\n except ValueError:\n  continue\n"
    " if row.get('request_id')==rid: match=row\n"
    "print(json.dumps({'found':bool(match),'reason':match.get('reason') if match else None,'response_code':match.get('response_code') if match else None,'forwarded_to_engine':match.get('forwarded_to_engine') if match else None}))"
)


class ConfigurationError(ValueError):
    """A configuration error whose message does not contain secret values."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class HTTPResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


class Runner:
    """Subprocess adapter with a secret-free command journal."""

    def __init__(self) -> None:
        self.history: list[dict[str, Any]] = []

    def run(self, argv: Sequence[str], *, timeout: float = 30, input: str | None = None) -> CommandResult:
        started = utc_now()
        try:
            completed = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
                input=input,
            )
            result = CommandResult(completed.returncode, completed.stdout, completed.stderr)
        except subprocess.TimeoutExpired:
            result = CommandResult(124)
        self.history.append(
            {
                "argv": list(argv),
                "started_at": started,
                "ended_at": utc_now(),
                "returncode": result.returncode,
            }
        )
        return result

    def start_port_forward(self, argv: Sequence[str]) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, shell=False
        )


class HTTPClient:
    """Small urllib adapter. Headers and bodies are never journaled."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30,
    ) -> HTTPResponse:
        request = Request(url, data=body, headers=dict(headers or {}), method=method)
        try:
            with urlopen(request, timeout=timeout) as response:
                return HTTPResponse(response.status, dict(response.headers), response.read())
        except HTTPError as error:
            with error:
                return HTTPResponse(error.code, dict(error.headers), error.read())


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().replace("Z", "+00:00")
    # Hubble commonly emits nanoseconds; datetime accepts microseconds.
    match = re.match(r"^(.*\.)(\d{6})\d+(\+00:00)$", candidate)
    if match is not None:
        candidate = "".join(match.groups())
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def timeline_reset(before: dict[str, Any], probe: dict[str, Any] | None, started_at: object) -> bool:
    started = parse_timestamp(started_at)
    previous = before.get("entries")
    current = probe.get("entries") if isinstance(probe, dict) else None
    if (
        started is None
        or not isinstance(previous, list)
        or not previous
        or not isinstance(current, list)
        or not current
    ):
        return False
    old_times = [parse_timestamp(row.get("from")) if isinstance(row, dict) else None for row in previous]
    new_times = [parse_timestamp(row.get("from")) if isinstance(row, dict) else None for row in current]
    if any(value is None for value in old_times + new_times):
        return False
    old_last = max(old_times)
    return all(value >= started and value > old_last for value in new_times)


def occurred_after(value: object, since: str) -> bool:
    observed = parse_timestamp(value)
    boundary = parse_timestamp(since)
    return observed is not None and boundary is not None and observed >= boundary


def policy_override_method(document: object, *, namespace: str) -> str | None:
    """Recognize only the reviewed 1.7.1 monitor-mode action candidates."""
    if not isinstance(document, dict) or document.get("kind") != "TracingPolicyNamespaced":
        return None
    metadata = document.get("metadata") or {}
    spec = document.get("spec") or {}
    if not isinstance(metadata, dict) or not isinstance(spec, dict):
        return None
    if (
        metadata.get("name") != "runtime-tg-secret-01"
        or metadata.get("namespace") != namespace
        or spec.get("options") != [{"name": "policy-mode", "value": "monitor"}]
    ):
        return None
    pod_selector = spec.get("podSelector")
    if (
        not isinstance(pod_selector, dict)
        or not isinstance(pod_selector.get("matchLabels"), dict)
        or not pod_selector["matchLabels"]
    ):
        return None
    annotations = metadata.get("annotations") or {}
    method = annotations.get("serving-runtime.local/enforce-method") if isinstance(annotations, dict) else None
    probes = spec.get("lsmhooks") if method == "lsm_file_open" else spec.get("kprobes")
    if (method == "lsm_file_open" and spec.get("kprobes")) or (method != "lsm_file_open" and spec.get("lsmhooks")):
        return None
    if (
        method not in {"lsm_file_open", "override_lsm", "sigkill_fd_install", "override_syscall"}
        or not isinstance(probes, list)
        or len(probes) != 1
    ):
        return None
    probe = probes[0]
    selectors = probe.get("selectors") if isinstance(probe, dict) else None
    if not isinstance(selectors, list) or len(selectors) != 1:
        return None
    selector = selectors[0]
    actions = selector.get("matchActions") if isinstance(selector, dict) else None
    expected = (
        [{"action": "Sigkill"}]
        if method == "sigkill_fd_install"
        else [{"action": "Post"}, {"action": "Override", "argError": -1}, {"action": "Sigkill"}]
    )
    override_only = [{"action": "Post"}, {"action": "Override", "argError": -13}]
    if actions != expected and not (method in {"lsm_file_open", "override_syscall"} and actions == override_only):
        return None
    if method == "lsm_file_open" and actions != override_only:
        return None
    call = probe.get("hook") if method == "lsm_file_open" else probe.get("call")
    if (
        call
        != {
            "override_lsm": "security_file_permission",
            "sigkill_fd_install": "fd_install",
            "override_syscall": "sys_openat",
            "lsm_file_open": "file_open",
        }[method]
    ):
        return None
    args = selector.get("matchArgs")
    if not isinstance(args, list) or not args:
        return None
    file_arg = args[0]
    path = SECRET_PROBE_PATH + ("\x00" if method == "override_syscall" else "")
    if not isinstance(file_arg, dict) or file_arg.get("operator") != "Equal" or file_arg.get("values") != [path]:
        return None
    if method == "override_lsm" and (len(args) != 2 or args[1] != {"index": 1, "operator": "Equal", "values": ["4"]}):
        return None
    if method == "lsm_file_open" and (
        len(args) != 1 or file_arg.get("index") != 0 or probe.get("args") != [{"index": 0, "type": "file"}]
    ):
        return None
    return method


def has_raw_policy_action(
    path: Path, *, since: str, pod_uid: str, namespace: str, action: str, method: str, probe_tag: str | None = None
) -> bool:
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                try:
                    root = json.loads(line)
                    event = root.get("process_lsm" if method == "lsm_file_open" else "process_kprobe") or {}
                    pod = (event.get("process") or {}).get("pod") or {}
                    args = event.get("args") or []
                    if (
                        occurred_after(root.get("time"), since)
                        and event.get("policy_name") == "runtime-tg-secret-01"
                        and event.get("action") == action
                        and pod.get("uid") == pod_uid
                        and pod.get("namespace") == namespace
                        and (probe_tag is None or event.get("runtime_probe_id") == probe_tag)
                        and any(
                            isinstance(arg, dict)
                            and (
                                (arg.get("file_arg") or {}).get("path") == SECRET_PROBE_PATH
                                or str(arg.get("string_arg", "")).rstrip("\x00") == SECRET_PROBE_PATH
                            )
                            for arg in args
                        )
                        and (
                            method != "override_lsm"
                            or any(isinstance(arg, dict) and str(arg.get("int_arg")) == "4" for arg in args)
                        )
                    ):
                        return True
                except (ValueError, TypeError, AttributeError):
                    continue
    except (OSError, UnicodeError):
        return False
    return False


def decode_json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def safe_exception(error: BaseException) -> str:
    return type(error).__name__


def record_fields(detail: object) -> dict[str, Any] | None:
    if not isinstance(detail, dict):
        return None
    final = detail.get("final_state")
    if not isinstance(final, dict):
        return None
    delivery = final.get("delivery")
    if not isinstance(delivery, dict):
        delivery = {}
    return {
        "result": final.get("result"),
        "reason_code": final.get("reason_code"),
        "http_status": final.get("http_status"),
        "final_outcome": final.get("final_outcome"),
        "delivery": {
            "attempted": delivery.get("attempted"),
            "backend_receipt": delivery.get("backend_receipt"),
            "response": delivery.get("response"),
            "error_code": delivery.get("error_code"),
        },
    }


def stream_final_success(record: dict[str, Any] | None) -> bool | None:
    if record is None:
        return None
    delivery = record["delivery"]
    return (
        record["result"] == "ALLOWED"
        and record["final_outcome"] == "completed"
        and delivery["attempted"] is True
        and delivery["response"] == "completed"
        and delivery["error_code"] is None
    )


def extract_policy_limit(document: object) -> int | None:
    """Read the enforced output limit exposed by GET /api/policy."""

    if not isinstance(document, dict):
        return None
    for name in ("current", "policy"):
        value = document.get(name)
        if not isinstance(value, dict):
            continue
        limit = value.get("output_max_tokens")
        if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
            return limit
    return None


def target_snapshot_stale(document: object) -> bool:
    if not isinstance(document, dict):
        return False
    kubernetes = document.get("kubernetes")
    if not isinstance(kubernetes, dict):
        return False
    return "stale" in " ".join(str(kubernetes.get(name, "")) for name in ("state", "error")).lower()


def overall_result(cases: Iterable[Mapping[str, Any]]) -> str:
    results = [case.get("result") for case in cases]
    if results and all(result == "passed" for result in results):
        return "passed"
    if any(result == "failed" for result in results):
        return "failed"
    return "unknown"


def parse_cases(values: Sequence[str] | None) -> tuple[str, ...]:
    if not values:
        return _DEFAULT_CASES
    requested: list[str] = []
    for value in values:
        requested.extend(part.strip().upper() for part in value.split(",") if part.strip())
    unknown = sorted(set(requested) - set(CASE_IDS))
    if unknown:
        raise argparse.ArgumentTypeError("unknown case(s): " + ", ".join(unknown))
    return tuple(case_id for case_id in CASE_IDS if case_id in set(requested))


def read_tokens(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise ConfigurationError("token env file could not be read") from error
    values: dict[str, str] = {}
    for line in lines:
        if not line or line.lstrip().startswith("#"):
            continue
        if "=" not in line:
            raise ConfigurationError("token env file contains a non-KEY=VALUE line")
        key, value = line.split("=", 1)
        if key not in {"RUNTIME_INFERENCE_TOKEN", "RUNTIME_VIEWER_TOKEN"}:
            raise ConfigurationError("token env file contains an unsupported key")
        if key in values:
            raise ConfigurationError("token env file contains a duplicate key")
        if not is_valid_credential_value(value):
            raise ConfigurationError("token env file contains an invalid token value")
        values[key] = value
    missing = sorted({"RUNTIME_INFERENCE_TOKEN", "RUNTIME_VIEWER_TOKEN"} - set(values))
    if missing:
        raise ConfigurationError("token env file is missing required keys")
    return values


def redact_secrets(value: Any, secrets: Iterable[str]) -> Any:
    secret_values = tuple(secret for secret in secrets if secret)
    if isinstance(value, str):
        redacted = value
        for secret in secret_values:
            redacted = redacted.replace(secret, "[REDACTED]")
        return redacted
    if isinstance(value, list):
        return [redact_secrets(item, secret_values) for item in value]
    if isinstance(value, tuple):
        return [redact_secrets(item, secret_values) for item in value]
    if isinstance(value, dict):
        return {str(key): redact_secrets(item, secret_values) for key, item in value.items()}
    return value
