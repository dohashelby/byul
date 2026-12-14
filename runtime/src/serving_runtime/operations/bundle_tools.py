"""Build and apply same-host policy bundles; approval records remain self assertions."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from serving_runtime.common.checked_file import read_checked_file
from serving_runtime.policy.policy_bundle import VerifiedPolicyBundle, _strict_json, verify_policy_bundle
from serving_runtime.policy.policy import DEFAULT_CACHE_ISOLATION, load_policy
from serving_runtime.target.target import KubernetesSelector, _parse as _parse_target, load_target
from serving_runtime.policy.approval import _parse_entries
from serving_runtime.enforcement.intent import parse_intent

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_REPLACE = re.compile(r"\bREPLACE(?:_[A-Z0-9]+)*\b")


def _read(path: str | Path) -> dict:
    value = _strict_json(Path(path).read_bytes(), str(path))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: JSON 객체가 필요합니다")
    return value


def _bytes(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _canonical(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _rename_new(source: Path, destination: Path) -> None:
    """Publish a complete directory without replacing an existing ID."""
    libc = ctypes.CDLL(None, use_errno=True)
    old, new = os.fsencode(source), os.fsencode(destination)
    if sys.platform == "darwin":
        rename_exclusive = 0x00000004
        result = libc.renamex_np(old, new, rename_exclusive)
    else:
        at_fd_current_working_directory, rename_noreplace = -100, 1
        result = libc.renameat2(at_fd_current_working_directory, old, at_fd_current_working_directory, new, rename_noreplace)
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise FileExistsError(f"묶음 ID가 이미 있습니다: {destination}")
        raise OSError(error, os.strerror(error), str(destination))


def _check_no_replace(value: object, where: str) -> None:
    if _REPLACE.search(json.dumps(value, ensure_ascii=False)):
        raise ValueError(f"{where}: REPLACE 자리값이 남았습니다")


def _fields(value: object, required: set[str], optional: set[str], where: str) -> dict:
    if not isinstance(value, dict) or required - value.keys() or value.keys() - required - optional:
        raise ValueError(f"{where}: 필수/허용 필드가 맞지 않습니다")
    return value


def _gateway_policy_document(policy, gateway, schema, server, approval_ref):
    doc = {
        "schema_version": schema,
        "policy_id": policy["policy_id"],
        "policy_version": policy["policy_version"],
        "target_id": policy["target_ref"],
    }
    for name in ("allowed_models", "output_default_tokens", "output_max_tokens", "max_body_bytes"):
        doc[name] = gateway[name]
    doc.update(
        {
            "valid_from": policy["validity"]["valid_from"],
            "valid_until": policy["validity"]["valid_until"],
            "approval_ref": approval_ref,
        }
    )
    if "max_context_tokens" in gateway:
        doc["max_context_tokens"] = gateway["max_context_tokens"]
    if schema in {"runtime-mvp/1.2", "runtime-mvp/1.3"}:
        for name in ("profile", "max_n", "extra_fields"):
            if name in gateway:
                doc[name] = gateway[name]
        doc["cache_isolation"] = server.get("gateway_cache_isolation", DEFAULT_CACHE_ISOLATION)
    if schema == "runtime-mvp/1.3" and "field_opening" in gateway:
        doc["field_opening"] = gateway["field_opening"]
    return doc


class BundleInputError(ValueError):
    """A fixed, operator-facing bundle validation diagnostic."""


def _validated_server_target(server: dict, gateway: dict, target_ref: str) -> tuple[str, dict]:
    """Validate the server schema and its target against the platform policy."""
    _fields(server, {"schema_version", "gateway_schema_version", "target"}, {"gateway_cache_isolation"}, "서버 값")
    if server["schema_version"] != "runtime-bundle-server-values/1.0" or server["gateway_schema_version"] not in {
        "runtime-mvp/1.1",
        "runtime-mvp/1.2",
        "runtime-mvp/1.3",
    }:
        raise BundleInputError("서버 값 schema_version 또는 gateway_schema_version 미지원")
    schema = server["gateway_schema_version"]
    if "field_opening" in gateway and schema != "runtime-mvp/1.3":
        raise BundleInputError("field_opening은 Gateway 정책 1.3이 필요합니다")
    if schema == "runtime-mvp/1.1" and set(gateway) & {"profile", "max_n", "extra_fields"}:
        raise BundleInputError("1.1로 변환할 수 없는 gateway 1.2 필드가 있습니다")
    if schema == "runtime-mvp/1.1" and "gateway_cache_isolation" in server:
        raise BundleInputError("gateway_cache_isolation은 1.2 전용입니다")
    if schema in {"runtime-mvp/1.2", "runtime-mvp/1.3"} and server.get("gateway_cache_isolation", DEFAULT_CACHE_ISOLATION) not in {
        "off", "per_principal",
    }:
        raise BundleInputError("1.2 이상에서 gateway_cache_isolation은 off 또는 per_principal이어야 합니다")
    target = _fields(
        server["target"],
        {"schema_version", "target_id", "engine", "model", "kubernetes"},
        {"target_ref", "baseline_ref", "launch_settings"},
        "서버 target",
    )
    if target["schema_version"] != "runtime-target/1.0" or target["target_id"] != target_ref:
        raise BundleInputError("서버 target_id가 플랫폼 target_ref와 다릅니다")
    if not isinstance(target["engine"], dict) or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", str(target["engine"].get("image_digest"))
    ):
        raise BundleInputError("서버 engine.image_digest에 실제 SHA-256이 필요합니다")
    if not isinstance(target["model"], dict) or target["model"].get("id") not in gateway["allowed_models"]:
        raise BundleInputError("서버 model.id가 허용 모델과 다르거나 모호합니다")
    return schema, target


def build_bundle(
    policy_path: str, policy_sha256: str, server_values_path: str, intent_path: str, output_parent: str, bundle_id: str
):
    if not _ID.fullmatch(bundle_id):
        raise BundleInputError("bundle_id 형식이 잘못되었습니다")
    policy = _read(policy_path)
    _fields(
        policy,
        {
            "schema_version",
            "policy_id",
            "policy_version",
            "created_at",
            "data_origin",
            "status",
            "target_ref",
            "environment_ref",
            "validity",
            "approval",
            "verification",
            "runtime",
        },
        {"framework_values", "update_verification"},
        "플랫폼 정책",
    )
    if policy["schema_version"] != "byul-policy/0.1" or policy["status"] != "CONFIRMED":
        raise BundleInputError("byul-policy/0.1 CONFIRMED 원본만 받을 수 있습니다")
    if not isinstance(policy["data_origin"], str) or policy["data_origin"] not in {"MEASURED", "DECLARED", "EXAMPLE"}:
        raise BundleInputError("플랫폼 data_origin이 유효하지 않습니다")
    _fields(policy["verification"], {"pack", "values", "scope", "exceptions"}, set(), "verification")
    if (
        not isinstance(policy_sha256, str)
        or not _SHA.fullmatch(policy_sha256)
        or _sha(_canonical(policy)) != policy_sha256
    ):
        raise BundleInputError("플랫폼 정책 정규 JSON SHA-256이 입력 해시와 다릅니다")
    if not isinstance(policy["policy_version"], str) or not 1 <= len(policy["policy_version"]) <= 64:
        raise BundleInputError("policy_version이 유효하지 않습니다")
    for key in ("policy_id", "target_ref"):
        if not isinstance(policy[key], str) or not _ID.fullmatch(policy[key]):
            raise ValueError(f"{key}가 유효하지 않습니다")
    approval = _fields(policy["approval"], {"approved_by", "approved_at", "approval_ref"}, set(), "approval")
    validity = _fields(policy["validity"], {"valid_from", "valid_until"}, set(), "validity")
    runtime = _fields(policy["runtime"], {"gateway", "enforcement", "exec_exceptions"}, set(), "runtime")
    gateway = _fields(
        runtime["gateway"],
        {"allowed_models", "output_default_tokens", "output_max_tokens", "max_body_bytes"},
        {"max_context_tokens", "profile", "max_n", "extra_fields", "field_opening"},
        "runtime.gateway",
    )
    if runtime["exec_exceptions"]:
        raise BundleInputError("runtime.exec_exceptions 비어 있지 않음: 예외 파일 변환은 미지원")
    server = _read(server_values_path)
    schema, target = _validated_server_target(server, gateway, policy["target_ref"])
    intent = _read(intent_path)
    if intent.get("schema") != "runtime-enforcement-intent/1.1":
        raise BundleInputError("intent 원본은 runtime-enforcement-intent/1.1이어야 합니다")
    parse_intent(intent)
    enforcement = runtime["enforcement"]
    if enforcement is not None:
        _fields(enforcement, {"intent_schema", "intent"}, set(), "runtime.enforcement")
        if enforcement["intent_schema"] != intent["schema"] or _canonical(enforcement["intent"]) != _canonical(intent):
            raise BundleInputError("플랫폼 enforcement와 서버 intent 원본이 다릅니다")
    if not isinstance(target["kubernetes"], dict) or intent.get("namespace") != target["kubernetes"].get("namespace"):
        raise BundleInputError("intent namespace와 target namespace가 다릅니다")
    generation = intent.get("assets", {}).get("cache_generation", {})
    if generation.get("engine") != target["engine"].get("kind") or generation.get("image_id") != target["engine"][
        "image_digest"
    ].removeprefix("sha256:"):
        raise BundleInputError("intent 캐시 세대의 엔진·이미지 해시가 target과 다릅니다")
    _check_no_replace(policy, "플랫폼 정책")
    _check_no_replace(server, "서버 값")
    _check_no_replace(intent, "intent")
    doc = _gateway_policy_document(policy, gateway, schema, server, approval["approval_ref"])
    policy_raw = _bytes(doc)
    entry = {
        "policy_id": policy["policy_id"],
        "policy_version": policy["policy_version"],
        "sha256": _sha(policy_raw),
        "approval_ref": approval["approval_ref"],
        "approved_at": approval["approved_at"].replace("Z", "+00:00"),
    }
    if validity["valid_until"] is not None:
        entry["valid_until"] = validity["valid_until"]
    roles = [
        ("gateway_policy", "runtime-policy.json", schema, policy_raw),
        (
            "policy_approvals",
            "policy-approvals.json",
            "runtime-policy-approvals/1.0",
            _bytes({"schema_version": "runtime-policy-approvals/1.0", "entries": [entry]}),
        ),
        ("enforcement_intent", "intent.json", intent["schema"], _bytes(intent)),
        ("target", "target.json", "runtime-target/1.0", _bytes(target)),
    ]
    parent = Path(output_parent)
    parent.mkdir(parents=True, exist_ok=True)
    destination = parent / bundle_id
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"묶음 ID가 이미 있습니다: {destination}")
    with tempfile.TemporaryDirectory(prefix=".bundle-build-", dir=parent) as temporary:
        temporary_path = Path(temporary)
        files = []
        for role, name, role_schema, raw in roles:
            (temporary_path / name).write_bytes(raw)
            files.append(
                {"role": role, "path": name, "schema_version": role_schema, "sha256": _sha(raw), "bytes": len(raw)}
            )
        manifest = {
            "schema_version": "byul-policy-bundle/0.1",
            "bundle_id": bundle_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "policy_ref": {
                "policy_id": policy["policy_id"],
                "policy_version": policy["policy_version"],
                "sha256": policy_sha256,
            },
            "target_ref": policy["target_ref"],
            **({"update_verification": policy["update_verification"]} if "update_verification" in policy else {}),
            "approval": approval,
            "validity": validity,
            "files": files,
        }
        (temporary_path / "bundle.json").write_bytes(_bytes(manifest))
        verify_policy_bundle(temporary_path)
        loaded = load_policy(temporary_path / "runtime-policy.json")
        if not loaded.ok:
            raise ValueError(f"Gateway 정책 로드 실패: {loaded.error_message}")
        _parse_entries((temporary_path / "policy-approvals.json").read_bytes())
        loaded_target = load_target(temporary_path / "target.json")
        if loaded_target.state != "ok":
            raise ValueError(f"target 로드 실패: {loaded_target.error_message}")
        _rename_new(temporary_path, destination)
    return verify_policy_bundle(destination)


def _run(command: list[str]) -> None:
    # Keep kubectl progress visible without contaminating --operation-result JSON.
    subprocess.run(command, check=True, stdout=sys.stderr)


class StatusUnavailable(RuntimeError):
    """No trustworthy status response was obtained after rollout."""


class BundleStateChanged(RuntimeError):
    """Another operation owns the bundle root or changed the expected link."""


class StatusMismatch(RuntimeError):
    """A valid status response disagreed with the intended bundle."""


class BundleApplyError(RuntimeError):
    """Failed apply with a non-secret record of the actual recovery outcome."""

    def __init__(self, message: str, outcome: dict):
        super().__init__(message)
        self.outcome = outcome


def _kubectl(context: str, namespace: str, kubeconfig: str | None) -> list[str]:
    command = ["kubectl"]
    if kubeconfig:
        command += ["--kubeconfig", kubeconfig]
    return command + ["--context", context, "-n", namespace]


@contextmanager
def _port_forward(context: str, namespace: str, kubeconfig: str | None, remote_port: int, *,
                  resource: str = "deployment/serving-gateway"):
    command = _kubectl(context, namespace, kubeconfig) + [
        "port-forward",
        resource,
        f":{remote_port}",
        "--address",
        "127.0.0.1",
    ]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    try:
        assert process.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + 10
            local_port = None
            while time.monotonic() < deadline:
                if not selector.select(timeout=min(0.5, max(0, deadline - time.monotonic()))):
                    if process.poll() is not None:
                        break
                    continue
                line = process.stdout.readline()
                match = re.search(r"Forwarding from 127\.0\.0\.1:([0-9]+) ->", line)
                if match:
                    local_port = int(match.group(1))
                    break
                if not line or process.poll() is not None:
                    break
        if local_port is None:
            raise StatusUnavailable("새 Gateway port-forward를 열 수 없습니다")
        yield f"http://127.0.0.1:{local_port}"
    finally:
        process.terminate() if process.poll() is None else None
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
        if process.stdout is not None:
            process.stdout.close()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def urlopen(request, *, timeout):
    return build_opener(NoRedirect()).open(request, timeout=timeout)


def _status(url: str, token: str | None) -> dict:
    def request(auth: str | None):
        headers = {"Authorization": "Bearer " + auth} if auth else {}
        with urlopen(Request(url + "/api/status", headers=headers), timeout=5) as response:
            return json.load(response)

    try:
        document = request(None)
    except HTTPError as error:
        if error.code not in (401, 403):
            raise
        if token is None:
            raise StatusUnavailable("/api/status 조회 인증 필요; RUNTIME_VIEWER_TOKEN 없음") from error
        document = request(token)
    if not isinstance(document, dict):
        raise StatusUnavailable("/api/status 응답이 JSON 객체가 아닙니다")
    return document


def _token(path: str | None, name: str = "RUNTIME_VIEWER_TOKEN") -> str | None:
    if path is None:
        return None
    raw = read_checked_file(path, max_bytes=64 * 1024, private=True).decode("utf-8")
    matches = [line.partition("=")[2].strip().strip("\"'") for line in raw.splitlines() if line.startswith(name + "=")]
    if len(matches) > 1 or (matches and not matches[0]):
        raise ValueError(f"env 파일의 {name}이 중복되거나 비었습니다")
    return matches[0] if matches else None


def _gateway_status(
    context: str,
    namespace: str,
    kubeconfig: str | None,
    remote_port: int,
    token: str | None,
    *,
    status_url: str | None = None,
    timeout: float = 90,
) -> dict:
    """Read this deployment through a fresh forward; a local URL is opt-in."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            connection = (
                nullcontext(status_url)
                if status_url is not None
                else _port_forward(context, namespace, kubeconfig, remote_port)
            )
            with connection as url:
                return _status(url, token)
        except (URLError, TimeoutError, OSError, ValueError, StatusUnavailable) as error:
            if time.monotonic() >= deadline:
                raise StatusUnavailable(type(error).__name__) from None
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def _normal_canary(url: str, token: str | None, model: str, max_tokens: int) -> dict:
    """One bounded ordinary chat request through the deployed Gateway."""
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    raw = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": "Reply OK."}],
            "max_tokens": max_tokens,
            "stream": False,
        }
    ).encode("utf-8")
    try:
        with urlopen(Request(url + "/v1/chat/completions", data=raw, headers=headers), timeout=20) as response:
            if response.status != 200:
                raise StatusMismatch("normal canary returned a non-success status")
            body = response.read(1024 * 1024 + 1)
            request_id = response.headers.get("X-Request-ID")
    except HTTPError as error:
        raise StatusMismatch(f"normal canary rejected (HTTP {error.code})") from error
    if len(body) > 1024 * 1024:
        raise StatusMismatch("normal canary response exceeded its byte limit")
    try:
        value = _strict_json(body, "normal canary")
        choices = value["choices"]
        content = choices[0]["message"]["content"]
        if (
            not isinstance(choices, list)
            or len(choices) != 1
            or not isinstance(content, str)
            or not content.strip()
            or choices[0].get("finish_reason") not in {"stop", "length"}
        ):
            raise ValueError("normal generation missing")
    except (ValueError, KeyError, TypeError, IndexError) as error:
        raise StatusMismatch("normal canary did not produce a valid completed chat response") from error
    return {
        "state": "verified",
        "model": model,
        "max_tokens": max_tokens,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id if isinstance(request_id, str) and _ID.fullmatch(request_id) else None,
        "response_sha256": _sha(body),
    }


def _checked_status(
    context: str,
    namespace: str,
    kubeconfig: str | None,
    remote_port: int,
    token: str | None,
    bundle_id: str,
    *,
    timeout: float = 90,
    expected_target_id: str | None = None,
    expected_bundle_sha256: str | None = None,
    canary_model: str | None = None,
    canary_token: str | None = None,
    canary_max_tokens: int = 8,
) -> dict | None:
    deadline = time.monotonic() + timeout
    last_error = ""
    while True:
        try:
            with _port_forward(context, namespace, kubeconfig, remote_port) as url:
                status = _status(url, token)
                bundle_status = status.get("policy_bundle")
                policy_status = status.get("policy")
                if (
                    not isinstance(bundle_status, dict)
                    or not isinstance(policy_status, dict)
                    or not isinstance(policy_status.get("approval"), dict)
                ):
                    raise StatusUnavailable("/api/status 묶음·승인 필드가 없어 확인할 수 없습니다")
                actual_id = bundle_status.get("bundle_id")
                approval = policy_status["approval"]
                if actual_id is None or approval.get("state") is None:
                    raise StatusUnavailable("/api/status 묶음·승인 값이 없어 확인할 수 없습니다")
                if actual_id != bundle_id or approval.get("state") != "verified":
                    raise StatusMismatch(
                        f"/api/status 불일치: bundle_id={actual_id!r}, approval.state={approval.get('state')!r}"
                    )
                if expected_bundle_sha256 is not None:
                    if bundle_status.get("sha256") is None:
                        raise StatusUnavailable("/api/status 정확 묶음 해시가 없습니다")
                    if bundle_status["sha256"] != expected_bundle_sha256:
                        raise StatusMismatch("/api/status 묶음 해시가 승인 판본과 다릅니다")
                if expected_target_id is not None:
                    target = status.get("target")
                    if not isinstance(target, dict) or target.get("target_id") is None:
                        raise StatusUnavailable("/api/status 대상 확인 필드가 없습니다")
                    if target["target_id"] != expected_target_id:
                        raise StatusMismatch("/api/status 등록 대상이 승인 target과 다릅니다")
                    verification = target.get("verification")
                    if (
                        target.get("registration") != "ok"
                        or target.get("gateway_hold") is not None
                        or not isinstance(verification, dict)
                        or verification.get("state") != "ok"
                    ):
                        raise StatusUnavailable("/api/status 현재 실행 대상 확인이 완료되지 않았습니다")
                    if policy_status.get("gateway_active") is not True:
                        raise StatusMismatch("/api/status 정책이 현재 요청을 허용하지 않습니다")
                    backend = status.get("backend")
                    if not isinstance(backend, dict) or backend.get("healthy") is not True:
                        raise StatusUnavailable("/api/status 실행 엔진의 정상 상태가 확인되지 않았습니다")
                if canary_model is not None:
                    canary = _normal_canary(url, canary_token, canary_model, canary_max_tokens)
                    return {
                        "bundle_id": bundle_id,
                        "bundle_sha256": expected_bundle_sha256,
                        "target_id": expected_target_id,
                        "canary": canary,
                    }
                return None
        except (URLError, TimeoutError, OSError, ValueError, StatusUnavailable) as error:
            last_error = str(error) if isinstance(error, StatusUnavailable) else type(error).__name__
        if time.monotonic() >= deadline:
            raise StatusUnavailable(f"/api/status 조회 불가({last_error}); 새 링크 유지·수동 확인 필요")
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def _bundle_read_gid(root: Path) -> int:
    try:
        info = root.lstat()
    except (FileNotFoundError, NotADirectoryError):
        raise ValueError(f"묶음 루트를 찾을 수 없습니다: {root}") from None
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"묶음 루트를 찾을 수 없습니다: {root}")
    if info.st_uid != 0 or info.st_gid == 0:
        raise ValueError("묶음 루트는 root 소유이고 그룹이 0이 아닌 실제 폴더여야 합니다")
    return info.st_gid


def _check_deployed_permissions(directory: Path, gid: int = 10000) -> None:
    # 기존 묶음은 복사·chmod 없이 그대로 재사용하므로 Gateway 읽기 권한을 엄격히 확인한다.
    for path in [directory, *directory.rglob("*")]:
        info = path.lstat()
        expected_mode = 0o750 if stat.S_ISDIR(info.st_mode) else 0o640
        if (
            not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
            or info.st_uid != 0
            or info.st_gid != gid
            or stat.S_IMODE(info.st_mode) != expected_mode
        ):
            raise ValueError(f"기존 묶음 소유권·권한 불일치(root:{gid}, 폴더 0750, 파일 0640): {path}")


def _guarded_target_scope(bundle: VerifiedPolicyBundle) -> tuple[str, KubernetesSelector]:
    targets = [item for item in bundle.files if item.role == "target"]
    if len(targets) != 1:
        raise ValueError("guarded deployment requires one target registration")
    target = _parse_target(_strict_json(targets[0].content, "target"))
    selector = target["kubernetes"]
    if target["target_id"] != bundle.target_ref or selector is None:
        raise ValueError("guarded deployment requires the bundle target's Kubernetes registration")
    return target["target_id"], selector


def _bundle_apply_inputs(
    root: Path, bundle_dir: str | None, existing: str | None,
) -> tuple[VerifiedPolicyBundle, str, VerifiedPolicyBundle, int]:
    current = root / "current"
    if root.is_dir() and not os.access(root, os.R_OK | os.X_OK):
        raise PermissionError("묶음 루트 조회 권한이 없습니다: --dry-run도 sudo로 실행해야 합니다")
    gid = _bundle_read_gid(root)
    try:
        if existing is not None:
            if not _ID.fullmatch(existing):
                raise ValueError("--existing bundle_id 형식이 잘못되었습니다")
            destination = root / existing
            if destination.is_symlink() or not destination.is_dir():
                raise ValueError("--existing 대상은 루트의 실제 묶음 폴더여야 합니다")
            source = verify_policy_bundle(destination)
            if source.bundle_id != existing:
                raise ValueError("--existing ID와 bundle.json의 bundle_id가 다릅니다")
            _check_deployed_permissions(destination, gid)
        else:
            source = verify_policy_bundle(bundle_dir)
        source.require_product_gateway_profile()
        if not current.is_symlink():
            raise ValueError("current 상대 심볼릭 링크가 필요합니다")
        previous = os.readlink(current)
        if not _ID.fullmatch(previous) or not (root / previous).is_dir():
            raise ValueError("이전 current 대상이 안전한 묶음 폴더가 아닙니다")
        previous_bundle = verify_policy_bundle(root / previous)
        previous_bundle.require_product_gateway_profile()
        if existing is None and ((root / source.bundle_id).exists() or (root / source.bundle_id).is_symlink()):
            raise FileExistsError("적용 대상 bundle_id가 이미 존재합니다")
        if (root / "current.next").exists() or (root / "current.next").is_symlink():
            raise FileExistsError("current.next가 이미 있습니다")
        if (root / "current.rollback").exists() or (root / "current.rollback").is_symlink():
            raise FileExistsError("current.rollback이 이미 있습니다")
    except PermissionError as error:
        raise PermissionError("묶음 루트 조회 권한이 없습니다: --dry-run도 sudo로 실행해야 합니다") from error
    return source, previous, previous_bundle, gid


def _stage_bundle_for_apply(
    root: Path, source: VerifiedPolicyBundle, bundle_dir: str, gid: int,
) -> None:
    with tempfile.TemporaryDirectory(prefix=".bundle-apply-", dir=root) as temporary:
        staging = Path(temporary)
        try:
            for item in source.files:
                dest = staging / item.relative_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(item.content)
            manifest_raw = (Path(bundle_dir) / "bundle.json").read_bytes()
            if _sha(manifest_raw) != source.sha256:
                raise ValueError("원본 bundle.json이 검증 뒤 변경되었습니다")
            (staging / "bundle.json").write_bytes(manifest_raw)
            for folder in [staging, *(p for p in staging.rglob("*") if p.is_dir())]:
                os.chown(folder, 0, gid)
                folder.chmod(0o750)
            for file in (p for p in staging.rglob("*") if p.is_file()):
                os.chown(file, 0, gid)
                file.chmod(0o640)
        except PermissionError as error:
            raise PermissionError(f"root:{gid} 소유권·권한 설정 실패: sudo로 실행해야 합니다") from error
        _rename_new(staging, root / source.bundle_id)
    verify_policy_bundle(root / source.bundle_id)


@contextmanager
def _deployment_lock(root: Path):
    # Lock the directory inode shared by the CLI and the agent. There is no
    # removable lock file that could split concurrent writers.
    try:
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (FileNotFoundError, NotADirectoryError):
        raise ValueError(f"묶음 루트를 찾을 수 없습니다: {root}") from None
    except PermissionError:
        raise PermissionError("묶음 루트 조회 권한이 없습니다: sudo로 실행해야 합니다") from None
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BundleStateChanged("이 Gateway 묶음의 적용·확인이 이미 진행 중입니다") from None
        yield
    finally:
        os.close(descriptor)


def _link_identity(path: Path) -> tuple[str, int, int] | None:
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            return os.readlink(path), info.st_dev, info.st_ino
    except (FileNotFoundError, NotADirectoryError):
        pass
    return None


def _switch_link(
    current: Path, temporary: Path, target: str, expected: tuple[str, int, int],
) -> tuple[str, int, int]:
    os.symlink(target, temporary)
    own_link = _link_identity(temporary)
    try:
        if own_link is None or own_link[0] != target or _link_identity(current) != expected:
            raise BundleStateChanged("current 링크가 다른 작업에서 변경되었습니다")
        os.replace(temporary, current)
        if _link_identity(current) != own_link:
            raise BundleStateChanged("current 링크의 적용 소유권을 확인할 수 없습니다")
        return own_link
    finally:
        if own_link is not None and _link_identity(temporary) == own_link:
            temporary.unlink(missing_ok=True)


def deploy_bundle(
    bundle_dir: str | None,
    bundle_root: str,
    context: str,
    namespace: str,
    status_url: str,
    token_env_file: str,
    *,
    deployment_guard_path: str,
    kubeconfig: str | None = None,
    dry_run: bool = False,
    existing: str | None = None,
    expected_current: str | None = None,
) -> dict:
    """Deploy or switch to a currently authorized bundle and verify serving."""
    if not deployment_guard_path or not token_env_file:
        raise ValueError("배포 검증 파일과 조회·추론 토큰 파일이 필요합니다")
    return apply_bundle(
        bundle_dir, bundle_root, context, namespace, status_url, token_env_file,
        kubeconfig=kubeconfig, dry_run=dry_run, existing=existing,
        deployment_guard_path=deployment_guard_path, expected_current=expected_current,
    )


@dataclass(frozen=True)
class _GatewayConnection:
    context: str
    namespace: str
    kubeconfig: str | None
    port: int

    def restart_and_wait(self) -> None:
        rollout = _kubectl(self.context, self.namespace, self.kubeconfig) + ["rollout"]
        _run(rollout + ["restart", "deployment/serving-gateway"])
        _run(rollout + ["status", "deployment/serving-gateway", "--timeout=180s"])


def apply_bundle(
    bundle_dir: str | None,
    bundle_root: str,
    context: str,
    namespace: str,
    status_url: str,
    token_env_file: str | None,
    *,
    kubeconfig: str | None = None,
    dry_run: bool = False,
    existing: str | None = None,
    deployment_guard_path: str | None = None,
    expected_current: str | None = None,
) -> dict:
    parsed_url = urlparse(status_url)
    if (
        parsed_url.scheme != "http"
        or parsed_url.hostname not in {"127.0.0.1", "localhost"}
        or not parsed_url.port
        or parsed_url.path not in {"", "/"}
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError("--status-url은 로컬 http://127.0.0.1:PORT 형식이어야 합니다")
    if kubeconfig is not None and not Path(kubeconfig).is_file():
        raise ValueError("--kubeconfig 파일이 없습니다")
    if (bundle_dir is None) == (existing is None):
        raise ValueError("--bundle-dir 또는 --existing 중 하나만 지정해야 합니다")
    if expected_current is not None and not _ID.fullmatch(expected_current):
        raise ValueError("expected current bundle ID 형식이 잘못되었습니다")
    root = Path(bundle_root)
    connection = _GatewayConnection(context, namespace, kubeconfig, parsed_url.port)
    lock = nullcontext() if dry_run else _deployment_lock(root)
    with lock:
        return _apply_at_root(
            root, bundle_dir, existing, connection,
            token_env_file, deployment_guard_path, dry_run, expected_current,
        )


def _apply_at_root(
    root, bundle_dir, existing, connection: _GatewayConnection,
    token_env_file, deployment_guard_path, dry_run, expected_current,
):
    current = root / "current"
    try:
        before_link = _link_identity(current)
    except PermissionError:
        raise PermissionError("묶음 루트 조회 권한이 없습니다: --dry-run도 sudo로 실행해야 합니다") from None
    source, previous, installed_bundle, gid = _bundle_apply_inputs(root, bundle_dir, existing)
    if before_link is None or previous != before_link[0] or _link_identity(current) != before_link:
        raise BundleStateChanged("검증 도중 current 링크가 바뀌었습니다")
    if expected_current is not None and previous != expected_current:
        raise BundleStateChanged("current 링크가 요청 당시 묶음과 다릅니다")

    installed_scope = None
    if deployment_guard_path is not None:
        if installed_bundle.bundle_id != previous or (root / previous).is_symlink():
            raise ValueError("current 대상은 bundle_id와 일치하는 실제 묶음 폴더여야 합니다")
        installed_scope = _guarded_target_scope(installed_bundle)

    def guarded(candidate):
        if installed_scope is None:
            return None
        from serving_runtime.bridge_update.deployment_guard import verify_deployment_guard

        scope = _guarded_target_scope(candidate)
        _, selector = scope
        if (selector.context, selector.namespace) != (connection.context, connection.namespace):
            raise ValueError("적용 context/namespace가 승인 target과 다릅니다")
        if scope != installed_scope:
            raise ValueError("적용 target_id, Pod selector 또는 container가 현재 Gateway 대상과 다릅니다")
        result = verify_deployment_guard(candidate, deployment_guard_path)
        result["deployment_scope"] = {"context": connection.context, "namespace": connection.namespace}
        return result

    guard_result = guarded(source)
    token = inference_token = None
    if deployment_guard_path is not None:
        token = _token(token_env_file)
        inference_token = _token(token_env_file, "RUNTIME_INFERENCE_TOKEN")
        if token is None or inference_token is None:
            raise ValueError("guarded deployment requires both viewer and inference tokens")
    if dry_run:
        return {"bundle_id": source.bundle_id, "previous": previous, "dry_run": True, "deployment_guard": guard_result}
    if deployment_guard_path is None:
        token = _token(token_env_file)
    if bundle_dir is not None:
        _stage_bundle_for_apply(root, source, bundle_dir, gid)

    def guarded_status(candidate):
        target_file = next(item for item in candidate.files if item.role == "target")
        policy_file = next(item for item in candidate.files if item.role == "gateway_policy")
        target_document = _strict_json(target_file.content, "target")
        policy_document = _strict_json(policy_file.content, "gateway policy")
        return _checked_status(
            connection.context,
            connection.namespace,
            connection.kubeconfig,
            connection.port,
            token,
            candidate.bundle_id,
            expected_target_id=candidate.target_ref,
            expected_bundle_sha256=candidate.sha256,
            canary_model=target_document["model"]["id"],
            canary_token=inference_token,
            canary_max_tokens=min(8, policy_document["output_max_tokens"]),
        )

    applied_link = None
    try:
        # Re-read current external authority after staging and immediately
        # before changing the serving link.
        staged = verify_policy_bundle(root / source.bundle_id)
        staged.require_product_gateway_profile()
        if staged.sha256 != source.sha256:
            raise ValueError("배치된 묶음이 최초 검증 판본과 다릅니다")
        guard_result = guarded(staged)
        applied_link = _switch_link(current, root / "current.next", source.bundle_id, before_link)
        connection.restart_and_wait()
        if deployment_guard_path is not None:
            final_verification = guarded_status(source)
        else:
            _checked_status(
                connection.context, connection.namespace, connection.kubeconfig, connection.port,
                token, source.bundle_id,
            )
            final_verification = None
        if _link_identity(current) != applied_link:
            raise BundleStateChanged("상태 확인 도중 current 링크가 변경되었습니다")
        return {
            "bundle_id": source.bundle_id,
            "previous": previous,
            "dry_run": False,
            "deployment_guard": guard_result,
            "final_verification": final_verification,
        }
    except (StatusUnavailable, BundleStateChanged):
        raise
    except Exception as error:
        if applied_link is not None:
            if _link_identity(current) != applied_link:
                raise BundleStateChanged("다른 작업이 적용한 current 링크를 원복하지 않습니다") from error
            try:
                # Rollback is a fresh use of the previous deployment. An old
                # in-bundle approval cannot override today's revocation.
                if (root / previous).is_symlink():
                    raise ValueError("previous bundle directory became a symbolic link")
                previous_bundle = verify_policy_bundle(root / previous)
                previous_bundle.require_product_gateway_profile()
                if deployment_guard_path is not None:
                    if previous_bundle.bundle_id != previous or previous_bundle.sha256 != installed_bundle.sha256:
                        raise ValueError("이전 묶음의 ID 또는 SHA-256이 적용 전 판본과 다릅니다")
                    _check_deployed_permissions(root / previous, gid)
                previous_guard = guarded(previous_bundle)
                restored_link = _switch_link(current, root / "current.rollback", previous, applied_link)
                connection.restart_and_wait()
                rollback_verification = guarded_status(previous_bundle) if deployment_guard_path is not None else None
                if _link_identity(current) != restored_link:
                    raise BundleStateChanged("원복 확인 도중 current 링크가 변경되었습니다")
            except BundleStateChanged:
                raise
            except Exception as rollback_error:
                observed_link = _link_identity(current)
                raise BundleApplyError(
                    f"적용 실패; 되돌리기도 실패: {rollback_error}",
                    {
                        "state": "rollback_failed",
                        "candidate_bundle_id": source.bundle_id,
                        "previous_bundle_id": previous,
                        "current_link": observed_link[0] if observed_link else None,
                        "rollback_verified": False,
                    },
                ) from error
        if applied_link is not None:
            raise BundleApplyError(
                f"적용 실패; 이전 링크 복원 및 재시작 완료: {error}",
                {
                    "state": "rolled_back",
                    "bundle_id": previous,
                    "deployment_guard": previous_guard,
                    "final_verification": rollback_verification,
                },
            ) from error
        raise RuntimeError(f"적용 전 검증 실패; current 링크 유지: {error}") from error
