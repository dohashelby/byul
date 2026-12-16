"""Offline host installer. Configuration and subprocess output are never printed."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from urllib.parse import urlsplit

SOURCE = Path(__file__).resolve().parents[2]
DEST = Path("/opt/byul/runtime")
ETC = Path("/etc/serving-runtime")
STATE = Path("/var/lib/serving-runtime")
OBSERVATION = Path("/srv/serving/observation")
DATA = Path("/srv/serving/runtime/data")
VERIFICATION = Path("/srv/serving/verification")
BASELINE = STATE / "baseline.json"
GRUB = Path("/etc/default/grub.d/99-byul-bpf-lsm.cfg")
LSM_FILE = Path("/sys/kernel/security/lsm")
KERNEL_CONFIG = Path("/boot/config-" + os.uname().release)
GRUB_DEFAULT = Path("/etc/default/grub")
SUDOERS_DIR = Path("/etc/sudoers.d")
SUDOERS_NAME = "serving-runtime-agent"
UNITS = tuple(
    f"serving-runtime-{name}.service" for name in ("tetragon-status", "gpu-status", "monitor-window", "agent")
)
# The agent can change the server on approved requests, so the installer installs
# its unit but never enables or starts it. A person starts it explicitly.
AGENT_UNIT = "serving-runtime-agent.service"
AGENT_UNIT_FILE = Path("/etc/systemd/system") / AGENT_UNIT
AUTO_UNITS = tuple(unit for unit in UNITS if unit != AGENT_UNIT)
GPU_UNIT = "serving-runtime-gpu-status.service"
# Gateway/engine split (docs/plan 09 "목표 배치"): "control" is the CPU node that
# hosts the Gateway, its records and the API-based collectors; "engine" is the GPU
# node and keeps only the GPU status collector. "all" is the single-node install.
ROLES = ("all", "control", "engine")
COPY = ("src", "tools", "deploy", "pyproject.toml", "README.md")
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DEFAULTS = {
    "SENSOR_NAMESPACE": "kube-system",
    "ENGINE_SELECTOR": "app=serving-engine",
    "MONITOR_POLICIES": "",
    "GATEWAY_DEPLOYMENT": "serving-gateway",
    "GATEWAY_PORT": "8080",
    "TETRAGON_DAEMONSET": "tetragon",
    "TETRAGON_CONTAINER": "tetragon",
    "TETRAGON_SELECTOR": "app.kubernetes.io/name=tetragon",
    "PLATFORM_CA_FILE": "",
    "GATEWAY_UID": "10000",
    "GATEWAY_DATA_GID": "10000",
    "OBSERVE_GID": "10010",
    "CACHE_SETTINGS_FILE": "",
    "CACHE_SETTINGS_SHA256": "",
    "CACHE_KUBECONFIG_FILE": "",
    "CACHE_KUBECTL": "/usr/local/bin/kubectl",
}
REQUIRED = {
    "OBSERVATION_USER",
    "CONTEXT",
    "NAMESPACE",
    "SERVER_ID",
    "PLATFORM_URL",
    "AGENT_TOKEN_FILE",
    "VIEWER_ENV_FILE",
    "KUBECONFIG_FILE",
}


class InstallError(Exception):
    def __init__(self, message, code="CHECK_FAILED"):
        super().__init__(message)
        self.code = code
        self.stage = None
        self.check = None


def require(condition, message, code="CHECK_FAILED"):
    if not condition:
        raise InstallError(message, code)


def permission_code(error):
    # Never echo arbitrary input paths or exception text, even on permission errors.
    filename = str(error.filename or "")
    for path in (
        "/var/lib/serving-runtime",
        "/etc/serving-runtime",
        "/etc/sudoers.d",
        "/opt/byul/runtime",
        "/etc/systemd/system",
        "/srv/serving/observation",
        "/srv/serving/runtime/data",
        "/srv/serving/bundles",
        "/srv/serving/verification",
        "/etc/default/grub.d",
        "/etc/default/grub",
        "/sys/kernel/security/lsm",
        "/run/byul-runtime-install.lock",
    ):
        if filename == path or filename.startswith(path + "/"):
            return "PERMISSION_DENIED:" + path
    return "PERMISSION_DENIED"


@contextmanager
def checking(stage, name):
    try:
        yield
    except (InstallError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        if isinstance(error, PermissionError):
            failure = InstallError("읽기·실행·쓰기 권한을 확인하세요.", permission_code(error))
        elif isinstance(error, InstallError):
            failure = error
        else:
            failure = InstallError(
                "입력·호스트 검증 또는 설치 실패(상세 값 비노출).",
                "HOST_IO_FAILED" if isinstance(error, OSError) else "VALIDATION_FAILED",
            )
        if failure.stage is None:
            failure.stage, failure.check = stage, name
        raise failure from None


def plain_path(path):
    """Reject symlink ancestors too, before any privileged read/write."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "절대 경로가 필요합니다.")
    for part in (path, *path.parents):
        require(not part.is_symlink(), "심볼릭 링크 경로를 거부합니다.")
    return path


def input_bytes(path, *, private=False):
    path = plain_path(path)
    info = path.stat()
    require(
        stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 1024 * 1024,
        "입력은 크기가 제한된 비어 있지 않은 일반 파일이어야 합니다.",
    )
    owners = {0, os.getuid()}
    # sudo changes uid to root, but inputs may still belong to its invoking operator.
    sudo_uid = os.environ.get("SUDO_UID", "")
    if os.geteuid() == 0 and re.fullmatch(r"[0-9]+", sudo_uid):
        owners.add(int(sudo_uid))
    require(info.st_uid in owners and not info.st_mode & 0o022, "입력 소유자 또는 쓰기 권한이 안전하지 않습니다.")
    require(not private or not info.st_mode & 0o077, "비밀 입력은 0600이어야 합니다.")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        opened = os.fstat(source.fileno())
        require(os.path.samestat(info, opened) and info.st_mode == opened.st_mode
                and info.st_uid == opened.st_uid, "입력 파일 또는 권한이 변경됐습니다.")
        data = source.read(info.st_size + 1)
        require(len(data) == info.st_size, "입력 크기가 변경됐습니다.")
        return data


def service_input(config, key):
    data = input_bytes(config[key], private=key in {"AGENT_TOKEN_FILE", "VIEWER_ENV_FILE"})
    # The standalone installer runs before Runtime is importable.
    if key == "AGENT_TOKEN_FILE":
        require(re.fullmatch(rb"[!-~]+(?:\r?\n)?", data), "에이전트 토큰에 공백 없는 ASCII 한 줄이 필요합니다.")
    return data


def load_config(path, role="all"):
    config = dict(DEFAULTS)
    seen = set()
    for line in input_bytes(path, private=True).decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        require(sep and key in REQUIRED | DEFAULTS.keys() and key not in seen, "설정 키가 잘못되었거나 중복됐습니다.")
        require(value == value.strip() and not any(ord(c) < 32 for c in value), "설정 값 형식이 잘못됐습니다.")
        config[key] = value
        seen.add(key)
    # An engine node runs no agent and never reads Kubernetes or the platform, so it
    # needs none of the platform inputs; everything it does use is still validated.
    required = {"OBSERVATION_USER"} if role == "engine" else REQUIRED
    require(config.get("OBSERVATION_USER"), "OBSERVATION_USER에 관측 폴더를 소유할 계정을 지정하세요.")
    require(all(config.get(key) for key in required), "필수 설정이 누락됐습니다.")
    for key in ("CONTEXT", "SERVER_ID", "OBSERVATION_USER"):
        if config.get(key) or key in required:
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", config[key]), "식별자 형식이 잘못됐습니다.")
    dns_label = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    for key in ("SENSOR_NAMESPACE", "TETRAGON_CONTAINER"):
        require(dns_label.fullmatch(config[key]), f"{key} 형식이 잘못됐습니다.")
    for key in ("TETRAGON_DAEMONSET", "GATEWAY_DEPLOYMENT"):
        name = config[key]
        require(len(name) <= 253 and all(dns_label.fullmatch(part) for part in name.split(".")),
                f"{key} 형식이 잘못됐습니다.")
    selector = config["ENGINE_SELECTOR"]
    require(len(selector) <= 1024 and all(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9./_-]*=[A-Za-z0-9][A-Za-z0-9._-]*", pair)
        for pair in selector.split(",")
    ), "ENGINE_SELECTOR에 쉼표로 구분한 key=value 목록이 필요합니다.")
    policies = monitor_policies(config)
    require(len(policies) == len(set(policies)) and all(
        len(name) <= 253 and all(dns_label.fullmatch(part) for part in name.split("."))
        for name in policies
    ), "MONITOR_POLICIES에 중복 없는 정책 이름이 필요합니다.")
    port = config["GATEWAY_PORT"]
    require(re.fullmatch("[1-9][0-9]{0,4}", port) and int(port) <= 65535, "GATEWAY_PORT 형식이 잘못됐습니다.")
    require(re.fullmatch(r"[A-Za-z0-9_.=/,-]{1,253}", config["TETRAGON_SELECTOR"]),
            "TETRAGON_SELECTOR 형식이 잘못됐습니다.")
    if config.get("NAMESPACE") or "NAMESPACE" in required:
        require(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", config["NAMESPACE"]), "namespace 형식이 잘못됐습니다."
        )
    require(re.fullmatch(r"[1-9][0-9]{0,8}", config["GATEWAY_UID"]), "Gateway UID가 잘못됐습니다.")
    for key in ("GATEWAY_DATA_GID", "OBSERVE_GID"):
        require(re.fullmatch(r"[1-9][0-9]{0,8}", config[key]) and int(config[key]) < 2**31, "그룹 번호가 잘못됐습니다.")
    require(config["GATEWAY_DATA_GID"] != config["OBSERVE_GID"], "공유 그룹은 달라야 합니다.")
    url = config.get("PLATFORM_URL", "")
    if url or "PLATFORM_URL" in required:
        require(re.fullmatch(r"[A-Za-z0-9:/._-]+", url), "플랫폼 URL 형식이 잘못됐습니다.")
        parsed = urlsplit(url)
        require(
            parsed.hostname
            and not parsed.username
            and not parsed.password
            and (parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"})),
            "플랫폼은 HTTPS 또는 loopback HTTP만 허용합니다.",
        )
        # Also validate port without exposing ValueError's input value.
        parsed.port
    for key in ("AGENT_TOKEN_FILE", "VIEWER_ENV_FILE", "KUBECONFIG_FILE", "PLATFORM_CA_FILE"):
        if config.get(key):
            require(re.fullmatch(r"/[A-Za-z0-9_./+-]+", config[key]), "입력 경로 형식이 잘못됐습니다.")
            service_input(config, key)
    cache = [config[key] for key in ("CACHE_SETTINGS_FILE", "CACHE_SETTINGS_SHA256", "CACHE_KUBECONFIG_FILE")]
    require(not any(cache) or all(cache), "캐시 관측 설정·해시·전용 kubeconfig를 함께 지정하세요.")
    if all(cache):
        require(re.fullmatch(r"[a-f0-9]{64}", config["CACHE_SETTINGS_SHA256"]), "캐시 설정 해시가 잘못됐습니다.")
        for key in ("CACHE_SETTINGS_FILE", "CACHE_KUBECONFIG_FILE", "CACHE_KUBECTL"):
            require(re.fullmatch(r"/[A-Za-z0-9_./+-]+", config[key]), "캐시 입력 경로 형식이 잘못됐습니다.")
        raw = input_bytes(config["CACHE_SETTINGS_FILE"], private=True)
        require(hashlib.sha256(raw).hexdigest() == config["CACHE_SETTINGS_SHA256"], "캐시 설정 해시 불일치.")
        input_bytes(config["CACHE_KUBECONFIG_FILE"], private=True)
        secure_target(Path(config["CACHE_KUBECTL"]))
        require(os.access(config["CACHE_KUBECTL"], os.X_OK), "kubectl 실행 권한이 없습니다.")
    return config


def role_units(role="all"):
    if role == "engine":
        return (GPU_UNIT,)
    if role == "control":
        return tuple(unit for unit in UNITS if unit != GPU_UNIT)
    return UNITS


def auto_units(role="all"):
    return tuple(unit for unit in role_units(role) if unit != AGENT_UNIT)


def selected_units(config, role="all"):
    cache = role != "engine" and config["CACHE_SETTINGS_FILE"]
    return role_units(role) + (("byul-cache-observer.service",) if cache else ())


def monitor_policies(config):
    value = config["MONITOR_POLICIES"]
    return value.split(",") if value else []


def status_scope(config):
    args = ["--engine-selector", config["ENGINE_SELECTOR"]]
    for name in monitor_policies(config):
        args.extend(["--require-policy", name])
    return args


def _directive(text, key, value):
    pattern = rf"^{key}=.*$"
    result, count = re.subn(pattern, lambda _: f"{key}={value}", text, flags=re.M)
    require(count == 1, f"서비스 설정 {key} 항목이 하나여야 합니다.")
    return result


def _unit_command(text, name, config, execute):
    commands = [line.removeprefix("ExecStart=") for line in text.splitlines() if line.startswith("ExecStart=")]
    require(len(commands) == 1, "서비스 시작 명령이 하나여야 합니다.")
    # These templates contain single-token values only. Never run a shell to expand them.
    args = commands[0].split()

    def option(key, replacement=None):
        require(args.count(key) == 1 and not any(x.startswith(key + "=") for x in args),
                f"서비스 인자 {key} 항목이 하나여야 합니다.")
        index = args.index(key) + 1
        if replacement is not None:
            require(index < len(args) and not args[index].startswith("-"), f"서비스 인자 {key} 값이 없습니다.")
            args[index] = replacement
        return index - 1

    option("--context", config["CONTEXT"])
    if name == "serving-runtime-tetragon-status.service":
        index = option("--expected-policies")
        require("--engine-selector" not in args and "--require-policy" not in args, "상태 수집 범위가 중복됩니다.")
        args[index:index] = status_scope(config)
    else:
        option("--namespace", config["NAMESPACE"])
    if name == "serving-runtime-monitor-window.service":
        option("--trusted-owner-uid", config["GATEWAY_UID"])
        index = option("--policy")
        if policies := monitor_policies(config):
            args[index:index + 2] = [item for policy in policies for item in ("--policy", policy)]
    if name == AGENT_UNIT:
        keys = {arg.partition("=")[0] for arg in args}
        require(not {"--execute", "--sensor-namespace", "--ca-file", "--lab-self-approval"}.intersection(keys),
                "에이전트 시작 명령에 허용되지 않은 사전 설정이 있습니다.")
        index = option("--server", config["SERVER_ID"])
        args[index:index] = ["--sensor-namespace", config["SENSOR_NAMESPACE"]]
        index = option("--dry-run")
        if execute:
            args[index] = "--execute"
        index = option("--sudo-bundle-apply")
        if config["PLATFORM_CA_FILE"]:
            args[index:index] = ["--ca-file", "/etc/serving-runtime/platform-ca.pem"]
    return " ".join(args)


def render(config, execute=False, role="all"):
    """Return artifacts in memory; never echo rendered configuration."""
    result = {}
    for name in role_units(role):
        text = (SOURCE / "deploy/agent" / name).read_text()
        text = _directive(text, "SupplementaryGroups", config["GATEWAY_DATA_GID"] + " " + config["OBSERVE_GID"])
        if name != GPU_UNIT:
            text = _directive(text, "ExecStart", _unit_command(text, name, config, execute))
        if name in ("serving-runtime-tetragon-status.service", AGENT_UNIT):
            variables = "".join(f"Environment=BYUL_{key}={config[key]}\n" for key in (
                "SENSOR_NAMESPACE", "TETRAGON_DAEMONSET", "TETRAGON_CONTAINER", "TETRAGON_SELECTOR",
            ))
            require(text.count("[Service]\n") == 1, "서비스 섹션이 하나여야 합니다.")
            text = text.replace("[Service]\n", "[Service]\n" + variables)
        if name == "serving-runtime-tetragon-status.service":
            text = _directive(text, "Environment=BYUL_ENGINE_NAMESPACE", config["NAMESPACE"])
        result[name] = text.encode()
    if role == "engine":
        return result
    if config["CACHE_SETTINGS_FILE"]:
        text = (SOURCE / "deploy/byul-cache-observer.service").read_text()
        text = _directive(text, "Group", config["GATEWAY_DATA_GID"])
        result["byul-cache-observer.service"] = text.encode()
        result["cache-observer.env"] = (
            "CACHE_SETTINGS=/etc/serving-runtime/cache-observer.json\n"
            + "CACHE_SETTINGS_SHA256="
            + config["CACHE_SETTINGS_SHA256"]
            + "\n"
            + "CACHE_READER_GID="
            + config["GATEWAY_DATA_GID"]
            + "\n"
            + "CACHE_KUBECONFIG=/etc/serving-runtime/cache-kubeconfig\n"
            + "CACHE_KUBECTL="
            + config["CACHE_KUBECTL"]
            + "\n"
        ).encode()
    text = (SOURCE / "deploy/agent/sudoers.example").read_text()
    # Validated identifiers contain only letters/digits/_.-; only '.' is an ERE
    # metacharacter here. sudoers argument regexes need no extra backslash layer.
    context = config["CONTEXT"].replace(".", r"\.")
    endpoint = r"--status-url http\://127\.0\.0\.1\:"
    require(text.count(endpoint + "8080 ") == 1, "sudoers Gateway 주소를 확인하세요.")
    require(text.count("--context lab-context --namespace serving ") == 1
            and text.count("--context ") == text.count("--namespace ") == 1, "sudoers 적용 범위를 확인하세요.")
    target = config["GATEWAY_DEPLOYMENT"].replace(".", r"\.")
    text = text.replace(endpoint + "8080 ", endpoint + config["GATEWAY_PORT"] + " --gateway-deployment " + target + " ")
    result["sudoers"] = (
        text.replace("--context lab-context", "--context " + context)
        .replace("--namespace serving", "--namespace " + config["NAMESPACE"])
        .encode()
    )
    result["agent.env"] = (
        f"PLATFORM_URL={config['PLATFORM_URL']}\n"
        f"BYUL_GATEWAY_DEPLOYMENT={config['GATEWAY_DEPLOYMENT']}\n"
        f"BYUL_GATEWAY_PORT={config['GATEWAY_PORT']}\n"
    ).encode()
    return result


def run(command, *, capture=False, reject_stderr=False):
    name = Path(command[0]).name
    # Executable names may also come from a path; emit only known tool labels.
    if name not in {
        "visudo",
        "systemctl",
        "systemd-analyze",
        "sudo",
        "groupadd",
        "useradd",
        "usermod",
        "update-grub",
        "python",
        "python3",
        "python3.12",
    }:
        name = "external"
    code = "VISUDO_FAILED" if name == "visudo" else "COMMAND_FAILED:" + name
    try:
        result = subprocess.run(
            [str(v) for v in command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE if reject_stderr else subprocess.DEVNULL,
            check=False,
            timeout=120,
            env={"PATH": PATH, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
        )
    except (OSError, subprocess.SubprocessError) as error:
        if isinstance(error, PermissionError):
            raise InstallError("명령 실행 권한이 없습니다(출력 생략).", permission_code(error)) from None
        raise InstallError("외부 명령 실행 실패(출력 생략).", code) from None
    require(
        result.returncode == 0 and not (reject_stderr and result.stderr),
        "외부 명령 검증에 실패했습니다(출력 생략).",
        code,
    )
    return result.stdout if capture else None


def check_sudoers_conflicts():
    """Inspect every other file, including backups; never remove or print contents."""
    conflicts = []
    alias_conflict = False
    plain_path(SUDOERS_DIR)
    for path in sorted(SUDOERS_DIR.iterdir()):
        if path.name == SUDOERS_NAME:
            continue  # The managed file is replaced and then checked by visudo -c.
        plain_path(path)
        require(path.is_file(), "sudoers 항목의 일반 파일 여부를 검수하세요.", "SUDOERS_FILE_INVALID")
        text = path.read_text().replace("\\\n", "")
        text = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        alias = re.search(r"(?<![A-Za-z0-9_.-])BYUL_BUNDLE_APPLY(?![A-Za-z0-9_.-])", text)
        rule = re.search(r"(?<![A-Za-z0-9_.-])runtime-agent(?![A-Za-z0-9_.-])", text)
        if alias or rule:
            conflicts.append(json.dumps(path.name, ensure_ascii=True))
            alias_conflict |= bool(alias)
    require(
        not conflicts,
        "충돌 파일: " + ", ".join(conflicts),
        "SUDOERS_ALIAS_CONFLICT" if alias_conflict else "SUDOERS_RULE_CONFLICT",
    )


def active(unit):
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "--quiet", unit],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            env={"PATH": PATH},
        )
    except (OSError, subprocess.SubprocessError) as error:
        if isinstance(error, PermissionError):
            raise InstallError("명령 실행 권한이 없습니다(출력 생략).", permission_code(error)) from None
        raise InstallError("서비스 확인 명령 실행 실패(출력 생략).", "COMMAND_FAILED:systemctl") from None
    return result.returncode == 0


def secure_target(path):
    for parent in (plain_path(path), *Path(path).parents):
        if parent.exists():
            info = parent.stat()
            require(
                info.st_uid == 0 and not info.st_mode & 0o022,
                "설치 경로는 root 소유이며 그룹/기타 쓰기가 없어야 합니다.",
            )


def metadata(path, uid, gid, mode):
    info = path.stat()
    if (info.st_uid, info.st_gid) != (uid, gid):
        os.chown(path, uid, gid)
    if stat.S_IMODE(path.stat().st_mode) != mode:
        path.chmod(mode)
    info = path.stat()
    require(
        (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, mode), "파일 권한 검증에 실패했습니다."
    )


def directory(path, uid=0, gid=0, mode=0o755):
    path = plain_path(path)
    require(not path.exists() or path.is_dir(), "설치 폴더 형식이 잘못됐습니다.")
    path.mkdir(parents=True, exist_ok=True)
    metadata(path, uid, gid, mode)


def write_file(path, data, *, uid=0, gid=0, mode=0o644):
    path = plain_path(path)
    require(not path.exists() or path.is_file(), "대상 파일 형식이 잘못됐습니다.")
    if not path.exists() or path.read_bytes() != data:
        fd, temporary = tempfile.mkstemp(prefix=".byul-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchown(stream.fileno(), uid, gid)
                os.fchmod(stream.fileno(), mode)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)
    metadata(path, uid, gid, mode)
    require(path.read_bytes() == data, "파일 내용 검증에 실패했습니다.")


def check_baseline(config):
    validate_baseline(BASELINE, config)


def validate_baseline(path, config):
    info = plain_path(path).stat()
    require(
        info.st_uid in {0, pwd.getpwnam("runtime-agent").pw_uid}
        and not info.st_mode & 0o022
        and stat.S_ISREG(info.st_mode)
        and 0 < info.st_size <= 1024 * 1024,
        "baseline 권한·크기를 검수해야 합니다.",
    )
    value = json.loads(path.read_bytes())
    require(
        isinstance(value, dict)
        and value.get("schema_version") == "runtime-tetragon-baseline/1.0"
        and value.get("context") == config["CONTEXT"]
        and isinstance(value.get("policies"), list)
        and value["policies"],
        "baseline context·정책 범위를 검수해야 합니다.",
    )
    require(
        all(
            isinstance(p, dict)
            and p.get("mode") in {"monitor", "monitor_only"}
            and all(isinstance(p.get(k), str) and p[k] for k in ("node", "namespace", "name"))
            and isinstance(p.get("spec_sha256"), str)
            and re.fullmatch(r"[a-f0-9]{64}", p["spec_sha256"])
            for p in value["policies"]
        ),
        "baseline은 monitor 정책만 허용합니다.",
    )

    expected = set(monitor_policies(config))
    if expected:
        actual = {p["name"] for p in value["policies"] if p["namespace"] == config["NAMESPACE"]}
        require(expected <= actual, "baseline에서 운영 namespace의 지정 감시 정책을 확인할 수 없습니다.")


def group_check(name, gid):
    setting = {"serving-bundles": "GATEWAY_DATA_GID", "serving-observe": "OBSERVE_GID"}[name]
    guidance = f" {setting}에 사용하지 않는 양수 GID를 지정하고 Gateway·수집기의 그룹도 맞추세요."
    try:
        require(grp.getgrgid(gid).gr_name == name, "공유 GID가 다른 그룹과 충돌합니다." + guidance)
    except KeyError:
        pass
    try:
        require(grp.getgrnam(name).gr_gid == gid, "공유 그룹 이름이 다른 GID와 충돌합니다. 기존 그룹의 GID를 " + setting + "에 지정하세요.")
    except KeyError:
        pass


def bpf_plan(enable):
    lsms = LSM_FILE.read_text().strip()
    require(re.fullmatch(r"[a-z0-9_]+(?:,[a-z0-9_]+)*", lsms), "활성 LSM 목록을 확인할 수 없습니다.")
    if "bpf" in lsms.split(","):
        return None
    require(enable, "BPF LSM이 없습니다. 유지보수 시 --enable-bpf-lsm을 명시하세요.")
    require("CONFIG_BPF_LSM=y" in KERNEL_CONFIG.read_text().splitlines(), "커널 CONFIG_BPF_LSM=y가 필요합니다.")
    require(shutil.which("update-grub", path=PATH), "update-grub 설치가 필요합니다.")
    content = (
        '# Managed by byul runtime installer\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=' + lsms + ',bpf"\n'
    ).encode()
    # Do not source arbitrary GRUB shell or silently override an existing lsm=.
    for path in [GRUB_DEFAULT, *GRUB.parent.glob("*.cfg")]:
        plain_path(path)
        if path == GRUB:
            require(path.read_bytes() == content, "기존 BPF LSM 설정을 수동으로 통합해야 합니다.")
        elif path.exists():
            require(
                not any(
                    re.search(r"\blsm\s*=", line)
                    for line in path.read_text().splitlines()
                    if not line.lstrip().startswith("#")
                ),
                "기존 GRUB lsm= 설정을 수동으로 통합해야 합니다.",
            )
    return content


def preflight(config, args):
    role = getattr(args, "role", "all")
    engine = role == "engine"
    if not engine:
        with checking("4", "SUDOERS_CONFLICTS"):
            check_sudoers_conflicts()
    require(sys.version_info >= (3, 12), "Python 3.12 이상이 필요합니다.")
    tools = ("systemctl", "systemd-analyze", "groupadd", "useradd", "usermod")
    if not engine:
        tools = ("systemctl", "systemd-analyze", "visudo", "sudo", "kubectl", "groupadd", "useradd", "usermod")
    for name in tools:
        require(shutil.which(name, path=PATH), "필수 호스트 도구가 없습니다. 설치 문서를 확인하세요.")
    if not engine:
        require(
            shutil.which("crictl", path=PATH),
            "crictl이 없습니다. 버전·체크섬·CRI endpoint를 검수해 수동 설치 후 재실행하세요. 자동 다운로드하지 않습니다.",
            "MISSING_TOOL:crictl",
        )
    for name, key in (("serving-bundles", "GATEWAY_DATA_GID"), ("serving-observe", "OBSERVE_GID")):
        group_check(name, int(config[key]))
    observer = pwd.getpwnam(config["OBSERVATION_USER"])
    require(observer.pw_uid != 0, "관측 수집기는 별도 비root 사용자여야 합니다.")
    try:
        account = pwd.getpwnam("runtime-agent")
    except KeyError:
        account = None
    if account is not None:
        require(
            account.pw_uid != 0 and account.pw_gid != 0 and grp.getgrgid(account.pw_gid).gr_name == "runtime-agent",
            "기존 runtime-agent 계정을 검수해야 합니다.",
        )
    targets = (
        DEST,
        ETC,
        Path("/etc/systemd/system"),
        SUDOERS_DIR,
        STATE,
        OBSERVATION.parent,
        DATA.parent,
        Path("/srv/serving/bundles"),
    )
    if engine:
        targets = (DEST, Path("/etc/systemd/system"), OBSERVATION.parent)
    for target in targets:
        # STATE may already be owned by runtime-agent; validate its parent only.
        secure_target(target.parent if target == STATE else target)
    for target in (OBSERVATION,) if engine else (STATE, OBSERVATION, DATA):
        plain_path(target)
    _legacy_development_files()
    for name in COPY:
        source = SOURCE / name
        paths = [source, *source.rglob("*")] if source.is_dir() else [source]
        require(
            all(not p.is_symlink() and (p.is_file() or p.is_dir()) for p in paths),
            "코드 원본의 링크·특수 파일을 거부합니다.",
        )
    require(DEST != SOURCE and DEST not in SOURCE.parents, "설치본 내부에서 재설치하지 마세요.")
    if config["PLATFORM_CA_FILE"]:
        import ssl

        ssl.create_default_context(cafile=config["PLATFORM_CA_FILE"])
    if engine:
        # The engine node only runs the GPU status collector. Its Tetragon agent and BPF
        # LSM were set up earlier and are not changed by this role.
        return None
    grub = bpf_plan(args.enable_bpf_lsm)
    if grub is not None:
        secure_target(GRUB)
    with checking("9", "BASELINE_PREFLIGHT"):
        if BASELINE.exists():
            check_baseline(config)
        else:
            require(
                args.capture_baseline or grub is not None,
                "baseline이 없습니다. 정상 monitor 정책 확인 후 --capture-baseline을 명시하세요.",
            )
    return grub


def install_accounts(config):
    for name, key in (("serving-bundles", "GATEWAY_DATA_GID"), ("serving-observe", "OBSERVE_GID")):
        gid = int(config[key])
        try:
            grp.getgrgid(gid)
        except KeyError:
            run(["groupadd", "--gid", gid, name])
        group_check(name, gid)
    try:
        grp.getgrnam("runtime-agent")
    except KeyError:
        run(["groupadd", "--system", "runtime-agent"])
    try:
        pwd.getpwnam("runtime-agent")
    except KeyError:
        run(
            [
                "useradd",
                "--system",
                "--gid",
                "runtime-agent",
                "--home-dir",
                STATE,
                "--shell",
                "/usr/sbin/nologin",
                "runtime-agent",
            ]
        )
    required = {int(config[k]) for k in ("GATEWAY_DATA_GID", "OBSERVE_GID")}
    account = pwd.getpwnam("runtime-agent")
    if not required <= set(os.getgrouplist("runtime-agent", account.pw_gid)):
        run(["usermod", "--append", "--groups", ",".join(map(str, sorted(required))), "runtime-agent"])
    require(required <= set(os.getgrouplist("runtime-agent", account.pw_gid)), "계정 보조 그룹 검증 실패.")
    observer = pwd.getpwnam(config["OBSERVATION_USER"])
    observe_gid = int(config["OBSERVE_GID"])
    if observe_gid not in os.getgrouplist(config["OBSERVATION_USER"], observer.pw_gid):
        run(["usermod", "--append", "--groups", str(observe_gid), config["OBSERVATION_USER"]])
    require(
        observe_gid in os.getgrouplist(config["OBSERVATION_USER"], observer.pw_gid), "관측 사용자 보조 그룹 검증 실패."
    )
    return account


DEVELOPMENT_PATHS = (
    "tools/tetragon_trial.py", "tools/tetragon_exec_trial.py", "tools/tetragon_exec_demo.py",
    "tools/trial_cli.py", "tools/tetragon_exec_probe.py", "tools/prepare_tetragon_deployment.py",
    "deploy/gateway/customer/reproduction", "src/serving_runtime/operations/lab_profile.py",
    "src/serving_runtime/devtools", "src/serving_runtime/audit_plugin/lab_adapter.py",
    "src/serving_runtime/cli/demo.py", "src/serving_runtime/gateway/development.py",
)


def _legacy_development_files():
    found = []
    for relative in DEVELOPMENT_PATHS:
        path = plain_path(DEST / relative)
        if not path.exists():
            continue
        require(path.name != "lab_profile.py", "설치 대상에 LAB 전용 승인 모듈이 있습니다.")
        secure_target(path)
        require(path.is_file() if path.suffix == ".py" else path.is_dir(),
                "설치 대상의 개발 전용 항목 형식이 다릅니다.")
        found.append(path)
    return found


def _archive_development_files():
    legacy = _legacy_development_files()
    if not legacy:
        return
    # Keep old, root-owned development modules out of both import roots.
    backup = Path(tempfile.mkdtemp(prefix="byul-development-", dir=DEST.parent))
    for path in legacy:
        saved = backup / path.relative_to(DEST)
        saved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.rename(saved)


def installable_source(path):
    relative = path.relative_to(SOURCE)
    return ("__pycache__" not in relative.parts and path.suffix != ".pyc"
            and not any(relative.is_relative_to(item) for item in DEVELOPMENT_PATHS))


def _install_tree(origin, name):
    source = origin / name
    for path in [source, *sorted(source.rglob("*"))] if source.is_dir() else [source]:
        relative = path.relative_to(origin)
        if not installable_source(SOURCE / relative):
            continue
        destination = DEST / relative
        if path.is_dir():
            directory(destination)
        else:
            write_file(destination, path.read_bytes(), mode=0o755 if path.stat().st_mode & 0o111 else 0o644)


def install_code():
    directory(DEST)
    with tempfile.TemporaryDirectory(prefix="byul-host-") as temp:
        staged = Path(temp) / "src/serving_runtime"
        run([sys.executable, "-I", "-B", SOURCE / "deploy/gateway/customer/product_source.py",
             SOURCE / "src/serving_runtime", staged])
        _archive_development_files()
        for name in COPY:
            origin = Path(temp) if name == "src" else SOURCE
            _install_tree(origin, name)
    venv = DEST / ".venv"
    plain_path(venv)
    if not venv.exists():
        run([sys.executable, "-m", "venv", "--without-pip", venv])
    # Existing environments must also be root-owned and go-w, including symlinks.
    for path in [DEST, *DEST.rglob("*")]:
        info = path.lstat()
        require(
            info.st_uid == 0 and not (not path.is_symlink() and info.st_mode & 0o022),
            "코드·venv의 root 소유/go-w 검증에 실패했습니다.",
        )
        if path.is_symlink():
            secure_target(path.resolve())
    sites = list(venv.glob("lib/python3.*/site-packages"))
    require(len(sites) == 1, "venv site-packages 검증 실패.")
    write_file(sites[0] / "byul-runtime.pth", f"{DEST}/src\n{DEST}\n".encode())
    # The agent invokes the package CLI, which reads distribution metadata.
    # Source-only .pth installation must provide the same metadata as Gateway.
    version = tomllib.loads((DEST / "pyproject.toml").read_text())["project"]["version"]
    require(re.fullmatch(r"[A-Za-z0-9_.+-]+", version), "패키지 판본 형식이 잘못됐습니다.")
    dist_info = sites[0] / f"serving_runtime-{version}.dist-info"
    directory(dist_info)
    write_file(dist_info / "METADATA", f"Metadata-Version: 2.1\nName: serving-runtime\nVersion: {version}\n".encode())
    run([venv / "bin/python", "-I", "-B", "-m", "serving_runtime", "--help"])
    run(
        [
            venv / "bin/python",
            "-I",
            "-B",
            "-c",
            "import serving_runtime, tools.tetragon_status, tools.tetragon_monitor_window, tools.gpu_status; "
            "from serving_runtime.operations.agent import ALLOW_SELF_APPROVAL; "
            "import sys; sys.exit(1 if ALLOW_SELF_APPROVAL or sys.version_info < (3,12) else 0)",
        ]
    )


def install_files(config, account, artifacts, role="all"):
    if role == "engine":
        # Unit files only: no platform credentials, kubeconfig or sudo rules on this node.
        with tempfile.TemporaryDirectory(prefix="byul-install-") as temporary:
            temporary = Path(temporary)
            with checking("5", "SYSTEMD_VALIDATE"):
                for name in selected_units(config, role):
                    write_file(temporary / name, artifacts[name])
                run(["systemd-analyze", "verify", *[temporary / name for name in selected_units(config, role)]])
                for name in selected_units(config, role):
                    write_file(Path("/etc/systemd/system") / name, artifacts[name])
                run(["systemctl", "daemon-reload"])
        return
    with checking("3", "CONFIG_FILES"):
        directory(ETC, mode=0o750, gid=account.pw_gid)
        for key, name, uid, mode in (
            ("AGENT_TOKEN_FILE", "agent.token", account.pw_uid, 0o600),
            ("VIEWER_ENV_FILE", "viewer.env", 0, 0o640),
            ("KUBECONFIG_FILE", "kubeconfig", 0, 0o640),
        ):
            write_file(
                ETC / name,
                service_input(config, key),
                uid=uid,
                gid=account.pw_gid,
                mode=mode,
            )
        write_file(ETC / "agent.env", artifacts["agent.env"], gid=account.pw_gid, mode=0o640)
        if config["CACHE_SETTINGS_FILE"]:
            for key, name in (
                ("CACHE_SETTINGS_FILE", "cache-observer.json"),
                ("CACHE_KUBECONFIG_FILE", "cache-kubeconfig"),
            ):
                write_file(ETC / name, input_bytes(config[key], private=True), mode=0o600)
            write_file(ETC / "cache-observer.env", artifacts["cache-observer.env"], mode=0o600)
        if config["PLATFORM_CA_FILE"]:
            write_file(ETC / "platform-ca.pem", input_bytes(config["PLATFORM_CA_FILE"]), gid=account.pw_gid, mode=0o640)
    with tempfile.TemporaryDirectory(prefix="byul-install-") as temporary:
        temporary = Path(temporary)
        with checking("4", "SUDOERS_VALIDATE"):
            check_sudoers_conflicts()
            sudoers = temporary / "sudoers"
            write_file(sudoers, artifacts["sudoers"], mode=0o440)
            run(["visudo", "-cf", sudoers], reject_stderr=True)
            write_file(SUDOERS_DIR / SUDOERS_NAME, artifacts["sudoers"], mode=0o440)
            # The full policy can fail or warn even when this file parses alone.
            run(["visudo", "-c"], reject_stderr=True)
        with checking("5", "SYSTEMD_VALIDATE"):
            # Verify rendered units before replacing the installed units.
            for name in selected_units(config, role):
                write_file(temporary / name, artifacts[name])
            run(["systemd-analyze", "verify", *[temporary / name for name in selected_units(config, role)]])
            for name in selected_units(config, role):
                write_file(Path("/etc/systemd/system") / name, artifacts[name])
            run(["systemctl", "daemon-reload"])


def prepare_engine_folders(config, account):
    """Engine node: writer-owned folders readable by the agent observation group."""
    observer = pwd.getpwnam(config["OBSERVATION_USER"])
    directory(OBSERVATION, observer.pw_uid, int(config["OBSERVE_GID"]), 0o2750)
    directory(OBSERVATION / "gpu-status", account.pw_uid, int(config["OBSERVE_GID"]), 0o2750)
    directory(OBSERVATION / "engine-audit", int(config["GATEWAY_UID"]), int(config["OBSERVE_GID"]), 0o2750)
    directory(Path("/srv/serving/runtime/management-access"), int(config["GATEWAY_UID"]), int(config["OBSERVE_GID"]), 0o2750)
    run(["sudo", "-u", "runtime-agent", "--", "test", "-r", OBSERVATION])
    print("6–7/9 엔진 노드 관측 폴더(gpu-status) 준비 완료")


def prepare_shared_folders(config, account):
    directory(STATE, account.pw_uid, account.pw_gid, 0o750)
    directory(STATE / "evidence", account.pw_uid, account.pw_gid, 0o750)
    directory(Path("/srv/serving/bundles"), 0, int(config["GATEWAY_DATA_GID"]), 0o2750)
    directory(OBSERVATION, pwd.getpwnam(config["OBSERVATION_USER"]).pw_uid, int(config["OBSERVE_GID"]), 0o2750)
    # Give the status writer its own directory; the shared parent stays go-w.
    directory(OBSERVATION / "tetragon-status", account.pw_uid, int(config["OBSERVE_GID"]), 0o2750)
    directory(OBSERVATION / "gpu-status", account.pw_uid, int(config["OBSERVE_GID"]), 0o2750)
    # Optional engine-log receipt collector output (service not enabled by default).
    directory(OBSERVATION / "engine-receipts", account.pw_uid, int(config["OBSERVE_GID"]), 0o2750)
    directory(
        OBSERVATION / "lab-reports",
        pwd.getpwnam(config["OBSERVATION_USER"]).pw_uid,
        int(config["OBSERVE_GID"]),
        0o2750,
    )
    # Only an administrator publishes reviewed inputs. Never seed approvals,
    # including an empty revocation list, from the server's current state.
    with checking("6–7", "VERIFICATION_PERMISSIONS"):
        directory(VERIFICATION, 0, int(config["OBSERVE_GID"]), 0o2750)
        directory(VERIFICATION / "approved", 0, int(config["GATEWAY_DATA_GID"]), 0o2750)
        directory(
            VERIFICATION / "candidates",
            pwd.getpwnam(config["OBSERVATION_USER"]).pw_uid,
            int(config["OBSERVE_GID"]),
            0o2750,
        )
    directory(DATA, int(config["GATEWAY_UID"]), int(config["GATEWAY_DATA_GID"]), 0o750)
    for path in (ETC / "kubeconfig", ETC / "viewer.env", OBSERVATION, DATA):
        run(["sudo", "-u", "runtime-agent", "--", "test", "-r", path])


def capture_baseline(config, capture):
    if BASELINE.exists():
        check_baseline(config)
        print("baseline: 기존 검증본 유지(덮어쓰기 없음)")
    else:
        require(capture, "최초 baseline 캡처 옵션이 필요합니다.")
        # Capture to a fresh candidate: a failed capture must not become tomorrow's baseline.
        candidate = STATE / "baseline.capture.json"
        require(not plain_path(candidate).exists(), "미완료 baseline 후보를 검수·제거 후 재실행하세요.")
        # shell arguments are positional; neither config nor secrets become shell code.
        run(
            [
                "sudo",
                "-u",
                "runtime-agent",
                "--",
                "env",
                f"KUBECONFIG={ETC}/kubeconfig",
                f"BYUL_ENGINE_NAMESPACE={config['NAMESPACE']}",
                f"BYUL_SENSOR_NAMESPACE={config['SENSOR_NAMESPACE']}",
                f"BYUL_TETRAGON_DAEMONSET={config['TETRAGON_DAEMONSET']}",
                f"BYUL_TETRAGON_CONTAINER={config['TETRAGON_CONTAINER']}",
                f"BYUL_TETRAGON_SELECTOR={config['TETRAGON_SELECTOR']}",
                "/bin/sh",
                "-c",
                'umask 022; cd /opt/byul/runtime || exit; exec "$@"',
                "byul-baseline",
                DEST / ".venv/bin/python",
                "-B",
                "-m",
                "tools.tetragon_status",
                "--context",
                config["CONTEXT"],
                "--evidence-dir",
                STATE / "evidence",
                "--output",
                STATE / "tetragon-state.json",
                "--public-output",
                OBSERVATION / "tetragon-status/tetragon-state.json",
                *status_scope(config),
                "--capture-baseline",
                candidate,
            ]
        )
        # Reject enforce/unknown policies before atomically accepting the candidate.
        validate_baseline(candidate, config)
        # link fails if a concurrent writer has created BASELINE; never overwrite it.
        plain_path(BASELINE)
        os.link(candidate, BASELINE)
        candidate.unlink()
        check_baseline(config)
    run(["sudo", "-u", "runtime-agent", "--", "test", "-r", BASELINE])


def summary(role="all"):
    healthy = True
    for name in auto_units(role):
        running = active(name)
        print(name + (": active" if running else ": inactive"))
        healthy &= running
    if role == "engine":
        require(healthy, "서비스 활성 확인 실패. 로그는 비밀값을 가리고 별도 검수하세요.")
        return
    print(AGENT_UNIT + (": active" if active(AGENT_UNIT) else ": inactive (수동 시작 대상)"))
    try:
        value = json.loads((STATE / "tetragon-state.json").read_bytes())
        at = datetime.fromisoformat(value["generated_at"].replace("Z", "+00:00"))
        require(0 <= (datetime.now(timezone.utc) - at).total_seconds() <= 20, "상태가 오래됐습니다.")
        monitoring = value["monitoring"]
        state = monitoring.get("state")
        label = state if state in {"healthy", "recovering", "error", "not_configured"} else "unknown"
        checks = ("policies_verified", "writer_verified", "identities_verified", "events_verified")
        count = sum(monitoring.get(key) is True for key in checks)
        print(f"복구 상태: {label}; 검증 조건 {count}/4")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, InstallError):
        print("복구 상태: unknown; 최신 상태 재확인 필요")
    require(healthy, "서비스 활성 확인 실패. 로그는 비밀값을 가리고 별도 검수하세요.")


@contextmanager
def install_lock():
    path = plain_path("/run/byul-runtime-install.lock")
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        require(os.fstat(fd).st_uid == 0, "설치 잠금 소유자가 잘못됐습니다.")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def install(config, args, artifacts, grub):
    role = getattr(args, "role", "all")
    engine = role == "engine"
    with checking("0", "INSTALL_LOCK"), install_lock():
        if not engine:
            with checking("4", "SUDOERS_CONFLICTS"):
                check_sudoers_conflicts()
        with checking("0", "SERVICES_STOP"):
            if not engine:
                # Remove an old boot enablement before any partial install or
                # reboot-required return can leave an executable agent behind.
                if AGENT_UNIT_FILE.exists() or AGENT_UNIT_FILE.is_symlink():
                    run(["systemctl", "disable", AGENT_UNIT])
                # Stop before changing code, credentials or baseline; failures leave services stopped.
                # Retire the superseded LAB writer before the canonical unit can start.
                legacy = "byul-tetragon-status.service"
                legacy_path = Path("/etc/systemd/system") / legacy
                if legacy_path.exists() or legacy_path.is_symlink() or active(legacy):
                    run(["systemctl", "disable", "--now", legacy])
                    require(not active(legacy), "중복 Tetragon 상태 writer 중지 실패.")
                cache_unit = "byul-cache-observer.service"
                if not config["CACHE_SETTINGS_FILE"] and (Path("/etc/systemd/system") / cache_unit).exists():
                    run(["systemctl", "disable", "--now", cache_unit])
                    require(not active(cache_unit), "선택 해제한 캐시 관측 서비스 중지 실패.")
            for unit in reversed(selected_units(config, role)):
                if active(unit):
                    run(["systemctl", "stop", unit])
                require(not active(unit), "서비스 중지 검증 실패.")
        with checking("1", "ACCOUNTS"):
            account = install_accounts(config)
            print("1/9 계정·그룹 검증 완료")
        with checking("2", "CODE_VENV"):
            install_code()
            print("2/9 root 소유 코드·venv·.pth 검증 완료")
        with checking("3–5", "INSTALL_FILES"):
            if role == "all":
                install_files(config, account, artifacts)
            else:
                install_files(config, account, artifacts, role=role)
        print("3–5/9 " + ("systemd" if engine else "설정·sudoers·systemd") + " 검증 완료")
        with checking("6–7", "SHARED_PERMISSIONS"):
            if engine:
                prepare_engine_folders(config, account)
            else:
                prepare_shared_folders(config, account)
                print("6–7/9 공유 폴더·읽기 권한·crictl 확인 완료")
        with checking("8", "BPF_LSM"):
            if engine:
                print("8/9 엔진 노드 역할: BPF LSM·Tetragon 설정은 이 설치기가 바꾸지 않음")
            elif grub is not None:
                directory(GRUB.parent)
                write_file(GRUB, grub)
                run(["update-grub"])
                print("8/9 재부팅 필요: BPF LSM 부팅 설정 검증 완료. 서비스는 중지 상태입니다.")
                print("자동 재부팅하지 않습니다. 재부팅 후 같은 설치 명령을 다시 실행하세요.")
                return 2
            print("8/9 활성 BPF LSM 확인 완료")
        with checking("9", "BASELINE_SERVICES"):
            if not engine:
                capture_baseline(config, args.capture_baseline)
            for unit in selected_units(config, role):
                if unit == AGENT_UNIT:
                    continue
                run(["systemctl", "enable", unit])
                run(["systemctl", "is-enabled", "--quiet", unit])
                run(["systemctl", "start", unit])
                require(active(unit), "서비스 시작 검증 실패.")
            if not engine:
                # Leave the agent stopped and not enabled at boot, whatever its mode.
                run(["systemctl", "disable", AGENT_UNIT])
                require(not active(AGENT_UNIT), "에이전트 중지 상태 검증 실패.")
            print("9/9 수집 서비스 enable/start 완료; active는 운영 준비 완료 판정이 아닙니다.")
            if not engine:
                print("에이전트는 켜지 않았습니다(사람이 직접 시작: sudo systemctl enable --now " + AGENT_UNIT + ").")
            time.sleep(6)
            summary(role)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="런타임 노드 설치(설정 값·자식 명령 출력 비노출)")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="무변경 로컬 사전 점검; 클러스터 조회 없음")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="설치될 agent만 실제 운영 실행 모드로 설정(설치기는 agent를 시작하지 않음)",
    )
    parser.add_argument("--enable-bpf-lsm", action="store_true", help="필요할 때만 GRUB 설정; 자동 재부팅 없음")
    parser.add_argument(
        "--role",
        choices=ROLES,
        default="all",
        help="all(기본, 한 노드 전체) | control(Gateway·기록·API 수집 노드) | engine(GPU 노드: GPU 상태 수집만)",
    )
    parser.add_argument("--capture-baseline", action="store_true", help="검수된 monitor 정책의 최초 baseline만 캡처")
    args = parser.parse_args(argv)
    try:
        with checking("0", "CONFIG_INPUT"):
            config = load_config(args.config, args.role)
        with checking("0", "RENDER"):
            artifacts = render(config, args.execute) if args.role == "all" else render(config, args.execute, args.role)
        print("설정·치환 검사 완료(값 비노출); agent 모드: " + ("execute" if args.execute else "dry-run"))
        if args.role == "engine":
            print("엔진 노드: GPU 상태 수집(gpu-status)만 설치합니다. 나머지 수집은 통제 노드가 API 서버로 합니다.")
        else:
            print("사용자 서비스: 별도 사용자 설치 필요 — deploy/install/README.md 참조")
        with checking("0", "PREFLIGHT"):
            grub = preflight(config, args)
        if args.dry_run:
            print("dry-run: 1–9 사전 점검 완료; 계정·파일·서비스·GRUB 무변경, 클러스터 조회 없음")
            print("대기 작업: " + ("BPF LSM 설정·재부팅 후 재실행" if grub else "baseline 검증 후 서비스 시작"))
            return 0
        with checking("0", "ROOT_PERMISSION"):
            require(os.geteuid() == 0, "실제 설치에는 root 권한이 필요합니다.", "PERMISSION_DENIED")
        os.umask(0o022)
        return install(config, args, artifacts, grub)
    except InstallError as error:
        print(f"중단: 단계 {error.stage}/9; 점검 {error.check}; 이유 {error.code}; {error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
