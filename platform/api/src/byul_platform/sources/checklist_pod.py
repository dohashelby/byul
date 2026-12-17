"""PLT-01: current engine Pod declarations only, never effective worker privileges."""
from hashlib import sha256
import re

from .checklist_scope import stamp


def _hash(value):
    return sha256(value.encode()).hexdigest()


def _policy(value):
    keys = ("allowed_capabilities", "allowed_mounts", "allowed_devices", "allowed_exec_writable_paths")
    if not isinstance(value, dict) or type(value.get("require_non_root")) is not bool:
        return None
    for key in keys:
        values = value.get(key)
        if not isinstance(values, list) or any(not isinstance(x, str) or not x for x in values):
            return None
    if any(not re.fullmatch("[A-Z][A-Z0-9_]{0,63}", x) for x in value["allowed_capabilities"]):
        return None
    if any(not re.fullmatch("/[^:]*:(ro|rw)", x) for x in value["allowed_mounts"]):
        return None
    devices = set()
    for entry in value["allowed_devices"]:
        if re.fullmatch("/[^:]*:/[^:]*:[rwm]+", entry):
            entry = entry.split(":")[1]
        elif not re.fullmatch("/[^:]*", entry):
            return None
        devices.add(_hash(entry))
    return set(map(_hash, value["allowed_capabilities"])), set(map(_hash, value["allowed_mounts"])), devices


def _valid(row):
    if not isinstance(row, dict) or row.get("identity") not in ("root", "non_root", "unknown"):
        return False
    if any(type(row.get(k)) is not bool for k in ("privileged", "host_namespace", "escalation", "drop_all", "add_all")):
        return False
    return all(isinstance(row.get(k), list) and len(row[k]) <= 256 and all(
        isinstance(d, str) and re.fullmatch("[a-f0-9]{64}", d) for d in row[k]
    ) for k in ("added", "mounts", "devices"))


def assess(snapshot):
    """Called after the shared two-read scope and freshness check."""
    unavailable = ("unknown", "엔진 Pod 권한 정보 없음", None)
    if snapshot.get("state") != "current":
        return unavailable
    try:
        rows = [r for r in snapshot["collectors"]["collectors"] if r.get("source") == "target_pods"]
        if len(rows) != 1:
            return unavailable
        sample = rows[0]
        pod = sample["last_value"]
        if (sample.get("state") != "ok" or sample.get("last_error") or sample.get("data_origin") != "kubernetes_api"
                or pod.get("state") != "ok" or not pod.get("instance")
                or pod["instance"] != snapshot["target"]["instance"]["current"]):
            return unavailable
        at = pod["collected_at"] if pod.get("origin_note") == "host_snapshot" else sample["last_success_at"]
        facts = pod["pod_security"]
        if not stamp(at) or not _valid(facts):
            return unavailable
        if facts["privileged"] or facts["host_namespace"] or facts["add_all"]:
            return "issue", "특권 실행·호스트 네임스페이스 공유·전체 capability 중 하나 이상 설정", at
        policy = snapshot.get("pod_policy")
        allowed = _policy(policy)
        if allowed is None:
            return "unknown", "현재 묶음의 승인 권한 목록 미확인", at
        if facts["identity"] == "root" and policy["require_non_root"]:
            return "issue", "비루트 정책 위반 · UID 0", at
        for key, name, permitted in zip(("added", "mounts", "devices"), ("추가 capability", "마운트", "장치 경로"), allowed):
            if set(facts[key]) - permitted:
                return "issue", f"허용 목록 외 {name}", at
        if facts["identity"] == "unknown" and policy["require_non_root"]:
            return "unknown", "실행 UID·비루트 조건 미확인", at
        if facts["escalation"] or not facts["drop_all"]:
            return "unknown", "권한 상승 금지 또는 기본 capability 제거 미확인", at
        return "monitoring", "Pod 실행 계정·권한·마운트·장치 선언 일치", at
    except (KeyError, AttributeError, TypeError, ValueError):
        return unavailable
