"""Current-generation network and secret-read observations, never a denial verdict."""
import re

from .checklist_scope import stamp


_CILIUM = {
    "REQ-01": ("runtime-engine-ingress", "엔진 수신 정책"),
    "PLT-07": ("runtime-engine-egress", "엔진 송신 정책"),
}


def _doc(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return value if isinstance(value, list) and all(isinstance(row, dict) for row in value) else []


def _age(sample, when, limit):
    at, since, now = (stamp(t) for t in (when, sample.get("since"), sample.get("checked_at")))
    if not (at and since and now) or type(limit) not in (float, int) or not 0 < limit < float("inf"):
        return "unknown"
    if not since <= at <= now:
        return "mismatch"
    return "expired" if (now - at).total_seconds() > limit else None


def _collector(sample, source):
    rows = _rows(_doc(sample.get("collectors")).get("collectors"))
    matches = [r for r in rows if r.get("source") == source]
    if len(matches) != 1:
        return {}, "mismatch" if matches else "unknown"
    row = matches[0]
    state = row.get("state")
    if state == "stale":
        return row, "expired"
    if state in ("error", "disconnected", "partial", "degraded") or row.get("last_error"):
        return row, "issue"
    summary = _doc(_doc(sample.get("status")).get("collectors"))
    if state != "ok" or not isinstance(row.get("last_value"), dict):
        return row, "unknown"
    if summary.get(source) != state:
        return row, "mismatch"
    return row, _age(sample, row.get("last_success_at"), row.get("stale_after_s"))


def feed_problem(sample, kind):
    row, problem = _collector(sample, "observation_feed_" + kind)
    if problem:
        return problem
    value = row["last_value"]
    if row.get("data_origin") != "real" or value.get("kind") != kind:
        return "unknown"
    writer = _doc(value.get("writer"))
    if writer.get("configured") is not True:
        return "unknown"
    processes = _rows(writer.get("processes"))
    if (writer.get("state") != "running" or writer.get("open_gap") is not None or not processes
            or any(p.get("running") is not True for p in processes)
            or value.get("checkpoint_pending") or value.get("redaction_loss_detected")
            or value.get("loss_detected")):
        return "issue"
    return _age(sample, writer.get("updated_at"), row.get("stale_after_s"))


def _cilium(check_id, sample, kube, result):
    name, label = _CILIUM[check_id]
    row, problem = _collector(sample, "cilium_policy")
    if problem:
        return result(problem, "Cilium 정책 조회 상태와 마지막 수집 시각을 확인하세요.")
    value = row["last_value"]
    if row.get("data_origin") != "kubernetes_api":
        return result("unknown", "Kubernetes API 조회 근거가 없습니다.")
    if any(value.get(key) != kube[key] for key in ("context", "namespace")):
        return result("mismatch", "등록 대상과 정책 조회 범위가 다릅니다.")
    policies = _rows(value.get("policies"))
    at = row["last_success_at"]
    if (not isinstance(value.get("policies"), list) or len(policies) != len(value["policies"])
            or type(value.get("object_count")) is not int or value["object_count"] != len(policies)
            or value.get("configured") is not bool(policies)):
        return result("unknown", "정책 목록과 집계값을 대조할 수 없습니다.")
    matches = [p for p in policies if p.get("name") == name]
    if not matches:
        return result("disabled", f"등록 네임스페이스에서 {label} 객체를 찾지 못했습니다.", at)
    if len(matches) != 1:
        return result("mismatch", "같은 이름의 정책이 여러 개 수집됐습니다.", at)
    entry = matches[0]
    nodes = _doc(entry.get("node_status"))
    total, applied, errors = (nodes.get(k) for k in ("total", "enforcing", "errors"))
    if any(type(n) is not int or n < 0 for n in (total, applied, errors)) or max(applied, errors) > total:
        return result("unknown", "노드별 정책 상태 집계를 확인할 수 없습니다.", at)
    conditions = entry.get("conditions")
    if not isinstance(conditions, list) or _rows(conditions) != conditions:
        return result("unknown", "정책 조건 목록을 읽을 수 없습니다.", at)
    if errors or applied != total or any(c.get("status") != "True" for c in conditions):
        return result("issue", "노드별 적용 오류 또는 확인되지 않은 정책 조건이 있습니다.", at)
    if not total or entry.get("status_present") is not True:
        return result("unknown", "정책 객체가 있지만 노드 적용 보고가 없습니다.", at)
    detail = f"노드 {applied}/{total}개에서 정책 적용을 보고했습니다. "
    problem = feed_problem(sample, "hubble")
    if problem:
        return result(problem, detail + "Hubble 수집이 확인되지 않아 통신 결과를 판단할 수 없습니다.", at)
    return result("monitoring", detail + "Hubble 수집 중이며 대상별 패킷 차단은 별도 확인이 필요합니다.", at)


def _secret(sample, kube, result):
    tg = _doc(sample.get("tetragon"))
    if tg.get("state") == "not_configured":
        return result("disabled", "Tetragon 상태 수집이 설정되지 않았습니다.")
    if tg.get("error") == "tetragon_state_missing":
        return result("issue", "지정한 Tetragon 상태 파일 없음")
    if tg.get("state") == "error" or tg.get("error"):
        return result("issue", "Tetragon 상태를 읽지 못했습니다.")
    if tg.get("state") == "stale":
        return result("expired", "Tetragon 상태의 유효 시간이 지났습니다.")
    if tg.get("state") != "ok" or tg.get("fresh") is not True:
        return result("unknown", "현재 Tetragon 상태가 확인되지 않습니다.")
    at = tg.get("generated_at")
    problem = _age(sample, at, 20)
    if problem or tg.get("context") != kube["context"]:
        return result(problem or "mismatch", "Tetragon 수집 시점과 등록 클러스터를 확인하세요.")
    node = _doc(_doc(sample["target"].get("instance")).get("current")).get("node")
    if not isinstance(node, str) or not node:
        return result("unknown", "현재 엔진 노드를 확인할 수 없습니다.", at)
    agents = [a for a in _rows(tg.get("agents")) if a.get("node") == node]
    if len(agents) != 1 or agents[0].get("query_state") != "ok":
        return result("issue", "엔진 노드의 Tetragon 에이전트 응답을 확인하세요.", at)
    matches = [p for p in _rows(tg.get("policies")) if p.get("node") == node
               and p.get("namespace") == kube["namespace"] and p.get("name") == "runtime-tg-secret-01"]
    if len(matches) != 1:
        return result("mismatch" if matches else "unknown", "대상 노드에서 지정한 비밀 파일 정책을 식별하지 못했습니다.", at)
    policy = matches[0]
    if policy.get("state") != "enabled" or policy.get("load_error"):
        return result("issue", "비밀 파일 정책이 비활성 상태이거나 로드에 실패했습니다.", at)
    if policy.get("mode") not in ("monitor", "monitor_only"):
        return result("mismatch", "현재 정책 모드가 관측 전용 설정과 다릅니다.", at)
    if not re.fullmatch("[0-9a-f]{64}", str(policy.get("spec_sha256", ""))):
        return result("unknown", "정책 명세 해시를 확인할 수 없습니다.", at)
    monitor = _doc(tg.get("monitoring"))
    if monitor.get("state") != "healthy" or monitor.get("open_gap") is not None:
        return result("issue" if monitor.get("state") in ("recovering", "error") or monitor.get("open_gap")
                      else "unknown", "커널 관측 상태와 수집 공백을 확인하세요.", at)
    if any(monitor.get(key) is not True for key in
           ("policies_verified", "writer_verified", "identities_verified", "events_verified")):
        return result("unknown", "정책·기록기·대상·이벤트 검증이 완료되지 않았습니다.", at)
    if monitor.get("context") != kube["context"]:
        return result("mismatch", "커널 관측과 등록 클러스터가 다릅니다.", at)
    for seen, limit in ((monitor.get("verified_at"), 20), (_doc(monitor.get("event_verified_at")).get(node), 30)):
        problem = _age(sample, seen, limit)
        if problem:
            return result(problem, "현재 엔진 세대에서 검증된 커널 관측 근거가 필요합니다.", at)
    policy_mode = _doc(sample.get("policy")).get("external_enforcement")
    if policy_mode not in ("monitor", "monitor_only") or policy_mode != _doc(
            _doc(sample.get("status")).get("policy")).get("external_enforcement"):
        return result("unknown", "현재 묶음과 관측 정책의 일치 여부를 확인할 수 없습니다.", at)
    problem = feed_problem(sample, "tetragon")
    if problem:
        return result(problem, "Tetragon 이벤트 수집기와 기록기 상태를 확인하세요.", at)
    return result("monitoring", "현재 엔진 노드에서 지정한 비밀 파일 읽기를 관측합니다. 실제 접근 여부는 사건 기록에서 확인하세요.", at)


def network(check_id, snapshot):
    """Return only fixed labels and validated timestamps from a generation-checked sample."""
    secret = check_id == "PLT-04"
    def result(state, detail, observed_at=None):
        return dict(state=state, setting="TG-SECRET-01 비밀 파일 읽기" if secret else _CILIUM[check_id][1],
                    detail=detail, observed_at=observed_at, source="tetragon" if secret else "cilium_policy")

    registration = _doc(_doc(snapshot.get("target")).get("registration"))
    kube = _doc(registration.get("kubernetes"))
    if (snapshot.get("state") != "current" or registration.get("state") != "ok"
            or not all(isinstance(kube.get(k), str) and kube[k].strip() for k in ("context", "namespace"))):
        return result("unknown", "현재 등록 대상과 네임스페이스를 확인하세요.")
    return _secret(snapshot, kube, result) if secret else _cilium(check_id, snapshot, kube, result)
