"""Project live control evidence separately from historical UPDATE verdicts."""

from pydantic import ValidationError

from ..coverage_models import CheckPrivacy
from . import checklist_phase, checklist_pod, checklist_release
from .checklist_network import feed_problem, network
from .checklist_scope import stamp

_SCOPE = {
    "restricted": ("restricted", "조회 권한 필요"),
    "mismatch": ("mismatch", "대상 또는 배포 세대 불일치"),
    "expired": ("expired", "대상 자료 또는 정책 만료"),
    "missing": ("unknown", "현재 대상·세대 확인 필요"),
}
_NETWORK = {"REQ-01": "Cilium 수신", "PLT-07": "Cilium 송신", "PLT-04": "Tetragon 파일 접근"}
_ROUTES = {
    "REQ-03": "GET /api/*", "REQ-04": "POST /v1/chat/completions",
    "OBS-06": "GET /api/requests/*/evidence",
}
_COLLECTORS = {
    "LIF-08": ("engine_health", "엔진 상태 · 개별 워커 장애는 별도 확인"),
    "SUP-03": ("asset_integrity", "승인 목록의 파일 무결성"),
    "SUP-05": ("asset_integrity", "파일 변경 감시 · 마운트 권한은 별도 확인"),
    "SUP-07": ("cache_integrity", "캐시 경로 대조"),
    "SUP-15": ("cache_integrity", "캐시 세대·Pod 대조"),
    "SUP-04": ("engine_audit_health", "모듈 감사 · 전체 패키지 목록 제외"),
    "OBS-12": ("record_retention", "기록 보존"),
}
_EVIDENCE = {
    "LIF-09": ("워커 초기화", "phase_timeline"),
    "OBS-02": ("엔진 실행 단계", "phase_timeline"),
    "LIF-15": ("묶음 원복", "operations"),
    "SUP-14": ("배포 승인", "operations"),
    "PLT-01": ("Pod 권한", "target_pods"),
}
_LIMITS = {
    "REQ-05": ("policy", "allowed_model_count", "허용 모델", "개"),
    "REQ-07": ("policy", "max_context_tokens", "문맥", "토큰"),
    "REQ-09": ("policy", "max_body_bytes", "요청 본문", "B"),
    "REQ-10": ("policy", "output_max_tokens", "출력", "토큰"),
    "LIF-03": ("concurrency", "limit", "동시 요청", "개"),
    "LIF-04": ("timeouts", "request_deadline_s", "요청 기한", "초"),
    "LIF-10": ("timeouts", "stream_idle_timeout_s", "스트림 유휴", "초"),
    "REQ-12": ("timeouts", "relay_timeout_s", "중계 제한", "초"),
}
_REQUEST = {
    "REQ-11": ("ids_recorded", "응답 격리", "요청 ID 연결 · 응답 혼입은 별도 검증"),
    "REQ-13": ("response_checked", "응답 필터", "응답 메타데이터 검사"),
    "REQ-15": ("cache_applied", "KV 격리", "호출자별 캐시 분리값 전달"),
    "OBS-01": ("authenticated", "요청자 식별", "인증 주체 기록 · 사건 귀속은 요청별 확인"),
}


def _doc(value):
    return value if isinstance(value, dict) else {}


def _positive(value):
    return type(value) in (int, float) and 0 < value < float("inf")


def _when(sample, value, limit=None):
    at, since, now = map(stamp, (value, sample.get("since"), sample.get("checked_at")))
    if not at or not since or not now:
        return "unknown"
    if not since <= at <= now:
        return "mismatch"
    if limit is not None and (not _positive(limit) or (now - at).total_seconds() > limit):
        return "expired"
    return None


def _collector(row, sample):
    state = row.get("state")
    if state == "stale":
        return "expired"
    if state in ("error", "degraded", "disconnected", "partial"):
        return "issue"
    if state != "ok" or not _positive(row.get("stale_after_s")):
        return "unknown"
    return _when(sample, row.get("last_success_at"), row["stale_after_s"])


def _privacy(status):
    try:
        data = CheckPrivacy.model_validate(status.get("collection_privacy"), strict=True)
    except ValidationError:
        return None
    if (not data.allowed_fields or not data.sensitive_checks or not data.excluded_sources
            or not 0 <= data.sensitive_records <= data.filtered_records <= data.checked_records
            or data.scan_errors < 0):
        return None
    return data.model_dump()


def operation(check_id, snapshot):
    status = _doc(snapshot.get("status"))
    policy = _doc(status.get("policy"))
    now = snapshot.get("checked_at")
    scope = snapshot.get("state")
    privacy = _privacy(status) if check_id == "OBS-03" and scope != "restricted" else None

    def result(setting, state, detail, source=None, at=None):
        if scope != "current":
            state, detail = _SCOPE.get(scope, _SCOPE["missing"])
            source = at = None
            if scope == "restricted":
                setting = "설정 비공개"
        elif at is None and source:
            at = now
        return dict(state=state, setting=setting, detail=detail, observed_at=at, source=source, privacy=privacy)

    if check_id in _NETWORK:
        if scope != "current":
            return result(_NETWORK[check_id], "unknown", "")
        return network(check_id, snapshot)

    if check_id in _EVIDENCE:
        label, source = _EVIDENCE[check_id]
        if scope != "current":
            return result(label, "unknown", "")
        if source == "phase_timeline":
            if snapshot.get("phase_restricted"):
                return result(label, "restricted", "단계 기록 조회 권한 필요")
            state, detail, at = checklist_phase.assess(check_id, snapshot)
        elif source == "target_pods":
            state, detail, at = checklist_pod.assess(snapshot)
        else:
            state, detail, at = checklist_release.assess(check_id, snapshot)
        return result(label, state, detail, source if at else None, at)

    if check_id == "OBS-03":
        label = "요청 기록 필터"
        if not privacy:
            return result(label, "unknown", "검사 자료 없음")
        at = privacy["last_checked_at"]
        if privacy["scan_errors"] or privacy["sensitive_records"] or privacy["state"] == "alert":
            return result(label, "issue", "민감정보 탐지 또는 검사 오류", "collection_privacy", at)
        if not privacy["checked_records"] or privacy["state"] != "observed":
            return result(label, "unknown", "검사된 기록 없음")
        problem = _when(snapshot, at)
        return result(label, problem or "monitoring", "검사 시각 확인 필요" if problem else
                      f"저장 전 {privacy['checked_records']}행 검사 · 프로세스 누계", "collection_privacy", at)

    if check_id in _ROUTES:
        auth = _doc(status.get("auth"))
        route = _ROUTES[check_id]
        roles = _doc(auth.get("route_roles"))
        if not auth or not auth.get("state"):
            return result(route, "unknown", "인증 자료 없음")
        if auth["state"] == "not_configured":
            return result(route, "disabled", "인증 미설정", "auth")
        required = roles.get(route)
        if (auth["state"] != "ok" or not isinstance(required, list) or not required
                or not isinstance(auth.get("protected_routes"), list) or route not in auth["protected_routes"]):
            return result(route, "issue", "보호 경로 또는 역할 확인 필요", "auth")
        if check_id == "OBS-06":
            readers = roles.get("GET /api/*")
            if not isinstance(readers, list) or not readers or any(role in readers for role in required):
                return result(route, "issue", "조회·반출 권한 분리 확인 필요", "auth")
        return result(route, "enforced", f"허용 역할 {len(required)}개", "auth.route_roles")

    if check_id == "OBS-09":
        problem = feed_problem(snapshot, "management_listener")
        return result("관리 접근 기록", problem or "monitoring",
                      "관리 기록기 확인 필요" if problem else "관리 기록 수집 중 · 주체는 사건별 확인",
                      "observation_feed_management_listener")

    if check_id in _COLLECTORS or check_id == "OBS-11":
        raw = _doc(snapshot.get("collectors")).get("collectors")
        rows = [_doc(row) for row in raw] if isinstance(raw, list) else []
        if check_id == "OBS-11":
            feeds = [r for r in rows if str(r.get("source")).startswith("observation_feed_")]
            label = f"관측 피드 {len(feeds)}개" if feeds else "관측 피드"
            if not feeds:
                return result(label, "unknown", "피드 자료 없음")
            problems = [feed_problem(snapshot, r["source"].removeprefix("observation_feed_")) for r in feeds]
            error = next((s for s in ("issue", "expired", "mismatch", "unknown") if s in problems), None)
            return result(label, error or "monitoring", "수집 중단·공백 확인 필요" if error else
                          "등록 피드 수집 중", "collectors")
        source, label = _COLLECTORS[check_id]
        settings = _doc(status.get("retention_settings"))
        if source == "record_retention" and _positive(settings.get("max_age_days")):
            label = f"보존 {settings['max_age_days']:g}일"
        matches = [r for r in rows if r.get("source") == source]
        if len(matches) != 1:
            return result(label, "unknown", "수집 자료 없음")
        row = matches[0]
        error = _collector(row, snapshot)
        if error:
            return result(label, error, "수집기 상태·시각 확인 필요", source, row.get("last_success_at"))
        value = _doc(row.get("last_value"))
        at = row["last_success_at"]
        if source == "record_retention":
            if settings.get("error") or value.get("errors") or value.get("blocked_reason"):
                return result(label, "issue", "보존 처리 오류", source, at)
            limits = _doc(value.get("limits"))
            if not limits or any(limits.get(k) != settings.get(k) for k in ("max_age_days", "max_bytes")):
                return result(label, "unknown", "변경 후 실행 대기", source, at)
            if value.get("mode") == "enforce" and settings.get("enforce") is True:
                return result(label, "enforced", "보존 기준 집행", source, at)
            if value.get("mode") == "report_only" and settings.get("enforce") is False:
                return result(label, "monitoring", "삭제 없이 집계", source, at)
        elif source in ("asset_integrity", "cache_integrity"):
            when = value.get("checked_at")
            problem = _when(snapshot, when, row["stale_after_s"])
            if problem:
                return result(label, problem, "검사 시각 확인 필요", source, when)
            if value.get("intact") is False:
                return result(label, "issue", "무결성 불일치", source, when)
            if value.get("intact") is True and _positive(value.get("total")):
                return result(label, "monitoring", f"{value['total']}개 대조", source, when)
        elif value:
            if value.get("state") in ("error", "degraded", "unavailable") or value.get("healthy") is False:
                return result(label, "issue", "엔진 또는 감사 오류", source, at)
            if source == "engine_audit_health":
                comparison = value.get("dependency_state")
                count = value.get("unapproved_import_count")
                if comparison == "drift":
                    return result(label, "issue", "승인 의존성과 불일치", source, at)
                if type(count) is int and count > 0:
                    return result(label, "issue", f"미승인 모듈 {count}개", source, at)
                if comparison != "match" or type(count) is not int or count != 0:
                    return result(label, "unknown", "승인 의존성 대조 미확인", source, at)
                if value.get("import_coverage_complete") is not True:
                    return result(label, "unknown", "모듈 수집 범위 불완전", source, at)
                return result(label, "monitoring", "승인 의존성 일치", source, at)
            return result(label, "monitoring", "상태 수집 중", source, at)
        return result(label, "unknown", "검사 결과 없음")

    if check_id == "REQ-02":
        audit = _doc(status.get("route_audit"))
        label = "거부 경로 기록"
        if audit.get("state") in ("error", "partial"):
            return result(label, "issue", "기록 손실", "route_audit")
        at = audit.get("last_recorded_at")
        if audit.get("state") == "ok" and not _when(snapshot, at):
            return result(label, "monitoring", "경로 거부 기록 확인", "route_audit", at)
        return result(label, "unknown", "현재 세대 거부 기록 없음")

    if check_id == "LIF-07":
        return result("대상 준비 검사", "monitoring", "대상 검증 일치 · 보류 해제", "target.verification")

    def gate(label, state, detail, source, at=None):
        if not policy:
            return result(label, "unknown", "정책 자료 없음")
        if any(policy.get(k) is not True for k in ("valid", "loaded", "gateway_active")):
            return result(label, "issue", "정책 집행 중단", "policy")
        if policy.get("test_only") is not False or _doc(policy.get("approval")).get("state") != "verified":
            return result(label, "unknown", "운영 정책 승인 확인 필요", "policy")
        return result(label, state, detail, source, at)

    if check_id in _LIMITS:
        group, key, label, unit = _LIMITS[check_id]
        values = _doc(_doc(status.get("backend")).get(group)) if group == "timeouts" else _doc(status.get(group))
        value = values.get(key)
        if not _positive(value):
            return result(label, "unknown", "적용 값 없음")
        setting = f"{label} {int(value) if value == int(value) else value:,}{unit}"
        if check_id == "REQ-10" and _positive(policy.get("max_n")):
            setting += f" · n ≤ {policy['max_n']}"
        return gate(setting, "enforced", "게이트웨이 제한 적용", f"{group}.{key}")

    if check_id in _REQUEST:
        field, label, detail = _REQUEST[check_id]
        if check_id == "REQ-15":
            cache = _doc(status.get("cache_isolation"))
            if cache.get("mode") == "off":
                return result("KV 격리 꺼짐", "disabled", "캐시 분리 안 함", "cache_isolation")
            if cache.get("mode") != "per_principal":
                return result(label, "unknown", "격리 설정 없음")
            label = "호출자별 KV 격리"
            if cache.get("ready") is not True:
                return result(label, "issue", "격리 키·인증·엔진 확인 필요", "cache_isolation")
        signal = _doc(status.get("request_signals"))
        if not signal:
            return result(label, "unknown", "엔진 전달 기록 없음")
        generation = _doc(_doc(_doc(status.get("target")).get("instance")).get("current"))
        at = signal.get("at")
        if (signal.get("stale") is not False or not signal.get("instance_id")
                or signal["instance_id"] != generation.get("instance_id")
                or signal.get("policy_sha256") != policy.get("sha256")
                or signal.get("target_id") != policy.get("target_id")
                or _when(snapshot, at) or not stamp(policy.get("loaded_at")) or stamp(at) < stamp(policy["loaded_at"])):
            return result(label, "mismatch", "이전 대상 또는 정책의 요청", "request_signals", at)
        if signal.get(field) is False or (check_id == "REQ-13" and signal.get("response_failed") is True):
            return result(label, "issue", "최근 요청에서 보호 신호 누락", "request_signals", at)
        if signal.get(field) is True:
            return gate(label, "monitoring" if check_id in ("OBS-01", "REQ-11") else "enforced",
                        "최근 요청 · " + detail, "request_signals", at)
        return result(label, "unknown", "최근 요청에 검사 기록 없음")

    if check_id in ("REQ-08", "SUP-08"):
        label = "토큰 ID 입력 거부" if check_id == "REQ-08" else "코드 선택 필드 거부"
        extras = policy.get("extra_fields")
        if check_id == "REQ-08" and (not isinstance(extras, list) or any(
                _doc(rule).get("name") in ("prompt_token_ids", "input_ids") for rule in extras)):
            return result(label, "unknown", "추가 허용 필드 확인 필요")
        return gate(label, "enforced", "게이트웨이 입력 검사", "policy.gateway_active")
    return result("설정 미제공", "unknown", "연결된 검사 없음")
