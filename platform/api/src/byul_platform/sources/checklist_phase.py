"""Project same-generation log markers as observations, never worker attestations."""
from .checklist_scope import stamp
from .identity_scope import observation_scope_ref


def _doc(value):
    return value if isinstance(value, dict) else {}


def _scope_ref(sample):
    target = _doc(sample.get("target"))
    kube = _doc(_doc(target.get("registration")).get("kubernetes"))
    generation = _doc(_doc(target.get("instance")).get("current"))
    return observation_scope_ref({
        "identity": {"state": "confirmed", "context": kube.get("context"),
                     "pod_uid": generation.get("pod_uid"), "container_id": generation.get("container_id")},
        "pod": {"namespace": kube.get("namespace")},
    })


def _health(sample, ready, now):
    rows = _doc(sample.get("collectors")).get("collectors")
    hits = [row for row in rows if _doc(row).get("source") == "engine_health"] if isinstance(rows, list) else []
    if len(hits) != 1:
        return "unknown", "같은 엔진의 상태 수집 기록 필요", None
    row = hits[0]
    if row.get("state") == "stale":
        return "expired", "엔진 상태 조회 기한 경과", None
    if row.get("state") == "error" or row.get("last_error"):
        return "issue", "준비 기록 이후 엔진 상태 조회 실패", None
    at, ttl = stamp(row.get("last_success_at")), row.get("stale_after_s")
    value = _doc(row.get("last_value"))
    if (row.get("state") != "ok" or row.get("data_origin") != "external_backend"
            or _doc(_doc(sample.get("status")).get("collectors")).get("engine_health") != "ok"
            or value.get("http_status") != 200 or value.get("reachable") is not True
            or not at or type(ttl) not in (int, float) or not 0 < ttl < float("inf")):
        return "unknown", "준비 기록 이후 엔진 상태 확인 필요", None
    if not ready <= at <= now:
        return "mismatch", "준비와 상태 조회 시각 불일치", None
    if (now - at).total_seconds() > ttl:
        return "expired", "엔진 상태 조회 기한 경과", None
    return None


def assess(check_id, snapshot):
    if snapshot.get("state") != "current":
        return "unknown", "현재 대상 확인 필요", None
    phase = _doc(snapshot.get("phase"))
    collector, extraction = _doc(phase.get("collector")), _doc(phase.get("extraction"))
    state = collector.get("state")
    if phase.get("data_origin") != "real" or state in (None, "missing"):
        return "unknown", "현재 엔진 단계 로그 필요", None
    if state == "stale":
        return "expired", "단계 기록 갱신 기한 경과", None
    if state in ("log_error", "pod_error", "error", "stopped", "incomplete_history"):
        return "issue", "단계 수집 중단 또는 이력 누락", None
    if state != "running" or collector.get("fresh") is not True or extraction.get("history_incomplete") is not False:
        return "unknown", "연속된 단계 기록 확인 필요", None
    ref = _scope_ref(snapshot)
    engine = _doc(snapshot.get("status")).get("backend_kind")
    if (not ref or ref != phase.get("scope_ref") or engine not in ("vllm", "sglang")
            or extraction.get("engine") != engine):
        return "mismatch", "엔진 또는 컨테이너 세대 불일치", None
    since, now = stamp(snapshot.get("since")), stamp(snapshot.get("checked_at"))
    written, last = stamp(collector.get("written_at")), stamp(collector.get("last_log_at"))
    if not all((since, now, written, last)):
        return "unknown", "세대 시작·로그·수집 시각 필요", None
    # Only the log boundary may predate the Gateway. Both independent Pod
    # queries must bind the same container start. Polling and health stay local
    # to the current Gateway session even if the engine outlived its restart.
    generation = _doc(_doc(_doc(snapshot.get("target")).get("instance")).get("current"))
    pod_start = stamp(generation.get("started_at"))
    log_start = stamp(collector.get("container_started_at"))
    if (pod_start and log_start and pod_start != log_start) or any(
            start and start > since for start in (pod_start, log_start)):
        return "mismatch", "컨테이너 시작 시각 불일치", None
    boundary = pod_start if pod_start and pod_start == log_start else since
    if not since <= written <= now or not boundary <= last <= written:
        return "mismatch", "현재 세대 밖의 로그 또는 수집 시각", None
    # Same deadline as Runtime read_phase_timeline, checked again after the other reads.
    if (now - written).total_seconds() >= 15:
        return "expired", "단계 기록 갱신 기한 경과", None
    failures = extraction.get("startup_failures")
    if not isinstance(failures, dict) or set(failures) - {"worker", "parent"}:
        return "unknown", "초기화 기록 형식 확인 필요", None
    if failures:
        times = [stamp(value) for value in failures.values()]
        if engine != "vllm" or not all(at and boundary <= at <= last for at in times):
            return "mismatch", "초기화 실패 기록의 대상 또는 시각 불일치", None
        detail = "워커와 상위 프로세스에서 초기화 실패 기록" if len(times) == 2 else "워커 초기화 실패 기록"
        if min(times) < since:
            detail = "Gateway 관측 전 같은 컨테이너 · " + detail
        return "issue", detail, max(times).isoformat()

    entries = phase.get("entries")
    if not isinstance(entries, list) or not entries or extraction.get("runs_observed") != 1:
        return "unknown", "단일 기동의 단계 경계 필요", None
    stages = {}
    previous = boundary
    for row in entries:
        row = _doc(row)
        name, start, end = row.get("phase"), stamp(row.get("from")), stamp(row.get("until"))
        if (name not in ("loading", "compiling", "inferring") or name in stages
                or row.get("basis") != "engine_signal" or not start or "until" not in row
                or (row["until"] is not None and not end)):
            return "unknown", "엔진 단계 표지와 시각 확인 필요", None
        if previous is None or not previous <= start <= last or (end and not start < end <= last):
            return "mismatch", "단계 순서 또는 세대 시각 불일치", None
        stages[name] = (start, end)
        previous = end

    earlier = next(iter(stages.values()))[0] < since
    prefix = "Gateway 관측 전 같은 컨테이너 · " if earlier else ""
    stage = next(reversed(stages))
    start, end = stages[stage]
    if stage != "inferring":
        if check_id == "OBS-02" and end is None:
            label = "모델 로드 시작 기록" if stage == "loading" else "컴파일 시작 기록"
            return "monitoring", prefix + label, start.isoformat()
        return "unknown", "엔진 준비 기록 대기", None
    if end:
        return "issue", prefix + "추론 단계 종료 기록 · 워커별 종료 확인 필요", end.isoformat()
    if "loading" not in stages or stages["loading"][1] is None:
        return "unknown", "같은 기동의 모델 로드 완료 기록 필요", None
    problem = _health(snapshot, max(start, since), now)
    if problem:
        return problem
    detail = ("모델 로드·엔진 준비·상태 응답 확인 · 워커별 준비는 미확인" if check_id == "LIF-09"
              else "엔진 준비 기록과 상태 응답 일치 · 개별 작업 종료는 미확인")
    return "monitoring", prefix + detail, start.isoformat()
