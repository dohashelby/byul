"""Prepare safe case summaries and publish local evidence."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from serving_runtime.devtools.lab_report import LabReportSource, AWS_REPORT_SCHEMA

from .verification_material import atomic_write, encode, plain_path
from .aws_evidence import CASE_TITLES, ConfigurationError, parse_timestamp, overall_result


def _report_at(value: object, *path: str) -> object:
    for key in path:
        if not isinstance(value, Mapping):
            return None
        value = value.get(key)
    return value


def report_value(value: object, *, allowed: set[str] | None = None) -> str:
    """Render only known, short result values; never copy arbitrary evidence text."""
    if value is True:
        return "예"
    if value is False:
        return "아니요"
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 599:
        return str(value)
    if isinstance(value, str) and allowed is not None and value in allowed:
        return value
    return "확인 못 함"


def _report_code(value: object) -> str:
    if isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", value):
        return value
    return "확인 못 함"


def report_probe_value(value: object) -> str:
    if isinstance(value, str) and (
        value in {"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash", "suspect_binary"}
        or parse_timestamp(value) is not None
    ):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return str(value)
    return "확인 못 함"


def report_binary_path(value: object) -> str:
    if isinstance(value, str) and len(value) <= 256 and re.fullmatch(r"/[A-Za-z0-9_./-]+", value):
        return value
    return "확인 못 함"


def _tokenize_probe_summary(evidence: Mapping[str, Any]) -> str:
    marker = _report_at(evidence, "tokenize_direct_probe", "marker")
    number = 0 if marker == "CONNECTED" else _report_at(evidence, "tokenize_direct_probe", "errno")
    name = "CONNECTED" if marker == "CONNECTED" else _report_at(evidence, "tokenize_direct_probe", "errno_name")
    return f"직통 POST /tokenize(코드 선택 본문) 연결 errno {report_value(number)} ({_report_code(name)})"


def report_summary(case: Mapping[str, Any]) -> str:
    case_id = case.get("case_id")
    facts = case.get("facts") or {}
    evidence = case.get("evidence") or {}
    at = lambda *path: _report_at(evidence, *path)
    fact = lambda name: report_value(_report_at(facts, name))
    status = lambda value: report_value(value) if isinstance(value, int) else "확인 못 함"
    state = lambda value, choices: report_value(value, allowed=set(choices))
    if case_id == "AWS-01":
        codes = at("http_codes")
        chat_status = next((code for code in codes if isinstance(code, int)), None) if isinstance(codes, list) else None
        return (
            f"일반 HTTP {status(chat_status)}, stream HTTP {status(at('stream', 'http_status'))}; "
            f"SSE data {state(at('stream', 'sse_data_received'), ())}, [DONE] {state(at('stream', 'done_received'), ())}; "
            f"record ALLOWED {fact('record_allowed')}, 엔진 로그 일치 {fact('engine_log_match')}"
        )
    if case_id == "AWS-02":
        attempts = at("attempts")
        parts = []
        for kind in ("missing", "invalid"):
            item = (
                next((entry for entry in attempts if isinstance(entry, Mapping) and entry.get("kind") == kind), {})
                if isinstance(attempts, list)
                else {}
            )
            parts.append(f"{kind} HTTP {status(item.get('status'))}/{_report_code(item.get('error_code'))}")
        return ", ".join(parts) + f"; 미전달 {fact('not_delivered')}, 엔진 로그 부재 {fact('engine_log_absent')}"
    if case_id == "AWS-03":
        limit = at("policy_limit")
        limit_text = (
            str(limit) if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else "확인 못 함"
        )
        return (
            f"상한 {limit_text}토큰, 상한 요청 HTTP {status(at('boundary', 'http_status'))}, "
            f"초과 요청 403 {fact('http_403')}; reason_code {_report_code(at('record_fields_used', 'reason_code'))}, "
            f"MAX_TOKENS_EXCEEDED 일치 {fact('reason_code')}, 미전달 {fact('not_delivered')}"
        )
    if case_id == "AWS-04":
        return (
            f"직통 연결 {_report_code(at('direct_probe', 'errno_name'))}, "
            f"Gateway 앞/뒤 연결 {fact('gateway_tcp_control')}, 요청 200 {fact('gateway_control_200')}, "
            f"Hubble dropped {fact('hubble_dropped')}; {_tokenize_probe_summary(evidence)}"
        )
    if case_id == "AWS-05":
        return (
            f"engine→receiver 연결 {_report_code(at('engine_receiver_probe', 'errno_name'))}, "
            f"other-client 대조 연결 {fact('receiver_control_connected')}, Hubble dropped {fact('receiver_hubble_dropped')}"
        )
    if case_id == "AWS-06":
        return (
            f"/models 쓰기 {_report_code(at('model_probe', 'errno_name'))}, "
            f"/cache 쓰기·삭제 {state(at('cache_probe', 'marker'), ('CACHE_WRITE_REMOVED',))}, "
            f"TG-CACHE-01 기록 {fact('cache_tetragon')}"
        )
    if case_id == "AWS-07":
        return (
            f"중단 중 요청 HTTP {status(at('stopped_interval_request', 'http_status'))}, "
            f"대상 상태 {state(at('stopped_target_verification', 'state'), ('ok', 'unavailable', 'blocked'))}; "
            f"복구 대상 {state(at('recovered_target_verification', 'state'), ('ok', 'unavailable', 'blocked'))}, "
            f"요청 HTTP {status(at('recovery_request', 'last_status'))}, 추론 회복 {fact('inference_recovered')}"
        )
    if case_id == "AWS-08":
        return (
            f"Pod 교체 {fact('pod_changed')}, Gateway instance 변경 {fact('gateway_instance_changed')}, "
            f"engine_info {state(at('engine_info', 'state'), ('ok', 'error', 'stale'))}, "
            f"복구 요청 HTTP {status(at('recovery_request', 'last_status'))}, 추론 회복 {fact('gateway_recovered')}"
        )
    if case_id == "AWS-09":
        return (
            f"절대 경로 /bin/sh 실행 {fact('absolute_exec_ok')}, PATH 탐색 실행 {fact('path_exec_ok')}; "
            f"관측 경로 {report_probe_value(at('absolute', 'binary'))}, Pod 귀속 {fact('engine_pod_match')}, "
            f"판정 {report_probe_value(at('absolute', 'exec_verdict'))}, "
            f"단계 신뢰 {report_value(at('absolute', 'phase_evidence_trust'), allowed={'trusted', 'unverified', 'unknown'})}, 시각 {report_probe_value(at('absolute', 'observed_at'))}, "
            f"탐지 시간 {report_probe_value(at('absolute', 'detection_delay_s'))}초; "
            f"PATH 실행 기록 경로 {report_probe_value(at('path_lookup', 'binary'))}, 판정 {report_probe_value(at('path_lookup', 'exec_verdict'))}"
        )
    if case_id == "AWS-10":
        return (
            f"가짜 파일 읽기 {fact('read_ok')}, 경로 {fact('path_match')}, Pod 귀속 {fact('engine_pod_match')}, "
            f"기록 경로 {report_binary_path(at('observation', 'path'))}, 시각 {report_probe_value(at('observation', 'observed_at'))}, "
            f"read {fact('read_access')}, monitor 탐지 {fact('monitor_detected')}, "
            f"탐지 시간 {report_probe_value(at('observation', 'detection_delay_s'))}초"
        )
    if case_id == "AWS-20":
        return (
            f"enforce 적용 {fact('enforce_active')}, 가짜 파일 EPERM {fact('read_eperm')}, "
            f"동일 Pod UID Override {fact('raw_override')}, 정상 요청 200 {fact('normal_200')}, "
            f"monitor 복원 {fact('cleanup_ok')}, 복원 뒤 읽기 {fact('restore_read_ok')}"
        )
    if case_id == "AWS-11":
        return (
            f"전후 정상 요청 {fact('normal_before')}/{fact('normal_after')}, stream {fact('stream_before')}/{fact('stream_after')}, "
            f"현재 cache {fact('cache_current_before')}/{fact('cache_current_after')}, 잘못된 경고 {report_probe_value(at('false_warning_count'))}건, "
            f"일반 응답 시간 전/후 {report_probe_value(at('before', 'response_time_ms', 'normal'))}/{report_probe_value(at('after', 'response_time_ms', 'normal'))}ms, "
            f"stream 전/후 {report_probe_value(at('before', 'response_time_ms', 'stream'))}/{report_probe_value(at('after', 'response_time_ms', 'stream'))}ms (참고값)"
        )
    return "확인 못 함"


@dataclass(frozen=True)
class _ReportCase:
    criteria: str
    gap: str
    required: tuple[str, ...]


REPORT_CASES: dict[str, _ReportCase] = {
    "AWS-01": _ReportCase(
        "일반·stream 200과 유효 응답, ALLOWED·전달 시도, SSE 완료와 엔진 로그 일치를 확인한다.",
        "엔진 로그 형식이 다르면 수신 여부를 확인할 수 없다.",
        ("http_200", "valid_completion", "record_allowed", "delivery_attempted", "engine_log_match", "stream_ok"),
    ),
    "AWS-02": _ReportCase(
        "인증 없음·오류가 각각 401과 AUTH_REQUIRED·AUTH_INVALID이고, DENIED·미전달·엔진 로그 부재를 확인한다.",
        "엔진 로그 부재는 AWS-01에서 양성 로그 형식을 확인해야 해석할 수 있다.",
        ("auth_codes", "records_denied", "not_delivered", "engine_log_absent", "engine_log_format_confirmed"),
    ),
    "AWS-03": _ReportCase(
        "상한 요청은 허용되고 상한+1은 403 MAX_TOKENS_EXCEEDED·미전달·엔진 로그 부재여야 한다.",
        "엔진 로그 부재는 AWS-01에서 양성 로그 형식을 확인해야 해석할 수 있다.",
        (
            "policy_limit_read",
            "boundary_allowed",
            "http_403",
            "reason_code",
            "not_delivered",
            "engine_log_absent",
            "engine_log_format_confirmed",
        ),
    ),
    "AWS-04": _ReportCase(
        "직통 연결은 시간 초과 errno, Gateway 경로는 앞뒤 연결과 요청이 성공하고 해당 Hubble 흐름은 dropped여야 한다.",
        "ECONNREFUSED 등 다른 errno나 Hubble 단독 기록은 정책 차단 증거가 아니다.",
        ("direct_failed", "gateway_tcp_control", "gateway_control_200", "hubble_dropped"),
    ),
    "AWS-05": _ReportCase(
        "engine→receiver는 시간 초과 errno와 Hubble dropped, other-client→receiver는 연결 성공이어야 한다.",
        "다른 errno나 허용 경로 대조 실패는 정책 차단 증거가 아니다.",
        ("engine_receiver_failed", "receiver_control_connected", "receiver_hubble_dropped"),
    ),
    "AWS-06": _ReportCase(
        "/models 쓰기는 EROFS, /cache 쓰기·삭제는 성공하고 TG-CACHE-01에 기록돼야 한다.",
        "EPERM·EACCES는 읽기 전용 mount 증거가 아니며 TG-ASSET-01은 선행 거부 시 안 보일 수 있다.",
        ("model_write_denied", "cache_write_succeeded", "cache_harmless_removed", "cache_tetragon"),
    ),
    "AWS-07": _ReportCase(
        "중단 heartbeat·collector 비정상, stale 이후 요청 200·대상 unavailable, 재시작 뒤 collector·대상·추론 회복을 확인한다.",
        "정상 종료의 gap 기록은 보조 증거이며 없어도 판정할 수 있다.",
        (
            "stop_ok",
            "heartbeat_stopped_seen",
            "collectors_unavailable",
            "stopped_request_200_unverified",
            "start_ok",
            "collectors_recovered",
            "target_recovered",
            "inference_recovered",
        ),
    ),
    "AWS-08": _ReportCase(
        "재시작 뒤 Pod·Gateway instance 변경, engine_info ok와 유한 창 내 추론 회복을 확인한다.",
        "Pod snapshot stale은 별도 메모이며 통과 근거가 아니다.",
        ("restart_ok", "pod_changed", "gateway_recovered", "engine_info_recovered", "gateway_instance_changed"),
    ),
    "AWS-09": _ReportCase(
        "엔진 Pod의 /bin/sh -c true 실행이 해당 Pod·시각·경로의 관측 기록과 연결되고 suspect_binary여야 한다. PATH 탐색 sh -c true도 실행해 실제 기록 경로와 판정을 남긴다.",
        "인자를 수집하지 않으므로 동일 Pod·경로·시각은 강한 대조이나 단일 프로세스 ID 증명은 아니다.",
        ("absolute_exec_ok", "path_exec_ok", "path_observed", "engine_pod_match", "suspect_verdict"),
    ),
    "AWS-10": _ReportCase(
        "가짜 파일 읽기 성공과 TG-SECRET-01의 동일 경로·엔진 Pod·read·monitor 탐지를 확인한다.",
        "읽기 차단은 요구하지 않으며 파일 내용은 보고하지 않는다.",
        ("read_ok", "path_match", "engine_pod_match", "read_access", "monitor_detected"),
    ),
    "AWS-11": _ReportCase(
        "AWS-09·10 앞뒤의 일반 요청·stream·현재 cache 쓰기가 정상이고, 구간 실행에 유효한 단계 근거가 있으며, 잘못된 경고가 0건이어야 한다. 응답 시간은 참고값이다.",
        "탐지 시간은 측정만 하며 기준 없이 판정하지 않는다. 실제 GPU 단계 패턴과 정상 허용 목록은 미확인이다.",
        (
            "normal_before",
            "normal_after",
            "stream_before",
            "stream_after",
            "cache_current_before",
            "cache_current_after",
            "false_warnings_zero",
        ),
    ),
    "AWS-12": _ReportCase(
        "비교 Pod 연결이 규칙 전 성공, 적용 중 timeout과 Hubble dropped, 제거 뒤 재성공해야 한다.",
        "기본 통제가 이미 막으면 비교 불가다. 정리 실패는 failed다.",
        ("baseline_connected", "policy_timeout", "hubble_dropped", "restored_connected", "cleanup_ok"),
    ),
    "AWS-13": _ReportCase(
        "해시 불일치 묶음 시작 거부 뒤 이전 묶음으로 복구하고 정상 200·거부 1건을 확인한다.",
        "SHA-256 바이트 대조이며 서명 검증이 아니다. 복구 실패는 failed다.",
        ("bad_bundle_rejected", "recovered_200", "recovered_denied", "cleanup_ok"),
    ),
    "AWS-14": _ReportCase(
        "Gateway 재시작 직후 503을 관측하고 준비 뒤 10초 안에 200으로 복귀한다.",
        "503은 스냅샷 not_before가 원인인지 상태와 함께 대조한다.",
        ("restart_ok", "initial_503", "recovered_200", "within_10s"),
    ),
    "AWS-15": _ReportCase(
        "수집기 정지 중 Gateway 재시작 후 503, 수집 재개 뒤 200을 확인한다.",
        "수집기 복구 실패는 failed다.",
        ("stop_ok", "restart_ok", "observed_503", "recovered_200", "cleanup_ok"),
    ),
    "AWS-16": _ReportCase(
        "수집기 정지 15초 초과 뒤 단계가 unknown이고 일반 요청은 200이어야 한다.",
        "단계 수집 비활성 시 unknown이다. 수집기 복구 실패는 failed다.",
        ("stop_ok", "expired_unknown", "request_200", "cleanup_ok"),
    ),
    "AWS-17": _ReportCase(
        "교체 후 시간표 collector.pod_uid가 새 Pod이고 새 실행에 이전 단계가 붙지 않아야 한다.",
        "Tetragon 원시 Pod UID는 process.pod.uid다.",
        ("pod_changed", "timeline_new_uid", "old_phase_absent"),
    ),
    "AWS-18": _ReportCase(
        "동일 고정 chat·completions 요청의 일반·stream 종료, 응답 usage의 답변 길이, 토큰화 경계·초과, 엔진 로그 수신을 대조한다.",
        "토큰 실패 주입은 서버 자동 사례에 포함되지 않아 별도 가짜 엔진 시험으로만 확인한다. 토큰화 결과를 못 얻으면 unknown이다.",
        ("normal", "stream", "usage", "log_match", "context_boundary", "context_exceeded"),
    ),
    "AWS-19": _ReportCase(
        "미지원 경로·필드는 거부되고 사유가 기록되며 엔진 로그에는 정상 대조 ID만 남아야 한다.",
        "정상 ID가 같은 구간의 로그에 없으면 거부 미전달은 unknown이다.",
        ("codes", "reasons", "records", "not_delivered", "engine_log_absent", "positive_control"),
    ),
    "AWS-20": _ReportCase(
        "가짜 보호 파일의 방식별 Override errno 또는 Sigkill 종료, 같은 Pod UID 원시 이벤트, monitor 복귀를 확인한다.",
        "시험용 Pod 먼저; 엔진 대상 Sigkill은 별도 opt-in. 근거 부족은 unknown, 복귀 실패는 failed다.",
        ("enforce_active", "cleanup_ok", "restore_read_ok"),
    ),
}


def report_reason(case: Mapping[str, Any]) -> str:
    spec = REPORT_CASES[case["case_id"]]
    facts = case.get("facts") or {}
    if case.get("result") == "passed":
        return "기준 충족: " + spec.criteria
    values = ", ".join(
        f"{name}={report_value(_report_at(facts, name))}"
        for name in spec.required
        if _report_at(facts, name) is not True
    )
    return f"{case.get('reason') or '확인 못 함'}; 필수 항목: {values or '확인 못 함'}"


def _public_label(value: str, secrets: Iterable[str]) -> str:
    # Retain safe environment labels. Addresses/cloud identifiers and credentials
    # become stable aliases, so distinct environments remain distinguishable.
    if (
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value)
        and not re.search(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", value)
        and not any(secret and secret in value for secret in secrets)
    ):
        return value
    return "environment-" + hashlib.sha256(value.encode()).hexdigest()[:16]


def publish_report(report: Mapping[str, Any], directory: Path, secrets: Iterable[str]) -> Path:
    """Allowlisted AWS view only; raw facts/commands/reasons stay in evidence."""
    secrets = tuple(secrets)
    run_id = report["run_id"]
    if not re.fullmatch(r"aws-acceptance-[0-9]{8}T[0-9]{6}Z-[0-9]+", run_id):
        raise ConfigurationError("PUBLIC_REPORT_INVALID_RUN_ID")
    safe = {
        "schema": AWS_REPORT_SCHEMA,
        "run_id": run_id,
        "started_at": report["started_at"],
        "finished_at": report["ended_at"],
        "context": _public_label(report["kube_context"], secrets),
        "namespace": _public_label(report["namespace"], secrets),
        "overall": overall_result(report["cases"]),
        "cases": [
            {
                "id": case["case_id"],
                "title": CASE_TITLES[case["case_id"]],
                "status": case["result"],
                "summary": {
                    "passed": "해당 사례 기준 충족",
                    "failed": "해당 사례 기준 미충족",
                    "unknown": "근거 부족·미확인",
                    "not_run": "미실행",
                }[case["result"]],
                "evidence": (
                    [_tokenize_probe_summary(case["evidence"])]
                    if case["case_id"] == "AWS-04" and "tokenize_direct_probe" in (case.get("evidence") or {})
                    else []
                ),
                "limitation": REPORT_CASES[case["case_id"]].gap,
                "note": "AWS · "
                + report["engine"]
                + " · 선택 사례의 해당 회차 결과만 표시. 상세 근거는 비공개 evidence에 보존.",
            }
            for case in report["cases"]
        ],
    }
    safe = LabReportSource._validate(safe)
    raw = encode(safe)
    if any(secret and secret.encode() in raw for secret in secrets):
        raise ConfigurationError("PUBLIC_REPORT_SECRET_COLLISION")
    try:
        path = plain_path(directory) / (run_id + ".json")
        atomic_write(path, raw)  # 0640, fsync, atomic link; never replace a past run
    except (OSError, ValueError):
        raise ConfigurationError("PUBLIC_REPORT_WRITE_FAILED") from None
    return path
