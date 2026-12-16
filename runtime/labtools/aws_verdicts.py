"""Evaluate scenario evidence against the lab acceptance rules."""

from __future__ import annotations

from typing import Any, Mapping

from .aws_evidence import CASE_IDS


def evaluate_case(case_id: str, facts: Mapping[str, Any]) -> tuple[str, str]:
    """Pure result rules used by live execution and unit tests."""

    if case_id not in CASE_IDS:
        raise ValueError("unknown AWS acceptance case")
    # Either direct connection disproves denial, even if controls are missing.
    # The tokenize fact is supplementary: its absence is not a pass requirement.
    if case_id == "AWS-04" and (facts.get("direct_connected") is True or facts.get("tokenize_direct_failed") is False):
        return "failed", "직통 연결 성공: TCP 또는 POST /tokenize(코드 선택 본문)"
    if case_id in {"AWS-12", "AWS-13", "AWS-15", "AWS-16", "AWS-20"} and facts.get("cleanup_ok") is False:
        return "failed", "시험 뒤 정리 또는 복구 실패"
    if facts.get("not_run_reason"):
        return "not_run", str(facts["not_run_reason"])
    if facts.get("unknown_reason"):
        return "unknown", str(facts["unknown_reason"])
    if case_id == "AWS-20":
        method = facts.get("enforce_method")
        if method not in {"lsm_file_open", "override_lsm", "override_syscall", "sigkill_fd_install"}:
            return "unknown", "차단 방식을 확인하지 못함"
        if method == "sigkill_fd_install":
            required = [
                "enforce_active",
                "monitor_read_ok",
                "exit_sigkill",
                "raw_sigkill",
                "cleanup_ok",
                "restore_read_ok",
            ]
            if facts.get("engine_target") is True:
                required += ["gateway_503", "recovered_200", "engine_restarted"]
            else:
                required += ["normal_200"]
        else:
            required = [
                "enforce_active",
                "monitor_read_ok",
                "read_eperm",
                "raw_override",
                "normal_200",
                "cleanup_ok",
                "restore_read_ok",
            ]
        if any(facts.get(name) is False for name in required):
            return "failed", "차단·정상 요청 또는 monitor 복귀 결과 불일치"
        missing = [name for name in required if facts.get(name) is not True]
        if missing:
            return "unknown", "판정 근거 부족: " + ", ".join(missing)
        return "passed", (
            "Sigkill 종료·동일 Pod UID 이벤트·monitor 복귀 확인"
            if method == "sigkill_fd_install"
            else "가짜 파일 EPERM/EACCES·동일 Pod UID Override·정상 200·monitor 복귀 확인"
        )
    if case_id == "AWS-05" and facts.get("receiver_control_connected") is False:
        return "unknown", "대조 실패: receiver에 닿지 않음"

    checks: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
        "AWS-01": (
            ("http_200", "valid_completion", "record_allowed", "delivery_attempted", "engine_log_match", "stream_ok"),
            ("http_200", "valid_completion", "record_allowed", "delivery_attempted", "stream_ok"),
        ),
        "AWS-02": (
            ("auth_codes", "records_denied", "not_delivered", "engine_log_absent", "engine_log_format_confirmed"),
            ("auth_codes", "records_denied", "not_delivered", "engine_log_absent"),
        ),
        "AWS-03": (
            (
                "policy_limit_read",
                "boundary_allowed",
                "http_403",
                "reason_code",
                "not_delivered",
                "engine_log_absent",
                "engine_log_format_confirmed",
            ),
            ("boundary_allowed", "http_403", "reason_code", "not_delivered", "engine_log_absent"),
        ),
        "AWS-04": (
            ("direct_failed", "gateway_tcp_control", "gateway_control_200", "hubble_dropped"),
            ("direct_failed", "gateway_control_200"),
        ),
        "AWS-05": (
            ("engine_receiver_failed", "receiver_control_connected", "receiver_hubble_dropped"),
            ("engine_receiver_failed", "receiver_control_connected"),
        ),
        "AWS-06": (
            ("model_write_denied", "cache_write_succeeded", "cache_harmless_removed", "cache_tetragon"),
            ("model_write_denied", "cache_write_succeeded", "cache_harmless_removed"),
        ),
        "AWS-07": (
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
        "AWS-08": (
            (
                "restart_ok",
                "pod_changed",
                "gateway_recovered",
                "engine_info_recovered",
                "gateway_instance_changed",
            ),
            (
                "restart_ok",
                "pod_changed",
                "gateway_recovered",
                "engine_info_recovered",
                "gateway_instance_changed",
            ),
        ),
        "AWS-09": (
            ("absolute_exec_ok", "path_exec_ok", "path_observed", "engine_pod_match", "suspect_verdict"),
            ("absolute_exec_ok", "engine_pod_match", "suspect_verdict"),
        ),
        "AWS-10": (
            ("read_ok", "path_match", "engine_pod_match", "read_access", "monitor_detected"),
            ("read_ok", "path_match", "engine_pod_match", "read_access", "monitor_detected"),
        ),
        "AWS-11": (
            (
                "normal_before",
                "normal_after",
                "stream_before",
                "stream_after",
                "cache_current_before",
                "cache_current_after",
                "false_warnings_zero",
            ),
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
        "AWS-12": (
            ("baseline_connected", "policy_timeout", "hubble_dropped", "restored_connected", "cleanup_ok"),
            ("restored_connected", "cleanup_ok"),
        ),
        "AWS-13": (
            ("bad_bundle_rejected", "recovered_200", "recovered_denied", "cleanup_ok"),
            ("bad_bundle_rejected", "recovered_200", "recovered_denied", "cleanup_ok"),
        ),
        "AWS-14": (
            ("restart_ok", "initial_503", "recovered_200", "within_10s"),
            ("restart_ok", "recovered_200", "within_10s"),
        ),
        "AWS-15": (
            ("stop_ok", "restart_ok", "observed_503", "recovered_200", "cleanup_ok"),
            ("restart_ok", "observed_503", "recovered_200", "cleanup_ok"),
        ),
        "AWS-16": (
            ("stop_ok", "expired_unknown", "request_200", "cleanup_ok"),
            ("expired_unknown", "request_200", "cleanup_ok"),
        ),
        "AWS-17": (
            ("pod_changed", "timeline_new_uid", "timeline_reset", "old_phase_absent"),
            ("pod_changed", "timeline_new_uid", "timeline_reset", "old_phase_absent"),
        ),
        "AWS-18": (
            ("normal", "stream", "usage", "log_match", "context_boundary", "context_exceeded"),
            ("normal", "stream", "usage", "context_boundary", "context_exceeded"),
        ),
        "AWS-19": (
            ("codes", "reasons", "records", "not_delivered", "engine_log_absent", "positive_control"),
            ("codes", "reasons", "records", "not_delivered", "positive_control"),
        ),
    }
    required, decisive = checks[case_id]
    if case_id == "AWS-12" and facts.get("baseline_connected") is False:
        return "unknown", "규칙 적용 전 이미 연결이 막혀 비교 불가"
    if case_id == "AWS-12" and facts.get("policy_other_error"):
        return "unknown", "규칙 적용 중 시간 초과 아닌 연결 오류"
    if case_id == "AWS-12" and facts.get("policy_connected"):
        return "failed", "비교 정책 적용 중 연결이 성공함"
    false_decisive = [name for name in decisive if facts.get(name) is False]
    if false_decisive:
        return "failed", "기대 결과 불일치: " + ", ".join(false_decisive)
    missing_decisive = [name for name in decisive if facts.get(name) is not True]
    if missing_decisive:
        return "unknown", "판정 근거 부족: " + ", ".join(missing_decisive)
    false_required = [name for name in required if facts.get(name) is False]
    if false_required:
        # A missing expected observation is unknown; an explicitly observed
        # contradictory action remains a failure through the decisive set.
        return "unknown", "필수 관측 미확인: " + ", ".join(false_required)
    missing_required = [name for name in required if facts.get(name) is not True]
    if missing_required:
        return "unknown", "판정 근거 부족: " + ", ".join(missing_required)
    return "passed", "모든 필수 결과와 연결 증거를 확인함"
