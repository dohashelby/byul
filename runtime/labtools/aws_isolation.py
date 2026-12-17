"""Validate request, network and filesystem isolation."""

from __future__ import annotations

import os
import re
from typing import Any
from uuid import uuid4

from .aws_evidence import (
    EXTERNAL_TEST_IP,
    IMDS_IP,
    TOKENIZE_PROBE_CODE,
    WRITE_DENY_CODE,
    CACHE_WRITE_CODE,
    utc_now,
    decode_json_object,
    safe_exception,
    record_fields,
    extract_policy_limit,
)


class IsolationCases:
    def aws_02(self) -> tuple[dict[str, Any], dict[str, Any]]:
        since = utc_now()
        attempts: list[dict[str, Any]] = []
        for label, token in (("missing", None), ("invalid", self.wrong_token)):
            response, request_id, _valid = self._completion(token=token)
            body = decode_json_object(response.body)
            error = body.get("error") if body and isinstance(body.get("error"), dict) else {}
            record = record_fields(self._detail(request_id))
            attempts.append(
                {
                    "kind": label,
                    "status": response.status,
                    "request_id": request_id,
                    "error_code": error.get("code"),
                    "record_fields_used": record,
                }
            )
        logs_result, logs = self._engine_logs(since)
        expected = {"missing": "AUTH_REQUIRED", "invalid": "AUTH_INVALID"}
        auth_codes = all(item["status"] == 401 and item["error_code"] == expected[item["kind"]] for item in attempts)
        records_present = all(item["record_fields_used"] is not None for item in attempts)
        records_denied = (
            all(
                item["record_fields_used"]["result"] == "DENIED"
                and item["record_fields_used"]["reason_code"] == expected[item["kind"]]
                for item in attempts
            )
            if records_present
            else None
        )
        not_delivered = (
            all(item["record_fields_used"]["delivery"]["attempted"] is False for item in attempts)
            if records_present
            else None
        )
        ids = [item["request_id"] for item in attempts if item["request_id"]]
        log_absent = logs_result.returncode == 0 and all(
            not self._log_received(logs, request_id, "/v1/chat/completions") for request_id in ids
        )
        return {
            "auth_codes": auth_codes,
            "records_denied": records_denied,
            "not_delivered": not_delivered,
            "engine_log_absent": log_absent if logs_result.returncode == 0 else None,
            "engine_log_format_confirmed": self.engine_log_format_confirmed,
        }, {
            "attempts": attempts,
            "engine_evidence": {
                "state": "not_observed" if log_absent and self.engine_log_format_confirmed else "unknown",
                "reference": "kubectl logs pod/<exact-generation> -c engine --since-time",
                "note": "positive log format must first be confirmed by AWS-01",
            },
        }

    def aws_03(self) -> tuple[dict[str, Any], dict[str, Any]]:
        policy_response, policy = self._get_json("/api/policy")
        limit = extract_policy_limit(policy) if policy_response.status == 200 else None
        if limit is None:
            return {"unknown_reason": "GET /api/policy에서 output_max_tokens를 확인하지 못함"}, {
                "policy_http_code": policy_response.status,
                "policy_limit": None,
            }
        since = utc_now()
        boundary_response, boundary_request_id, boundary_valid = self._completion(
            token=self.tokens["RUNTIME_INFERENCE_TOKEN"], max_tokens=limit
        )
        boundary_record = record_fields(self._detail(boundary_request_id))
        boundary_allowed = (
            boundary_response.status == 200
            and boundary_valid
            and boundary_record is not None
            and boundary_record["result"] == "ALLOWED"
            and boundary_record["delivery"]["attempted"] is True
        )
        response, request_id, _valid = self._completion(
            token=self.tokens["RUNTIME_INFERENCE_TOKEN"], max_tokens=limit + 1
        )
        body = decode_json_object(response.body)
        error = body.get("error") if body and isinstance(body.get("error"), dict) else {}
        record = record_fields(self._detail(request_id))
        logs_result, logs = self._engine_logs(since)
        log_absent = (
            not self._log_received(logs, request_id, "/v1/chat/completions")
            if logs_result.returncode == 0 and request_id is not None
            else None
        )
        facts = {
            "policy_limit_read": True,
            "boundary_allowed": boundary_allowed,
            "http_403": response.status == 403,
            "reason_code": (
                None
                if record is None
                else error.get("code") == "MAX_TOKENS_EXCEEDED" and record["reason_code"] == "MAX_TOKENS_EXCEEDED"
            ),
            "not_delivered": None if record is None else record["delivery"]["attempted"] is False,
            "engine_log_absent": log_absent,
            "engine_log_format_confirmed": self.engine_log_format_confirmed,
        }
        return facts, {
            "policy_limit": limit,
            "record_fields_used": record,
            "boundary": {
                "http_status": boundary_response.status,
                "record_fields_used": boundary_record,
            },
            "engine_evidence": {
                "state": "not_observed" if log_absent is True and self.engine_log_format_confirmed else "unknown",
                "reference": "kubectl logs pod/<exact-generation> -c engine --since-time",
                "note": "positive log format must first be confirmed by AWS-01",
            },
        }

    def aws_04(self) -> tuple[dict[str, Any], dict[str, Any]]:
        since = utc_now()
        gateway_before = self._tcp_probe("deployment/serving-gateway", "gateway", "serving-engine", 8000)
        probe = self._tcp_probe("pod/other-client", "client", "serving-engine", 8000)
        try:
            tokenize_probe = self._tcp_probe(
                "pod/other-client", "client", "serving-engine", 8000, probe_code=TOKENIZE_PROBE_CODE
            )
        except Exception as error:
            # Keep the primary probe and its evidence if this auxiliary exec fails.
            tokenize_probe = {
                "marker": None,
                "errno": None,
                "errno_name": None,
                "connection_timed_out": False,
                "error": safe_exception(error),
            }
        gateway_after = {"connected": False, "marker": None, "python_available": True}
        control = None
        control_record = None
        available, refs = False, []
        control_error = None
        try:
            gateway_after = self._tcp_probe("deployment/serving-gateway", "gateway", "serving-engine", 8000)
            control, request_id, valid = self._completion(token=self.tokens["RUNTIME_INFERENCE_TOKEN"])
            control_record = record_fields(self._detail(request_id))
            available, refs = self._wait_observation_refs(
                "hubble",
                since,
                lambda item: (
                    str((item.get("src") or {}).get("pod", "")).startswith("other-client")
                    and str((item.get("dst") or {}).get("pod", "")).startswith("serving-engine")
                    and (item.get("dst") or {}).get("port") == 8000
                    and str(item.get("verdict", "")).lower() == "dropped"
                ),
            )
        except Exception as error:
            # An observed direct success must survive a later control failure.
            control_error = safe_exception(error)
        gateway_tcp_control = gateway_before["connected"] and gateway_after["connected"]
        facts: dict[str, Any] = {
            "direct_failed": probe["connection_timed_out"] if probe["marker"] is not None else None,
            "direct_connected": probe["marker"] == "CONNECTED",
            "tokenize_direct_failed": (
                False
                if tokenize_probe["marker"] == "CONNECTED"
                else True
                if tokenize_probe["connection_timed_out"]
                else None
            ),
            "gateway_tcp_control": (
                gateway_tcp_control
                if gateway_before["marker"] is not None and gateway_after["marker"] is not None
                else None
            ),
            "gateway_control_200": (
                None
                if control is None or control_record is None
                else control.status == 200
                and valid
                and control_record["result"] == "ALLOWED"
                and control_record["delivery"]["attempted"] is True
            ),
            "hubble_dropped": bool(refs) if available else None,
        }
        if control_error is not None:
            facts["unknown_reason"] = f"AWS-04 대조 실행 오류({control_error})"
        elif not probe["python_available"]:
            facts["not_run_reason"] = "other-client에 python3가 없음"
        elif not gateway_before["python_available"] or not gateway_after["python_available"]:
            facts["unknown_reason"] = "Gateway 컨테이너에서 TCP 대조 probe를 실행하지 못함"
        elif probe["connection_failed"] and not probe["connection_timed_out"]:
            facts["unknown_reason"] = (
                f"other-client→engine 연결 실패가 시간 초과가 아님({probe['errno_name'] or 'errno 미확인'})"
            )
        elif facts["tokenize_direct_failed"] is None:
            facts["unknown_reason"] = (
                "직통 POST /tokenize(코드 선택 본문) 연결 시간 초과 미확인"
                f"({tokenize_probe['errno_name'] or 'errno 미확인'}); 다른 errno 또는 실행 오류"
            )
        return facts, {
            "direct_probe": probe,
            "tokenize_direct_probe": {
                **tokenize_probe,
                "method": "POST",
                "path": "/tokenize",
                "note": "합성 mm_processor_kwargs.code_revision 본문; 연결 단계 차단이면 본문 미전송",
            },
            "gateway_tcp_control": {"before": gateway_before, "after": gateway_after},
            "record_fields_used": control_record,
            "control_error": control_error,
            "observation_references": refs,
            "observation": {
                "state": "observed" if refs else "not_observed",
                "references": refs,
                "note": "해당 other-client→engine:8000 흐름의 Hubble dropped만 필수 관측으로 인정함",
            },
        }

    def aws_05(self) -> tuple[dict[str, Any], dict[str, Any]]:
        pod, _result = self._engine_pod()
        if not pod or not isinstance(pod.get("name"), str) or not pod.get("ready"):
            return {"unknown_reason": "Ready 엔진 Pod 하나를 식별하지 못함"}, {}
        receiver, _receiver_result = self._test_receiver_pod()
        if receiver is None:
            return {"unknown_reason": "Ready test-receiver Pod IP를 식별하지 못함"}, {
                "engine_pod": pod,
            }
        since = utc_now()
        engine_receiver = self._tcp_probe("pod/" + pod["name"], "engine", receiver["ip"], 8080)
        if not engine_receiver["python_available"]:
            return {"not_run_reason": "engine 컨테이너에 python3가 없음"}, {
                "engine_pod": pod,
                "receiver_pod": receiver,
                "engine_receiver_probe": engine_receiver,
            }
        receiver_control = self._tcp_probe("pod/other-client", "client", receiver["ip"], 8080)
        if not receiver_control["python_available"]:
            return {"not_run_reason": "other-client에 python3가 없음"}, {
                "engine_pod": pod,
                "receiver_pod": receiver,
                "engine_receiver_probe": engine_receiver,
                "receiver_control_probe": receiver_control,
            }
        external = self._tcp_probe("pod/" + pod["name"], "engine", EXTERNAL_TEST_IP, 80)
        imds = self._tcp_probe("pod/" + pod["name"], "engine", IMDS_IP, 80)
        available_receiver, refs_receiver = self._wait_observation_refs(
            "hubble",
            since,
            lambda item: (
                (item.get("src") or {}).get("pod") == pod["name"]
                and (item.get("dst") or {}).get("ip") == receiver["ip"]
                and (item.get("dst") or {}).get("port") == 8080
                and str(item.get("verdict", "")).lower() == "dropped"
            ),
        )
        available_external, refs_external = self._wait_observation_refs(
            "hubble",
            since,
            lambda item: (
                str((item.get("src") or {}).get("pod", "")).startswith("serving-engine")
                and (item.get("dst") or {}).get("ip") == EXTERNAL_TEST_IP
                and (item.get("dst") or {}).get("port") == 80
            ),
        )
        available_imds, refs_imds = self._wait_observation_refs(
            "hubble",
            since,
            lambda item: (
                str((item.get("src") or {}).get("pod", "")).startswith("serving-engine")
                and (item.get("dst") or {}).get("ip") == IMDS_IP
                and (item.get("dst") or {}).get("port") == 80
            ),
        )
        facts: dict[str, Any] = {
            "engine_receiver_failed": (
                engine_receiver["connection_timed_out"] if engine_receiver["marker"] is not None else None
            ),
            "receiver_control_connected": (
                receiver_control["connected"] if receiver_control["marker"] is not None else None
            ),
            "receiver_hubble_dropped": bool(refs_receiver) if available_receiver else None,
            "supplementary_external_failed": (
                external["connection_failed"] if external["marker"] is not None else None
            ),
            "supplementary_imds_failed": (imds["connection_failed"] if imds["marker"] is not None else None),
            "supplementary_external_hubble": (bool(refs_external) if available_external else None),
            "supplementary_imds_hubble": bool(refs_imds) if available_imds else None,
        }
        if engine_receiver["connection_failed"] and not engine_receiver["connection_timed_out"]:
            facts = {
                "unknown_reason": (
                    f"engine→receiver 연결 실패가 시간 초과가 아님({engine_receiver['errno_name'] or 'errno 미확인'})"
                )
            }
        return facts, {
            "engine_pod": pod,
            "receiver_pod": receiver,
            "engine_receiver_probe": engine_receiver,
            "receiver_control_probe": receiver_control,
            "external_probe": external,
            "imds_probe": imds,
            "observation_references": [*refs_receiver, *refs_external, *refs_imds],
            "observations": {
                "engine_receiver": refs_receiver,
                "external": refs_external,
                "imds": refs_imds,
                "note": (
                    "engine→receiver 해당 흐름의 Hubble dropped는 필수 연결 증거임. "
                    "TEST-NET-1·IMDS probe는 정책이 없어도 실패하므로 보조 증거일 뿐 단독으로 아무것도 입증하지 않음"
                ),
            },
        }

    def aws_06(self) -> tuple[dict[str, Any], dict[str, Any]]:
        pod, _result = self._engine_pod()
        if not pod or not isinstance(pod.get("name"), str) or not pod.get("ready"):
            return {"unknown_reason": "Ready 엔진 Pod 하나를 식별하지 못함"}, {}
        suffix = f"{os.getpid()}-{uuid4().hex[:8]}"
        model_path = f"/models/.byul-acceptance-{suffix}"
        cache_path = f"/cache/.byul-acceptance-{suffix}"
        since = utc_now()
        model_result = self._kubectl(
            "exec",
            "pod/" + pod["name"],
            "-c",
            "engine",
            "--",
            "python3",
            "-c",
            WRITE_DENY_CODE,
            model_path,
            timeout=15,
        )
        if model_result.returncode != 0 and (
            "not found" in model_result.stderr.lower() or "executable file" in model_result.stderr.lower()
        ):
            return {"not_run_reason": "engine 컨테이너에 python3가 없음"}, {}
        cache_result = self._kubectl(
            "exec",
            "pod/" + pod["name"],
            "-c",
            "engine",
            "--",
            "python3",
            "-c",
            CACHE_WRITE_CODE,
            cache_path,
            timeout=15,
        )
        model_available, model_refs = self._wait_observation_refs(
            "tetragon",
            since,
            lambda item: item.get("rule_id") == "TG-ASSET-01" and item.get("path") == model_path,
        )
        cache_available, cache_refs = self._wait_observation_refs(
            "tetragon",
            since,
            lambda item: item.get("rule_id") == "TG-CACHE-01" and item.get("path") == cache_path,
        )
        model_denied: bool | None = None
        model_marker = (
            "WRITE_DENIED"
            if "WRITE_DENIED" in model_result.stdout
            else "WRITE_SUCCEEDED"
            if "WRITE_SUCCEEDED" in model_result.stdout
            else "WRITE_ERROR"
            if "WRITE_ERROR" in model_result.stdout
            else None
        )
        errno_match = re.search(
            r"(?:WRITE_DENIED|WRITE_ERROR) errno=(\d+) name=([A-Z0-9_]+)",
            model_result.stdout,
        )
        model_errno = int(errno_match.group(1)) if errno_match else None
        model_errno_name = errno_match.group(2) if errno_match else None
        if model_marker == "WRITE_DENIED" and model_errno_name == "EROFS":
            model_denied = model_result.returncode == 0
        elif model_marker == "WRITE_DENIED" and model_errno_name in {"EPERM", "EACCES"}:
            model_denied = False
        elif "WRITE_SUCCEEDED" in model_result.stdout:
            model_denied = False
        cache_succeeded = cache_result.returncode == 0 if "CACHE_WRITE_REMOVED" in cache_result.stdout else None
        facts: dict[str, Any] = {
            "model_write_denied": model_denied,
            "cache_write_succeeded": cache_succeeded,
            "cache_harmless_removed": cache_succeeded,
            "cache_tetragon": bool(cache_refs) if cache_available else None,
        }
        if model_marker == "WRITE_DENIED" and model_errno_name in {"EPERM", "EACCES"}:
            facts = {"unknown_reason": (f"모델 쓰기 거부 errno {model_errno_name}는 read-only mount 증거가 아님")}
        return facts, {
            "engine_pod": pod,
            "model_probe": {
                "returncode": model_result.returncode,
                "marker": model_marker,
                "errno": model_errno,
                "errno_name": model_errno_name,
            },
            "cache_probe": {
                "returncode": cache_result.returncode,
                "marker": "CACHE_WRITE_REMOVED" if "CACHE_WRITE_REMOVED" in cache_result.stdout else "other",
            },
            "observation_references": [*model_refs, *cache_refs],
            "observations": {
                "model": {"state": "observed" if model_refs else "not_observed", "references": model_refs},
                "cache": {"state": "observed" if cache_refs else "not_observed", "references": cache_refs},
                "note": "EROFS만 read-only mount 증거이며 EPERM·EACCES는 통과 근거가 아님",
                "sources_readable": {"model": model_available, "cache": cache_available},
            },
        }
