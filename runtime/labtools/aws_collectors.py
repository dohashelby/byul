"""Evaluate collector continuity and service availability."""

from __future__ import annotations

import math
from typing import Any
from urllib.error import URLError

from .aws_evidence import (
    OBSERVATION_SOURCES,
    PROBE_READ_CODE,
    CommandResult,
    utc_now,
    occurred_after,
    decode_json_object,
    safe_exception,
    record_fields,
    target_snapshot_stale,
)


class CollectorCases:
    def aws_07(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not self.args.allow_collector_stop:
            return {"not_run_reason": "--allow-collector-stop 없음"}, {}
        phase_before = self._timeline()
        before_response, before = self._collectors()
        if before_response.status != 200 or not all(source in before for source in OBSERVATION_SOURCES):
            return {"unknown_reason": "observation_feed collector 상태를 읽지 못함"}, {}
        stale_values = [before[source].get("stale_after_s") for source in OBSERVATION_SOURCES]
        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or float(value) <= 0
            for value in stale_values
        ):
            return {"unknown_reason": "collector stale_after_s를 확인하지 못함"}, {}
        stale = max(float(value) for value in stale_values)
        target_stale = before.get("target_pods", {}).get("stale_after_s")
        if (
            isinstance(target_stale, (int, float))
            and not isinstance(target_stale, bool)
            and math.isfinite(float(target_stale))
        ):
            stale = max(stale, float(target_stale))
        gaps_readable, positions = self._gap_positions()
        stop_requested_at = utc_now()
        stop_started = self.monotonic()
        stop = self.runner.run(["systemctl", "--user", "stop", "byul-observation-feed"], timeout=30)
        stop_completed_at = utc_now()
        stop_elapsed = self.monotonic() - stop_started
        start: CommandResult | None = None
        after: dict[str, dict[str, Any]] = {}
        recovered: dict[str, dict[str, Any]] = {}
        recovery_ok = False
        heartbeat_seen: bool | None = None
        heartbeat_snapshot: dict[str, dict[str, Any]] = {}
        heartbeat_elapsed: float | None = None
        unavailable: bool | None = None
        unavailable_elapsed: float | None = None
        start_requested_at: str | None = None
        start_completed_at: str | None = None
        start_elapsed: float | None = None
        recovery_elapsed: float | None = None
        stopped_request: dict[str, Any] = {
            "http_status": None,
            "reason_code": None,
            "error": None,
        }
        stopped_target: dict[str, Any] | None = None
        stopped_target_status: int | None = None
        request_target_state: str | None = None
        request_target_status: int | None = None
        request_target_error: str | None = None
        stopped_valid = False
        target_recovered = False
        recovered_target: dict[str, Any] | None = None
        recovered_target_status: int | None = None
        inference_recovered = False
        inference_record: dict[str, Any] | None = None
        inference_retry: dict[str, Any] = {
            "attempts": 0,
            "elapsed_s": 0.0,
            "window_s": min(stale + 30.0, 90.0),
            "last_status": None,
            "last_reason_code": None,
        }
        try:
            if stop.returncode == 0:
                stopped_window_started = self.monotonic()
                heartbeat_seen, heartbeat_snapshot, _heartbeat_wait = self._wait_heartbeats_stopped(
                    stop_requested_at, min(stale, 5.0)
                )
                if heartbeat_seen is True:
                    heartbeat_elapsed = self.monotonic() - stopped_window_started
                remaining = max(
                    0.0,
                    stale - (self.monotonic() - stopped_window_started),
                )
                unavailable, after, _unavailable_wait = self._wait_collectors_not_ok(remaining)
                if unavailable:
                    unavailable_elapsed = self.monotonic() - stopped_window_started
                # The Pod snapshot has its own freshness window. Exercise the
                # stopped window only after it has expired, with polling slack.
                self.sleep(max(0.0, stale + 2.0 - (self.monotonic() - stopped_window_started)))
                # The Gateway re-reads the snapshot on its own poll (5 s by
                # default), so expiry is visible up to one poll after `stale`.
                # Wait for the unavailable state before sending the request.
                unavailable_deadline = stopped_window_started + stale + 12.0
                while True:
                    try:
                        probe_response, probe_target = self._get_json("/api/target")
                        request_target_status = probe_response.status
                        request_target_error = None
                    except (OSError, URLError, TimeoutError) as error:
                        probe_target = None
                        request_target_status = None
                        request_target_error = safe_exception(error)
                    request_target_state = (
                        ((probe_target or {}).get("verification") or {}).get("state")
                        if request_target_status == 200 and isinstance(probe_target, dict)
                        else None
                    )
                    if request_target_state in {"unavailable", "blocked"} or self.monotonic() >= unavailable_deadline:
                        break
                    self.sleep(1.0)
                if request_target_state == "unavailable":
                    try:
                        stopped_response, stopped_request_id, stopped_valid = self._completion(
                            token=self.tokens["RUNTIME_INFERENCE_TOKEN"],
                            timeout=min(max(stale, 1.0), 30.0),
                        )
                        stopped_record = record_fields(self._detail(stopped_request_id))
                        stopped_document = decode_json_object(stopped_response.body)
                        stopped_error = (
                            stopped_document.get("error")
                            if stopped_document and isinstance(stopped_document.get("error"), dict)
                            else {}
                        )
                        stopped_request = {
                            "http_status": stopped_response.status,
                            "reason_code": (
                                stopped_record.get("reason_code") if stopped_record else stopped_error.get("code")
                            ),
                            "error": None,
                        }
                        _target_response, stopped_target = self._get_json("/api/target")
                        stopped_target_status = _target_response.status
                    except (OSError, URLError, TimeoutError) as error:
                        stopped_request = {
                            "http_status": None,
                            "reason_code": None,
                            "error": safe_exception(error),
                        }
                else:
                    stopped_request["error"] = (
                        "target blocked"
                        if request_target_state == "blocked"
                        else "target 조회 실패"
                        if request_target_error
                        else "target unavailable 기한 초과"
                    )
        finally:
            phase_stopped = self._timeline()
            start_requested_at = utc_now()
            start_started = self.monotonic()
            start = self.runner.run(["systemctl", "--user", "start", "byul-observation-feed"], timeout=30)
            start_completed_at = utc_now()
            start_elapsed = self.monotonic() - start_started
            if start.returncode == 0:
                recovery_started = self.monotonic()
                recovery_window = min(stale + 30.0, 90.0)
                recovery_ok, recovered = self._wait_collectors_ok(recovery_window)
                recovery_elapsed = self.monotonic() - recovery_started
                if recovery_ok:
                    target_deadline = self.monotonic() + recovery_window
                    while True:
                        try:
                            _target_response, recovered_target = self._get_json("/api/target")
                            recovered_target_status = _target_response.status
                        except (OSError, URLError, TimeoutError):
                            recovered_target = None
                        verification = recovered_target.get("verification") if recovered_target else None
                        if (
                            recovered_target_status == 200
                            and isinstance(verification, dict)
                            and verification.get("state") == "ok"
                            and recovered_target.get("gateway_hold") is None
                        ):
                            target_recovered = True
                            break
                        if self.monotonic() >= target_deadline:
                            break
                        self.sleep(min(2.0, max(0.0, target_deadline - self.monotonic())))
                    inference_recovered, inference_record, inference_retry = self._retry_inference(recovery_window)
        gap_scan_ok, gap_refs = self._new_gap_refs(positions) if gaps_readable else (False, [])
        heartbeat_refs = list(heartbeat_snapshot.values())
        return {
            **(
                {
                    "unknown_reason": "중단 중 /api/target 조회 실패 또는 unavailable 확인 기한 초과: "
                    + (request_target_error or str(request_target_status))
                }
                if stop.returncode == 0 and request_target_state not in {"unavailable", "blocked"}
                else {}
            ),
            "stop_ok": stop.returncode == 0,
            "heartbeat_stopped_seen": heartbeat_seen,
            "collectors_unavailable": unavailable,
            "stopped_request_200_unverified": (
                False
                if request_target_state == "blocked"
                else None
                if request_target_state != "unavailable"
                else (
                    stopped_request["http_status"] == 200
                    and stopped_valid
                    and stopped_target_status == 200
                    and isinstance(stopped_target, dict)
                    and isinstance(stopped_target.get("verification"), dict)
                    and stopped_target["verification"].get("state") == "unavailable"
                    and stopped_target.get("gateway_hold") is None
                )
            ),
            "start_ok": bool(start and start.returncode == 0),
            "collectors_recovered": recovery_ok,
            "target_recovered": target_recovered,
            "inference_recovered": inference_recovered,
            "supplementary_gap_recorded": bool(gap_refs) if gap_scan_ok else None,
        }, {
            "timings": {
                "stale_after_s": stale,
                "stop_requested_at": stop_requested_at,
                "stop_completed_at": stop_completed_at,
                "stop_command_elapsed_s": round(stop_elapsed, 3),
                "heartbeat_stopped_observed_after_stop_completion_s": (
                    None if heartbeat_elapsed is None else round(heartbeat_elapsed, 3)
                ),
                "collectors_unavailable_observed_after_stop_completion_s": (
                    None if unavailable_elapsed is None else round(unavailable_elapsed, 3)
                ),
                "start_requested_at": start_requested_at,
                "start_completed_at": start_completed_at,
                "start_command_elapsed_s": (None if start_elapsed is None else round(start_elapsed, 3)),
                "collectors_recovered_after_start_s": (
                    None if recovery_elapsed is None else round(recovery_elapsed, 3)
                ),
            },
            "collector_states": {
                "before": {source: before[source].get("state") for source in OBSERVATION_SOURCES},
                "stopped": {source: after.get(source, {}).get("state") for source in OBSERVATION_SOURCES},
                "recovered": {source: recovered.get(source, {}).get("state") for source in OBSERVATION_SOURCES},
            },
            "heartbeat_stopped": heartbeat_snapshot,
            "stopped_interval_request": stopped_request,
            "request_target_verification": {
                "http_status": request_target_status,
                "state": request_target_state,
                "error": request_target_error,
            },
            "stopped_target_verification": stopped_target.get("verification") if stopped_target else None,
            "recovered_target_verification": recovered_target.get("verification") if recovered_target else None,
            "recovery_request": {
                **inference_retry,
                "record_fields_used": inference_record,
            },
            "gap_references": gap_refs,
            "observation_references": [*heartbeat_refs, *gap_refs],
            "gap_note": "clean systemd stop은 gap 행을 만들지 않으며 gap은 보조 증거임",
            "phase_state_supplementary": {
                "before": (phase_before or {}).get("collector"),
                "stopped": (phase_stopped or {}).get("collector"),
                "recovered": (self._timeline() or {}).get("collector"),
                "note": "단계 수집 비활성(SGLang 등)이면 기존 AWS-07 판정에 영향 없음",
            },
        }

    def aws_08(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not self.args.allow_engine_restart:
            return {"not_run_reason": "--allow-engine-restart 없음(GPU 반납 및 cold-start 동반)"}, {}
        phase_before = self._timeline()
        print("경고: AWS-08은 serving-engine GPU를 반납한 뒤 cold-start합니다.")
        _target_response, target_before = self._get_json("/api/target")
        before_tracker = target_before.get("instance") if target_before else None
        before_current = before_tracker.get("current") if isinstance(before_tracker, dict) else None
        before_instance_id = before_current.get("instance_id") if isinstance(before_current, dict) else None
        if not isinstance(before_instance_id, str) or not before_instance_id:
            return {"unknown_reason": "교체 전 Gateway target instance_id를 확인하지 못함"}, {
                "target_before": {
                    "state": before_tracker.get("state") if isinstance(before_tracker, dict) else None,
                    "instance_id": before_instance_id,
                },
                "snapshot_note": (
                    "Gateway target Pod snapshot이 stale인 상태를 관측함"
                    if target_snapshot_stale(target_before)
                    else None
                ),
            }
        before, _before_result = self._engine_pod()
        if not before or not before.get("uid") or not before.get("container_id") or not before.get("ready"):
            return {"unknown_reason": "교체 전 엔진 Pod UID/containerID를 확인하지 못함"}, {}
        restarted_at = utc_now()
        restart = self._kubectl("rollout", "restart", "deployment/serving-engine", timeout=30)
        rollout = (
            self._kubectl("rollout", "status", "deployment/serving-engine", "--timeout=25m", timeout=1510)
            if restart.returncode == 0
            else CommandResult(1)
        )
        after, _after_result = self._engine_pod()
        gateway_instance_changed = False
        target_after: dict[str, Any] | None = None
        matching_history: dict[str, Any] | None = None
        snapshot_stale_seen = target_snapshot_stale(target_before)
        if rollout.returncode == 0:
            deadline = self.monotonic() + 90.0
            while True:
                try:
                    _target_response, target_after = self._get_json("/api/target")
                except (OSError, URLError, TimeoutError):
                    target_after = None
                if target_after:
                    snapshot_stale_seen = snapshot_stale_seen or target_snapshot_stale(target_after)
                    tracker = target_after.get("instance")
                    current = tracker.get("current") if isinstance(tracker, dict) else None
                    current_id = current.get("instance_id") if isinstance(current, dict) else None
                    history = target_after.get("history")
                    if isinstance(history, list):
                        matching_history = next(
                            (
                                item
                                for item in history
                                if isinstance(item, dict)
                                and item.get("event") == "instance_changed"
                                and item.get("reason") == "pod_replaced"
                                and item.get("previous_instance_id") == before_instance_id
                                and isinstance(item.get("instance"), dict)
                                and item["instance"].get("instance_id") == current_id
                            ),
                            None,
                        )
                    gateway_instance_changed = (
                        isinstance(current_id, str)
                        and current_id != before_instance_id
                        and matching_history is not None
                    )
                    if gateway_instance_changed:
                        break
                if self.monotonic() >= deadline:
                    break
                self.sleep(min(2.0, max(0.0, deadline - self.monotonic())))
        engine_info_ok = False
        engine_info: dict[str, Any] | None = None
        if rollout.returncode == 0:
            deadline = self.monotonic() + 90.0
            while True:
                try:
                    _collector_response, collectors = self._collectors()
                except (OSError, URLError, TimeoutError):
                    collectors = {}
                engine_info = collectors.get("engine_info")
                if (
                    engine_info
                    and engine_info.get("state") == "ok"
                    and occurred_after(engine_info.get("last_success_at"), restarted_at)
                ):
                    engine_info_ok = True
                    break
                if self.monotonic() >= deadline:
                    break
                self.sleep(min(2.0, max(0.0, deadline - self.monotonic())))
        gateway_recovered = False
        recovery_record: dict[str, Any] | None = None
        recovery_retry: dict[str, Any] = {
            "attempts": 0,
            "elapsed_s": 0.0,
            "window_s": 90.0,
            "last_status": None,
            "last_reason_code": None,
        }
        if engine_info_ok:
            gateway_recovered, recovery_record, recovery_retry = self._retry_inference(90.0)
        changed: bool | None = None
        if after and after.get("uid") and after.get("container_id") and after.get("ready"):
            # A rollout replacement must change the Pod identity. A container
            # restart alone is a different runtime event and does not satisfy
            # AWS-08's host-side replacement evidence.
            changed = before.get("uid") != after.get("uid")
        return {
            "restart_ok": restart.returncode == 0 and rollout.returncode == 0,
            "pod_changed": changed,
            "gateway_recovered": gateway_recovered,
            "engine_info_recovered": engine_info_ok,
            "gateway_instance_changed": gateway_instance_changed,
        }, {
            "engine_before": before,
            "engine_after": after,
            "record_fields_used": recovery_record,
            "recovery_request": recovery_retry,
            "engine_info": {
                "state": engine_info.get("state") if engine_info else None,
                "last_success_at": engine_info.get("last_success_at") if engine_info else None,
                "required_after": restarted_at,
            },
            "target_before": {"instance_id": before_instance_id},
            "target_after": {
                "instance_id": (
                    target_after["instance"]["current"].get("instance_id")
                    if isinstance(target_after, dict)
                    and isinstance(target_after.get("instance"), dict)
                    and isinstance(target_after["instance"].get("current"), dict)
                    else None
                ),
                "history_event": matching_history,
            },
            "snapshot_note": ("Gateway target Pod snapshot이 stale인 상태를 관측함" if snapshot_stale_seen else None),
            "phase_state_supplementary": {
                "before": (phase_before or {}).get("collector"),
                "after": (self._timeline() or {}).get("collector"),
                "note": "단계 수집 비활성(SGLang 등)이면 기존 AWS-08 판정에 영향 없음",
            },
        }

    def aws_09(self) -> tuple[dict[str, Any], dict[str, Any]]:
        pod, _ = self._engine_pod()
        if not pod or not pod.get("ready") or not isinstance(pod.get("name"), str):
            return {"unknown_reason": "Ready 엔진 Pod 하나를 식별하지 못함"}, {}
        probes: dict[str, dict[str, Any]] = {}
        for label, executable in (("absolute", "/bin/sh"), ("path", "sh")):
            started = utc_now()
            result = self._kubectl(
                "exec", "pod/" + pod["name"], "-c", "engine", "--", executable, "-c", "true", timeout=15
            )
            available, match = self._wait_tetragon(
                started,
                lambda item: (
                    item.get("kind") == "process_exec"
                    and self._engine_event(item, pod["name"])
                    and item.get("binary")
                    in (
                        {"/bin/sh"} if label == "absolute" else {"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash"}
                    )
                ),
            )
            probes[label] = {
                "started_at": started,
                "returncode": result.returncode,
                "observation_available": available,
                "observation": self._event_summary(match, started),
            }
        absolute = probes["absolute"]["observation"]
        path = probes["path"]["observation"]
        return {
            "absolute_exec_ok": probes["absolute"]["returncode"] == 0,
            "path_exec_ok": probes["path"]["returncode"] == 0,
            "path_observed": None
            if not probes["path"]["observation_available"]
            else path is not None and path["exec_verdict"] is not None,
            "engine_pod_match": None
            if absolute is None
            else absolute["pod"] == {"namespace": self.namespace, "pod": pod["name"]}
            and absolute["binary"] == "/bin/sh",
            "suspect_verdict": None
            if absolute is None
            else absolute["exec_verdict"] == "suspect_binary" and absolute["binary"] == "/bin/sh",
        }, {
            "engine_pod": {"name": pod["name"], "uid": pod.get("uid")},
            "absolute": absolute,
            "path_lookup": path,
            "probes": probes,
            "detection_reason": "intent suspect_binaries에 있는 실행 경로",
        }

    def aws_10(self) -> tuple[dict[str, Any], dict[str, Any]]:
        pod, _ = self._engine_pod()
        if not pod or not pod.get("ready") or not isinstance(pod.get("name"), str):
            return {"unknown_reason": "Ready 엔진 Pod 하나를 식별하지 못함"}, {}
        path = "/run/byul-probe/secret.txt"
        started = utc_now()
        result = self._kubectl(
            "exec", "pod/" + pod["name"], "-c", "engine", "--", "python3", "-c", PROBE_READ_CODE, path, timeout=15
        )
        available, match = self._wait_tetragon(
            started,
            lambda item: (
                item.get("rule_id") == "TG-SECRET-01"
                and item.get("path") == path
                and self._engine_event(item, pod["name"])
            ),
        )
        observation = self._event_summary(match, started)
        return {
            "read_ok": result.returncode == 0 and "READ_OK" in result.stdout,
            "path_match": None if observation is None else observation["path"] == path,
            "engine_pod_match": None
            if observation is None
            else observation["pod"] == {"namespace": self.namespace, "pod": pod["name"]},
            "read_access": None if observation is None else observation["access"] == "read",
            "monitor_detected": None
            if observation is None
            else observation["rule_id"] == "TG-SECRET-01" and observation["action_mode"] == "monitor",
        }, {
            "engine_pod": {"name": pod["name"], "uid": pod.get("uid")},
            "started_at": started,
            "read_returncode": result.returncode,
            "observation_available": available,
            "observation": observation,
        }
