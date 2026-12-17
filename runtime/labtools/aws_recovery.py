"""Check recovery after interruption and process restart."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any
from urllib.error import URLError

from serving_runtime.enforcement.execpolicy import ExecPolicy

from .aws_evidence import (
    OBSERVATION_SOURCES,
    CommandResult,
    parse_timestamp,
    timeline_reset,
    occurred_after,
    decode_json_object,
    safe_exception,
)


class RecoveryCases:
    def _collector_interruption(self, *, restart_gateway: bool) -> tuple[dict[str, Any], dict[str, Any]]:
        if not getattr(self.args, "allow_collector_stop", False):
            return {"not_run_reason": "--allow-collector-stop 없음"}, {}
        if restart_gateway and not getattr(self.args, "allow_gateway_restart", False):
            return {"not_run_reason": "--allow-gateway-restart 없음"}, {}
        before = self._timeline()
        if not restart_gateway:
            if (
                before is None
                or not isinstance(before.get("extraction"), dict)
                or before["extraction"].get("engine") != self.engine
                or not isinstance(before.get("collector"), dict)
                or before["collector"].get("state") != "running"
                or not before.get("entries")
            ):
                return {"unknown_reason": "단계 시간표 비활성 또는 읽기 실패"}, {}
            pod, _pod_result = self._engine_pod()
            collector = before["collector"]
            try:
                fresh = not ExecPolicy._collector_stale(collector)
            except (KeyError, TypeError, ValueError, OverflowError):
                fresh = False
            if not fresh or not pod or not pod.get("uid") or collector.get("pod_uid") != pod["uid"]:
                return {"unknown_reason": "현재 엔진 Pod의 신선한 단계 시간표 미확인"}, {
                    "timeline_before": collector,
                    "pod_before": pod,
                    "timeline_fresh": fresh,
                }
        evidence: dict[str, Any] = {"timeline_before": (before or {}).get("collector")}
        facts: dict[str, Any] = {}
        stop = self.runner.run(["systemctl", "--user", "stop", "byul-observation-feed"], timeout=30)
        facts["stop_ok"] = stop.returncode == 0
        try:
            if stop.returncode == 0:
                if restart_gateway:
                    restart = self._kubectl("rollout", "restart", "deployment/serving-gateway")
                    facts["restart_ok"] = restart.returncode == 0
                    if restart.returncode == 0:
                        self._gateway_restart_started()
                        rollout = self._kubectl(
                            "rollout", "status", "deployment/serving-gateway", "--timeout=120s", timeout=130
                        )
                        facts["restart_ok"] = rollout.returncode == 0
                    statuses: list[int | None] = []
                    reasons: list[str | None] = []
                    for _ in range(30):
                        try:
                            response, _id, _valid = self._completion(
                                token=self.tokens["RUNTIME_INFERENCE_TOKEN"], timeout=3
                            )
                            statuses.append(response.status)
                            body = decode_json_object(response.body)
                            error = body.get("error") if isinstance(body, dict) else None
                            reasons.append(error.get("code") if isinstance(error, dict) else None)
                        except (OSError, URLError, TimeoutError):
                            pass
                        if statuses and statuses[-1] == 503:
                            break
                        self.sleep(1.0)
                    facts["observed_503"] = (
                        (503 in statuses and "TARGET_UNAVAILABLE" in reasons)
                        if any(status is not None for status in statuses)
                        else None
                    )
                    evidence["stopped_request_statuses"] = statuses
                    evidence["stopped_request_reasons"] = reasons
                else:
                    written = parse_timestamp(before["collector"].get("written_at"))
                    if written is None:
                        facts["unknown_reason"] = "시간표 쓰기 시각 미확인"
                    else:
                        deadline = written + timedelta(seconds=15, milliseconds=100)
                        remaining = (deadline - datetime.now(timezone.utc)).total_seconds()
                        self.sleep(max(0.0, remaining))
                        timeline = self._timeline()
                        evidence["timeline_stopped"] = (timeline or {}).get("collector")
                        same_snapshot = timeline is not None and timeline.get("collector", {}).get(
                            "written_at"
                        ) == before["collector"].get("written_at")
                        stale_by_code = ExecPolicy._collector_stale(timeline["collector"]) if same_snapshot else None
                        facts["expired_unknown"] = stale_by_code if same_snapshot else None
                        evidence["phase_expiry"] = {
                            "same_snapshot": same_snapshot,
                            "stale_by_runtime_code": stale_by_code,
                            "inference": "classify_exec clears timeline and returns phase unknown when _collector_stale is true; no fresh Tetragon event is available while feed is stopped",
                        }
                        try:
                            response, _id, valid = self._completion(token=self.tokens["RUNTIME_INFERENCE_TOKEN"])
                            facts["request_200"] = response.status == 200 and valid
                            evidence["stopped_request_status"] = response.status
                        except (OSError, URLError, TimeoutError) as error:
                            evidence["stopped_request_error"] = safe_exception(error)
                            facts["request_200"] = False
        except Exception as error:
            facts["unknown_reason"] = "수집 중단 시험 오류(" + safe_exception(error) + ")"
        finally:
            try:
                start = self.runner.run(["systemctl", "--user", "start", "byul-observation-feed"], timeout=30)
            except Exception as error:
                start = CommandResult(1)
                evidence["collector_start_error"] = safe_exception(error)
            recovered = False
            if start.returncode == 0:
                recovered, states = self._wait_collectors_ok(45.0)
                evidence["collector_recovered_states"] = {
                    key: value.get("state") for key, value in states.items() if key in OBSERVATION_SOURCES
                }
            facts["cleanup_ok"] = start.returncode == 0 and recovered
            evidence["collector_start_rc"] = start.returncode
            if restart_gateway and facts["cleanup_ok"]:
                facts["recovered_200"], record, retry = self._retry_inference(45.0)
                if not retry.get("response_count", 1 if retry.get("last_status") is not None else 0):
                    facts["recovered_200"] = None
                evidence["recovery_request"] = {"record": record, "retry": retry}
            if restart_gateway:
                evidence["reconnect_at"] = self.reconnect_at
                evidence["recovery_forward"] = "tool_owned" if self.reconnect_at else "none"
        return facts, evidence

    def aws_15(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return self._collector_interruption(restart_gateway=True)

    def aws_16(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return self._collector_interruption(restart_gateway=False)

    def aws_17(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not getattr(self.args, "allow_engine_restart", False):
            return {"not_run_reason": "--allow-engine-restart 없음"}, {}
        before, _result = self._engine_pod()
        timeline_before = self._timeline()
        if not before or not before.get("uid") or timeline_before is None:
            return {"unknown_reason": "이전 Pod 또는 단계 시간표 미확인"}, {}
        if (
            not isinstance(timeline_before.get("extraction"), dict)
            or timeline_before["extraction"].get("engine") != self.engine
        ):
            return {"unknown_reason": "현재 엔진의 단계 시간표 미확인"}, {}
        collector_before = timeline_before.get("collector") or {}
        try:
            fresh = not ExecPolicy._collector_stale(collector_before)
        except (KeyError, TypeError, ValueError, OverflowError):
            fresh = False
        if (
            collector_before.get("pod_uid") != before["uid"]
            or collector_before.get("state") != "running"
            or not timeline_before.get("entries")
            or not fresh
        ):
            return {"unknown_reason": "이전 Pod의 활성 단계 수집 미확인"}, {"timeline_before": collector_before}
        evidence: dict[str, Any] = {
            "pod_before": before,
            "timeline_before": collector_before,
            "tetragon_counts_before": self._tetragon_counts(),
        }
        accounting_since = self._current_time()
        restart = self._kubectl("rollout", "restart", "deployment/serving-engine")
        rollout = (
            self._kubectl("rollout", "status", "deployment/serving-engine", "--timeout=25m", timeout=1510)
            if restart.returncode == 0
            else CommandResult(1)
        )
        after, _result = self._engine_pod()
        facts: dict[str, Any] = {
            "pod_changed": bool(
                after and after.get("uid") and after["uid"] != before["uid"] and rollout.returncode == 0
            )
        }
        evidence["pod_after"] = after
        if not facts["pod_changed"]:
            return facts, evidence
        # The raw Tetragon identity is process_exec.process.pod.uid.
        started = self._current_time()
        executed = self._kubectl(
            "exec", "pod/" + after["name"], "-c", "engine", "--", "/bin/sh", "-c", "true", timeout=15
        )
        evidence["probe_exec_rc"] = executed.returncode
        raw_uid = None
        raw_time = None
        path = self.observation_dir / "tetragon.jsonl"
        for attempt in range(8):
            try:
                with path.open("r", encoding="utf-8") as handle:
                    for line in handle:
                        item = json.loads(line)
                        process = (item.get("process_exec") or {}).get("process") or {}
                        pod = process.get("pod") or {}
                        if (
                            occurred_after(item.get("time"), started)
                            and process.get("binary") in {"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash"}
                            and pod.get("uid") == after["uid"]
                        ):
                            raw_uid, raw_time = pod["uid"], item["time"]
                            break
            except (OSError, UnicodeError, json.JSONDecodeError, TypeError, AttributeError):
                pass
            if raw_uid or attempt == 7:
                break
            self.sleep(2.0)
        timeline_at_probe = self._timeline()
        if (
            not isinstance(timeline_at_probe, dict)
            or not isinstance(timeline_at_probe.get("extraction"), dict)
            or timeline_at_probe["extraction"].get("engine") != self.engine
        ):
            return {"unknown_reason": "새 Pod의 엔진별 단계 시간표 미확인"}, evidence
        # The Gateway ingests the feed a few seconds after the raw event.
        available, rows, matched = False, [], []
        for attempt in range(10):
            available, rows = self._tetragon_observations(started)
            matched = [
                row
                for row in rows
                if row.get("kind") == "process_exec"
                and row.get("binary") in {"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash"}
                and self._engine_event(row, after["name"])
                and parse_timestamp(row.get("observed_at")) == parse_timestamp(raw_time)
            ]
            if matched or not raw_uid or attempt == 9:
                break
            self.sleep(2.0)
        probe_collector = (timeline_at_probe or {}).get("collector") or {}
        old_stale = probe_collector.get("pod_uid") == before["uid"] and all(
            row.get("phase") in (None, [], ["unknown"]) for row in matched
        )
        # A collector UID alone cannot prove that entries were reset. Compare
        # every entry start with the new container start and old last entry.
        old_written = (
            parse_timestamp((timeline_before.get("collector") or {}).get("written_at"))
            if isinstance(timeline_before, dict)
            else None
        )
        previous_entries = timeline_before.get("entries") or []
        previous_starts = [parse_timestamp(row.get("from")) for row in previous_entries if isinstance(row, dict)]
        old_last_start = max((item for item in previous_starts if item is not None), default=None)
        probe_entries = (timeline_at_probe or {}).get("entries") or []
        fresh_entries = timeline_reset(timeline_before, timeline_at_probe, after.get("started_at"))
        fresh_phases = {row.get("phase") for row in probe_entries if isinstance(row, dict)}
        matched_phases = {
            phase
            for row in matched
            for phase in (row.get("phase") if isinstance(row.get("phase"), list) else [row.get("phase")])
            if phase not in (None, "unknown")
        }
        new_fresh = (
            probe_collector.get("pod_uid") == after["uid"]
            and old_written is not None
            and fresh_entries
            and matched_phases <= fresh_phases
            and all(
                row.get("phase_timeline_fresh") is True
                and (parse_timestamp(row.get("phase_timeline_written_at")) or old_written) > old_written
                for row in matched
            )
        )
        facts["old_phase_absent"] = (old_stale or new_fresh) if raw_uid and available and matched else None
        evidence.update(
            {
                "raw_process_pod_uid": raw_uid,
                "raw_event_time": raw_time,
                "timeline_at_probe": probe_collector,
                "probe_phase": [row.get("phase") for row in matched],
                "phase_source": "old_uid_rejected" if old_stale else "new_uid_timeline" if new_fresh else None,
                "timeline_reset": {
                    "new_container_started_at": after.get("started_at"),
                    "old_last_entry_start": old_last_start.isoformat() if old_last_start else None,
                    "entries_after_new_start": fresh_entries,
                    "matched_phases_in_new_timeline": matched_phases <= fresh_phases,
                },
            }
        )
        timeline_new = None
        for attempt in range(20):
            timeline_new = self._timeline()
            if (timeline_new or {}).get("collector", {}).get("pod_uid") == after["uid"]:
                break
            if attempt < 19:
                self.sleep(1.0)
        if (
            not isinstance(timeline_new, dict)
            or not isinstance(timeline_new.get("extraction"), dict)
            or timeline_new["extraction"].get("engine") != self.engine
        ):
            return {"unknown_reason": "새 Pod의 엔진별 단계 시간표 미확인"}, evidence
        facts["timeline_new_uid"] = (timeline_new or {}).get("collector", {}).get("pod_uid") == after["uid"]
        facts["timeline_reset"] = (
            timeline_reset(timeline_before, timeline_new, after.get("started_at"))
            if facts["timeline_new_uid"] and (timeline_new or {}).get("entries")
            else None
        )
        evidence["timeline_after"] = (timeline_new or {}).get("collector")
        evidence["tetragon_counts_after"] = self._tetragon_counts()
        counts_before, counts_after = evidence["tetragon_counts_before"], evidence["tetragon_counts_after"]
        if counts_before is not None and counts_after is not None:
            raw_exit_count = self._raw_process_exit_count(accounting_since)
            evidence["process_exit_accounting"] = {
                "raw_process_exit_count": raw_exit_count,
                "skipped_unsupported_delta": counts_after["skipped_unsupported_total"]
                - counts_before["skipped_unsupported_total"],
                "corrupt_lines_delta": counts_after["corrupt_lines_total"] - counts_before["corrupt_lines_total"],
                "expected_pattern_seen": (
                    raw_exit_count is not None
                    and raw_exit_count > 0
                    and counts_after["skipped_unsupported_total"] > counts_before["skipped_unsupported_total"]
                    and counts_after["corrupt_lines_total"] == counts_before["corrupt_lines_total"]
                ),
                "note": "process_exit 원시 행과 같은 구간에서 비교; 건너뜀 증가·손상 증가 없음은 보조 근거. 화면 확인은 사람 수행",
            }
        return facts, evidence
