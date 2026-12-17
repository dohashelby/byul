"""Validate control requests, enforcement and restart behavior."""

from __future__ import annotations

from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil
from typing import Any
from urllib.error import URLError
from uuid import uuid4

from serving_runtime.enforcement.execpolicy import ExecPolicy

from .aws_evidence import (
    COMPARE_PODS,
    COMPARE_POLICY,
    LAB_DEPLOY_DIR,
    CACHE_WRITE_CODE,
    CommandResult,
    utc_now,
    occurred_after,
    decode_json_object,
    safe_exception,
    record_fields,
    redact_secrets,
)


class EnforcementCases:
    def _normal_control(self) -> dict[str, Any]:
        pod, _ = self._engine_pod()
        if not pod or not pod.get("ready") or not isinstance(pod.get("name"), str):
            return {"error": "Ready 엔진 Pod 하나를 식별하지 못함"}
        request_start = self.monotonic()
        response, request_id, valid = self._completion(token=self.tokens["RUNTIME_INFERENCE_TOKEN"])
        request_ms = round((self.monotonic() - request_start) * 1000, 3)
        record = record_fields(self._detail(request_id))
        stream_start = self.monotonic()
        streamed, stream_id, data_seen, done_seen = self._stream_completion(
            token=self.tokens["RUNTIME_INFERENCE_TOKEN"]
        )
        stream_ms = round((self.monotonic() - stream_start) * 1000, 3)
        stream_record = record_fields(self._detail(stream_id))
        cache_path = "/cache/.byul-acceptance-" + uuid4().hex[:12]
        cache_started = utc_now()
        cache = self._kubectl(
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
        available, match = self._wait_tetragon(
            cache_started,
            lambda item: (
                item.get("rule_id") == "TG-CACHE-01"
                and item.get("path") == cache_path
                and self._engine_event(item, pod["name"])
            ),
        )
        return {
            "pod": pod["name"],
            "normal_ok": response.status == 200
            and valid
            and record is not None
            and record["result"] == "ALLOWED"
            and record["delivery"]["attempted"] is True,
            "stream_ok": streamed.status == 200
            and data_seen
            and done_seen
            and stream_record is not None
            and stream_record["result"] == "ALLOWED"
            and stream_record["delivery"]["attempted"] is True,
            "cache_ok": None
            if not available
            else cache.returncode == 0
            and "CACHE_WRITE_REMOVED" in cache.stdout
            and match is not None
            and match.get("cache_generation") == "current"
            and match.get("exec_verdict") is None,
            "cache_observation_available": available,
            "cache_observation": self._event_summary(match, cache_started),
            "response_time_ms": {"normal": request_ms, "stream": stream_ms},
        }

    def aws_11(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if self.normal_before is None or self.detection_started_at is None:
            return {"not_run_reason": "AWS-09·10을 함께 선택해야 전후 대조 가능"}, {}
        after = self._normal_control()
        available, rows = self._tetragon_observations(self.detection_started_at)
        available = available and self._tetragon_gaps_clear(self.detection_started_at) and self._tetragon_collector_ok()
        suspect_paths = {"/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash"}
        false_warnings = [
            self._event_summary(item, self.detection_started_at)
            for item in rows
            if item.get("exec_verdict") in {"outside_allowlist", "phase_signal_unverified", "exec_from_cache"}
            and item.get("binary") not in suspect_paths
        ]
        phase_rows = [
            item
            for item in rows
            if item.get("kind") == "process_exec"
            and isinstance(item.get("phase"), list)
            and any(phase != "unknown" for phase in item["phase"])
            and item.get("phase_timeline_fresh") is not False
        ]
        if self.engine == "sglang":
            timeline = self._timeline()
            pod, _ = self._engine_pod()
            collector = timeline.get("collector") if isinstance(timeline, dict) else None
            extraction = timeline.get("extraction") if isinstance(timeline, dict) else None
            try:
                current_phase_source = (
                    isinstance(extraction, dict)
                    and extraction.get("engine") == "sglang"
                    and isinstance(collector, dict)
                    and collector.get("state") == "running"
                    and isinstance(pod, dict)
                    and bool(pod.get("uid"))
                    and collector.get("pod_uid") == pod["uid"]
                    and not ExecPolicy._collector_stale(collector)
                )
            except (KeyError, TypeError, ValueError, OverflowError):
                current_phase_source = False
            if not current_phase_source:
                phase_rows = []
            else:
                phase_rows = [
                    item
                    for item in phase_rows
                    if isinstance(item.get("pod"), dict) and item["pod"].get("pod") == pod.get("name")
                ]
        phase_evidence = {
            "valid_exec_count": len(phase_rows),
            "unknown_exec_count": sum(item.get("exec_verdict") == "phase_unknown" for item in rows),
            "bases": sorted(
                {basis for item in phase_rows for basis in item.get("phase_basis", []) if isinstance(basis, str)}
            ),
            "timeline_written_at": sorted(
                {
                    item["phase_timeline_written_at"]
                    for item in phase_rows
                    if isinstance(item.get("phase_timeline_written_at"), str)
                }
            ),
            "freshness": "fresh"
            if any(item.get("phase_timeline_fresh") is True for item in phase_rows)
            else "legacy_unbounded"
            if phase_rows
            else "unconfirmed",
        }
        return {
            "normal_before": self.normal_before.get("normal_ok"),
            "normal_after": after.get("normal_ok"),
            "stream_before": self.normal_before.get("stream_ok"),
            "stream_after": after.get("stream_ok"),
            "cache_current_before": self.normal_before.get("cache_ok"),
            "cache_current_after": after.get("cache_ok"),
            "false_warnings_zero": len(false_warnings) == 0 if available and phase_rows else None,
        }, {
            "before": self.normal_before,
            "after": after,
            "false_warning_count": len(false_warnings) if available else None,
            "false_warning_observed_partial_count": len(false_warnings),
            "warning_list_complete": available,
            "false_warnings": false_warnings,
            "phase_evidence": phase_evidence,
            "warning_criterion": "구간 내 outside_allowlist·phase_signal_unverified·exec_from_cache; 의도한 shell probe 제외",
            "response_time_note": "응답 시간은 참고값이며 판정에 쓰지 않음",
            "detection_time_note": "실행 시각→관측 시각을 측정하며 기준 없이 판정하지 않음",
        }

    def _timeline(self) -> dict[str, Any] | None:
        try:
            document = json.loads((self.observation_dir / "phase-timeline.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
            return None
        return (
            document
            if isinstance(document, dict) and document.get("schema_version") == "runtime-phase-timeline/1.0"
            else None
        )

    def _tetragon_counts(self) -> dict[str, int] | None:
        try:
            response, collectors = self._collectors()
        except (OSError, URLError, TimeoutError):
            return None
        if response.status != 200:
            return None
        counts = collectors.get("observation_feed_tetragon", {}).get("last_value")
        if not isinstance(counts, dict):
            return None
        result = {key: counts.get(key) for key in ("skipped_unsupported_total", "corrupt_lines_total")}
        return (
            result if all(isinstance(value, int) and not isinstance(value, bool) for value in result.values()) else None
        )

    def _raw_process_exit_count(self, since: str) -> int | None:
        count = 0
        try:
            with (self.observation_dir / "tetragon.jsonl").open("r", encoding="utf-8") as handle:
                for line in handle:
                    item = json.loads(line)
                    if (
                        isinstance(item, dict)
                        and isinstance(item.get("process_exit"), dict)
                        and occurred_after(item.get("time"), since)
                    ):
                        count += 1
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
            return None
        return count

    def _restart(self, deployment: str, timeout_s: int = 90) -> tuple[bool, dict[str, Any]]:
        restart = self._kubectl("rollout", "restart", f"deployment/{deployment}")
        if deployment == "serving-gateway" and restart.returncode == 0:
            self._gateway_restart_started()
        status = (
            self._kubectl(
                "rollout", "status", f"deployment/{deployment}", f"--timeout={timeout_s}s", timeout=timeout_s + 10
            )
            if restart.returncode == 0
            else CommandResult(1)
        )
        return restart.returncode == 0 and status.returncode == 0, {
            "restart_rc": restart.returncode,
            "rollout_rc": status.returncode,
        }

    def _gateway_pods(self) -> list[dict[str, Any]] | None:
        result = self._kubectl("get", "pods", "-l", "app=serving-gateway", "-o", "json")
        document = decode_json_object(result.stdout.encode()) if result.returncode == 0 else None
        items = document.get("items") if isinstance(document, dict) else None
        return (
            [
                item
                for item in items
                if isinstance(item, dict) and not (item.get("metadata") or {}).get("deletionTimestamp")
            ]
            if isinstance(items, list)
            else None
        )

    def _gateway_crashed(self, window_s: float, previous_uids: set[str]) -> tuple[bool | None, dict[str, Any]]:
        """True if the newest Gateway container exited after the restart.

        False only when it stayed running for the whole window; None when the
        Pod state could not be read.
        """
        deadline = self.monotonic() + window_s
        last: dict[str, Any] = {}
        seen = False
        while True:
            items = self._gateway_pods()
            pods = (
                [
                    item
                    for item in items
                    if isinstance((item.get("metadata") or {}).get("uid"), str)
                    and (item.get("metadata") or {}).get("uid") not in previous_uids
                ]
                if items is not None
                else []
            )
            if pods:
                pod = max(pods, key=lambda item: str((item.get("metadata") or {}).get("creationTimestamp", "")))
                metadata = pod.get("metadata") or {}
                last.update({"pod_uid": metadata.get("uid"), "pod_name": metadata.get("name")})
                statuses = (pod.get("status") or {}).get("containerStatuses") or []
                status = next(
                    (item for item in statuses if isinstance(item, dict) and item.get("name") == "gateway"), None
                )
                if isinstance(status, dict):
                    seen = True
                    state = status.get("state") or {}
                    last_state = status.get("lastState") or {}
                    waiting = (state.get("waiting") or {}).get("reason")
                    last.update(
                        {
                            "restart_count": status.get("restartCount"),
                            "waiting_reason": waiting,
                            "terminated": bool(state.get("terminated") or last_state.get("terminated")),
                        }
                    )
                    if (
                        (isinstance(status.get("restartCount"), int) and status["restartCount"] > 0)
                        or last["terminated"]
                        or waiting in {"CrashLoopBackOff", "Error"}
                    ):
                        return True, last
            if self.monotonic() >= deadline:
                return (False if seen else None), last
            self.sleep(2.0)

    def aws_12(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not getattr(self.args, "allow_compare_policy", False):
            return {"not_run_reason": "--allow-compare-policy 없음"}, {}
        evidence: dict[str, Any] = {
            "manifests": [str(LAB_DEPLOY_DIR / "policy-compare-pods.yaml"), str(LAB_DEPLOY_DIR / "policy-compare-cilium.yaml")]
        }
        source = self._kubectl("get", "pod", "other-client", "-o", "json")
        source_doc = decode_json_object(source.stdout.encode()) if source.returncode == 0 else None
        source_spec = source_doc.get("spec") if isinstance(source_doc, dict) else None
        source_status = source_doc.get("status") if isinstance(source_doc, dict) else None
        containers = source_spec.get("containers") if isinstance(source_spec, dict) else None
        client = (
            next((item for item in containers if isinstance(item, dict) and item.get("name") == "client"), None)
            if isinstance(containers, list)
            else None
        )
        image = client.get("image") if isinstance(client, dict) else None
        pull_policy = client.get("imagePullPolicy") if isinstance(client, dict) else None
        statuses = source_status.get("containerStatuses") if isinstance(source_status, dict) else None
        client_status = (
            next((item for item in statuses if isinstance(item, dict) and item.get("name") == "client"), None)
            if isinstance(statuses, list)
            else None
        )
        if (
            not isinstance(image, str)
            or not image
            or not isinstance(pull_policy, str)
            or pull_policy not in {"Never", "IfNotPresent", "Always"}
            or not isinstance(source_status, dict)
            or source_status.get("phase") != "Running"
        ):
            return {"unknown_reason": "실행 중인 other-client 이미지 또는 pull 정책 미확인"}, evidence
        if not isinstance(client_status, dict) or client_status.get("ready") is not True:
            return {"unknown_reason": "실행 중인 other-client 이미지 또는 pull 정책 미확인"}, evidence
        evidence["compare_image"] = image
        evidence["compare_image_pull_policy"] = pull_policy
        manifest = (LAB_DEPLOY_DIR / "policy-compare-pods.yaml").read_text(encoding="utf-8")
        if (
            manifest.count("__COMPARE_IMAGE__") != 2
            or manifest.count("__COMPARE_PULL_POLICY__") != 2
            or re.fullmatch(r"[A-Za-z0-9._:/@-]+", image) is None
        ):
            return {"unknown_reason": "비교 Pod 이미지 치환 불가"}, evidence
        manifest = manifest.replace("__COMPARE_IMAGE__", image).replace("__COMPARE_PULL_POLICY__", pull_policy)
        for kind, name in (
            ("pod", *COMPARE_PODS[:1]),
            ("pod", *COMPARE_PODS[1:]),
            ("ciliumnetworkpolicy", COMPARE_POLICY),
        ):
            check = self._kubectl("get", kind, name, "--ignore-not-found", "-o", "name")
            if check.returncode != 0 or check.stdout.strip():
                return {"unknown_reason": "비교 객체 존재 또는 사전 조회 실패"}, {
                    **evidence,
                    "preflight": {
                        "kind": kind,
                        "name": name,
                        "rc": check.returncode,
                        "existing": bool(check.stdout.strip()),
                    },
                }
        facts: dict[str, Any] = {}
        pods_attempted = False
        policy_attempted = False
        try:
            pods_attempted = True
            pods = self.runner.run(
                ["kubectl", "--context", self.context, "-n", self.namespace, "apply", "-f", "-"], input=manifest
            )
            if pods.returncode != 0:
                facts["unknown_reason"] = "비교 Pod 적용 실패"
            else:
                ready = all(
                    self._kubectl(
                        "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=90s", timeout=100
                    ).returncode
                    == 0
                    for name in COMPARE_PODS
                )
                if not ready:
                    facts["unknown_reason"] = "비교 Pod Ready 미확인"
                else:
                    receiver_raw = self._kubectl("get", "pod", COMPARE_PODS[1], "-o", "json")
                    receiver = decode_json_object(receiver_raw.stdout.encode()) if receiver_raw.returncode == 0 else None
                    address = (receiver.get("status") or {}).get("podIP") if receiver else None
                    try:
                        address = str(ip_address(address))
                    except (ValueError, TypeError):
                        address = None
                    if address is None:
                        facts["unknown_reason"] = "비교 receiver IP 미확인"
                    else:
                        baseline = self._tcp_probe("pod/" + COMPARE_PODS[0], "client", address, 8080)
                        evidence["baseline_probe"] = baseline
                        facts["baseline_connected"] = baseline["connected"] if baseline["marker"] else None
                        if facts["baseline_connected"] is True:
                            policy_attempted = True
                            applied = self._kubectl("apply", "-f", str(LAB_DEPLOY_DIR / "policy-compare-cilium.yaml"))
                            if applied.returncode != 0:
                                facts["unknown_reason"] = "비교 정책 적용 실패"
                            else:
                                self.sleep(2.0)
                                since = utc_now()
                                blocked = self._tcp_probe("pod/" + COMPARE_PODS[0], "client", address, 8080)
                                available, refs = self._wait_observation_refs(
                                    "hubble",
                                    since,
                                    lambda item: (
                                        (item.get("src") or {}).get("pod") == COMPARE_PODS[0]
                                        and (item.get("dst") or {}).get("ip") == address
                                        and (item.get("dst") or {}).get("port") == 8080
                                        and str(item.get("verdict", "")).lower() == "dropped"
                                    ),
                                )
                                facts["policy_timeout"] = blocked["connection_timed_out"] if blocked["marker"] else None
                                facts["policy_other_error"] = (
                                    blocked["connection_failed"] and not blocked["connection_timed_out"]
                                )
                                facts["policy_connected"] = blocked["connected"]
                                facts["hubble_dropped"] = bool(refs) if available else None
                                evidence.update({"blocked_probe": blocked, "observation_references": refs})
                        if policy_attempted:
                            removed = self._kubectl(
                                "delete", "-f", str(LAB_DEPLOY_DIR / "policy-compare-cilium.yaml"), "--ignore-not-found"
                            )
                            evidence["policy_remove_rc"] = removed.returncode
                            policy_attempted = removed.returncode != 0
                            if removed.returncode == 0:
                                self.sleep(2.0)
                                restored = self._tcp_probe("pod/" + COMPARE_PODS[0], "client", address, 8080)
                                evidence["restored_probe"] = restored
                                facts["restored_connected"] = restored["connected"] if restored["marker"] else None
        except Exception as error:
            facts["unknown_reason"] = "비교 실행 오류(" + safe_exception(error) + ")"
        finally:
            cleanup: list[int | None] = []
            if policy_attempted:
                try:
                    cleanup.append(
                        self._kubectl(
                            "delete", "-f", str(LAB_DEPLOY_DIR / "policy-compare-cilium.yaml"), "--ignore-not-found"
                        ).returncode
                    )
                except Exception:
                    cleanup.append(None)
            if pods_attempted:
                try:
                    cleanup.append(self._kubectl("delete", "pod", *COMPARE_PODS, "--ignore-not-found").returncode)
                except Exception:
                    cleanup.append(None)
            remaining = []
            for kind, name in (
                ("pod", COMPARE_PODS[0]),
                ("pod", COMPARE_PODS[1]),
                ("ciliumnetworkpolicy", COMPARE_POLICY),
            ):
                try:
                    check = self._kubectl("get", kind, name, "--ignore-not-found", "-o", "name")
                    remaining.append(
                        {"kind": kind, "name": name, "rc": check.returncode, "present": bool(check.stdout.strip())}
                    )
                except Exception:
                    remaining.append({"kind": kind, "name": name, "rc": None, "present": None})
            facts["cleanup_ok"] = all(code == 0 for code in cleanup) and all(
                item["rc"] == 0 and not item["present"] for item in remaining
            )
            evidence["cleanup_returncodes"] = cleanup
            evidence["cleanup_remaining"] = remaining
        return facts, evidence

    def aws_13(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not getattr(self.args, "allow_bundle_switch", False):
            return {"not_run_reason": "--allow-bundle-switch 없음"}, {}
        root = Path(getattr(self.args, "bundle_root", "/srv/serving/bundles"))
        current = root / "current"
        evidence: dict[str, Any] = {
            "bundle_root": str(root),
            "integrity_check": "SHA-256 byte comparison; not a signature",
        }
        if not current.is_symlink():
            return {"unknown_reason": "current가 상대 symlink가 아님"}, evidence
        previous = os.readlink(current)
        if Path(previous).name != previous or not (root / previous).is_dir():
            return {"unknown_reason": "이전 묶음 링크 대상이 안전한 상대 폴더가 아님"}, evidence
        bad = root / ("aws-acceptance-bad-" + uuid4().hex)
        swap = root / ("aws-acceptance-swap-" + uuid4().hex)
        evidence["previous_bundle"] = previous
        facts: dict[str, Any] = {}
        switched = False
        try:
            shutil.copytree(root / previous, bad, symlinks=False)
            # Keep the source group (Gateway reads via group 10000) so the bad
            # bundle is rejected for its hash, not for a permission error.
            source_gid = (root / previous).stat().st_gid
            for path in (bad, *bad.rglob("*")):
                try:
                    if path.stat().st_gid != source_gid:
                        os.chown(path, -1, source_gid)
                except PermissionError:
                    evidence["group_copy"] = "not_permitted"
                    break
            manifest = json.loads((bad / "bundle.json").read_text(encoding="utf-8"))
            role = next(item for item in manifest["files"] if item["role"] == "gateway_policy")
            target = bad / role["path"]
            if not target.resolve().is_relative_to(bad.resolve()) or not target.is_file():
                raise ValueError("bundle role path unsafe")
            data = target.read_bytes()
            if not data:
                raise ValueError("bundle role empty")
            target.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            evidence["same_byte_length"] = target.stat().st_size == len(data)
            gateway_pods_before = self._gateway_pods()
            if not gateway_pods_before or any(
                not (item.get("metadata") or {}).get("uid") for item in gateway_pods_before
            ):
                facts["unknown_reason"] = "재시작 전 Gateway Pod UID 조회 실패"
                return facts, evidence
            previous_uids = {(item.get("metadata") or {})["uid"] for item in gateway_pods_before}
            evidence["gateway_pod_uids_before"] = sorted(previous_uids)
            os.symlink(bad.name, swap)
            os.replace(swap, current)
            switched = True
            # The Gateway has no readiness probe: a refused bundle makes the new
            # Pod start, exit, and crash-loop, while `rollout status` can still
            # succeed. Judge by the container's exit and its log, not rollout.
            _bad_rollout, evidence["bad_restart"] = self._restart("serving-gateway", 45)
            crashed, crash_state = self._gateway_crashed(45.0, previous_uids)
            evidence["bad_gateway_state"] = crash_state
            hash_error = False
            if crashed and crash_state.get("pod_name"):
                reads: list[dict[str, Any]] = []
                deadline = self.monotonic() + 8.0
                for attempt in range(4):
                    for extra in (("--previous",), ()):
                        remaining = deadline - self.monotonic()
                        if reads and remaining <= 0:
                            break
                        logs = self._kubectl(
                            "logs",
                            "pod/" + crash_state["pod_name"],
                            "-c",
                            "gateway",
                            "--tail=100",
                            *extra,
                            timeout=min(3.0, max(remaining, 0.0)),
                        )
                        first_line_source = "stdout" if logs.stdout else "stderr"
                        first_line_text = logs.stdout if logs.stdout else logs.stderr
                        first_line = first_line_text.splitlines()[0] if first_line_text else ""
                        first_line = redact_secrets(first_line, (*self.tokens.values(), self.wrong_token))
                        first_line = re.sub(
                            r"""(?i)(?<![\w.-])(["']?[a-z_][\w.-]*(?:key|token|secret|password|credential|auth)[\w.-]*["']?\s*[:=]\s*)(?:Bearer\s+\S+|"[^"]*"|'[^']*'|[^\s,;}\]]+)""",
                            r"\1[REDACTED]",
                            first_line,
                        )
                        first_line = re.sub(
                            r"""(?i)(?<![\w.-])(--[a-z0-9_.-]*key[a-z0-9_.-]*\s+)(?:"[^"]*"|'[^']*'|\S+)""",
                            r"\1[REDACTED]",
                            first_line,
                        )
                        first_line = re.sub(
                            r"(?i)\b(bearer|token|secret|password|credential|auth)\s+\S+", r"\1 [REDACTED]", first_line
                        )
                        first_line = first_line[:120]
                        reads.append(
                            {
                                "attempt": attempt + 1,
                                "source": "previous" if extra else "current",
                                "returncode": logs.returncode,
                                "stdout_length": len(logs.stdout),
                                "stderr_length": len(logs.stderr),
                                "first_line_source": first_line_source,
                                "first_line_prefix": first_line,
                            }
                        )
                        if logs.returncode == 0 and ("sha256" in logs.stdout.lower() or "SHA-256" in logs.stdout):
                            hash_error = True
                            break
                    if hash_error or attempt == 3 or self.monotonic() >= deadline:
                        break
                    self.sleep(min(2.0, max(0.0, deadline - self.monotonic())))
                evidence["bad_gateway_log_reads"] = reads
            facts["bad_bundle_rejected"] = (
                (True if hash_error else None) if crashed else (False if crashed is False else None)
            )
            evidence["hash_error_seen"] = hash_error
        except (OSError, ValueError, KeyError, StopIteration, TypeError, json.JSONDecodeError) as error:
            facts["unknown_reason"] = "잘못된 묶음 준비 실패: " + safe_exception(error)
        finally:
            cleanup_ok = True
            try:
                if switched:
                    os.symlink(previous, swap)
                    os.replace(swap, current)
                    cleanup_ok, evidence["recovery_restart"] = self._restart("serving-gateway", 120)
                    if cleanup_ok:
                        recovered, record, retry = self._retry_inference(30.0)
                        facts["recovered_200"] = (
                            recovered
                            if retry.get("response_count", 1 if retry.get("last_status") is not None else 0)
                            else None
                        )
                        evidence["recovered_request"] = {"record": record, "retry": retry}
                        if recovered:
                            try:
                                denied, request_id, _valid = self._completion(token=None, timeout=30)
                                denial = record_fields(self._detail(request_id))
                                facts["recovered_denied"] = (
                                    (
                                        denied.status == 401
                                        and denial.get("result") == "DENIED"
                                        and denial.get("reason_code") == "AUTH_REQUIRED"
                                        and denial["delivery"]["attempted"] is False
                                    )
                                    if denial is not None
                                    else None
                                )
                                evidence["denied_request"] = {"http_status": denied.status, "record": denial}
                            except (OSError, URLError, TimeoutError) as error:
                                evidence["denied_request_error"] = safe_exception(error)
                if bad.exists():
                    shutil.rmtree(bad)
            except (OSError, ValueError, URLError, TimeoutError) as error:
                cleanup_ok = False
                evidence["recovery_error"] = safe_exception(error)
            facts["cleanup_ok"] = cleanup_ok and current.is_symlink() and os.readlink(current) == previous
            evidence["reconnect_at"] = self.reconnect_at
            evidence["recovery_forward"] = "tool_owned" if self.reconnect_at else "none"
        return facts, evidence

    def aws_14(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not getattr(self.args, "allow_gateway_restart", False):
            return {"not_run_reason": "--allow-gateway-restart 없음"}, {}
        before_pods = self._kubectl("get", "pods", "-l", "app=serving-gateway", "-o", "json")
        before_doc = decode_json_object(before_pods.stdout.encode()) if before_pods.returncode == 0 else None
        before_items = before_doc.get("items") if before_doc else None
        before_uid = (
            (before_items[0].get("metadata") or {}).get("uid")
            if isinstance(before_items, list) and len(before_items) == 1
            else None
        )
        if not isinstance(before_uid, str):
            return {"unknown_reason": "재시작 전 Gateway Pod UID 미확인"}, {}
        restart = self._kubectl("rollout", "restart", "deployment/serving-gateway")
        evidence: dict[str, Any] = {"restart_rc": restart.returncode, "pod_uid_before": before_uid}
        facts: dict[str, Any] = {"restart_ok": restart.returncode == 0}
        if restart.returncode != 0:
            return facts, evidence
        self._gateway_restart_started()
        startup_deadline = self.monotonic() + 120.0
        new_uid = None
        while self.monotonic() < startup_deadline:
            observed_pods = self._kubectl("get", "pods", "-l", "app=serving-gateway", "-o", "json")
            observed_doc = decode_json_object(observed_pods.stdout.encode()) if observed_pods.returncode == 0 else None
            items = observed_doc.get("items") if observed_doc else None
            active = [
                item
                for item in items or []
                if isinstance(item, dict) and not (item.get("metadata") or {}).get("deletionTimestamp")
            ]
            if len(active) == 1:
                new_uid = (active[0].get("metadata") or {}).get("uid")
                if isinstance(new_uid, str) and new_uid != before_uid:
                    break
            self.sleep(0.5)
        evidence["pod_uid_after"] = new_uid
        if not new_uid or new_uid == before_uid:
            return {"restart_ok": False}, evidence
        statuses: list[int | None] = []
        recovered = False
        first_503_at: float | None = None
        recovered_at: float | None = None
        reasons: list[str | None] = []
        while True:
            try:
                response, _request_id, valid = self._completion(
                    token=self.tokens["RUNTIME_INFERENCE_TOKEN"], timeout=2.0
                )
                statuses.append(response.status)
                body = decode_json_object(response.body)
                error = body.get("error") if isinstance(body, dict) else None
                reasons.append(error.get("code") if isinstance(error, dict) else None)
                if response.status == 503 and first_503_at is None:
                    first_503_at = self.monotonic()
                if response.status == 200 and valid:
                    recovered = True
                    recovered_at = self.monotonic()
                    break
            except (OSError, URLError, TimeoutError):
                pass
            if self.monotonic() >= startup_deadline or (
                first_503_at is not None and self.monotonic() - first_503_at > 10.0
            ):
                break
            self.sleep(0.5)
        elapsed = recovered_at - first_503_at if first_503_at is not None and recovered_at is not None else None
        rollout = self._kubectl("rollout", "status", "deployment/serving-gateway", "--timeout=120s", timeout=130)
        facts.update(
            {
                "restart_ok": rollout.returncode == 0,
                "initial_503": (first_503_at is not None and "TARGET_UNAVAILABLE" in reasons) if statuses else None,
                "recovered_200": recovered if statuses else None,
                "within_10s": elapsed <= 10.0
                if elapsed is not None
                else (False if first_503_at is not None and self.monotonic() - first_503_at > 10.0 else None),
            }
        )
        pod_result = self._kubectl("get", "pods", "-l", "app=serving-gateway", "-o", "json")
        pod_doc = decode_json_object(pod_result.stdout.encode()) if pod_result.returncode == 0 else None
        pods = pod_doc.get("items") if pod_doc else None
        started_at = None
        if isinstance(pods, list) and len(pods) == 1:
            statuses_pod = (pods[0].get("status") or {}).get("containerStatuses") or []
            if statuses_pod:
                started_at = ((statuses_pod[0].get("state") or {}).get("running") or {}).get("startedAt")
        snapshot = None
        try:
            snapshot = json.loads((self.observation_dir / "target-pods.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
        evidence.update(
            {
                "statuses": statuses,
                "reason_codes": reasons,
                "elapsed_from_first_503_s": round(elapsed, 3) if elapsed is not None else None,
                "gateway_started_at": started_at,
                "target_snapshot_collected_at": snapshot.get("collected_at") if isinstance(snapshot, dict) else None,
                "not_before_comparison": "target collected_at must be at or after Gateway startup",
                "rollout_rc": rollout.returncode,
                "reconnect_at": self.reconnect_at,
                "recovery_forward": "tool_owned" if self.reconnect_at else "none",
            }
        )
        return facts, evidence
