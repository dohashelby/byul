"""Collect Tetragon observations and verify policy modes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Sequence

from serving_runtime.enforcement.cilium import write_manifests
from serving_runtime.enforcement.events import transform_lines
from serving_runtime.enforcement.intent import parse_intent
from serving_runtime.enforcement.tetragon import render_manifests as render_tetragon_manifests

from tools.tetragon_mode import switch_mode

from .kind_probes import (
    PROBE_ATTEMPTS,
    TETRAGON_POLL_INTERVAL,
    TETRAGON_DENY_POLICY_FILE,
    PROBE_WRITE_SCRIPT,
    SECRET_READ_ERRNO_SCRIPT,
    SECRET_PROBE_PATH,
    NORMAL_WRITE_SCRIPT,
    ProcessResult,
    utc_now,
    sanitize_text,
    parse_last_json,
    classify_probe_results,
    evaluate_l05b_phase,
)


class PolicyCases:
    def _collect_tetragon_logs(
        self,
        case: dict[str, Any],
        *,
        path: Path,
        since: str,
        expected_events: Callable[[Sequence[dict[str, Any]]], dict[str, bool]] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Collect deduplicated export logs until expected events appear or timeout."""

        unique_lines: list[str] = []
        seen_lines: set[str] = set()
        elapsed = 0.0
        first_seen: dict[str, float | None] = {name: None for name in (expected_events([]) if expected_events else {})}
        observations: list[dict[str, Any]] = []
        collected = False
        while True:
            logs = self._kubectl(
                case,
                "logs",
                "daemonset/tetragon",
                "--container",
                "export-stdout",
                "--since-time",
                since,
                namespace="kube-system",
                timeout=45,
                summarize_output=False,
            )
            if logs.returncode == 0:
                collected = True
                for line in logs.stdout.splitlines():
                    if line and line not in seen_lines:
                        seen_lines.add(line)
                        unique_lines.append(line)
                observations, _rejected = transform_lines(
                    unique_lines,
                    kind="tetragon",
                    data_origin="real",
                )
                present = expected_events(observations) if expected_events else {}
                for name, is_present in present.items():
                    if is_present and first_seen[name] is None:
                        first_seen[name] = elapsed
                if not present or all(present.values()):
                    break
            if elapsed >= self.tetragon_wait:
                break
            delay = min(TETRAGON_POLL_INTERVAL, self.tetragon_wait - elapsed)
            if delay <= 0:
                break
            self.sleep(delay)
            elapsed += delay

        self.raw_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        content = "\n".join(unique_lines)
        path.write_text(content + ("\n" if content else ""), encoding="utf-8")
        if not collected:
            raise RuntimeError("could not collect Tetragon export-stdout logs")
        return observations, {
            "configured_seconds": self.tetragon_wait,
            "elapsed_seconds": elapsed,
            "first_seen_seconds": first_seen,
        }

    def _l05(self, case: dict[str, Any]) -> None:
        if not self._ensure_rendered(case):
            raise RuntimeError("Tetragon deny manifest is unavailable")
        deny_path = self.rendered_dir / TETRAGON_DENY_POLICY_FILE
        if not deny_path.is_file() or self._apply(case, deny_path).returncode != 0:
            raise RuntimeError("could not apply tetragon-tg-deny-01.json")
        self.sleep(3)
        test_started_at = utc_now()
        policy_name = "runtime-tg-deny-01"
        probes: list[ProcessResult] = []
        attempts: list[dict[str, Any]] = []
        for attempt_number in range(1, PROBE_ATTEMPTS + 1):
            before = self._tracingpolicy_nenforce(case, policy_name)
            probe = self._exec(case, self.pods["engine"], "python", "-c", PROBE_WRITE_SCRIPT)
            probes.append(probe)
            self.sleep(1)
            after = self._tracingpolicy_nenforce(case, policy_name)
            outcome = (
                "blocked"
                if probe.returncode == 13 and "EPERM" in probe.stdout
                else "write_succeeded"
                if probe.returncode == 0 and "WRITE_SUCCEEDED" in probe.stdout
                else "unknown"
            )
            attempts.append(
                {
                    "attempt": attempt_number,
                    "result": outcome,
                    "returncode": probe.returncode,
                    "nenforce_before": before,
                    "nenforce_after": after,
                }
            )
        case["attempts"] = attempts
        normal = self._exec(case, self.pods["engine"], "python", "-c", NORMAL_WRITE_SCRIPT)
        self.sleep(1)
        probe_log = self.raw_dir / "tetragon-deny-probe.jsonl"
        logs = self._kubectl(
            case,
            "logs",
            "daemonset/tetragon",
            "--container",
            "export-stdout",
            "--since-time",
            test_started_at,
            namespace="kube-system",
            timeout=45,
            summarize_output=False,
        )
        self.raw_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        probe_log.write_text(logs.stdout, encoding="utf-8")
        evidence = [probe_log]
        classification = classify_probe_results(probes)
        counts = ", ".join(
            f"#{item['attempt']} {item['result']} NENFORCE {item['nenforce_before']}→{item['nenforce_after']}"
            for item in attempts
        )
        if any(item["nenforce_before"] is None or item["nenforce_after"] is None for item in attempts):
            case["limitation"] = "일부 시도의 tetra tracingpolicy list NENFORCE 값을 읽지 못함"
        if logs.returncode != 0:
            self._set(
                case,
                "failed",
                "probe 결과의 Tetragon 근거 로그를 수집하지 못함",
                evidence,
            )
        elif normal.returncode != 0 or "WRITE_OK" not in normal.stdout:
            self._set(case, "failed", "probe 이외 정상 파일 쓰기에도 영향이 발생", evidence)
        elif classification == "passed":
            self._set(
                case,
                "passed",
                f"probe 쓰기 {PROBE_ATTEMPTS}회 모두 EPERM, 정상 쓰기는 성공; {counts}",
                evidence,
            )
        elif classification == "unsupported":
            self._set(
                case,
                "unsupported",
                f"probe 쓰기 {PROBE_ATTEMPTS}회 모두 성공: 현재 커널/Tetragon에서 "
                f"Override 미지원 또는 미동작; {counts}",
                evidence,
            )
        elif classification == "inconsistent":
            self._set(
                case,
                "inconsistent",
                f"probe 차단 결과가 시도마다 다름; 정상 쓰기는 성공; {counts}",
                evidence,
            )
        else:
            self._set(
                case,
                "failed",
                f"probe 결과 중 EPERM 또는 성공으로 판정되지 않은 시도가 있음; {counts}",
                evidence,
            )

    def _l05b(self, case: dict[str, Any]) -> None:
        """Opt-in local trial; keep one loaded policy ID through mode switches."""

        source = json.loads(self.intent_v11.read_text(encoding="utf-8"))
        source["protected_paths"]["secret_paths"] = [SECRET_PROBE_PATH]
        source["protected_paths"]["enforce_exact_files"] = [SECRET_PROBE_PATH]
        source["tetragon_rule_modes"] = {"TG-SECRET-01": "enforce"}
        source["tetragon_enforce_method"] = "override_lsm"
        trial = parse_intent(source)
        trial_dir = self.state_dir / "l05b-trial"
        policy_name = "runtime-tg-secret-01-l05b"
        manifest = render_tetragon_manifests(trial)["tetragon-tg-secret-01.json"]
        manifest["metadata"]["name"] = policy_name
        trial_path = trial_dir / "tetragon-tg-secret-01.json"
        write_manifests({"tetragon-tg-secret-01.json": manifest}, trial_dir)
        uid_result = self._kubectl(case, "get", "pod", self.pods["engine"], "-o", "jsonpath={.metadata.uid}")
        pod_uid = uid_result.stdout.strip() if uid_result.returncode == 0 else ""
        if not pod_uid:
            self._set(case, "unknown", "엔진 Pod UID를 확인하지 못함")
            return

        steps: list[dict[str, Any]] = []
        evidence: list[Path] = [trial_path]
        restored = False

        def run_mode(command: list[str]) -> ProcessResult:
            return self._kubectl(case, *command[5:], namespace=command[4], timeout=70)

        if self._apply(case, trial_path).returncode != 0:
            self._set(case, "unknown", "L-05b 신규 monitor 정책 로드 실패; 기존 정책 유지", evidence)
            return
        self.sleep(3)

        try:
            for label, mode, action in (
                ("monitor", "monitor", "KPROBE_ACTION_POST"),
                ("enforce", "enforce", "KPROBE_ACTION_OVERRIDE"),
                ("restored", "monitor", "KPROBE_ACTION_POST"),
            ):
                switched = switch_mode(
                    self.context,
                    self.namespace,
                    policy_name,
                    mode,
                    run=run_mode,
                    history_path=self.state_dir / "transitions.jsonl",
                )
                if not switched["ok"]:
                    self._set(
                        case,
                        "failed" if switched.get("rollback_ok") is False else "unknown",
                        f"{label} 정책 모드 전환·되돌림 미확인",
                        evidence,
                    )
                    break
                if label == "restored":
                    restored = True
                since = utc_now()
                read = self._exec(case, self.pods["engine"], "python", "-c", SECRET_READ_ERRNO_SCRIPT)
                normal = self._gateway_request(case) if label == "enforce" else None
                raw_path = self.raw_dir / f"l05b-{label}.jsonl"
                try:
                    _observations, wait = self._collect_tetragon_logs(
                        case,
                        path=raw_path,
                        since=since,
                        expected_events=lambda items: {
                            "rule_action": any(
                                item.get("rule_id") == "TG-SECRET-01"
                                and item.get("path") == SECRET_PROBE_PATH
                                and item.get("action_raw", "").upper() == action
                                for item in items
                            )
                        },
                    )
                except RuntimeError:
                    self._set(case, "unknown", f"{label} 구간 Tetragon 로그 수집 불가", evidence)
                    break
                evidence.append(raw_path)
                event_found = evaluate_l05b_phase(
                    raw_path.read_text(encoding="utf-8").splitlines(),
                    since=since,
                    pod_uid=pod_uid,
                    namespace=self.namespace,
                    action=action,
                    policy_name=policy_name,
                )
                try:
                    outcome = parse_last_json(read.stdout)
                except ValueError:
                    outcome = {}
                read_ok = read.returncode == 0 and outcome.get("read") == "ok"
                denied = read.returncode == 13 and outcome.get("errno") == 1 and outcome.get("name") == "EPERM"
                steps.append(
                    {
                        "phase": label,
                        "read_returncode": read.returncode,
                        "read_result": outcome,
                        "event_matched": event_found,
                        "tetragon_wait": wait,
                        "policy_id": switched["after"]["id"],
                        "normal_request_200": self._is_http_200(normal) if normal is not None else None,
                    }
                )
                if label == "enforce" and not self._is_http_200(normal):
                    self._set(case, "failed", "차단 구간의 정상 Gateway 요청이 HTTP 200이 아님", evidence)
                    break
                if (label == "enforce" and read_ok) or (label != "enforce" and denied):
                    self._set(case, "failed", f"{label} 구간에서 반대 읽기 결과가 관측됨", evidence)
                    break
                if outcome.get("errno") is not None and not denied:
                    self._set(case, "failed", f"{label} 구간에서 예상과 다른 읽기 errno가 관측됨", evidence)
                    break
                if not (denied if label == "enforce" else read_ok) or not event_found:
                    self._set(
                        case, "unknown", f"{label} 구간의 errno/읽기 또는 동일 Pod UID 원시 이벤트가 부족함", evidence
                    )
                    break
            else:
                if len({step["policy_id"] for step in steps}) != 1:
                    self._set(case, "failed", "모드 전환 중 정책 ID 변경", evidence)
                else:
                    self._set(
                        case,
                        "passed",
                        "동일 정책 ID monitor→EPERM Override→monitor, 이벤트 연속·정상 요청 200 대조",
                        evidence,
                    )
        finally:
            if not restored:
                try:
                    recovery = switch_mode(
                        self.context,
                        self.namespace,
                        policy_name,
                        "monitor",
                        run=run_mode,
                        history_path=self.state_dir / "transitions.jsonl",
                    )
                    case["rollback"] = "동일 정책 monitor 복귀" if recovery["ok"] else "monitor 복귀 미확인"
                    if not recovery["ok"]:
                        self._set(case, "failed", "monitor 복귀 실패", evidence)
                except Exception as error:
                    self._set(case, "failed", f"monitor 복원 실패: {sanitize_text(str(error))}", evidence)
            # The baseline monitor policy was never removed. Remove only the
            # temporary trial once the baseline still exists.
            baseline = self._kubectl(case, "get", "tracingpolicynamespaced", "runtime-tg-secret-01")
            if baseline.returncode == 0:
                removed = self._kubectl(
                    case, "delete", "tracingpolicynamespaced", policy_name, "--ignore-not-found=true", timeout=70
                )
                if removed.returncode != 0:
                    self._set(case, "failed", "L-05b 시험 정책 정리 실패", evidence)
            else:
                self._set(case, "failed", "기준 감시 정책을 찾지 못해 L-05b 시험 정책을 유지", evidence)
            case["steps"] = steps

    def _l05c(self, case: dict[str, Any]) -> None:
        """Opt-in Sigkill trial on a disposable Pod, never on the engine."""
        probe_name = "runtime-secret-probe-l05c"
        policy_name = "runtime-tg-secret-01-l05c"
        trial_dir = self.state_dir / "l05c-trial"
        trial_dir.mkdir(parents=True, exist_ok=True)
        config_path = trial_dir / "config.json"
        pod_path = trial_dir / "pod.json"
        policy_path = trial_dir / "policy.json"
        config_path.write_text(
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": probe_name, "namespace": self.namespace},
                    "data": {"read-probe.txt": "FAKE\n"},
                }
            )
        )
        pod_path.write_text(
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": probe_name, "namespace": self.namespace, "labels": {"app": probe_name}},
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [
                            {
                                "name": "probe",
                                "image": "serving-runtime-lab:dev",
                                "imagePullPolicy": "IfNotPresent",
                                "command": ["python", "-c", "import time;time.sleep(600)"],
                                "volumeMounts": [
                                    {"name": "probe-file", "mountPath": "/opt/serving/secret", "readOnly": True}
                                ],
                            }
                        ],
                        "volumes": [{"name": "probe-file", "configMap": {"name": probe_name}}],
                    },
                }
            )
        )
        source = json.loads(self.intent_v11.read_text(encoding="utf-8"))
        source["engine"]["labels"] = {"app": probe_name}
        source["protected_paths"]["secret_paths"] = [SECRET_PROBE_PATH]
        source["protected_paths"]["enforce_exact_files"] = [SECRET_PROBE_PATH]
        source["tetragon_rule_modes"] = {"TG-SECRET-01": "enforce"}
        source["tetragon_enforce_method"] = "sigkill_fd_install"
        policy = render_tetragon_manifests(parse_intent(source))["tetragon-tg-secret-01.json"]
        policy["metadata"]["name"] = policy_name
        policy_path.write_text(json.dumps(policy, ensure_ascii=False, indent=2) + "\n")
        evidence = [config_path, pod_path, policy_path]

        def run_mode(command: list[str]) -> ProcessResult:
            return self._kubectl(case, *command[5:], namespace=command[4], timeout=70)

        created = False
        try:
            for path in (config_path, pod_path, policy_path):
                if self._kubectl(case, "apply", "-f", str(path), timeout=70).returncode != 0:
                    self._set(case, "unknown", "L-05c 시험용 리소스 로드 실패", evidence)
                    return
            created = True
            ready = self._kubectl(
                case, "wait", f"pod/{probe_name}", "--for=condition=Ready", "--timeout=60s", timeout=70
            )
            uid_result = self._kubectl(case, "get", "pod", probe_name, "-o", "jsonpath={.metadata.uid}")
            pod_uid = uid_result.stdout.strip() if uid_result.returncode == 0 else ""
            if ready.returncode or not pod_uid:
                self._set(case, "unknown", "L-05c 시험용 Pod 준비 또는 UID 확인 실패", evidence)
                return
            enabled = switch_mode(
                self.context,
                self.namespace,
                policy_name,
                "enforce",
                run=run_mode,
                history_path=self.state_dir / "transitions.jsonl",
            )
            if not enabled["ok"]:
                self._set(case, "unknown", "L-05c enforce 전환 실패", evidence)
                return
            started = utc_now()
            read = self._exec(case, probe_name, "python", "-c", f"open({SECRET_PROBE_PATH!r}).read();print('read-ok')")
            raw_path = self.raw_dir / "l05c-sigkill.jsonl"
            try:
                self._collect_tetragon_logs(
                    case,
                    path=raw_path,
                    since=started,
                    expected_events=lambda items: {
                        "sigkill": any(
                            item.get("rule_id") == "TG-SECRET-01" and item.get("action_raw") == "KPROBE_ACTION_SIGKILL"
                            for item in items
                        )
                    },
                )
                evidence.append(raw_path)
                matched = evaluate_l05b_phase(
                    raw_path.read_text(encoding="utf-8").splitlines(),
                    since=started,
                    pod_uid=pod_uid,
                    namespace=self.namespace,
                    action="KPROBE_ACTION_SIGKILL",
                    policy_name=policy_name,
                    mask=None,
                )
            except (RuntimeError, OSError):
                matched = False
            restored = switch_mode(
                self.context,
                self.namespace,
                policy_name,
                "monitor",
                run=run_mode,
                history_path=self.state_dir / "transitions.jsonl",
            )
            if not restored["ok"]:
                self._set(case, "failed", "L-05c monitor 복귀 실패", evidence)
                return
            after = self._exec(case, probe_name, "python", "-c", f"open({SECRET_PROBE_PATH!r}).read();print('read-ok')")
            case["steps"] = [
                {
                    "phase": "enforce",
                    "returncode": read.returncode,
                    "event_matched": matched,
                    "policy_id": enabled["after"]["id"],
                },
                {"phase": "restored", "returncode": after.returncode, "policy_id": restored["after"]["id"]},
            ]
            if read.returncode not in {137, -9} or after.returncode != 0 or "read-ok" not in after.stdout:
                self._set(case, "failed", "Sigkill 종료 코드 또는 monitor 복귀 뒤 읽기 불일치", evidence)
            elif not matched or enabled["after"]["id"] != restored["after"]["id"]:
                self._set(case, "unknown", "동일 정책 ID 또는 Sigkill 원시 이벤트 근거 부족", evidence)
            else:
                self._set(case, "passed", "시험용 Pod Sigkill 종료·원시 이벤트·동일 정책 monitor 복귀 확인", evidence)
        finally:
            if created:
                recovery = switch_mode(
                    self.context,
                    self.namespace,
                    policy_name,
                    "monitor",
                    run=run_mode,
                    history_path=self.state_dir / "transitions.jsonl",
                )
                if not recovery["ok"]:
                    self._set(case, "failed", "L-05c 정리 중 monitor 복귀 실패", evidence)
            cleanup_failed = []
            for kind, name in (
                ("tracingpolicynamespaced", policy_name),
                ("pod", probe_name),
                ("configmap", probe_name),
            ):
                removed = self._kubectl(case, "delete", kind, name, "--ignore-not-found=true", timeout=70)
                if removed.returncode != 0:
                    cleanup_failed.append(kind)
            if cleanup_failed:
                self._set(case, "failed", "L-05c 시험 리소스 정리 실패: " + ", ".join(cleanup_failed), evidence)
