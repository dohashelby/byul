"""Validate the reference network and workload isolation."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any, Sequence

from .kind_probes import (
    DEFAULT_NAMESPACE,
    ENGINE_SERVICE_HOST,
    TASK_POD_NAMES,
    SP4_POLICY_FILES,
    CILIUM_LAB_POLICY_FILES,
    TETRAGON_MONITOR_POLICY_FILES,
    EXTERNAL_CONNECT_SCRIPT,
    DNS_SCRIPT,
    MODEL_WRITE_SCRIPT,
    SECRET_READ_SCRIPT,
    EXEC_PREP_SCRIPT,
    TCP_CONNECT_SCRIPT,
    SUPPLY_CHECK_SCRIPT,
    utc_now,
    sanitize_text,
    hubble_observe_command,
    parse_last_json,
    load_observations,
    parse_tracingpolicy_nenforce,
    evaluate_l04_observations,
)


class NetworkCases:
    def _l01(self, case: dict[str, Any]) -> None:
        wait = self._kubectl(
            case,
            "wait",
            "--for=condition=available",
            "deployment/serving-engine",
            "deployment/serving-gateway",
            "deployment/other-client",
            "deployment/metrics-collector",
            "--timeout=120s",
            timeout=130,
        )
        if wait.returncode != 0:
            raise RuntimeError("lab deployments did not become available")
        self.pods = {
            "engine": self._pod(case, "serving-engine"),
            "gateway": self._pod(case, "serving-gateway"),
            "other": self._pod(case, "other-client"),
        }
        direct = self._retry(lambda: self._direct_engine_request(case), self._is_http_200)
        gateway = self._retry(lambda: self._gateway_request(case), self._is_http_200)
        if self._is_http_200(direct) and self._is_http_200(gateway):
            self._set(case, "passed", "정책 전 엔진 직통과 Gateway 요청이 모두 HTTP 200")
        else:
            self._set(case, "failed", "정책 전 기준선 요청 중 하나 이상이 실패")

    def _l02(self, case: dict[str, Any]) -> None:
        render = self._runtime(
            case,
            "enforce",
            "render",
            "--intent",
            str(self.intent),
            "--out",
            str(self.rendered_dir),
        )
        if render.returncode != 0:
            raise RuntimeError("enforcement manifest rendering failed")
        for name in CILIUM_LAB_POLICY_FILES:
            path = self.rendered_dir / name
            if not path.is_file() or self._apply(case, path).returncode != 0:
                raise RuntimeError(f"could not apply {name}")
        self.sleep(2)
        gateway = self._retry(lambda: self._gateway_request(case), self._is_http_200)
        direct = self._retry(
            lambda: self._direct_engine_request(case),
            lambda result: result.returncode != 0,
        )
        external = self._retry(
            lambda: self._exec(
                case,
                self.pods["engine"],
                "python",
                "-c",
                EXTERNAL_CONNECT_SCRIPT,
            ),
            lambda result: result.returncode != 0,
        )
        engine_dns = self._retry(
            lambda: self._exec(case, self.pods["engine"], "python", "-c", DNS_SCRIPT),
            lambda result: result.returncode != 0,
        )
        gateway_dns = self._retry(
            lambda: self._exec(case, self.pods["gateway"], "python", "-c", DNS_SCRIPT),
            lambda result: result.returncode == 0,
        )
        gateway_ok = self._is_http_200(gateway)
        if (
            gateway_ok
            and direct.returncode != 0
            and external.returncode != 0
            and engine_dns.returncode != 0
            and gateway_dns.returncode == 0
        ):
            self._set(
                case,
                "passed",
                "Gateway 경유·Gateway DNS는 허용되고 other-client 직통·engine 외부·DNS는 차단",
            )
        else:
            self._set(case, "failed", "Cilium 적용 후 허용/차단 결과가 기대와 다름")

    def _l03(self, case: dict[str, Any]) -> None:
        trigger = self._direct_engine_request(case)
        if trigger.returncode == 0:
            raise RuntimeError("DROPPED 흐름 생성용 엔진 직통 요청이 차단되지 않음")
        port_forward_log = self.raw_dir / "cilium-hubble-port-forward.log"
        hubble_path = self.raw_dir / "hubble-dropped.jsonl"
        process: subprocess.Popen[bytes] | None = None
        self.raw_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with port_forward_log.open("wb") as output:
            try:
                command = [
                    "cilium",
                    "hubble",
                    "port-forward",
                    "--context",
                    self.context,
                ]
                process = self.runner.start(command, output)
                command_record = {
                    "argv": command,
                    "returncode": None,
                    "timed_out": False,
                    "stdout": f"captured separately: {port_forward_log}",
                    "stderr": "",
                }
                case["commands"].append(command_record)
                if not self.port_waiter("127.0.0.1", 4245, process, 15):
                    raise RuntimeError("cilium hubble port-forward did not become ready")
                observed = self._record_run(
                    case,
                    hubble_observe_command(self.namespace),
                    timeout=30,
                    summarize_output=False,
                )
                hubble_path.write_text(observed.stdout, encoding="utf-8")
                if observed.returncode != 0:
                    raise RuntimeError("hubble observe failed")
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                if process is not None:
                    command_record["returncode"] = process.poll()
        ingest = self._runtime(
            case,
            "enforce",
            "ingest",
            "--kind",
            "hubble",
            "--input",
            str(hubble_path),
            "--origin",
            "real",
            "--data-dir",
            str(self.data_dir),
        )
        dropped = [
            item
            for item in load_observations(self.observations_path)
            if item.get("source") == "hubble" and item.get("verdict") == "dropped" and item.get("data_origin") == "real"
        ]
        if ingest.returncode == 0 and dropped:
            self._set(
                case,
                "passed",
                f"실제 Hubble DROPPED 관측 {len(dropped)}건을 변환",
                [hubble_path, port_forward_log, self.observations_path],
            )
        else:
            self._set(
                case,
                "failed",
                "실제 Hubble DROPPED 관측을 확인하지 못함",
                [hubble_path],
            )

    def _l04(self, case: dict[str, Any]) -> None:
        if not self._ensure_rendered(case):
            raise RuntimeError("Tetragon manifests are unavailable")
        for name in TETRAGON_MONITOR_POLICY_FILES:
            path = self.rendered_dir / name
            if not path.is_file() or self._apply(case, path).returncode != 0:
                raise RuntimeError(f"could not apply {name}")
        self.sleep(3)
        test_started_at = utc_now()
        asset_path = f"/opt/serving/assets/model/lab-write-{self.run_id}.txt"
        secret_path = "/opt/serving/secret/read-probe.txt"
        exec_path = f"/opt/serving/cache/lab-exec-{self.run_id}"
        write = self._exec(
            case,
            self.pods["engine"],
            "python",
            "-c",
            MODEL_WRITE_SCRIPT,
            asset_path,
        )
        read = self._exec(case, self.pods["engine"], "python", "-c", SECRET_READ_SCRIPT)
        exec_prep = self._exec(
            case,
            self.pods["engine"],
            "python",
            "-c",
            EXEC_PREP_SCRIPT,
            exec_path,
        )
        outside_exec = self._exec(case, self.pods["engine"], exec_path)
        if any(item.returncode != 0 for item in (write, read, exec_prep, outside_exec)):
            raise RuntimeError("Tetragon monitor-mode probe operation failed")
        tetragon_path = self.raw_dir / "tetragon-monitor.jsonl"

        def expected_events(
            observations: Sequence[dict[str, Any]],
        ) -> dict[str, bool]:
            result = evaluate_l04_observations(
                observations,
                asset_path=asset_path,
                secret_path=secret_path,
                exec_path=exec_path,
                namespace=self.namespace,
                since=test_started_at,
            )
            return {
                "asset_write": result["asset"],
                "secret_read": result["secret"],
                "process_exec": result["exec"],
            }

        observations, wait_result = self._collect_tetragon_logs(
            case,
            path=tetragon_path,
            since=test_started_at,
            expected_events=expected_events,
        )
        case["tetragon_wait"] = wait_result
        ingest = self._runtime(
            case,
            "enforce",
            "ingest",
            "--kind",
            "tetragon",
            "--input",
            str(tetragon_path),
            "--origin",
            "real",
            "--data-dir",
            str(self.data_dir),
            "--intent",
            str(self.intent),
            timeout=60,
        )
        result = evaluate_l04_observations(
            observations,
            asset_path=asset_path,
            secret_path=secret_path,
            exec_path=exec_path,
            namespace=self.namespace,
            since=test_started_at,
        )
        unavailable = []
        if result["pod_attribution_unavailable"]:
            unavailable.append("pod")
        if result["process_attribution_unavailable"]:
            unavailable.append("process")
        if unavailable:
            case["limitation"] = (
                f"Tetragon {'·'.join(unavailable)} 귀속 불가 — kprobe는 policy_name·경로·접근 종류·시각으로 판정"
            )
        asset = result["asset"]
        secret = result["secret"]
        outside = result["exec"]
        if ingest.returncode == 0 and asset and secret and outside:
            self._set(
                case,
                "passed",
                "TG-ASSET-01 write, TG-SECRET-01 read, 허용 목록 밖 exec를 실제 로그에서 확인",
                [tetragon_path, self.observations_path],
            )
        else:
            missing = [
                name
                for name, present in (
                    ("TG-ASSET-01 write", asset),
                    ("TG-SECRET-01 read", secret),
                    (f"{DEFAULT_NAMESPACE} process_exec(고유 실행 파일 경로)", outside),
                )
                if not present
            ]
            self._set(
                case,
                "failed",
                f"Tetragon 관측 누락: {', '.join(missing) or 'ingest failure'}",
                [tetragon_path, self.observations_path],
            )


    def _tracingpolicy_nenforce(self, case: dict[str, Any], policy_name: str) -> int | None:
        result = self._kubectl(
            case,
            "exec",
            "daemonset/tetragon",
            "--container",
            "tetragon",
            "--",
            "tetra",
            "tracingpolicy",
            "list",
            namespace="kube-system",
        )
        if result.returncode != 0:
            return None
        try:
            return parse_tracingpolicy_nenforce(result.stdout, policy_name)
        except ValueError:
            return None

    def _pod_ip(self, case: dict[str, Any], name: str) -> str:
        result = self._kubectl(case, "get", "pod", name, "-o", "jsonpath={.status.podIP}")
        address = result.stdout.strip()
        if result.returncode != 0 or not address:
            raise RuntimeError(f"could not read pod IP for {name}")
        return address

    def _connect(self, case: dict[str, Any], pod: str, host: str, port: int) -> bool:
        result = self._exec(case, pod, "python", "-c", TCP_CONNECT_SCRIPT, host, str(port))
        return result.returncode == 0

    def _start_task_pods(self, case: dict[str, Any]) -> None:
        if self._kubectl(case, "apply", "-f", str(self.task_pods), timeout=30).returncode != 0:
            raise RuntimeError("could not create task-check pods")
        wait = self._kubectl(
            case,
            "wait",
            "--for=condition=Ready",
            *(f"pod/{name}" for name in TASK_POD_NAMES),
            "--timeout=120s",
            timeout=130,
        )
        if wait.returncode != 0:
            raise RuntimeError("task-check pods did not become Ready")

    def _l07(self, case: dict[str, Any]) -> None:
        render = self._runtime(
            case, "enforce", "render", "--intent", str(self.intent_v11), "--out", str(self.rendered_v11_dir)
        )
        if render.returncode != 0:
            raise RuntimeError("intent 1.1 rendering failed")
        receiver = self._pod_ip(case, "test-receiver")
        baseline_acquire = self._connect(case, "artifact-acquire", receiver, 8080)
        baseline_other = self._connect(case, self.pods["other"], receiver, 8080)
        applied: list[Path] = []
        cleanup_failures: list[str] = []
        try:
            for name in SP4_POLICY_FILES:
                path = self.rendered_v11_dir / name
                if not path.is_file() or self._kubectl(case, "apply", "-f", str(path)).returncode != 0:
                    raise RuntimeError(f"could not apply {name}")
                applied.append(path)
            self.sleep(3)
            acquire = (
                self._retry(
                    lambda: self._exec(case, "artifact-acquire", "python", "-c", TCP_CONNECT_SCRIPT, receiver, "8080"),
                    lambda result: result.returncode == 0,
                ).returncode
                == 0
            )
            engine = self._connect(case, self.pods["engine"], receiver, 8080)
            other = self._connect(case, self.pods["other"], receiver, 8080)
            to_engine = self._connect(case, "artifact-acquire", ENGINE_SERVICE_HOST, 8000)
        finally:
            for path in reversed(applied):
                deleted = self._kubectl(case, "delete", "-f", str(path), "--ignore-not-found=true")
                if deleted.returncode != 0:
                    cleanup_failures.append(path.name)
            if cleanup_failures:
                raise RuntimeError(f"task-check policy cleanup failed: {', '.join(cleanup_failures)}")
        results = {
            "baseline acquire→receiver": baseline_acquire,
            "baseline other→receiver": baseline_other,
            "acquire→receiver": acquire,
            "engine→receiver": engine,
            "other-client→receiver": other,
            "acquire→engine API": to_engine,
        }
        evidence = [f"{name}: {'연결' if ok else '차단'}" for name, ok in results.items()]
        case["limitation"] = (
            "TCP 연결 결과만 확인; HTTPS 안의 URL·파일 권한은 입증하지 않음. "
            "engine→receiver 차단은 L-02의 engine egress 정책 결과"
        )
        if not (baseline_acquire and baseline_other):
            self._set(case, "failed", "정책 적용 전 receiver 기준선 연결 실패", evidence)
        elif acquire and not engine and not other and not to_engine:
            self._set(
                case,
                "passed",
                "같은 receiver에 acquire만 연결, engine·other-client·acquire→engine API는 차단",
                evidence,
            )
        else:
            self._set(case, "failed", "SP4 허용/차단 결과가 기대와 다름", evidence)

    def _l08(self, case: dict[str, Any]) -> None:
        spec = self._kubectl(case, "get", "pod", "supply-check", "-o", "json")
        configured = False
        if spec.returncode == 0:
            try:
                document = json.loads(spec.stdout)
                pod_spec = document.get("spec", {})
                engine = next(item for item in pod_spec.get("containers", []) if item.get("name") == "engine")
                mounts = {item.get("mountPath"): item for item in engine.get("volumeMounts", [])}
                engine_security = engine.get("securityContext", {})
                acquire = next(
                    item for item in pod_spec.get("initContainers", []) if item.get("name") == "acquire-step"
                )
                configured = (
                    pod_spec.get("automountServiceAccountToken") is False
                    and mounts.get("/opt/serving/assets/model", {}).get("readOnly") is True
                    and engine_security.get("runAsUser") == 10001
                    and engine_security.get("runAsNonRoot") is True
                    and engine_security.get("allowPrivilegeEscalation") is False
                    and engine_security.get("capabilities", {}).get("drop") == ["ALL"]
                    and acquire.get("securityContext", {}).get("runAsUser") == 10002
                )
            except (json.JSONDecodeError, AttributeError, StopIteration, TypeError):
                configured = False
        result = self._exec(case, "supply-check", "python", "-c", SUPPLY_CHECK_SCRIPT)
        try:
            observed = parse_last_json(result.stdout)
        except ValueError:
            observed = {}
        evidence = [
            f"설정: SA 토큰 미장착·비root 계정·권한 제거·모델 readOnly={configured}",
            f"실행 계정 UID={observed.get('uid')}",
            f"모델 읽기={'성공' if observed.get('read_ok') else '실패'}",
            f"모델 쓰기 errno={observed.get('write_errno')}",
            f"캐시 세대 쓰기={'성공' if observed.get('cache_write_ok') else '실패'}",
        ]
        case["limitation"] = (
            "읽기 전용 mount의 커널 거부(EROFS)이며 Tetragon 효과가 아님. emptyDir 시험 볼륨이고 "
            "실제 엔진 image·모델 경로가 아님. 같은 UID의 자기 캐시 쓰기는 막지 않음"
        )
        if (
            configured
            and observed.get("uid") == 10001
            and observed.get("read_ok") is True
            and observed.get("write_erofs") is True
            and observed.get("cache_write_ok") is True
        ):
            self._set(
                case, "passed", "엔진 계정(10001)이 공급물을 읽고, 쓰기는 EROFS로 거부, 캐시 세대 쓰기는 성공", evidence
            )
        else:
            self._set(case, "failed", "SP1 읽기 전용·계정·캐시 결과가 기대와 다름", evidence)

    def _task_cases(self, cilium_ok: bool) -> None:
        start = self.cases["L-07"]
        try:
            self._start_task_pods(start)
        except Exception as error:  # report both cases, then clean up
            for case_id in ("L-07", "L-08"):
                self._set(self.cases[case_id], "failed", sanitize_text(str(error)))
            if not self._delete_task_pods(start):
                self._mark_task_cleanup_failure()
            return
        try:
            if cilium_ok:
                self._run_case("L-07", self._l07)
            else:
                self._set(
                    self.cases["L-07"],
                    "not_run",
                    "L-02 통신 정책 판정 실패로 engine 거부를 신뢰할 수 없음",
                )
            self._run_case("L-08", self._l08)
        finally:
            if not self._delete_task_pods(self.cases["L-08"]):
                self._mark_task_cleanup_failure()

    def _mark_task_cleanup_failure(self) -> None:
        for case_id in ("L-07", "L-08"):
            case = self.cases[case_id]
            case["status"] = "failed"
            case["summary"] = f"{case['summary']} · 시험 Pod 정리 실패"
            case["evidence"].append("task-check-pods.yaml 삭제 완료를 확인하지 못함")

    def _delete_task_pods(self, case: dict[str, Any]) -> bool:
        try:
            result = self._kubectl(
                case,
                "delete",
                "-f",
                str(self.task_pods),
                "--ignore-not-found=true",
                timeout=60,
            )
        except Exception as error:
            case["evidence"].append(f"시험 Pod 정리 명령 오류: {sanitize_text(str(error))}")
            return False
        return result.returncode == 0

    def _l06(self, case: dict[str, Any]) -> None:
        if not self.cleanup_requested:
            self._set(case, "not_run", "--cleanup 미지정: 적용한 정책을 클러스터에 유지")
            return
        failures: list[str] = []
        for path in reversed(self.applied):
            result = self._kubectl(
                case,
                "delete",
                "-f",
                str(path),
                "--ignore-not-found=true",
                timeout=30,
            )
            if result.returncode != 0:
                failures.append(path.name)
        if failures:
            self._set(case, "failed", f"정리 실패: {', '.join(failures)}")
        else:
            self._set(case, "passed", f"이번 실행에서 적용한 정책 {len(self.applied)}개 정리")
