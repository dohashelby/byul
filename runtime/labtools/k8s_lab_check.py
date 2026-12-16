#!/usr/bin/env python3
"""Run the serving-runtime Kubernetes lab checks and write secret-free reports."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    # Direct invocation needs the package root for sibling tools.
    sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

from serving_runtime.enforcement.cilium import (
    render_manifests as render_cilium_manifests,
    write_manifests as write_manifests,
)
from serving_runtime.enforcement.events import transform_lines as transform_lines
from serving_runtime.enforcement.intent import load_intent, parse_intent as parse_intent
from serving_runtime.enforcement.tetragon import render_manifests as render_tetragon_manifests
from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.devtools.lab_report import LabReportSource

from labtools.kind_probes import (
    DEFAULT_NAMESPACE,
    ENGINE_SERVICE_HOST,
    EXPECTED_CONTEXT,
    REPORT_SCHEMA,
    PROBE_ATTEMPTS as PROBE_ATTEMPTS,
    DEFAULT_TETRAGON_WAIT,
    TETRAGON_POLL_INTERVAL as TETRAGON_POLL_INTERVAL,
    L05_MEASUREMENT_NOTE as L05_MEASUREMENT_NOTE,
    TETRAGON_EXPORT_REMEDIATION,
    CASE_TITLES,
    TASK_CASE_TITLES,
    TASK_POD_NAMES as TASK_POD_NAMES,
    SP4_POLICY_FILES as SP4_POLICY_FILES,
    CILIUM_LAB_POLICY_FILES as CILIUM_LAB_POLICY_FILES,
    TETRAGON_MONITOR_POLICY_FILES as TETRAGON_MONITOR_POLICY_FILES,
    TETRAGON_DENY_POLICY_FILE as TETRAGON_DENY_POLICY_FILE,
    MANAGED_POLICY_FILES,
    HTTP_GET_SCRIPT,
    GATEWAY_POST_SCRIPT,
    EXTERNAL_CONNECT_SCRIPT as EXTERNAL_CONNECT_SCRIPT,
    DNS_SCRIPT as DNS_SCRIPT,
    MODEL_WRITE_SCRIPT as MODEL_WRITE_SCRIPT,
    SECRET_READ_SCRIPT as SECRET_READ_SCRIPT,
    EXEC_PREP_SCRIPT as EXEC_PREP_SCRIPT,
    PROBE_WRITE_SCRIPT as PROBE_WRITE_SCRIPT,
    SECRET_READ_ERRNO_SCRIPT as SECRET_READ_ERRNO_SCRIPT,
    SECRET_PROBE_PATH as SECRET_PROBE_PATH,
    TCP_CONNECT_SCRIPT as TCP_CONNECT_SCRIPT,
    SUPPLY_CHECK_SCRIPT as SUPPLY_CHECK_SCRIPT,
    NORMAL_WRITE_SCRIPT as NORMAL_WRITE_SCRIPT,
    ContextSafetyError,
    ProcessResult,
    SubprocessRunner,
    as_text as _as_text,
    utc_now,
    sanitize_text,
    sanitize_value,
    kubectl_command,
    hubble_observe_command as hubble_observe_command,
    parse_running_pod,
    parse_last_json,
    load_observations as load_observations,
    export_denylist_blocks_empty_namespace,
    parse_tracingpolicy_nenforce as parse_tracingpolicy_nenforce,
    classify_probe_results as classify_probe_results,
    calculate_overall,
    parse_observed_at as _parse_observed_at,
    matches_tetragon_file_observation as matches_tetragon_file_observation,
    evaluate_l05b_phase as evaluate_l05b_phase,
    matches_tetragon_exec_observation as matches_tetragon_exec_observation,
    evaluate_l04_observations as evaluate_l04_observations,
    wait_for_local_port,
    new_case as _new_case,
)
from labtools.kind_network_cases import NetworkCases
from labtools.kind_policy_cases import PolicyCases


from tools.tetragon_observation_io import atomic_json


class LabChecker(NetworkCases, PolicyCases):
    def __init__(
        self,
        *,
        context: str,
        namespace: str,
        state_dir: Path,
        cleanup: bool,
        tetragon_wait: float = DEFAULT_TETRAGON_WAIT,
        task_checks: bool = False,
        secret_enforce_check: bool = False,
        sigkill_probe_check: bool = False,
        allow_non_kind_context: bool = False,
        runner: SubprocessRunner | None = None,
        repo_root: Path | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        port_waiter: Callable[[str, int, subprocess.Popen[bytes], float], bool] = wait_for_local_port,
    ) -> None:
        self.context = validate_kube_context(context)
        self.allow_non_kind_context = allow_non_kind_context
        self.namespace = namespace
        self.state_dir = state_dir.resolve()
        self.cleanup_requested = cleanup
        if tetragon_wait < 0:
            raise ValueError("tetragon_wait must be non-negative")
        self.tetragon_wait = tetragon_wait
        self.runner = runner or SubprocessRunner()
        self.repo_root = (repo_root or Path(__file__).resolve().parents[1]).resolve()
        self.sleep = sleeper
        self.port_waiter = port_waiter
        self.intent = self.repo_root / "deploy/lab/intent.lab.json"
        self.rendered_dir = self.state_dir / "rendered"
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.run_id = f"k8s-lab-{timestamp}-{os.getpid()}"
        self.raw_dir = self.state_dir / "raw" / self.run_id
        self.data_dir = self.state_dir / "data" / self.run_id
        self.observations_path = self.data_dir / "observations.jsonl"
        self.task_checks = task_checks
        self.secret_enforce_check = secret_enforce_check
        self.sigkill_probe_check = sigkill_probe_check
        self.intent_v11 = self.repo_root / "deploy/lab/intent.lab-v1.1.json"
        self.task_pods = self.repo_root / "deploy/lab/task-check-pods.yaml"
        self.rendered_v11_dir = self.state_dir / "rendered-v1.1"
        titles = dict(CASE_TITLES)
        if task_checks or secret_enforce_check or sigkill_probe_check:
            titles.update(TASK_CASE_TITLES)
        if not task_checks:
            for case_id in ("L-07", "L-08"):
                titles.pop(case_id, None)
        if not secret_enforce_check:
            titles.pop("L-05b", None)
        if not sigkill_probe_check:
            titles.pop("L-05c", None)
        self.cases = {case_id: _new_case(case_id, titles) for case_id in titles}
        self.pods: dict[str, str] = {}
        self.applied: list[Path] = []
        self.started_at = utc_now()
        self.current_context: str | None = None
        self.pre_run_cleanup: dict[str, Any] = {
            "title": "실행 전 정리",
            "status": "not_run",
            "summary": "아직 실행하지 않음",
            "managed_policies": [],
            "found_policies": [],
            "deleted_policies": [],
            "warnings": [],
            "commands": [],
        }

    def assert_safe_context(self) -> None:
        if self.context != EXPECTED_CONTEXT and not self.allow_non_kind_context:
            raise ContextSafetyError(f"{EXPECTED_CONTEXT} 이외 context는 --allow-non-kind-context를 함께 지정해야 합니다")
        self.current_context = self.context

    def _record_run(
        self,
        case: dict[str, Any],
        argv: Sequence[str],
        *,
        timeout: float = 30,
        summarize_output: bool = True,
    ) -> ProcessResult:
        result = self.runner.run(argv, timeout=timeout)
        if summarize_output:
            stdout = sanitize_text(result.stdout)
            stderr = sanitize_text(result.stderr)
        else:
            stdout = f"captured separately ({len(result.stdout.encode('utf-8'))} bytes)"
            stderr = sanitize_text(result.stderr)
        case["commands"].append(
            {
                "argv": [str(item) for item in result.argv],
                "returncode": result.returncode,
                "timed_out": result.timed_out,
                "stdout": stdout,
                "stderr": stderr,
            }
        )
        return result

    def _kubectl(
        self,
        case: dict[str, Any],
        *arguments: str,
        namespace: str | None = None,
        timeout: float = 30,
        summarize_output: bool = True,
    ) -> ProcessResult:
        active_namespace = self.namespace if namespace is None else namespace
        return self._record_run(
            case,
            kubectl_command(self.context, active_namespace, *arguments),
            timeout=timeout,
            summarize_output=summarize_output,
        )

    def _runtime(self, case: dict[str, Any], *arguments: str, timeout: float = 30) -> ProcessResult:
        return self._record_run(
            case,
            [sys.executable, "-m", "serving_runtime", *arguments],
            timeout=timeout,
        )

    def _pod(self, case: dict[str, Any], label: str) -> str:
        result = self._kubectl(case, "get", "pods", "--selector", f"app={label}", "-o", "json")
        if result.returncode != 0:
            raise RuntimeError(f"could not list pod for app={label}")
        return parse_running_pod(result.stdout)

    def _exec(
        self,
        case: dict[str, Any],
        pod: str,
        *arguments: str,
        timeout: float = 15,
    ) -> ProcessResult:
        return self._kubectl(case, "exec", pod, "--", *arguments, timeout=timeout)

    def _apply(self, case: dict[str, Any], path: Path) -> ProcessResult:
        result = self._kubectl(case, "apply", "-f", str(path), timeout=30)
        if result.returncode == 0 and path not in self.applied:
            self.applied.append(path)
        return result

    def _managed_policy_refs(self) -> list[tuple[str, str]]:
        """Derive the cleanup scope from the manifests this checker applies."""

        intent = load_intent(self.intent)
        manifests = render_cilium_manifests(intent)
        manifests.update(render_tetragon_manifests(intent))
        references: list[tuple[str, str]] = []
        for filename in MANAGED_POLICY_FILES:
            document = manifests.get(filename)
            if not isinstance(document, dict):
                raise RuntimeError(f"관리 정책 manifest 누락: {filename}")
            metadata = document.get("metadata")
            kind = document.get("kind")
            name = metadata.get("name") if isinstance(metadata, dict) else None
            namespace = metadata.get("namespace") if isinstance(metadata, dict) else None
            if not isinstance(kind, str) or not isinstance(name, str):
                raise RuntimeError(f"관리 정책 식별자 오류: {filename}")
            if namespace != self.namespace:
                raise RuntimeError(f"관리 정책 namespace 불일치: {filename} ({namespace!r})")
            reference = (kind, name)
            if reference not in references:
                references.append(reference)
        return references

    @staticmethod
    def _listed_policy_names(output: str, kind: str, namespace: str) -> list[str]:
        try:
            document = json.loads(output)
        except json.JSONDecodeError as error:
            raise RuntimeError(f"{kind} 조회 결과가 JSON이 아님") from error
        items = document.get("items") if isinstance(document, dict) else None
        if not isinstance(items, list):
            raise RuntimeError(f"{kind} 조회 결과에 items 배열이 없음")
        names: list[str] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            metadata = item.get("metadata")
            if not isinstance(metadata, dict):
                continue
            name = metadata.get("name")
            item_namespace = metadata.get("namespace")
            if isinstance(name, str) and item_namespace == namespace:
                names.append(name)
        return sorted(set(names))

    def _run_pre_run_cleanup(self) -> bool:
        evidence = self.pre_run_cleanup
        try:
            managed = self._managed_policy_refs()
            evidence["managed_policies"] = [f"{kind}/{name}" for kind, name in managed]
            managed_by_kind: dict[str, set[str]] = {}
            for kind, name in managed:
                managed_by_kind.setdefault(kind, set()).add(name)

            found: list[tuple[str, str]] = []
            unmanaged: list[tuple[str, str]] = []
            for kind, managed_names in managed_by_kind.items():
                result = self._kubectl(evidence, "get", kind, "-o", "json")
                if result.returncode != 0:
                    raise RuntimeError(f"실행 전 {kind} 조회 실패 (rc={result.returncode})")
                for name in self._listed_policy_names(result.stdout, kind, self.namespace):
                    target = (kind, name)
                    if name in managed_names:
                        found.append(target)
                    else:
                        unmanaged.append(target)

            evidence["found_policies"] = [f"{kind}/{name}" for kind, name in found]
            evidence["warnings"] = [f"관리 대상 외 정책은 삭제하지 않음: {kind}/{name}" for kind, name in unmanaged]
            for kind, name in found:
                result = self._kubectl(
                    evidence,
                    "delete",
                    kind,
                    name,
                    "--ignore-not-found=true",
                    "--wait=true",
                    "--timeout=60s",
                    timeout=70,
                )
                if result.returncode != 0:
                    raise RuntimeError(f"실행 전 정책 삭제 실패: {kind}/{name} (rc={result.returncode})")
                evidence["deleted_policies"].append(f"{kind}/{name}")

            evidence["status"] = "passed"
            if found:
                evidence["summary"] = f"이전 실행의 관리 정책 {len(found)}개 삭제 완료"
            else:
                evidence["summary"] = "이전 실행의 관리 정책 잔여 없음"
        except Exception as error:
            evidence["status"] = "failed"
            evidence["summary"] = sanitize_text(str(error))
        return evidence["status"] == "passed"

    def _set(
        self,
        case: dict[str, Any],
        status: str,
        summary: str,
        evidence: Sequence[str] = (),
    ) -> None:
        case["status"] = status
        case["summary"] = summary
        case["evidence"] = [str(item) for item in evidence]

    def _retry(
        self,
        operation: Callable[[], ProcessResult],
        acceptable: Callable[[ProcessResult], bool],
        *,
        attempts: int = 5,
        delay: float = 1,
    ) -> ProcessResult:
        result = operation()
        for _attempt in range(1, attempts):
            if acceptable(result):
                return result
            self.sleep(delay)
            result = operation()
        return result

    @staticmethod
    def _is_http_200(result: ProcessResult) -> bool:
        if result.returncode != 0:
            return False
        try:
            return parse_last_json(result.stdout).get("status") == 200
        except ValueError:
            return False

    def _run_case(self, case_id: str, operation: Callable[[dict[str, Any]], None]) -> bool:
        case = self.cases[case_id]
        try:
            operation(case)
        except Exception as error:  # keep remaining independent cases reportable
            self._set(case, "failed", sanitize_text(str(error)))
        return case["status"] in {"passed", "unsupported"}

    def _check_tetragon_export_denylist(self) -> bool:
        case = self.cases["L-04"]
        result = self._kubectl(
            case,
            "get",
            "configmap",
            "tetragon-config",
            "-o",
            "json",
            namespace="kube-system",
        )
        if result.returncode != 0:
            case["limitation"] = (
                "tetragon-config export-denylist를 읽지 못해 빈 namespace 제외 여부를 사전 확인하지 못함"
            )
            return False
        try:
            blocked = export_denylist_blocks_empty_namespace(result.stdout)
        except ValueError as error:
            case["limitation"] = str(error)
            return False
        if blocked:
            self._set(
                case,
                "blocked_by_environment",
                "Tetragon pod_info 연결 실패 시 namespace가 빈 이벤트가 현재 "
                "export-denylist에 의해 내보내지지 않아 L-04를 실행할 수 없음",
            )
            case["limitation"] = 'tetragon-config export-denylist가 빈 namespace("")를 제외함'
            case["remediation"] = TETRAGON_EXPORT_REMEDIATION
        return blocked

    def _ensure_rendered(self, case: dict[str, Any]) -> bool:
        expected = self.rendered_dir / "tetragon-tg-asset-01.json"
        if expected.is_file():
            return True
        result = self._runtime(
            case,
            "enforce",
            "render",
            "--intent",
            str(self.intent),
            "--out",
            str(self.rendered_dir),
        )
        return result.returncode == 0 and expected.is_file()

    def _gateway_request(self, case: dict[str, Any]) -> ProcessResult:
        return self._exec(
            case,
            self.pods["gateway"],
            "python",
            "-c",
            GATEWAY_POST_SCRIPT,
            "http://127.0.0.1:8080/v1/chat/completions",
        )

    def _direct_engine_request(self, case: dict[str, Any]) -> ProcessResult:
        return self._exec(
            case,
            self.pods["other"],
            "python",
            "-c",
            HTTP_GET_SCRIPT,
            f"http://{ENGINE_SERVICE_HOST}:8000/health",
        )

    def run(self) -> tuple[dict[str, Any], tuple[Path, Path]]:
        self.assert_safe_context()
        self.rendered_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.raw_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        cleanup_ok = self._run_pre_run_cleanup()
        if cleanup_ok:
            l04_blocked = self._check_tetragon_export_denylist()
            baseline_ok = self._run_case("L-01", self._l01)
        else:
            l04_blocked = False
            self._set(
                self.cases["L-01"],
                "failed",
                f"실행 전 정리 실패: {self.pre_run_cleanup['summary']}",
            )
            baseline_ok = False
        cilium_ok = False
        if baseline_ok:
            cilium_ok = self._run_case("L-02", self._l02)
            if cilium_ok:
                self._run_case("L-03", self._l03)
            else:
                self._set(self.cases["L-03"], "not_run", "L-02 실패로 Hubble 증거 확인 생략")
            if not l04_blocked:
                self._run_case("L-04", self._l04)
            self._run_case("L-05", self._l05)
        else:
            for case_id in ("L-02", "L-03", "L-05"):
                self._set(self.cases[case_id], "not_run", "L-01 기준선 실패로 후속 정책 적용 생략")
            if not l04_blocked:
                self._set(
                    self.cases["L-04"],
                    "not_run",
                    "L-01 기준선 실패로 후속 정책 적용 생략",
                )
        if self.task_checks:
            if baseline_ok:
                self._task_cases(cilium_ok)
            else:
                for case_id in TASK_CASE_TITLES:
                    if case_id in self.cases and case_id in {"L-07", "L-08"}:
                        self._set(self.cases[case_id], "not_run", "L-01 기준선 실패로 생략")
        if self.secret_enforce_check:
            if baseline_ok:
                self._run_case("L-05b", self._l05b)
            else:
                self._set(self.cases["L-05b"], "not_run", "L-01 기준선 실패로 생략")
        if self.sigkill_probe_check:
            if baseline_ok:
                self._run_case("L-05c", self._l05c)
            else:
                self._set(self.cases["L-05c"], "not_run", "L-01 기준선 실패로 생략")
        self._run_case("L-06", self._l06)
        statuses = [item["status"] for item in self.cases.values()]
        overall = calculate_overall(statuses)
        report = {
            "schema": REPORT_SCHEMA,
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": utc_now(),
            "context": self.current_context,
            "namespace": self.namespace,
            "cleanup_requested": self.cleanup_requested,
            "pre_run_cleanup": self.pre_run_cleanup,
            "overall": overall,
            "cases": list(self.cases.values()),
        }
        paths = write_reports(report, self.state_dir)
        return report, paths


def report_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# serving-runtime Kubernetes lab 점검",
        "",
        f"- 실행 ID: `{report['run_id']}`",
        f"- context: `{report['context']}`",
        f"- namespace: `{report['namespace']}`",
        f"- 전체 결과: **{report['overall']}**",
        "",
    ]
    cleanup = report.get("pre_run_cleanup")
    if isinstance(cleanup, dict):
        lines.extend(
            [
                f"## {cleanup.get('title', '실행 전 정리')}",
                "",
                f"- 상태: **{cleanup.get('status', 'not_run')}**",
                f"- 요약: {cleanup.get('summary', '')}",
            ]
        )
        if cleanup.get("deleted_policies"):
            lines.append("- 삭제한 관리 정책:")
            lines.extend(f"  - `{item}`" for item in cleanup["deleted_policies"])
        if cleanup.get("warnings"):
            lines.append("- 경고:")
            lines.extend(f"  - {item}" for item in cleanup["warnings"])
        if cleanup.get("commands"):
            lines.extend(["", "명령 요약:", ""])
            for command in cleanup["commands"]:
                rendered = shlex.join(str(item) for item in command["argv"])
                lines.append(f"- `{sanitize_text(rendered, limit=500)}` → rc={command['returncode']}")
                if command.get("stdout"):
                    lines.append(f"  - stdout: `{sanitize_text(str(command['stdout']), limit=300)}`")
                if command.get("stderr"):
                    lines.append(f"  - stderr: `{sanitize_text(str(command['stderr']), limit=300)}`")
        lines.append("")
    for case in report["cases"]:
        lines.extend(
            [
                f"## {case['id']} — {case['title']}",
                "",
                f"- 상태: **{case['status']}**",
                f"- 요약: {case['summary']}",
            ]
        )
        if case["evidence"]:
            lines.append("- 증거 파일:")
            lines.extend(f"  - `{item}`" for item in case["evidence"])
        if case.get("limitation"):
            lines.append(f"- 제한: {case['limitation']}")
        if case.get("note"):
            lines.append(f"- 참고: {case['note']}")
        if case.get("remediation"):
            lines.append(f"- 해결: `{case['remediation']}`")
        if case.get("attempts"):
            lines.append("- 반복 시도:")
            for attempt in case["attempts"]:
                lines.append(
                    f"  - #{attempt['attempt']}: {attempt['result']}, "
                    f"NENFORCE {attempt['nenforce_before']}→{attempt['nenforce_after']}"
                )
        if case.get("tetragon_wait"):
            wait = case["tetragon_wait"]
            lines.append(f"- Tetragon 최종 대기: {wait['elapsed_seconds']:g}초 (최대 {wait['configured_seconds']:g}초)")
            first_seen = wait.get("first_seen_seconds", {})
            for name, seconds in first_seen.items():
                rendered = "미관측" if seconds is None else f"{seconds:g}초"
                lines.append(f"  - {name} 최초 관측: {rendered}")
        if case["commands"]:
            lines.extend(["", "명령 요약:", ""])
            for command in case["commands"]:
                rendered = shlex.join(str(item) for item in command["argv"])
                lines.append(f"- `{sanitize_text(rendered, limit=500)}` → rc={command['returncode']}")
                if command.get("stdout"):
                    lines.append(f"  - stdout: `{sanitize_text(str(command['stdout']), limit=300)}`")
                if command.get("stderr"):
                    lines.append(f"  - stderr: `{sanitize_text(str(command['stderr']), limit=300)}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_reports(report: dict[str, Any], state_dir: Path) -> tuple[Path, Path]:
    safe_report = sanitize_value(report)
    reports_dir = state_dir.resolve() / "reports"
    reports_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    stem = str(safe_report["run_id"])
    json_path = reports_dir / f"{stem}.json"
    markdown_path = reports_dir / f"{stem}.md"
    json_path.write_text(
        json.dumps(safe_report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(report_markdown(safe_report), encoding="utf-8")
    json_path.chmod(0o600)
    markdown_path.chmod(0o600)
    return json_path, markdown_path


def publish_report(report: dict[str, Any], directory: Path) -> Path:
    """Publish only the dashboard view, preserving the original run and times.

    The operator/installer prepares the setgid directory. Never chmod it here.
    Private command output and artifacts remain under --state-dir.
    """
    if not directory.is_dir():
        raise ValueError("public report directory must already exist")
    safe_report = LabReportSource._validate(sanitize_value(report))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", safe_report["run_id"]):
        raise ValueError("invalid public report run ID")
    path = directory / (safe_report["run_id"] + ".json")
    atomic_json(path, safe_report, mode=0o640)
    return path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="명시한 Kubernetes context에서 Cilium·Hubble·Tetragon lab 사례를 점검합니다."
    )
    parser.add_argument(
        "--kube-context",
        "--context",
        dest="kube_context",
        default=EXPECTED_CONTEXT,
        metavar="NAME",
        help=f"명시적으로 사용할 Kubernetes context (기본: {EXPECTED_CONTEXT})",
    )
    parser.add_argument(
        "--allow-non-kind-context",
        action="store_true",
        help=f"{EXPECTED_CONTEXT} 이외 context에서 생성·삭제를 허용(명확한 경고 출력)",
    )
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument(
        "--public-report-dir", type=Path, help="기존 setgid 관측 폴더에 이번 실행의 최소 JSON을 0640으로 원자 게시"
    )
    parser.add_argument(
        "--tetragon-wait",
        type=float,
        default=DEFAULT_TETRAGON_WAIT,
        help="Tetragon 기대 이벤트를 기다릴 최대 초 (기본: 90)",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="이번 실행에서 적용한 Cilium/Tetragon 정책을 보고서 작성 전에 삭제",
    )
    parser.add_argument(
        "--task-checks",
        action="store_true",
        help="L-07(SP4 작업별 통신)·L-08(SP1 읽기 전용 공급물)을 추가 실행. 시험 Pod·정책은 매번 삭제",
    )
    parser.add_argument(
        "--secret-enforce-check",
        action="store_true",
        help="L-05b 가짜 보호 파일 monitor→enforce→monitor 시험을 추가 실행",
    )
    parser.add_argument(
        "--sigkill-probe-check", action="store_true", help="L-05c 시험용 Pod에서 fd_install Sigkill을 확인"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.public_report_dir is not None and not args.public_report_dir.is_dir():
        print("공개 보고서 폴더를 먼저 준비하세요.", file=sys.stderr)
        return 2
    if args.public_report_dir is not None and (args.secret_enforce_check or args.sigkill_probe_check):
        print("공개 보고서는 L-01~L-08만 지원합니다. 별도 차단 시험 옵션은 분리 실행하세요.", file=sys.stderr)
        return 2
    checker = LabChecker(
        context=args.kube_context,
        namespace=args.namespace,
        state_dir=args.state_dir,
        cleanup=args.cleanup,
        tetragon_wait=args.tetragon_wait,
        task_checks=args.task_checks,
        secret_enforce_check=args.secret_enforce_check,
        sigkill_probe_check=args.sigkill_probe_check,
        allow_non_kind_context=args.allow_non_kind_context,
    )
    if args.kube_context != EXPECTED_CONTEXT and args.allow_non_kind_context:
        print(
            f"경고: {EXPECTED_CONTEXT}이 아닌 Kubernetes context "
            f"{args.kube_context!r}에서 시험 리소스를 생성·삭제합니다.",
            file=sys.stderr,
        )
    try:
        report, paths = checker.run()
    except ContextSafetyError as error:
        print(f"안전 중단: {error}", file=sys.stderr)
        return 2
    if args.public_report_dir is not None:
        try:
            publish_report(report, args.public_report_dir)
        except (OSError, ValueError):
            print("공개 보고서 게시 실패: --state-dir의 원본 보고서와 공개 폴더 권한을 확인하세요.", file=sys.stderr)
            return 2
    print(f"결과: {report['overall']}")
    print(f"JSON 보고서: {paths[0]}")
    print(f"Markdown 보고서: {paths[1]}")
    return 0 if report["overall"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
