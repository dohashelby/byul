"""AWS GPU lab acceptance checks for the already-installed runtime stack.

This tool is deliberately separate from ``k8s_lab_check.py``. Disruptive
comparison and recovery cases require explicit selection and opt-in flags.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    # Direct invocation needs the package root for sibling tools.
    sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

from serving_runtime.devtools.lab_report import (
    LabReportSource as LabReportSource,
    AWS_REPORT_SCHEMA as AWS_REPORT_SCHEMA,
)
from serving_runtime.gateway.backend import is_valid_credential_value as is_valid_credential_value
from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.observation.observation_feed import HEARTBEAT_SCHEMA as HEARTBEAT_SCHEMA
from serving_runtime.enforcement.execpolicy import (
    ExecPolicy as ExecPolicy,
    phase_evidence_trust as phase_evidence_trust,
)

from labtools.aws_evidence import (
    CASE_IDS as CASE_IDS,
    FIXED_REQUESTS as FIXED_REQUESTS,
    COUNT_TOKENS_CODE as COUNT_TOKENS_CODE,
    fixed_request_hash as _fixed_request_hash,
    completion_usage as _completion_usage,
    CASE_TITLES as CASE_TITLES,
    CASE_RT_IDS as CASE_RT_IDS,
    RESULTS as RESULTS,
    NAMESPACE_PATTERN as _NAMESPACE,
    SECRET_PROBE_PATH as _SECRET_PROBE_PATH,
    TCP_PROBE_CODE as TCP_PROBE_CODE,
    TOKENIZE_PROBE_CODE as TOKENIZE_PROBE_CODE,
    WRITE_DENY_CODE as WRITE_DENY_CODE,
    CACHE_WRITE_CODE as CACHE_WRITE_CODE,
    PROBE_READ_CODE as PROBE_READ_CODE,
    PROBE_READ_ERRNO_CODE,
    ROUTE_RECORD_PROBE_CODE as ROUTE_RECORD_PROBE_CODE,
    ConfigurationError,
    CommandResult,
    HTTPResponse as HTTPResponse,
    Runner,
    HTTPClient,
    utc_now as _now,
    parse_timestamp as _parse_time,
    timeline_reset as _timeline_reset,
    policy_override_method as _aws20_method,
    has_raw_policy_action as _aws20_raw_action,
    decode_json_object as _json_object,
    safe_exception as _safe_exception,
    record_fields as _record_fields,
    extract_policy_limit as _extract_policy_limit,
    overall_result as _overall,
    parse_cases as _parse_cases,
    read_tokens as _read_tokens,
)
from labtools.aws_verdicts import evaluate_case as evaluate_case
from labtools.aws_reports import (
    report_summary as _report_summary,
    REPORT_CASES as REPORT_CASES,
    publish_report as publish_report,
)
from labtools.aws_report_writer import ReportWriter
from labtools.aws_transport import LabTransport
from labtools.aws_requests import RequestCases
from labtools.aws_isolation import IsolationCases
from labtools.aws_observers import ObservationEvidence
from labtools.aws_collectors import CollectorCases
from labtools.aws_recovery import RecoveryCases
from labtools.aws_enforcement import EnforcementCases


from tools.tetragon_mode import switch_mode


class AWSAcceptance(
    ReportWriter, LabTransport, RequestCases, IsolationCases,
    ObservationEvidence, CollectorCases, RecoveryCases, EnforcementCases,
):
    def __init__(
        self,
        args: argparse.Namespace,
        *,
        runner: Runner | None = None,
        http: HTTPClient | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.args = args
        try:
            self.context = validate_kube_context(args.kube_context)
        except ValueError as error:
            raise ConfigurationError(str(error)) from error
        if _NAMESPACE.fullmatch(args.namespace) is None:
            raise ConfigurationError("namespace must be one DNS label")
        self.namespace = args.namespace
        parsed = urlsplit(args.gateway_url)
        if (
            parsed.scheme != "http"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ConfigurationError("gateway URL must be an http origin without credentials")
        try:
            port = parsed.port or 80
        except ValueError as error:
            raise ConfigurationError("gateway URL has an invalid port") from error
        self.gateway = f"http://{parsed.hostname if ':' not in parsed.hostname else '[' + parsed.hostname + ']'}:{port}"
        self.gateway_loopback = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        self.gateway_host = parsed.hostname
        self.gateway_port = port
        self.tokens = _read_tokens(Path(args.token_env_file).expanduser())
        self.wrong_token = "aws-acceptance-invalid-" + uuid4().hex
        while self.wrong_token in self.tokens.values():
            self.wrong_token = "aws-acceptance-invalid-" + uuid4().hex
        self.observation_dir = Path(args.observation_dir).expanduser()
        self.runner = runner or Runner()
        self.engine = getattr(args, "engine", "vllm")
        self.http = http or HTTPClient()
        self.sleep = sleeper
        self.monotonic = monotonic
        self.http_events: list[dict[str, Any]] = []
        self._forward: Any = None
        self._restart_pending = False
        self.reconnect_at: str | None = None
        self.cases: list[dict[str, Any]] = []
        self.engine_log_format_confirmed = False
        self.normal_before: dict[str, Any] | None = None
        self.detection_started_at: str | None = None
        self.run_started_at = _now()
        base = Path(args.evidence_dir).expanduser()
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.evidence_dir = base / f"aws-acceptance-{stamp}-{os.getpid()}"
        self.evidence_dir.mkdir(mode=0o700)
        os.chmod(self.evidence_dir, 0o700)

    def aws_20(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """Switch one loaded candidate through enforce and back to monitor."""
        if not getattr(self.args, "allow_rule_switch", False):
            return {"not_run_reason": "--allow-rule-switch 없음"}, {}
        monitor_path = Path(self.args.aws20_monitor_manifest)
        try:
            monitor = json.loads(monitor_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            return {"unknown_reason": "monitor manifest를 읽지 못함"}, {}
        method = _aws20_method(monitor, namespace=self.namespace)
        if method is None:
            return {"unknown_reason": "검토한 1.7.1 monitor-mode manifest의 방식·가짜 경로 불일치"}, {}
        probe_name = getattr(self.args, "aws20_probe_pod", None)
        engine_target = not bool(probe_name)
        probes = monitor["spec"].get("kprobes", []) + monitor["spec"].get("lsmhooks", [])
        contains_sigkill = any(
            a.get("action") == "Sigkill"
            for p in probes
            for s in p.get("selectors", [])
            for a in s.get("matchActions", [])
        )
        if engine_target and contains_sigkill and not getattr(self.args, "allow_engine_sigkill", False):
            return {
                "not_run_reason": "Sigkill 포함 정책은 --aws20-probe-pod 우선; 엔진 대상은 --allow-engine-sigkill 필요"
            }, {}
        if probe_name:
            pod_result = self._kubectl("get", "pod", probe_name, "-o", "json")
            pod_doc = _json_object(pod_result.stdout.encode()) if pod_result.returncode == 0 else None
            metadata = (pod_doc or {}).get("metadata") or {}
            pod = {
                "name": probe_name,
                "uid": metadata.get("uid"),
                "ready": (pod_doc or {}).get("status", {}).get("phase") == "Running",
            }
            container = "probe"
        else:
            pod, _ = self._engine_pod()
            pod_result = self._kubectl("get", "pod", pod["name"], "-o", "json") if pod else CommandResult(1)
            pod_doc = _json_object(pod_result.stdout.encode()) if pod_result.returncode == 0 else None
            container = "engine"
        if not pod or not pod.get("ready") or not pod.get("uid") or not isinstance(pod.get("name"), str):
            return {"unknown_reason": "Ready 대상 Pod UID를 확인하지 못함"}, {}
        current_result = self._kubectl("get", "tracingpolicynamespaced", "runtime-tg-secret-01", "-o", "json")
        current = _json_object(current_result.stdout.encode()) if current_result.returncode == 0 else None
        from serving_runtime.enforcement.tetragon import comparable_spec

        if _aws20_method(current, namespace=self.namespace) != method or comparable_spec(
            current["spec"]
        ) != comparable_spec(monitor["spec"]):
            return {"unknown_reason": "적용 규칙과 검토한 monitor manifest 불일치"}, {}
        labels = (pod_doc or {}).get("metadata", {}).get("labels", {})
        selector = current["spec"]["podSelector"]["matchLabels"]
        if (
            not isinstance(labels, dict)
            or any(labels.get(key) != value for key, value in selector.items())
            or (pod_doc or {}).get("metadata", {}).get("uid") != pod["uid"]
        ):
            return {"unknown_reason": "현재 대상 Pod UID 또는 규칙 selector 불일치"}, {}

        def run_mode(command: list[str]) -> CommandResult:
            return self.runner.run(command, timeout=70)

        probe_tag = "byul-read-probe-" + uuid4().hex
        monitor_read = self._kubectl(
            "exec",
            "pod/" + pod["name"],
            "-c",
            container,
            "--",
            "python3",
            "-c",
            PROBE_READ_ERRNO_CODE,
            _SECRET_PROBE_PATH,
            probe_tag + "-monitor",
            timeout=15,
        )
        if monitor_read.returncode != 0 or _json_object(monitor_read.stdout.encode()) != {"read": "ok"}:
            return {"unknown_reason": "monitor 구간의 가짜 파일 읽기 대조 실패; 정책 모드 유지"}, {}
        enabled = switch_mode(
            self.context,
            self.namespace,
            "runtime-tg-secret-01",
            "enforce",
            run=run_mode,
            history_path=self.evidence_dir / "transitions.jsonl",
        )
        if not enabled["ok"] or enabled["before"]["mode"] != "monitor":
            if enabled["ok"] and enabled["before"]["mode"] != "monitor":
                switch_mode(
                    self.context,
                    self.namespace,
                    "runtime-tg-secret-01",
                    "monitor",
                    run=run_mode,
                    history_path=self.evidence_dir / "transitions.jsonl",
                )
            return {"unknown_reason": "정책 monitor→enforce 모드 전환 또는 동일 ID 확인 실패"}, {"mode_switch": enabled}

        facts: dict[str, Any] = {
            "enforce_method": method,
            "engine_target": engine_target,
            "monitor_read_ok": True,
            "enforce_active": True,
            "read_eperm": None,
            "raw_override": None,
            "exit_sigkill": None,
            "raw_sigkill": None,
            "normal_200": None,
            "gateway_503": None,
            "engine_restarted": None,
            "recovered_200": None,
            "cleanup_ok": False,
            "restore_read_ok": None,
        }
        evidence: dict[str, Any] = {
            "engine_pod_uid": pod["uid"],
            "rule_id": "TG-SECRET-01",
            "path": _SECRET_PROBE_PATH,
            "reviewed_manifest_sha256": hashlib.sha256(monitor_path.read_bytes()).hexdigest(),
            "enforce_method": method,
            "policy_id": enabled["after"]["id"],
        }
        evidence["probe_scope"] = "kubectl_exec_process"
        try:
            started = _now()
            read = self._kubectl(
                "exec",
                "pod/" + pod["name"],
                "-c",
                container,
                "--",
                "python3",
                "-c",
                PROBE_READ_ERRNO_CODE,
                _SECRET_PROBE_PATH,
                probe_tag,
                timeout=15,
            )
            result = _json_object(read.stdout.encode())
            facts["exit_sigkill"] = (
                True if read.returncode in {137, -9} else False if read.returncode in {0, 13} and result else None
            )
            if method != "sigkill_fd_install":
                # Keep the legacy fact key for stored AWS-20 reports.
                facts["read_eperm"] = (
                    True
                    if read.returncode == 13
                    and result in ({"errno": 1, "name": "EPERM"}, {"errno": 13, "name": "EACCES"})
                    else False
                    if read.returncode == 0 and result == {"read": "ok"}
                    else None
                )
            evidence["read_returncode"] = read.returncode
            action = "KPROBE_ACTION_SIGKILL" if method == "sigkill_fd_install" else "KPROBE_ACTION_OVERRIDE"
            for attempt in range(8):
                if _aws20_raw_action(
                    self.observation_dir / "tetragon.jsonl",
                    since=started,
                    pod_uid=pod["uid"],
                    namespace=self.namespace,
                    action=action,
                    method=method,
                    probe_tag=probe_tag,
                ):
                    facts["raw_sigkill" if method == "sigkill_fd_install" else "raw_override"] = True
                    break
                if attempt < 7:
                    self.sleep(2.0)
            key = "raw_sigkill" if method == "sigkill_fd_install" else "raw_override"
            facts[key] = facts[key] or None
            if method != "sigkill_fd_install":
                facts["raw_sigkill"] = (
                    _aws20_raw_action(
                        self.observation_dir / "tetragon.jsonl",
                        since=started,
                        pod_uid=pod["uid"],
                        namespace=self.namespace,
                        action="KPROBE_ACTION_SIGKILL",
                        method=method,
                        probe_tag=probe_tag,
                    )
                    or None
                )
            response, request_id, valid = self._completion(token=self.tokens["RUNTIME_INFERENCE_TOKEN"])
            record = _record_fields(self._detail(request_id))
            facts["normal_200"] = (
                response.status == 200
                and valid
                and record is not None
                and record["result"] == "ALLOWED"
                and record["delivery"]["attempted"] is True
            )
            if engine_target:
                evidence["engine_lifecycle_note"] = (
                    "exec 시험 프로세스의 종료는 엔진 주 프로세스 종료·503·재시작 근거가 아님"
                )
            evidence["normal_request_id"] = request_id
            evidence["normal_http_status"] = response.status
            evidence["collector_clear"] = self._tetragon_collector_ok() and self._tetragon_gaps_clear(started)
            if not evidence["collector_clear"]:
                facts[key] = None
                facts["raw_sigkill"] = None
        finally:
            try:
                restored = switch_mode(
                    self.context,
                    self.namespace,
                    "runtime-tg-secret-01",
                    "monitor",
                    run=run_mode,
                    history_path=self.evidence_dir / "transitions.jsonl",
                )
                facts["cleanup_ok"] = restored["ok"] and restored["after"]["id"] == enabled["after"]["id"]
                evidence["mode_restore"] = restored
                if facts["cleanup_ok"]:
                    self.sleep(3.0)
                    read_after = self._kubectl(
                        "exec",
                        "pod/" + pod["name"],
                        "-c",
                        container,
                        "--",
                        "python3",
                        "-c",
                        PROBE_READ_ERRNO_CODE,
                        _SECRET_PROBE_PATH,
                        timeout=15,
                    )
                    after = _json_object(read_after.stdout.encode())
                    facts["restore_read_ok"] = (
                        True
                        if read_after.returncode == 0 and after == {"read": "ok"}
                        else False
                        if after and "errno" in after
                        else None
                    )
                    evidence["restore_read_returncode"] = read_after.returncode
            except Exception as error:
                facts["cleanup_ok"] = False
                evidence["restore_error"] = _safe_exception(error)
        from serving_runtime.enforcement.verification import assess_effects

        evidence["verified_effects"] = assess_effects(
            method,
            {
                "enforce_active": facts["enforce_active"],
                "event_bound": bool(facts.get("raw_override") or facts.get("raw_sigkill")),
                "collector_complete": evidence.get("collector_clear"),
                "override_event": facts.get("raw_override"),
                "sigkill_event": facts.get("raw_sigkill"),
                "read_denied": facts.get("read_eperm"),
                "process_terminated": facts.get("exit_sigkill"),
                "monitor_read_ok": facts["monitor_read_ok"],
                "restore_read_ok": facts["restore_read_ok"],
                "same_policy_id": facts["cleanup_ok"],
                "cleanup_ok": facts["cleanup_ok"],
            },
        )
        return facts, evidence

    @staticmethod
    def _current_time():
        return _now()

    def run(self) -> int:
        functions = {
            "AWS-01": self.aws_01,
            "AWS-02": self.aws_02,
            "AWS-03": self.aws_03,
            "AWS-04": self.aws_04,
            "AWS-05": self.aws_05,
            "AWS-06": self.aws_06,
            "AWS-07": self.aws_07,
            "AWS-08": self.aws_08,
            "AWS-09": self.aws_09,
            "AWS-10": self.aws_10,
            "AWS-11": self.aws_11,
            "AWS-12": self.aws_12,
            "AWS-13": self.aws_13,
            "AWS-14": self.aws_14,
            "AWS-15": self.aws_15,
            "AWS-16": self.aws_16,
            "AWS-17": self.aws_17,
            "AWS-18": self.aws_18,
            "AWS-19": self.aws_19,
            "AWS-20": self.aws_20,
        }
        try:
            for case_id in self.args.cases:
                if case_id == "AWS-09" and "AWS-11" in self.args.cases and "AWS-10" in self.args.cases:
                    self.detection_started_at = _now()
                    try:
                        self.normal_before = self._normal_control()
                    except Exception as error:
                        self.normal_before = {"error": _safe_exception(error)}
                self._run_case(case_id, functions[case_id])
            json_path, md_path = self.write_report()
            overall = _overall(self.cases)
            print(f"overall: {overall}")
            print(f"JSON: {json_path}")
            print(f"Markdown: {md_path}")
            return 0 if overall == "passed" else (1 if overall == "failed" else 3)
        finally:
            self._close_forward()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AWS GPU lab runtime acceptance; mutating cases require explicit flags"
    )
    parser.add_argument(
        "--kube-context",
        required=True,
        help="explicit Kubernetes context; every kubectl command receives --context",
    )
    parser.add_argument("--namespace", default="serving-lab")
    parser.add_argument("--engine", choices=("vllm", "sglang"), default="vllm")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18080")
    parser.add_argument(
        "--token-env-file",
        required=True,
        help="KEY=VALUE file containing inference/viewer tokens (values are never reported)",
    )
    parser.add_argument("--observation-dir", default="/srv/serving/observation")
    parser.add_argument(
        "--evidence-dir",
        default="evidence",
        help="parent for a new mode-0700 aws-acceptance-<UTC>-<pid> directory",
    )
    parser.add_argument(
        "--public-report-dir",
        type=Path,
        help="publish the actual run's minimal AWS Lab view as atomic 0640 JSON in a prepared directory",
    )
    parser.add_argument(
        "--cases",
        action="append",
        metavar="AWS-01[,AWS-02...]",
        help="case subset; repeatable (default: AWS-01 through AWS-11); AWS-12 through AWS-20 require --cases",
    )
    parser.add_argument(
        "--allow-collector-stop",
        action="store_true",
        help="allow AWS-07 to stop/start byul-observation-feed",
    )
    parser.add_argument(
        "--allow-engine-restart",
        action="store_true",
        help="allow AWS-08 rollout restart (releases GPU and cold-starts)",
    )
    parser.add_argument(
        "--allow-compare-policy", action="store_true", help="allow AWS-12 temporary comparison Pods and Cilium policy"
    )
    parser.add_argument(
        "--allow-bundle-switch", action="store_true", help="allow AWS-13 temporary bad bundle switch and recovery"
    )
    parser.add_argument("--bundle-root", default="/srv/serving/bundles", help="host bundle root mounted by Gateway")
    parser.add_argument("--allow-gateway-restart", action="store_true", help="allow AWS-14/15 Gateway rollout restart")
    parser.add_argument(
        "--allow-rule-switch",
        action="store_true",
        help="AWS-20에서 동일 Tetragon 정책의 monitor↔enforce 모드 전환 허용",
    )
    parser.add_argument("--aws20-monitor-manifest", help="현재 정책과 대조할 1.7.1 monitor-mode 후보 manifest")
    parser.add_argument("--aws20-probe-pod", help="Sigkill 계열을 먼저 시험할 별도 Ready Pod 이름")
    parser.add_argument(
        "--allow-engine-sigkill", action="store_true", help="AWS-20 엔진 대상 Sigkill 계열 시험 명시 허용"
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.cases = _parse_cases(args.cases)
        validate_kube_context(args.kube_context)
        if "AWS-20" in args.cases and (not args.allow_rule_switch or not args.aws20_monitor_manifest):
            parser.error("AWS-20 requires --allow-rule-switch and --aws20-monitor-manifest")
    except (argparse.ArgumentTypeError, ValueError) as error:
        parser.error(str(error))
    return args


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "inventory":
        return phase_exec_inventory(argv[1:])
    try:
        args = parse_args(argv)
        return AWSAcceptance(args).run()
    except ConfigurationError as error:
        print(f"AWS acceptance configuration error: {error}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError) as error:
        print(f"AWS acceptance failed before report: {_safe_exception(error)}", file=sys.stderr)
        return 2


def phase_exec_inventory(argv: Sequence[str]) -> int:
    """Read-only first-pass stage/Pod/path counts; never classify verdicts."""
    from collections import Counter
    from serving_runtime.enforcement.events import parse_tetragon, UnsupportedTetragonEvent
    from serving_runtime.enforcement.execpolicy import parse_timeline

    parser = argparse.ArgumentParser(prog="aws_lab_acceptance.py inventory")
    parser.add_argument("--tetragon", required=True, type=Path)
    parser.add_argument("--timeline", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        timeline = json.loads(args.timeline.read_text(encoding="utf-8"))
        entries = parse_timeline(timeline)
        collector = timeline.get("collector") or {}
        target_uid = collector.get("pod_uid")
        target_name = collector.get("pod_name")
        collector_written = _parse_time(collector.get("written_at"))
        counts: Counter[tuple[str, str, str]] = Counter()
        skipped = 0
        with args.tetragon.open(encoding="utf-8") as source:
            for raw in source:
                document = json.loads(raw)
                if "process_exec" not in document:
                    continue
                try:
                    item = parse_tetragon(document, data_origin="real")
                except (ValueError, UnsupportedTetragonEvent):
                    skipped += 1
                    continue
                process = document["process_exec"].get("process", {})
                original_pod = process.get("pod", {})
                if not isinstance(original_pod, dict):
                    original_pod = {}
                pod = item.get("pod") or {}
                pod_name = pod.get("pod") or "unknown"
                is_engine = (
                    pod.get("namespace") == "serving-lab"
                    and isinstance(original_pod.get("pod_labels"), dict)
                    and original_pod["pod_labels"].get("app") == "serving-engine"
                )
                uid = original_pod.get("uid")
                same_pod = is_engine and (
                    isinstance(uid, str)
                    and uid == target_uid
                    or uid is None
                    and isinstance(target_name, str)
                    and pod_name == target_name
                )
                # A Pod name is unique for its lifetime. Use it when this
                # Tetragon version omits UID; never assign a different Pod's phase.
                at = _parse_time(item.get("observed_at"))
                phase_fresh = (
                    collector.get("state") == "running"
                    and at is not None
                    and collector_written is not None
                    and at <= collector_written + timedelta(seconds=15)
                )
                phases = sorted({entry.phase for entry in entries if same_pod and phase_fresh and entry.active(at)})
                counts[("+".join(phases) if phases else "unknown", pod_name, item["binary"])] += 1
        report = {
            "schema": "runtime-phase-exec-inventory/1.0",
            "purpose": "observation_only",
            "timeline_pod_uid_available": isinstance(target_uid, str),
            "timeline_pod_name_available": isinstance(target_name, str),
            "skipped": skipped,
            "counts": [
                {"phase": phase, "pod": pod, "path": path, "count": count}
                for (phase, pod, path), count in sorted(counts.items())
            ],
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as error:
        print(f"phase inventory failed: {type(error).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
