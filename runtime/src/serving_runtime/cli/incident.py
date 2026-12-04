"""Separate-process read-only CLI for incident stage-latency and Tetragon attribution queries."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.incident_clock import (
    gateway_clock_scope, load_incident_clock_index, resolve_incident_clock_window,
)
from serving_runtime.observation.plugin_attribution import query_stage_latency_window
from serving_runtime.observation.request_attribution import attribute_incident_window
from serving_runtime.observation.window_reader import (
    WindowReadOptions,
    read_gateway_window,
    resolve_gateway_margin_s,
)


DEFAULT_GATEWAY_RECORDS = "/srv/serving/runtime/data/gateway_records.jsonl"
DEFAULT_ENGINE_AUDIT_DIR = "/srv/serving/observation/engine-audit"
DEFAULT_OBSERVATION_RECORDS = "/srv/serving/observation/tetragon.jsonl"
DEFAULT_MAX_READ_MB = 128.0

_COMMON_ARGS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("--start", {"required": True, "help": "구간 시작 시각(ISO8601)"}),
    ("--end", {"required": True, "help": "구간 종료 시각(ISO8601)"}),
    ("--pod", {"default": None, "help": "대상 Pod 이름 또는 UID(선택)"}),
    ("--gateway-records", {"default": DEFAULT_GATEWAY_RECORDS, "help": "Gateway 기록 JSONL 경로"}),
    ("--engine-audit-dir", {"default": DEFAULT_ENGINE_AUDIT_DIR, "help": "엔진 감사 기록 디렉터리"}),
    ("--observation-records", {"default": DEFAULT_OBSERVATION_RECORDS, "help": "관측(Tetragon/clock_sample) JSONL 경로"}),
    ("--clock-snapshot", {"default": None, "help": "시계 표본을 포함한 Tetragon 신원 스냅숏"}),
    ("--clock-context", {"default": None, "help": "신원 스냅숏의 Kubernetes context"}),
    ("--gateway-config", {"default": None, "help": "Gateway 설정 JSON 경로(request_deadline_s로 읽기 여유 계산, 없으면 300초)"}),
    ("--max-read-mb", {"type": float, "default": DEFAULT_MAX_READ_MB, "help": "조회당 최대 읽기 상한(MiB)"}),
)


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    for flag, kwargs in _COMMON_ARGS:
        parser.add_argument(flag, **kwargs)


def add_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = subparsers.add_parser(
        "incident",
        help="서빙 프로세스와 분리된 읽기 전용 사고 구간 조회(JSON 출력).",
    )
    actions = parser.add_subparsers(dest="incident_command")

    stage_latency = actions.add_parser(
        "stage-latency",
        help="지연 급증 구간과 겹치는 긴 전처리 단계를 조회해 요청·주체로 귀속.",
    )
    _add_common_args(stage_latency)
    stage_latency.add_argument("--min-ms", type=float, default=100.0, help="최소 단계 지속 시간(ms)")

    attribute = actions.add_parser(
        "attribute",
        help="구간 내 Tetragon 사건을 회전된 감사 기록·동기 슬롯으로 귀속.",
    )
    _add_common_args(attribute)
    return parser


def _max_read_bytes(max_read_mb: float) -> int:
    if max_read_mb <= 0:
        raise ValueError("--max-read-mb must be positive")
    return int(max_read_mb * 1024 * 1024)


def _read_options(args: argparse.Namespace) -> WindowReadOptions:
    return WindowReadOptions(
        max_read_bytes=_max_read_bytes(args.max_read_mb),
        gateway_margin_s=resolve_gateway_margin_s(getattr(args, "gateway_config", None)),
    )


def _run_stage_latency(args: argparse.Namespace) -> dict[str, Any]:
    start_dt, end_dt = timestamp(args.start), timestamp(args.end)
    if start_dt is None or end_dt is None or start_dt > end_dt:
        raise ValueError("--start and --end must be valid ISO8601 timestamps with start <= end")
    options = _read_options(args)
    rows, _ = read_gateway_window(
        args.gateway_records, start_dt=start_dt, end_dt=end_dt,
        margin_s=options.gateway_margin_s, max_read_bytes=options.max_read_bytes,
    )
    scope = gateway_clock_scope(rows, args.pod, end_dt)
    clock_index = load_incident_clock_index(
        args.observation_records, start_dt=start_dt, end_dt=end_dt, session=scope[1] if scope else None,
        snapshot_path=args.clock_snapshot, context=args.clock_context,
    )
    return query_stage_latency_window(
        args.gateway_records,
        args.engine_audit_dir,
        start_at=args.start,
        end_at=args.end,
        min_stage_duration_ms=args.min_ms,
        pod=args.pod,
        clock_window=resolve_incident_clock_window(clock_index, start_dt, end_dt, scope),
        read_options=options,
    )


def _run_attribute(args: argparse.Namespace) -> dict[str, Any]:
    return attribute_incident_window(
        gateway_records_path=args.gateway_records,
        engine_audit_path=args.engine_audit_dir,
        observation_records_path=args.observation_records,
        start_at=args.start,
        end_at=args.end,
        pod=args.pod,
        read_options=_read_options(args),
        clock_snapshot_path=args.clock_snapshot,
        clock_context=args.clock_context,
    )


def run(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    action = getattr(args, "incident_command", None)
    try:
        if action == "stage-latency":
            result = _run_stage_latency(args)
        elif action == "attribute":
            result = _run_attribute(args)
        else:
            parser.print_help()
            return 0
    except ValueError as exc:
        print(f"incident 조회 실패: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0
