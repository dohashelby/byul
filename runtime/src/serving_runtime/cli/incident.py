"""Separate-process read-only CLI for incident stage-latency and Tetragon attribution queries."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from serving_runtime.observation.incident_query import IncidentQuery
from serving_runtime.observation.window_reader import WindowReadOptions, resolve_gateway_margin_s


DEFAULT_GATEWAY_RECORDS = "/srv/serving/runtime/data/gateway_records.jsonl"
DEFAULT_ENGINE_AUDIT_DIR = "/srv/serving/observation/engine-audit"
DEFAULT_OBSERVATION_RECORDS = "/srv/serving/runtime/data/observations.jsonl"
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
    ("--gateway-config", {"default": None, "help": "Gateway 노드 .toml 또는 JSON 경로(backend 요청 기한 우선, 기본 300초)"}),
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
        help="지연 급증 구간과 겹치는 긴 전처리 단계를 조회해 근거 수준별 연관 요청·주체 후보와 확인 범위를 출력.",
    )
    _add_common_args(stage_latency)
    stage_latency.add_argument("--min-ms", type=float, default=100.0, help="최소 단계 지속 시간(ms)")

    attribute = actions.add_parser(
        "attribute",
        help="구간 내 Tetragon 사건을 회전된 감사 기록·동기 슬롯과 대조해 근거 수준별 귀속 결과와 확인 범위를 출력.",
    )
    _add_common_args(attribute)
    return parser


def _max_read_bytes(max_read_mb: float) -> int:
    if max_read_mb <= 0:
        raise ValueError("--max-read-mb must be positive")
    return int(max_read_mb * 1024 * 1024)


def _gateway_margin(path: str | Path | None) -> float:
    if path is None or Path(path).suffix.lower() != ".toml":
        return resolve_gateway_margin_s(path)
    from serving_runtime.gateway.node_settings import saved_settings

    try:
        return saved_settings(path, check_timing=False)["request_deadline_s"]
    except (OSError, ValueError, OverflowError, RuntimeError) as error:
        raise ValueError("--gateway-config TOML 또는 backend 요청 기한을 확인하세요") from error


def _read_options(args: argparse.Namespace) -> WindowReadOptions:
    return WindowReadOptions(
        max_read_bytes=_max_read_bytes(args.max_read_mb),
        gateway_margin_s=_gateway_margin(getattr(args, "gateway_config", None)),
    )


def _incident_query(args: argparse.Namespace) -> IncidentQuery:
    return IncidentQuery(args.gateway_records, args.engine_audit_dir, args.observation_records,
                         _read_options(args), args.clock_snapshot, args.clock_context)


def _run_stage_latency(args: argparse.Namespace) -> dict[str, Any]:
    return _incident_query(args).stage_latency(start_at=args.start, end_at=args.end,
                                               pod=args.pod, min_stage_duration_ms=args.min_ms)


def _run_attribute(args: argparse.Namespace) -> dict[str, Any]:
    return _incident_query(args).attribute(start_at=args.start, end_at=args.end, pod=args.pod)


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
