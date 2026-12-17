"""CLI registration and execution for mvp."""

import argparse
import sys

from serving_runtime.config.config import DEFAULT_PRODUCTION_AUTH_CONFIG, MVPConfig, DEFAULT_TARGET_INTERVAL_S
from serving_runtime.common.observation_cli import add_observation_scope, add_runtime_data_dir

try:
    import serving_runtime.cli.demo as demo
except ModuleNotFoundError as error:
    if error.name != f"{__package__}.demo":
        raise
    demo = None


def _observation_feed(value: str) -> tuple[str, str]:
    kind, separator, path = value.partition("=")
    if separator != "=" or kind not in {"hubble", "tetragon", "management_listener"} or not path.strip():
        raise argparse.ArgumentTypeError(
            "observation feed must be hubble=PATH, tetragon=PATH or management_listener=PATH"
        )
    return kind, path


def add_parser(subparsers, *, name="mvp"):
    commands = subparsers
    help_text = "인증된 Gateway와 검증된 정책 묶음 실행" if name == "serve" else "로컬 Gateway와 선택한 backend 실행"
    mvp_parser = commands.add_parser(name, help=help_text)
    _add_arguments_1(mvp_parser, production=name == "serve")
    _add_fair_queue_arguments(mvp_parser)
    _add_arguments_2(mvp_parser)
    mvp_parser.add_argument("--config", metavar="FILE.toml", help="MVPConfig TOML 설정(명시한 CLI 인자가 우선)")
    return mvp_parser


def _add_arguments_1(mvp_parser, *, production):
    mvp_parser.add_argument("--policy", metavar="PATH")
    mvp_parser.add_argument(
        "--policy-bundle",
        metavar="DIR",
        help=("시작할 때 검증해 적용할 정책 묶음 디렉터리" if production
              else "시작할 때 한 번 검증해 적용할 LAB 정책 묶음 디렉터리"),
    )
    mvp_parser.add_argument("--gateway-port", type=int, default=MVPConfig.gateway_port, metavar="N")
    mvp_parser.add_argument("--engine-port", type=int, default=MVPConfig.engine_port, metavar="N")
    if production:
        mvp_parser.add_argument("--inference-port", type=int, metavar="PORT", help="별도 HTTPS 추론 포트")
        mvp_parser.add_argument("--inference-tls-cert", metavar="PATH", help="추론 수신부 TLS 인증서·체인")
        mvp_parser.add_argument("--inference-tls-key", metavar="PATH", help="추론 수신부 TLS 개인 키")
    backends = ("mock", "vllm", "sglang") if demo else ("vllm", "sglang")
    mvp_parser.add_argument("--backend", choices=backends, default=MVPConfig.backend)
    mvp_parser.add_argument("--backend-config", metavar="PATH")
    add_runtime_data_dir(mvp_parser)
    mvp_parser.add_argument("--relay-timeout", type=float, default=MVPConfig.relay_timeout_s, metavar="SECONDS")
    mvp_parser.add_argument("--stream-idle-timeout", type=float, default=MVPConfig.stream_idle_timeout_s, metavar="SECONDS")
    mvp_parser.add_argument("--request-deadline", type=float, default=MVPConfig.request_deadline_s, metavar="SECONDS")
    mvp_parser.add_argument(
        "--stream-liveness-interval",
        dest="stream_liveness_interval_s",
        type=float,
        metavar="SECONDS",
        help="chat 스트림 응답 헤더 뒤 유휴 시 연결 확인 SSE 주석 간격(기본 꺼짐)",
    )
    mvp_parser.add_argument("--max-concurrency", type=int, default=MVPConfig.max_concurrent_requests, metavar="N")
    mvp_parser.add_argument("--max-connections", type=int, default=MVPConfig.max_connections, metavar="N")
    mvp_parser.add_argument("--request-header-timeout", type=float, default=MVPConfig.request_header_timeout_s, metavar="SECONDS")
    mvp_parser.add_argument("--request-body-timeout", type=float, default=MVPConfig.request_body_timeout_s, metavar="SECONDS")
    add_observation_scope(mvp_parser)
    mvp_parser.add_argument("--revocations", metavar="PATH")
    mvp_parser.add_argument(
        "--policy-approvals",
        metavar="PATH",
        help="정책 승인 목록(runtime-policy-approvals/1.0)",
    )
    mvp_parser.add_argument(
        "--observation-exceptions",
        metavar="PATH",
        help="실행 예외(runtime-exec-exceptions/1.0); intent 1.1 필요",
    )
    mvp_parser.add_argument(
        "--observation-timeline",
        metavar="PATH",
        help="단계 시간표(runtime-phase-timeline/1.0); intent 1.1 필요",
    )
    mvp_parser.add_argument(
        "--target",
        metavar="PATH",
        help="대상 등록 파일(runtime-target/1.0). 없으면 대상 미등록",
    )
    target_pod_group = mvp_parser.add_mutually_exclusive_group()
    target_pod_group.add_argument(
        "--target-pod-status",
        action="store_true",
        help="대상 등록의 kubernetes selector로 Pod를 읽기 전용 조회",
    )
    target_pod_group.add_argument(
        "--target-pod-snapshot",
        metavar="PATH",
        help=("호스트가 쓴 runtime-target-pods-snapshot/1.0 파일로 대상 Pod를 관측"),
    )
    mvp_parser.add_argument("--target-snapshot-interval-s", type=float, metavar="SECONDS",
                            help="호스트 수집기에 지정한 대상 Pod 조회 간격(초)")
    mvp_parser.add_argument(
        "--target-pod-route-port",
        type=int,
        metavar="PORT",
        help="승인 대상의 준비된 Pod로 직접 전달할 포트(E1). Pod 상태 또는 호스트 snapshot 필요",
    )
    mvp_parser.add_argument(
        "--kube-context",
        metavar="NAME",
        help=(
            "Cilium 정책·대상 Pod 조회에 명시할 Kubernetes context. 생략하면 대상 등록의 "
            "kubernetes.context. Kubernetes 기능 사용 시 필수. 대상 등록과 다르면 시작하지 않음"
        ),
    )


def _add_fair_queue_arguments(mvp_parser):
    for flag, kwargs in (
        ("--fair-queue-wait", {"type": float, "default": MVPConfig.fair_queue_wait_s, "metavar": "SECONDS"}),
        ("--fair-queue-max-waiting", {"type": int, "default": MVPConfig.fair_queue_max_waiting, "metavar": "N"}),
        ("--engine-audit-dir", {"metavar": "PATH", "help": "엔진 감사 플러그인 JSONL 디렉터리 또는 파일(기본 꺼짐)"}),
    ):
        mvp_parser.add_argument(flag, **kwargs)


def _add_arguments_2(mvp_parser):
    mvp_parser.add_argument(
        "--target-stale-grace-s",
        type=float,
        default=MVPConfig.target_stale_grace_s,
        metavar="SECONDS",
        help="직전 정상 대상 Pod 스냅숏으로 요청을 처리할 수 있는 유예 시간(기본 600초)",
    )
    mvp_parser.add_argument(
        "--auth-config",
        metavar="PATH",
        help="인증 설정(runtime-auth/1.0). serve 명령에서는 추론 인증이 필수이며, mvp 명령에서는 생략 시 인증 미적용",
    )
    mvp_parser.add_argument(
        "--require-client-auth",
        action="store_true",
        help=f"운영 설치에서 추론 인증 필수. 기본 인증 파일: {DEFAULT_PRODUCTION_AUTH_CONFIG}",
    )
    mvp_parser.add_argument("--baseline", metavar="PATH")
    mvp_parser.add_argument("--manifest", metavar="PATH")
    mvp_parser.add_argument("--collector-interval", type=float, default=MVPConfig.collector_interval_s, metavar="SECONDS")
    for flag, asset_option in (
        ("--asset-manifest", {"metavar": "PATH"}),
        ("--asset-report", {"metavar": "PATH", "help": "엔진 노드가 점검해 전송한 결과 파일(분리 배치). --asset-manifest 필요"}),
        ("--asset-interval", {"type": float, "default": 60.0, "metavar": "SECONDS"}),
    ):
        mvp_parser.add_argument(flag, **asset_option)
    mvp_parser.add_argument("--retention-max-age-days", type=float, default=MVPConfig.retention_max_age_days, metavar="DAYS")
    mvp_parser.add_argument("--retention-max-bytes", type=int, default=MVPConfig.retention_max_bytes, metavar="BYTES")
    mvp_parser.add_argument("--retention-interval", type=float, default=MVPConfig.retention_interval_s, metavar="SECONDS")
    mvp_parser.add_argument(
        "--retention-enforce",
        action=argparse.BooleanOptionalAction,
        default=MVPConfig.retention_enforce,
        help="보존 한도를 넘은 기록을 삭제(기본 켬). 증거 보존은 retention hold로 지정",
    )
    mvp_parser.add_argument("--retention-hold", metavar="PATH", help="삭제하지 않을 실행·요청 ID 목록")
    if demo:
        mvp_parser.add_argument("--lab-report", metavar="PATH")
    else:
        mvp_parser.set_defaults(lab_report=None)
    mvp_parser.add_argument("--cache-observation", metavar="PATH")
    mvp_parser.add_argument("--cache-observation-reader-gid", type=int)
    mvp_parser.add_argument("--cache-observation-producer-sha256")
    mvp_parser.add_argument("--cache-observation-binding-sha256")
    mvp_parser.add_argument("--native-receipt-feed", metavar="PATH")
    mvp_parser.add_argument("--native-receipt-reader-gid", type=int)
    mvp_parser.add_argument("--native-receipt-producer-sha256")
    mvp_parser.add_argument("--tetragon-state", metavar="PATH", help="호스트에서 수집한 Tetragon 정책·시험 상태 JSON")
    mvp_parser.add_argument(
        "--gpu-state", metavar="PATH", help="호스트 수집기가 쓴 GPU 사용률·메모리·온도 공개 상태 JSON"
    )
    mvp_parser.add_argument(
        "--engine-receipts",
        metavar="PATH",
        help="선택: 엔진 로그에서 요청 ID만 추출한 공개 JSON(tools.engine_receipts)",
    )
    mvp_parser.add_argument(
        "--tetragon-identities", metavar="PATH", help="노드에서 확인한 Tetragon 프로세스·컨테이너 식별 자료"
    )
    mvp_parser.add_argument(
        "--observation-feed",
        action="append",
        default=[],
        type=_observation_feed,
        metavar="KIND=PATH",
    )
    mvp_parser.add_argument(
        "--observation-heartbeat",
        action="append",
        default=[],
        type=_observation_feed,
        metavar="KIND=PATH",
    )
    mvp_parser.add_argument("--observation-origin", choices=("synthetic", "real"), default=MVPConfig.observation_origin)
    mvp_parser.add_argument("--observation-environment", metavar="NAME")
    mvp_parser.add_argument("--observation-run-id", metavar="ID")
    mvp_parser.add_argument("--observation-intent", metavar="PATH")
    mvp_parser.add_argument("--cilium-policy-status", action="store_true")
    mvp_parser.add_argument("--collector-stale-after", type=float, default=MVPConfig.collector_stale_after_s, metavar="SECONDS")


def _check_conflicts(args, parser):
    if demo is None:
        if args.command == "mvp":
            parser.error("development Gateway command is unavailable in the customer build")
        if args.lab_report is not None:
            parser.error("development report is unavailable in the customer build")
    if args.command == "serve" and (args.policy_bundle is None or args.backend == "mock"):
        parser.error("serve requires a policy bundle and a vLLM or SGLang backend")
    if args.policy_bundle is not None:
        conflicts = [
            option
            for option, value in (
                ("--policy", args.policy),
                ("--policy-approvals", args.policy_approvals),
                ("--target", args.target),
                ("--observation-exceptions", args.observation_exceptions),
                ("--observation-intent", args.observation_intent),
            )
            if value is not None
        ]
        if conflicts:
            parser.error("--policy-bundle은 다음 명시 옵션과 함께 쓸 수 없습니다: " + ", ".join(conflicts))


def _options_from_args(args):
    snapshot_interval = args.target_snapshot_interval_s
    if args.target_pod_snapshot and snapshot_interval is None:
        snapshot_interval = DEFAULT_TARGET_INTERVAL_S
    options = {
        "policy_path": args.policy or "examples/mvp/policy.json",
        "gateway_port": args.gateway_port,
        "inference_port": getattr(args, "inference_port", None),
        "inference_tls_cert": getattr(args, "inference_tls_cert", None),
        "inference_tls_key": getattr(args, "inference_tls_key", None),
        "engine_port": args.engine_port,
        "backend": args.backend,
        "backend_config_path": args.backend_config,
        "relay_timeout_s": args.relay_timeout,
        "stream_idle_timeout_s": args.stream_idle_timeout,
        "stream_liveness_interval_s": args.stream_liveness_interval_s,
        "request_deadline_s": args.request_deadline,
        "max_concurrent_requests": args.max_concurrency,
        "fair_queue_wait_s": args.fair_queue_wait,
        "fair_queue_max_waiting": args.fair_queue_max_waiting,
        "max_connections": args.max_connections,
        "request_header_timeout_s": args.request_header_timeout,
        "request_body_timeout_s": args.request_body_timeout,
        "revocations_path": args.revocations,
        "policy_approvals_path": args.policy_approvals,
        "baseline_path": args.baseline,
        "manifest_path": args.manifest,
        "collector_interval_s": args.collector_interval,
        "collector_stale_after_s": args.collector_stale_after,
        "target_stale_grace_s": args.target_stale_grace_s,
        "asset_manifest_path": args.asset_manifest,
        "asset_report_path": args.asset_report,
        "asset_interval_s": args.asset_interval,
        "retention_max_age_days": args.retention_max_age_days,
        "retention_max_bytes": args.retention_max_bytes,
        "retention_interval_s": args.retention_interval,
        "retention_enforce": args.retention_enforce,
        "retention_hold_path": args.retention_hold,
        "environment": args.environment,
        "run_id": args.run_id,
        "lab_report_path": args.lab_report,
        "cache_observation_path": args.cache_observation,
        "cache_observation_reader_gid": args.cache_observation_reader_gid,
        "cache_observation_producer_sha256": args.cache_observation_producer_sha256,
        "cache_observation_binding_sha256": args.cache_observation_binding_sha256,
        "native_receipt_feed_path": args.native_receipt_feed,
        "native_receipt_reader_gid": args.native_receipt_reader_gid,
        "native_receipt_producer_sha256": args.native_receipt_producer_sha256,
        "tetragon_state_path": args.tetragon_state,
        "gpu_state_path": args.gpu_state,
        "engine_receipts_path": args.engine_receipts,
        "tetragon_identities_path": args.tetragon_identities,
        "observation_feeds": tuple(args.observation_feed),
        "observation_heartbeats": tuple(args.observation_heartbeat),
        "observation_origin": args.observation_origin,
        "observation_environment": args.observation_environment,
        "observation_run_id": args.observation_run_id,
        "observation_intent_path": args.observation_intent,
        "cilium_policy_status": args.cilium_policy_status,
        "auth_config_path": args.auth_config,
        "require_client_auth": args.require_client_auth or args.command == "serve",
        "target_path": args.target,
        "observation_exceptions_path": args.observation_exceptions,
        "observation_timeline_path": args.observation_timeline,
        "target_pod_status": args.target_pod_status,
        "target_pod_snapshot": args.target_pod_snapshot,
        "target_snapshot_interval_s": snapshot_interval,
        "target_pod_route_port": args.target_pod_route_port,
        "kube_context": args.kube_context,
        "engine_audit_dir": args.engine_audit_dir,
    }
    if hasattr(args, "cilium_timeout_s"):
        options["cilium_timeout_s"] = args.cilium_timeout_s
    return options


def run(args, parser) -> int:
    from serving_runtime.gateway.app import run
    from serving_runtime.policy.policy_bundle import verify_policy_bundle

    _check_conflicts(args, parser)
    try:
        options = _options_from_args(args)
        if args.policy_bundle is not None:
            bundle = verify_policy_bundle(args.policy_bundle)
        if args.data_dir is not None:
            options["data_dir"] = args.data_dir
        if args.policy_bundle is None:
            run(MVPConfig(**options))
        else:
            with bundle.materialized_files() as role_paths:
                bundle_options, bundle_status = bundle.mvp_options(tuple(args.observation_feed), role_paths=role_paths)
                options.update(bundle_options)
                options["policy_bundle"] = bundle_status
                run(MVPConfig(**options))
    except (OSError, ValueError) as error:
        print(f"MVP 실행 실패: {error}", file=sys.stderr)
        return 1
    return 0
