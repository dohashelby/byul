"""Read-only cluster checks before installing BYUL Runtime."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import subprocess

from ..common.kube_context import validate_kube_context
from ..common.node_capacity import ready_gpu_counts


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    feature: str
    reason: str


def add_parser(commands):
    parser = commands.add_parser("install-preflight", help="설치 전 클러스터·GPU·추가 구성요소 점검")
    parser.add_argument("--context", required=True, type=validate_kube_context, help="검토한 Kubernetes context")
    parser.add_argument("--kubeconfig", required=True, type=Path, help="검토한 읽기용 kubeconfig")
    parser.add_argument("--profile", required=True, choices=("E0", "E1", "E2"))
    parser.add_argument("--node-selector", help="배포 대상 노드의 Kubernetes label selector")
    parser.add_argument("--cilium-namespace", default="kube-system")
    parser.add_argument("--tetragon-namespace", default="kube-system")
    parser.add_argument("--json", action="store_true")
    return parser


def _read(base, args):
    try:
        result = subprocess.run(
            [*base, "get", *args, "--ignore-not-found=true", "-o", "json"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
        if result.returncode:
            return None
        data = json.loads(result.stdout) if result.stdout.strip() else {}
        return data if isinstance(data, dict) else None
    except (OSError, subprocess.TimeoutExpired, ValueError, RecursionError):
        return None


def _node_check(document, profile):
    feature = "엔진 추론 및 " + profile + " 배치"
    try:
        counts = ready_gpu_counts(document, schedulable_only=True) if document is not None else None
    except ValueError:
        counts = None
    if counts is None:
        return Check("node_gpu", "unknown", feature, "노드·GPU 조회 실패 또는 응답 형식 오류")
    minimum_nodes, gpu_per_node = {"E0": (1, 1), "E1": (2, 1), "E2": (1, 2)}[profile]
    reason = (
        f"스케줄링 가능 Ready 노드 {len(counts)}개(최소 {minimum_nodes}개), "
        f"단일 노드 최대 할당 가능 GPU {max(counts, default=0)}장(최소 {gpu_per_node}장)"
    )
    ready = len(counts) >= minimum_nodes and max(counts, default=0) >= gpu_per_node
    return Check("node_gpu", "ok" if ready else "fail", feature, reason)


def _crd_check(document, name, feature):
    if document is None:
        return Check(name, "unknown", feature, "정책 API 등록 상태 조회 실패")
    if not document:
        return Check(name, "fail", feature, "필수 정책 API 미설치")
    status = document.get("status")
    conditions = status.get("conditions") if isinstance(status, dict) else None
    if not isinstance(conditions, list) or any(not isinstance(condition, dict) for condition in conditions):
        return Check(name, "unknown", feature, "정책 API 상태 응답 형식 오류")
    established = next((c.get("status") for c in conditions if c.get("type") == "Established"), None)
    if established == "True":
        return Check(name, "ok", feature, "필수 정책 API 등록 완료")
    if established == "False" or established is None:
        return Check(name, "fail", feature, "필수 정책 API 등록 미완료")
    return Check(name, "unknown", feature, "필수 정책 API 등록 상태 미확인")


def _daemonset_check(document, name, feature):
    if document is None:
        return Check(name, "unknown", feature, "DaemonSet 조회 실패")
    if not document:
        return Check(name, "fail", feature, "필수 DaemonSet 미설치")
    status = document.get("status")
    metadata = document.get("metadata")
    if not isinstance(status, dict) or not isinstance(metadata, dict):
        return Check(name, "unknown", feature, "DaemonSet 상태 응답 형식 오류")
    generation = metadata.get("generation")
    observed = status.get("observedGeneration", 0)
    desired = status.get("desiredNumberScheduled")
    available = status.get("numberAvailable", 0)
    updated = status.get("updatedNumberScheduled", 0)
    if any(type(value) is not int or value < 0 for value in (generation, observed, desired, available, updated)):
        return Check(name, "unknown", feature, "DaemonSet 상태 응답 형식 오류")
    ready = generation == observed and desired > 0 and available == updated == desired
    reason = f"예정 {desired}, 사용 가능 {available}, 최신 {updated}"
    if generation != observed:
        reason += ", 배포 변경 반영 대기"
    return Check(name, "ok" if ready else "fail", feature, reason)


def run(args, parser):
    if os.geteuid() == 0:
        parser.error("검토한 읽기용 kubeconfig를 사용해 일반 사용자 권한으로 실행하세요.")
    try:
        kubeconfig = args.kubeconfig.resolve(strict=True)
        if not kubeconfig.is_file() or not os.access(kubeconfig, os.R_OK):
            raise OSError
    except (OSError, RuntimeError):
        parser.error("지정한 kubeconfig를 읽을 수 없습니다.")
    base = [
        "kubectl",
        f"--kubeconfig={kubeconfig}",
        f"--context={args.context}",
        "--request-timeout=8s",
    ]
    nodes = ["nodes"]
    if args.node_selector is not None:
        if not args.node_selector.strip():
            parser.error("노드 선택자를 지정하거나 옵션을 생략하세요.")
        nodes.append(f"--selector={args.node_selector}")
    checks = [_node_check(_read(base, nodes), args.profile)]
    for component, namespace, crd, feature in (
        ("cilium", args.cilium_namespace, "ciliumnetworkpolicies.cilium.io", "Cilium 통신 차단"),
        ("tetragon", args.tetragon_namespace, "tracingpoliciesnamespaced.cilium.io", "Tetragon 엔진 행위 관측"),
    ):
        checks.append(_crd_check(_read(base, ["crd", crd]), component + "_policy_api", feature))
        checks.append(
            _daemonset_check(
                _read(base, [f"daemonset/{component}", f"--namespace={namespace}"]), component + "_daemonset", feature
            )
        )
    status = next((state for state in ("fail", "unknown") if any(c.status == state for c in checks)), "ok")
    if args.json:
        print(json.dumps(
            {"profile": args.profile, "status": status, "checks": [asdict(c) for c in checks]},
            ensure_ascii=False,
        ))
    else:
        print(f"{args.profile} 설치 전 클러스터 점검 | {status}")
        for check in checks:
            print(f"{check.name} | {check.status} | {check.feature} | {check.reason}")
    return {"ok": 0, "fail": 1, "unknown": 2}[status]
