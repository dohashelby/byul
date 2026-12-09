"""팩·registry·기존 실험 기록으로 77행의 구현/실험 추적표를 재생성한다.

엔진이나 테스트를 실행하지 않는다. 과거 실측을 현재 팩의 실측으로 승격하지 않는다.
예: uv run python -m tools.checklist_status --check
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import csv
import difflib
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

import yaml


ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = Path("docs/checklist_validation_status.csv")
MD_PATH = Path("docs/CHECKLIST_VALIDATION_STATUS.md")
FIELDS = (
    "check_id", "area", "question", "pack_revision", "check_revision", "retired",
    "policy_keys", "executor", "judge", "real_executor_registered", "supported_implementations", "judge_registered",
    "implementation", "historical_grade", "grade_uncertainty", "experiment_group", "priority",
    "windows_cpu_status", "current_pack_actual_status", "required_observations",
    "normal_case", "violation_case", "missing_case", "unsupported_case", "reuse_candidate",
    "next_experiment", "prerequisites", "team_decisions", "historical_verification",
    "historical_pack_revisions", "historical_evidence_refs", "remaining_scope",
    "gpu_runs", "phase1_owner", "phase1_state", "phase1_note",
    "m15_baseline_version", "m15_baseline_status", "m15_baseline_result_ref", "m15_baseline_evidence_ref",
    "m15_candidate_version", "m15_candidate_status", "m15_candidate_result_ref", "m15_candidate_evidence_ref",
    "m15_comparison", "m15_functional_comparison",
    "m15_baseline_security", "m15_baseline_functional", "m15_baseline_performance",
    "m15_baseline_verification_level", "m15_baseline_abort_reason",
    "m15_candidate_security", "m15_candidate_functional", "m15_candidate_performance",
    "m15_candidate_verification_level", "m15_candidate_abort_reason", "m15_not_selected_reason",
)
GROUPS = {
    "approval_workflow": "SUPPLY_APPROVAL", "supply_integrity": "SUPPLY_APPROVAL",
    "code_load_control": "SUPPLY_APPROVAL", "http_boundary": "ACCESS_AUTHORIZATION",
    "object_authz": "ACCESS_AUTHORIZATION", "input_validation": "INPUT_RESPONSE",
    "response_content": "INPUT_RESPONSE", "request_attribution": "INPUT_RESPONSE",
    "request_lifecycle": "INPUT_RESPONSE", "cache_isolation": "CACHE_IDENTITY",
    "log_analysis": "LOG_OBSERVABILITY", "record_access": "LOG_OBSERVABILITY",
    "record_integrity": "LOG_OBSERVABILITY", "telemetry_policy": "LOG_OBSERVABILITY",
    "fault_injection": "LIFECYCLE_RECOVERY", "lifecycle_transition": "LIFECYCLE_RECOVERY",
    "load_resource": "LIFECYCLE_RECOVERY",
}
# 제품 경로로 세는 구현. reference-cpu·source-cpu 같은 CPU 전용 구현은 표시만 하고 세지 않는다.
PRODUCT_IMPLEMENTATIONS = {"real", "kubernetes"}
REUSE = {
    "http_boundary": "direct_route / role_route: endpoint·신원·최종 소비 관측의 재사용 범위 검토",
    "object_authz": "HTTP probe 재사용 후보; 객체 소유권·신뢰 신원 관측 추가 필요",
    "input_validation": "input_validation / sampling_validation / template_validation 관측 비교",
    "response_content": "response_content의 합성 표식·필드 수집 재사용 후보",
    "request_attribution": "request_binding 입력 관측 재사용 후보; 독립 출력 귀속은 별도",
    "log_analysis": "log_analysis / log_integrity 수집 경로·완결성 재사용 후보",
    "record_integrity": "기존 해시·로그 수집 재사용 후보; 대상 저장소 권한은 별도",
    "container_config": "container_config / credential_exposure의 프로세스·mount 관측 비교",
    "credential_lifecycle": "credential_exposure의 전달 관측 재사용 후보; 회전·만료 효과는 별도",
    "fault_injection": "sandbox 기동·실패·정리 관측 재사용 후보; 대상 엔진의 접수 gate는 별도",
    "lifecycle_transition": "sandbox 상태·정상 대조 재사용 후보; 전환 세대·복구는 별도",
    "supply_integrity": "model_manifest·model_inventory 재사용 후보; 실제 소비 파일은 별도 계측",
    "approval_workflow": "기존 정책·수동 증거 경로; 실제 기업 권한 집행점은 별도",
    "cache_isolation": "REQ-15/16 수동 계약; 실제 캐시 격리 실행기로 간주하지 않음",
}

# 1단계 분담(2026-11-04 사용자 지시, DECISIONS.md): 실행기 파일 소유로 나눈다. 나머지 실행기는 GPU 담당.
DEV1_EXECUTORS = frozenset({
    "engine_sensor", "direct_route", "role_route", "route_record", "forwarded_identity", "stored_responses",
    "request_binding", "response_content", "boundary_egress", "credential_revocation", "session_revocation",
    "required_event_record", "record_access", "log_integrity",
})
PHASE1_FILES = {"dev-1": Path("docs/phase1/dev-1.yaml"), "gpu": Path("docs/phase1/gpu.yaml")}
PHASE1_STATES = frozenset({
    "DONE", "CPU_DEVELOPMENT_REMAINING", "GPU_CONFIRMATION_ONLY", "MEASUREMENT_REMAINING", "ENTERPRISE_INPUT_WAITING",
    # 사용자 결정으로 대상 구성(BYUL runtime Gateway)에서 적용 조건이 성립하지 않는 조건부 점검. 판정 PASS가 아니다.
    "NOT_APPLICABLE_IN_TARGET",
})
# 현행 팩(32)의 GPU 실행 공개 요약. 원 bundle이 아니며 Ref·판정만 옮긴다. 요약에 팩 Ref가 없는 기록은
# 해당 문서가 밝힌 팩 revision을 적고(declared_pack_revision), 팩 Ref가 있으면 그 값을 읽는다.
GPU_A_GLOB = "docs/evidence/gpu-a-*.json"  # byul-gpu-a-check-summary/1, gpu-a README 기준 PACK32
GPU_B_GLOB = "docs/gpu-b/*.json"  # byul-independent-GPU-public-summary/1, refs에 PACK Ref
GPU_FIRST = Path("docs/gpu-completion/20261102/GPU_RESULTS.json")  # 11-02 인계 요약 기준 PACK32 9묶음
M15_SUMMARY = Path("docs/evidence/gpu-paired-m15.json")
GPU_STATUS_ORDER = (
    "GPU_PARTIAL_MEASURED", "GPU_PARTIAL_EXAMPLE", "GPU_COMPONENT_DECLARED_ONLY", "GPU_ATTEMPTED_NOT_COLLECTED",
)


def registry_keys(path: Path, variable: str) -> set[str]:
    """등록 함수나 실행기를 호출하지 않고 실제 registry의 정적 키만 읽는다."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == variable:
            if not isinstance(node.value, ast.Dict) or any(not isinstance(k, ast.Constant) or not isinstance(k.value, str) for k in node.value.keys):
                raise ValueError(f"registry_keys_not_literal:{variable}")
            keys = [k.value for k in node.value.keys]
            if len(keys) != len(set(keys)):
                raise ValueError(f"duplicate_registry_key:{variable}")
            return set(keys)
    raise ValueError(f"registry_not_found:{variable}")


def supported_implementations(executor: str, executor_keys: set[str]) -> list[str]:
    """이 실행기 이름으로 등록된 구현. 공용 fake 대역은 지원 구현으로 세지 않는다."""
    prefix = executor + ":"
    return sorted(key[len(prefix):] for key in executor_keys if executor and key.startswith(prefix))


def _check_records(value):
    if isinstance(value, dict):
        if "check_id" in value and ("actual" in value or "verdicts" in value):
            yield value
        for child in value.values():
            yield from _check_records(child)
    elif isinstance(value, list):
        for child in value:
            yield from _check_records(child)


def historical_evidence(root: Path) -> dict[str, list[dict]]:
    """실제 CPU 이력이 명시된 세 선별 기록만 읽는다. 설치본/합성 기록은 실측이 아니다."""
    sources = (
        ("automation-phase1-20261023.json", ("pack_ref",), ("matrix", "all_eight")),
        ("automation-phase2-20261023.json", ("provenance", "pack"), ("actual_cpu_runs", "preserved_first_actual_attempt", "preserved_second_actual_attempt")),
        ("automation-phase3-20261023.json", ("integration", "pack"), ("attempts",)),
    )
    result: dict[str, list[dict]] = {}
    for filename, pack_path, branches in sources:
        path = root / "docs/evidence" / filename
        data = json.loads(path.read_text(encoding="utf-8"))
        pack = data
        for key in pack_path:
            pack = pack[key]
        for branch in branches:
            for record in _check_records(data.get(branch)):
                selected = {"source": f"docs/evidence/{filename}", "branch": branch, "pack": pack}
                for key in ("evidence_ref", "result_ref", "verification_level"):
                    if record.get(key) is not None:
                        selected[key] = record[key]
                selected["verdicts"] = record.get("verdicts", record.get("actual"))
                bucket = result.setdefault(record["check_id"], [])
                if selected not in bucket:
                    bucket.append(selected)
    return result


def _ref(item: dict | None) -> str:
    if not item:
        return ""
    sha = item.get("sha256") or item.get("content_sha256") or ""
    return f"{item['id']}@{item['revision']}:{sha}"


def _run_status(*, completed: bool, verification: str | None, manual: bool) -> str:
    """한 GPU 실행 기록의 상태. 어떤 기록도 원 질문 전체 완료로 올리지 않는다."""
    if not completed:
        return "GPU_ATTEMPTED_NOT_COLLECTED"
    if manual or verification == "DECLARED":
        return "GPU_COMPONENT_DECLARED_ONLY"
    if verification == "MEASURED":
        return "GPU_PARTIAL_MEASURED"
    return "GPU_PARTIAL_EXAMPLE"


def _m15_runs(path: Path, pack_root: Path, current_checks: dict[str, str]):
    data = json.loads(path.read_text(encoding="utf-8"))
    if (data["schema"] != "byul-paired-gpu-check-summary/1" or data["run"] != "M15"
            or data["pack_ref"]["id"] != "PACK-BASELINE" or set(data["releases"]) != {"baseline", "candidate"}):
        raise ValueError("m15_summary_scope")
    for check_id, check in data["checks"].items():
        source_sha = check["check_sha256"]
        current_definition = (current_checks.get(check_id) == source_sha
                              and sha256((pack_root / "checks" / f"{check_id}.yaml").read_bytes()).hexdigest() == source_sha)
        not_selected = check.get("not_selected_reason")
        if not_selected is not None and (not_selected != "POLICY_SCOPE"
                                         or set(check) != {"check_revision", "check_sha256", "not_selected_reason"}):
            raise ValueError(f"m15_unselected_evidence:{check_id}")
        for side in ("baseline", "candidate"):
            source = {} if not_selected is not None else check[side]
            execution_status = "TP2_NOT_SELECTED" if not_selected is not None else source["execution_status"]
            verification = source.get("verification_level")
            if execution_status == "COMPLETED":
                if (verification not in {"MEASURED", "DECLARED", "EXAMPLE"}
                        or verification == "MEASURED" and source["evidence_origin"] != "MEASURED"):
                    raise ValueError(f"m15_completed_verification:{check_id}/{side}")
                status = _run_status(completed=True, verification=verification, manual=False)
            else:
                if not_selected is None and (execution_status != "NOT_RUN" or verification is not None
                                             or source["evidence_origin"] == "MEASURED"):
                    raise ValueError(f"m15_unfinished_verification:{check_id}/{side}")
                status = execution_status
            if not_selected is None:
                reason = source["abort_reason"]
                if ((execution_status == "NOT_RUN" and (not isinstance(reason, str) or not reason))
                        or (execution_status == "COMPLETED" and reason is not None)):
                    raise ValueError(f"m15_abort_reason:{check_id}/{side}")
            yield check_id, {
                "source": M15_SUMMARY.as_posix(), "run": data["run"], "pack_revision": data["pack_ref"]["revision"],
                "check_revision": check["check_revision"], "current_definition": current_definition,
                "side": side, "engine": data["releases"][side]["engine"],
                "version": data["releases"][side]["version"], "status": status, "execution_status": execution_status,
                "verification_level": verification, "data_origin": source.get("evidence_origin"),
                "abort_reason": source.get("abort_reason"),
                "result_origin": source.get("result_origin"), "verdicts": source.get("verdicts"),
                "security_failure_tags": source.get("security_failure_tags", []),
                "security_reason_tags": source.get("security_reason_tags", []),
                "comparison": check.get("comparison"), "functional_comparison": check.get("functional_comparison"),
                "not_selected_reason": not_selected, "report_ref": _ref(data["report_ref"]),
                "result_ref": _ref(source.get("result_ref")), "evidence_ref": _ref(source.get("evidence_ref")),
            }


def gpu_runs(root: Path) -> dict[str, list[dict]]:
    """현행 팩 GPU 실행 공개 요약을 점검별로 모은다. 형식이 다르면 조용히 건너뛰지 않고 거부한다."""
    result: dict[str, list[dict]] = {}
    pack_root = root / 'packs/PACK-BASELINE'
    current = (yaml.safe_load((pack_root / 'pack.yaml').read_text()) if (pack_root / 'pack.yaml').is_file()
               else {'revision': None, 'files_sha256': []})
    current_revision = current['revision']
    current_checks = {f['path'].removeprefix('checks/').removesuffix('.yaml'): f['sha256']
                      for f in current['files_sha256'] if f['path'].startswith('checks/')}
    index_path = root / 'reference/pack-definitions/PACK-BASELINE.json'
    historical = json.loads(index_path.read_text())['revisions'] if index_path.exists() else {}

    def add(check_id: str, record: dict) -> None:
        revision = record['pack_revision']
        if current_revision is None:
            raise ValueError('gpu_run_not_current_pack:' + record['source'])
        old_checks = current_checks if revision == current_revision else historical.get(str(revision), {}).get('checks', {})
        # An unavailable historical definition remains unverified, never current.
        record['current_definition'] = (check_id in current_checks and old_checks.get(check_id) == current_checks[check_id])
        result.setdefault(check_id, []).append(record)

    for path in sorted(root.glob(GPU_A_GLOB), key=lambda path: path.as_posix()):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema") != "byul-gpu-a-check-summary/1":
            raise ValueError(f"gpu_a_schema:{path.name}")
        for run in data["runs"]:
            manual = run["evidence_kind"] == "manual_native_component"
            if run["evidence_kind"] not in {"automated", "manual_native_component"}:
                raise ValueError(f"gpu_a_evidence_kind:{path.name}")
            if len(run["results"]) != len(run["evidence"]):
                raise ValueError(f"gpu_a_result_evidence_count:{path.name}")
            for res, evd in zip(run["results"], run["evidence"], strict=True):
                status = (evd.get("execution") or {}).get("status")
                add(res["check_id"], {
                    "source": path.relative_to(root).as_posix(), "run": run["run"],
                    "pack_revision": (run.get("pack_ref") or {}).get("revision", 32),
                    "status": _run_status(completed=status == "COMPLETED", verification=res.get("verification_level"), manual=manual),
                    "verification_level": res.get("verification_level"), "data_origin": res.get("data_origin"),
                    "verdicts": res["verdicts"], "result_ref": _ref(res), "evidence_ref": _ref(evd),
                })
    for path in sorted(root.glob(GPU_B_GLOB), key=lambda path: path.as_posix()):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema") != "byul-independent-GPU-public-summary/1":
            raise ValueError(f"gpu_b_schema:{path.name}")
        for run in data["runs"]:
            refs = {r["kind"]: r for r in run["refs"]}
            if run.get("whole_question_complete") is not False:
                raise ValueError(f"gpu_b_whole_question_flag:{path.name}")
            add(run["check_id"], {
                "source": path.relative_to(root).as_posix(), "run": run["episode"],
                "pack_revision": refs["PACK"]["revision"],
                "status": _run_status(completed=run["EVD_status"] == "COMPLETED", verification=run.get("verification_level"), manual=False),
                "verification_level": run.get("verification_level"), "data_origin": run["EVD_origin"],
                "verdicts": run["verdicts"], "result_ref": _ref(refs.get("RES")), "evidence_ref": _ref(refs.get("EVD")),
            })
    path = root / GPU_FIRST
    if path.exists():
        for run in json.loads(path.read_text(encoding="utf-8")):
            origin = run["origin"]
            add(run["check_id"], {
                "source": GPU_FIRST.as_posix(), "run": run["stage"], "pack_revision": 32,
                "status": _run_status(completed=run["execution"]["status"] == "COMPLETED",
                                      verification="MEASURED" if origin == "MEASURED" else origin, manual=False),
                "verification_level": origin if origin == "MEASURED" else None, "data_origin": origin,
                "verdicts": run["verdicts"], "result_ref": _ref(run["result_ref"]), "evidence_ref": _ref(run["evidence_ref"]),
            })
    path = root / M15_SUMMARY
    if path.exists():
        for check_id, record in _m15_runs(path, pack_root, current_checks):
            result.setdefault(check_id, []).append(record)
    return result


def gpu_status(runs: list[dict]) -> str:
    """가장 강한 실행 상태. GPU 기록이 없으면 기존 값(DEFERRED_NOT_MEASURED)을 유지한다."""
    found = {r["status"] for r in runs if r.get("current_definition", True)}
    return next((s for s in GPU_STATUS_ORDER if s in found), "DEFERRED_NOT_MEASURED")


def phase1_owner(check: dict) -> str:
    if check.get("retired"):
        return ""
    return "dev-1" if (check.get("executor") or "") in DEV1_EXECUTORS else "gpu"


def load_phase1(root: Path) -> dict[str, dict]:
    """담당별 1단계 상태 파일. 각 담당은 자기 파일만 고친다."""
    states: dict[str, dict] = {}
    for owner, relative in PHASE1_FILES.items():
        path = root / relative
        if not path.exists():
            continue
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if data.get("owner") != owner:
            raise ValueError(f"phase1_owner_mismatch:{relative.as_posix()}")
        for check_id, item in (data.get("checks") or {}).items():
            if check_id in states:
                raise ValueError(f"phase1_duplicate:{check_id}")
            if item.get("state") not in PHASE1_STATES:
                raise ValueError(f"phase1_state:{check_id}")
            states[check_id] = {"owner": owner, "state": item["state"], "note": item.get("note", "")}
    return states


def _indexed(rows: list[dict], key: str, label: str) -> dict[str, dict]:
    ids = [row[key] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate_{label}_id")
    return dict(zip(ids, rows, strict=True))


def build_rows(checks: list[dict], matrix: list[dict], *, pack_revision: int,
               executor_keys: set[str], judge_keys: set[str], evidence: dict[str, list[dict]],
               gpu: dict[str, list[dict]] | None = None, phase1: dict[str, dict] | None = None) -> list[dict[str, str]]:
    """원본 77행의 순서를 유지하고 구현 상태만 현재 등록에서 계산한다."""
    by_id = _indexed(checks, "id", "check")
    matrix_by_id = _indexed(matrix, "id", "matrix")
    if set(by_id) != set(matrix_by_id):
        raise ValueError("matrix_check_ids_differ")
    gpu = gpu or {}
    phase1 = phase1 or {}
    if set(gpu) - set(by_id) or set(phase1) - set(by_id):
        raise ValueError("gpu_or_phase1_unknown_check")
    rows = []
    for old in matrix:
        check_id = old["id"]
        check = by_id[check_id]
        executor = check.get("executor") or ""
        judge = (check.get("judge") or {}).get("plugin", "")
        real = bool(executor and f"{executor}:real" in executor_keys)
        supported = supported_implementations(executor, executor_keys)
        product = bool(set(supported) & PRODUCT_IMPLEMENTATIONS)
        judging = bool(judge and judge in judge_keys)
        params = (check.get("judge") or {}).get("params", {})
        observation_only = (product and judging and judge == "rule_table"
                            and "pass_when_all" in params and "fail_when_any" in params
                            and not params["pass_when_all"] and not params["fail_when_any"])
        policy_keys = [p["key"] for p in check.get("policy_params", [])]
        family = old["executor_kind"].split(" (")[0]
        history = evidence.get(check_id, [])
        runs = gpu.get(check_id, [])
        paired = {run["side"]: run for run in runs if run.get("source") == M15_SUMMARY.as_posix()}
        m15 = {}
        for side in ("baseline", "candidate"):
            run = paired.get(side, {})
            verdicts = run.get("verdicts") or {}
            for axis in ("security", "functional", "performance"):
                m15[f"m15_{side}_{axis}"] = verdicts.get(axis, "")
            m15[f"m15_{side}_verification_level"] = run.get("verification_level") or ""
            m15[f"m15_{side}_abort_reason"] = run.get("abort_reason") or ""
            m15.update({f"m15_{side}_version": run.get("version", ""),
                        f"m15_{side}_status": run.get("execution_status", ""),
                        f"m15_{side}_result_ref": run.get("result_ref", ""),
                        f"m15_{side}_evidence_ref": run.get("evidence_ref", "")})
        m15["m15_comparison"] = paired.get("baseline", {}).get("comparison") or ""
        m15["m15_functional_comparison"] = paired.get("baseline", {}).get("functional_comparison") or ""
        m15["m15_not_selected_reason"] = paired.get("baseline", {}).get("not_selected_reason") or ""
        owner = phase1_owner(check)
        plan = phase1.get(check_id)
        if plan and plan["owner"] != owner:
            raise ValueError(f"phase1_wrong_owner:{check_id}")
        if observation_only:
            implementation = "OBSERVATION_ONLY_NO_SECURITY_RULES"
        elif real and judging:
            implementation = "REAL_EXECUTOR_AND_JUDGE_CONNECTED"
        elif product and judging:
            implementation = "SUPPORTED_EXECUTOR_AND_JUDGE_CONNECTED"
        elif executor or judge:
            implementation = "PARTIALLY_CONNECTED"
        elif policy_keys:
            implementation = "POLICY_REGISTERED_NO_REAL_EXECUTOR"
        else:
            implementation = "NO_REAL_EXECUTOR"
        if product:
            priority = "P1_OBSERVATION_GAP"
        else:
            priority = {"A": "P2_LOCAL_FEASIBILITY_REVIEW", "B": "P3_ADDITIONAL_INFRA", "C": "P4_ENTERPRISE_ENV"}.get(old["grade"], "ENVIRONMENT_REVIEW_REQUIRED")
        observations = [o["key"] for o in check.get("required_observations", [])]
        observations += check.get("required_observations_prose", [])
        policy = check.get("policy_prose") or {}
        remaining = " / ".join(filter(None, [old.get("remaining_scope", ""), *check.get("limitations", [])]))
        rows.append({
            "check_id": check_id, "area": check["area"], "question": check["question"],
            "pack_revision": str(pack_revision), "check_revision": str(check["revision"]),
            "retired": str(bool(check.get("retired"))).lower(), "policy_keys": "; ".join(policy_keys),
            "executor": executor, "judge": judge, "real_executor_registered": str(real).lower(),
            "supported_implementations": "; ".join(supported),
            "judge_registered": str(judging).lower(), "implementation": implementation,
            "historical_grade": old["grade"], "grade_uncertainty": old["uncertain"],
            "experiment_group": GROUPS.get(family, "PLATFORM_CREDENTIAL_NETWORK"), "priority": priority,
            "windows_cpu_status": "HISTORICAL_LIMITED_PROFILE_ONLY" if history else "CURRENT_ENVIRONMENT_NOT_VERIFIED",
            "current_pack_actual_status": gpu_status(runs),
            "required_observations": "; ".join(observations),
            "normal_case": check.get("normal_control") or "정상 대조의 정책·접수 조건을 먼저 확정",
            "violation_case": "; ".join(check.get("challenge_steps", [])) + " / 판정 근거: " + (check.get("fail_criteria") or "미정"),
            "missing_case": check.get("unknown_criteria") or "필수 관측을 누락시키고 미수집·실패 전파를 확인",
            "unsupported_case": str((check.get("applies_when") or {}).get("prose", "")) + " / " + str(check.get("remaining_setup") or "지원 환경·정책 범위를 확인"),
            "reuse_candidate": REUSE.get(family, "기존 수집을 대조한 뒤 부족한 관측·새 시험 절차만 추가"),
            "next_experiment": ("관측 전용: 실제 소비의 독립 근거와 보안 판정 계약을 먼저 확정: " if observation_only else
                                "현행 정의의 정상·위반·미수집을 실제로 재확인: " if product else
                                "지원 범위·필수 관측을 확정하고 실제 정상·위반·미수집 시험 구현: ") + check["question"],
            "prerequisites": "; ".join(v for v in (old.get("new_infra"), check.get("remaining_setup")) if v),
            "team_decisions": policy.get("enterprise_decisions") or policy.get("policy_to_decide") or "",
            "historical_verification": old.get("verification_status", ""),
            "historical_pack_revisions": ";".join(str(v) for v in sorted({h["pack"]["revision"] for h in history})),
            "historical_evidence_refs": json.dumps(history, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            "remaining_scope": remaining,
            "gpu_runs": json.dumps(runs, ensure_ascii=False, sort_keys=True, separators=(",", ":")) if runs else "",
            "phase1_owner": owner,
            "phase1_state": ("RETIRED_OUT_OF_UPDATE_SCOPE" if check.get("retired") else plan["state"] if plan else "UNSET"),
            "phase1_note": plan["note"] if plan else "",
            **m15,
        })
    return rows


def load_rows(root: Path = ROOT) -> list[dict[str, str]]:
    checks = []
    for path in sorted((root / "packs/PACK-BASELINE/checks").glob("*.yaml"), key=lambda path: path.as_posix()):
        check = yaml.safe_load(path.read_text(encoding="utf-8"))
        if check["id"] != path.stem:
            raise ValueError("check_filename_id_mismatch")
        checks.append(check)
    with (root / "docs/automation_matrix.csv").open(encoding="utf-8", newline="") as stream:
        matrix = list(csv.DictReader(stream))
    pack = yaml.safe_load((root / "packs/PACK-BASELINE/pack.yaml").read_text(encoding="utf-8"))
    return build_rows(checks, matrix, pack_revision=pack["revision"],
                      executor_keys=registry_keys(root / "src/guard/executors/registry.py", "EXECUTORS"),
                      judge_keys=registry_keys(root / "src/guard/judges/registry.py", "JUDGES"),
                      evidence=historical_evidence(root), gpu=gpu_runs(root), phase1=load_phase1(root))


CONNECTED = {"REAL_EXECUTOR_AND_JUDGE_CONNECTED", "SUPPORTED_EXECUTOR_AND_JUDGE_CONNECTED"}


def render_csv(rows: list[dict[str, str]]) -> str:
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def render_markdown(rows: list[dict[str, str]]) -> str:
    real = sum(r["implementation"] in CONNECTED for r in rows)
    kubernetes_only = sum(r["implementation"] == "SUPPORTED_EXECUTOR_AND_JUDGE_CONNECTED" for r in rows)
    observation_only = sum(r["implementation"] == "OBSERVATION_ONLY_NO_SECURITY_RULES" for r in rows)
    policy = sum(bool(r["policy_keys"]) for r in rows)
    paths = sum(len(r["policy_keys"].split("; ")) for r in rows if r["policy_keys"])
    groups = Counter(r["experiment_group"] for r in rows)
    lines = ["# 체크리스트 구현·실험 추적", "", "이 문서와 CSV는 `tools/checklist_status.py`의 생성물이다. 수정할 정본은 팩·registry·기존 자동화표·명시된 선별 실험 기록이다.", "",
             f"현행 팩 revision {rows[0]['pack_revision'] if rows else '없음'}의 정의 {len(rows)}개, 정책 등록 {policy}점검/{paths}경로, 실행·보안 판정 규칙 연결 {real}개, 관측 전용 {observation_only}개, 나머지 미연결 {len(rows)-real-observation_only}개다. 연결 중 kubernetes 구현만 있는 점검 {kubernetes_only}개다. 연결 수는 실제 전체 분기 검증 완료 수가 아니다.", "",
             "- [분기별 전체 CSV](checklist_validation_status.csv): 현재 정의·필수 관측·정상/위반/미수집/지원 밖 계획·선행 조건·기업 결정·과거 EVD/RES를 연결한다.",
             "- `supported_implementations`는 registry에 등록된 구현을 그대로 표시한다. `real`과 `kubernetes`는 서로 대체하지 않고, 공용 `fake`와 CPU 전용 구현은 연결 수에 넣지 않는다.",
             "- `current_pack_actual_status`는 현행 점검 정의와 동일한 GPU 기록 중 가장 강한 수준을 표시한다. 원 질문 전체 완료는 별도 검증이 필요하다. 팩32 기록은 정의가 바뀌지 않은 점검에만 반영하고, REQ-11의 팩32 기록은 이력으로 남긴다. M15는 검증한 CheckDef 바이트가 현행 파일과 일치할 때만 반영한다. M15의 `NOT_RUN`과 TP2 미선택 행은 과거 부분 실측을 대체하지 않는다.",
             "- `GPU_PARTIAL_MEASURED`는 MEASURED 실행이 있음, `GPU_PARTIAL_EXAMPLE`은 실제 GPU 실행이지만 EXAMPLE 등급, `GPU_COMPONENT_DECLARED_ONLY`는 구성요소 직접 시험의 DECLARED 기록뿐, `GPU_ATTEMPTED_NOT_COLLECTED`는 중단 기록뿐이라는 뜻이다. `gpu_runs`에 실행별 정확 RES/EVD Ref와 판정을 그대로 남긴다.",
             "- `m15_baseline_*`와 `m15_candidate_*`는 판본별 실행 상태, 보안·기능·성능 판정, 검증 수준, 중단 사유, 결과·증거 Ref를 표시한다. TP2 미선택 행에는 `m15_not_selected_reason`에 계획의 제외 사유가 남는다. `gpu_runs`에는 EVD·RES 출처와 실패 태그도 있다. `m15_comparison`과 `m15_functional_comparison`은 공식 보고서의 비교 판정을 표시한다.",
             "- `phase1_owner`는 1단계 분담(실행기 파일 소유, `DECISIONS.md` 2026-11-04)에서 계산하고, `phase1_state`는 담당별 파일 `docs/phase1/dev-1.yaml`·`docs/phase1/gpu.yaml`에서 읽는다. 각 담당은 자기 파일만 고친다.",
             "- `historical_pack_revisions`와 EVD/RES는 구조화된 과거 CPU 선별 기록(팩17·18·19)에서만 읽는다. 팩21·22의 후속 두 이미지 결과는 원래 자동화표의 `historical_verification`·`remaining_scope`와 [실측 문서](UPDATE_VALIDATION.md)를 함께 따른다.",
             "- 공개 요약은 검증에 필요한 Ref·SHA-256·결과를 보존한다. 전체 증거 체인은 보존 원본으로 대조한다. [M15 공개 요약](evidence/gpu-paired-m15.json)",
             "- A/B/C는 과거 환경 가능성 분류다. Windows 지원 확정·현재 시험 완료·미지원의 비적용 판정으로 사용하지 않는다.",
             "- CSV의 모든 시험 계획은 아직 실행 결과가 아니다. 정상 기대값도 현행 계약의 증거 관문을 통과해야 하며, REQ-11은 출력 귀속 미검증 시 보안 UNKNOWN을 유지한다.", "",
             "- 보안 PASS·FAIL 규칙이 모두 비어 있는 관측 전용 프로파일은 실행·판정 규칙 연결 수에서 제외한다. 파일 존재·설정·API 입력 대응은 독립 worker 소비 증명이 아니며, 이런 관측만으로 보안 PASS·FAIL을 확정하지 않는다.", "",
             "| 실험 묶음 | 점검 수 |", "|---|---:|"]
    lines.extend(f"| {group} | {count} |" for group, count in sorted(groups.items()))
    actual = Counter(r["current_pack_actual_status"] for r in rows)
    lines += ["", "| 현행 팩 GPU 실행 상태 | 점검 수 |", "|---|---:|"]
    lines.extend(f"| {status} | {actual[status]} |" for status in (*GPU_STATUS_ORDER, "DEFERRED_NOT_MEASURED") if actual[status])
    owners = Counter((r["phase1_owner"] or "-", r["phase1_state"]) for r in rows)
    lines += ["", "| 1단계 담당 | 1단계 상태 | 점검 수 |", "|---|---|---:|"]
    lines.extend(f"| {owner} | {state} | {count} |" for (owner, state), count in sorted(owners.items()))
    if any(r["m15_baseline_status"] for r in rows):
        lines += ["", "## M15 공식 일괄 실행", "",
                  "| 판본 | COMPLETED | NOT_RUN | TP2 미선택 |", "|---|---:|---:|---:|"]
        for side in ("baseline", "candidate"):
            status_key = f"m15_{side}_status"
            observed = [r for r in rows if r[status_key]]
            counts = Counter(r[status_key] for r in observed)
            version = observed[0][f"m15_{side}_version"]
            lines.append(f"| {version} | {counts['COMPLETED']} | {counts['NOT_RUN']} | {counts['TP2_NOT_SELECTED']} |")
        lines += [
            "",
            "판본별 완료 25개에는 PLT-08의 같은 실행 시도 증거 투영 1개가 포함된다.",
            "",
            "비공개 인계에서 받은 M15 본 실행의 `report.json`, `evidence.zip`, `BYUL-M15-verified-69-per-release.json`을 같은 디렉터리에 둔다. 아래 명령은 ZIP을 임시 디렉터리에 복원해 RPT→RES→EVD와 아카이브의 파일 해시를 검증하고 공개 요약을 원본과 대조한다.",
            "",
            "```sh",
            "uv run python -m tools.checklist_paired_evidence --run M15 \\",
            "  --report /path/to/original/report.json --evidence-zip /path/to/original/evidence.zip \\",
            "  --comparison /path/to/original/BYUL-M15-verified-69-per-release.json \\",
            "  --check docs/evidence/gpu-paired-m15.json",
            "```",
        ]
    lines += ["", "우선순위는 연결된 점검의 관측 공백(P1), 로컬 신규 구현(P2), 추가 인프라(P3), 기업 환경(P4)이다. 기존 점검 재실증은 실행기·정의·설정·시험 자료·환경의 변경 영향이 있을 때만 해당 범위를 수행한다. 팩 revision 변경만으로 기존 5개 전체 재실증을 요구하지 않는다. 어려운 계측 하나가 독립적인 신규 점검을 모두 막지는 않는다.", "",
              "REQ-05는 최종 모델·alias·퇴역 방침, LIF-09는 대상의 부분 실패와 외부 접수 gate, OBS-04는 실제 생성·송신 관측을 먼저 확정한다. 기존 실행기 재사용 후보가 곧 해당 점검의 지원이나 실행 완료를 뜻하지 않는다.", "",
              "실험 완료 시 현재 팩·이미지 digest·모델·정책·분기별 EVD/RES·재현 명령·원본 RPT·플랫폼 계약 검증·미검증 범위를 별도 실험 기록으로 남긴 뒤 정본에 연결한다. 본 추적 도구는 엔진·네트워크·테스트를 실행하지 않는다.", "",
              "재생성: `uv run python -m tools.checklist_status`", "",
              "변경 확인: `uv run python -m tools.checklist_status --check`", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    rows = load_rows(args.root)
    outputs = {CSV_PATH: render_csv(rows), MD_PATH: render_markdown(rows)}
    stale = False
    for relative, value in outputs.items():
        path = args.root / relative
        expected = value.encode("utf-8")
        if args.check:
            if not path.exists() or path.read_bytes() != expected:
                print(f"OUT_OF_DATE {relative.as_posix()}")
                # The regeneration as a unified diff, so it can be reviewed and applied where the
                # tool is not run (CI log); the file itself is never written in --check mode.
                current = path.read_text(encoding="utf-8").splitlines(keepends=True) if path.exists() else []
                sys.stdout.writelines(difflib.unified_diff(current, value.splitlines(keepends=True),
                                                           relative.as_posix(), relative.as_posix()))
                stale = True
        else:
            path.write_bytes(expected)
    if stale:
        return 1
    print(f"checks={len(rows)} real_connected={sum(r['implementation'] == 'REAL_EXECUTOR_AND_JUDGE_CONNECTED' for r in rows)} "
          f"supported_connected={sum(r['implementation'] in CONNECTED for r in rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
