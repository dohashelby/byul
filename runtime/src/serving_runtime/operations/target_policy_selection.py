"""Prepare independent customer policy drafts from a local profile selection."""

from __future__ import annotations

from pathlib import Path
import tempfile

from serving_runtime.enforcement.intent import parse_intent
from serving_runtime.operations.bundle_input import validated_server_target
from serving_runtime.operations.bundle_tools import (
    _ID,
    _SHA,
    _bytes,
    _canonical,
    _check_no_replace,
    _fields,
    _gateway_policy_document,
    _read,
    _rename_new,
    _sha,
)
from serving_runtime.policy.policy import load_policy, require_product_gateway_profile
from serving_runtime.target.target import _parse as parse_target


SCHEMA = "runtime-target-policy-selection/1.0"
GATEWAY_FIELDS = {"allowed_models", "output_default_tokens", "output_max_tokens", "max_body_bytes"}
GATEWAY_12_FIELDS = {"profile", "max_n", "extra_fields"}


def _identifier(value, field):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"{field} ID 형식이 잘못되었습니다")
    return value


def _input(parent: Path, value, label):
    ref = _fields(value, {"path", "sha256"}, set(), label)
    if not isinstance(ref["path"], str) or not ref["path"]:
        raise ValueError(f"{label} 경로가 필요합니다")
    document = _read(parent / ref["path"])
    digest = ref["sha256"]
    if not isinstance(digest, str) or not _SHA.fullmatch(digest) or _sha(_canonical(document)) != digest:
        raise ValueError(f"{label} 정규 JSON SHA-256이 다릅니다")
    return document


def _target(environment):
    if environment.get("schema_version") not in {"byul-environment/0.1", "byul-environment/0.2"}:
        raise ValueError("저장된 BYUL 환경 판본이 필요합니다")
    target = environment["target"]
    placement = environment["deployment"]
    if placement.get("kind") != "kubernetes":
        raise ValueError("Kubernetes Gateway 대상이 필요합니다")
    engine, model = target["engine"], target["model"]
    kind = engine.get("runtime_kind")
    if kind not in {"vllm", "sglang"}:
        raise ValueError("Kubernetes 대상의 runtime_kind는 vllm 또는 sglang이어야 합니다")
    registration = {
        "schema_version": "runtime-target/1.0",
        "target_id": _identifier(target["target_ref"], "환경 대상"),
        "engine": {"kind": kind, "version": engine["version"], "image_digest": engine["image_digest"]},
        "model": {"id": model["id"], "revision": model["revision"]},
        "kubernetes": {"context": placement["kubernetes_context"], "namespace": placement["namespace"],
                       "selector": placement["engine_labels"], "container": placement["engine_container"]},
    }
    parsed = parse_target(registration)
    if parsed["image_digest"] is None:
        raise ValueError("환경 대상의 엔진 이미지 SHA-256이 필요합니다")
    return parsed, placement, registration


def _inherit_limits(common, source, limits):
    """Intersect numeric ceilings and model scope without opening any field."""
    numeric = ("output_default_tokens", "output_max_tokens", "max_body_bytes", "max_context_tokens")
    _fields(limits, set(), set(numeric) | {"allowed_models"}, "대상 상한")
    result = dict(common)
    for key in numeric:
        if key != "max_context_tokens" and (common[key] is None or source[key] is None):
            raise ValueError(f"{key}: 필수 상한이 없습니다")
        values = [doc[key] for doc in (common, source) if key in doc and doc[key] is not None]
        if any(type(value) is not int or value <= 0 for value in values):
            raise ValueError(f"{key}: 양의 정수 상한이 필요합니다")
        if key in limits:
            value = limits[key]
            if type(value) is not int or value <= 0 or (values and value > min(values)):
                raise ValueError(f"{key}: 공통 또는 대상 상한을 완화할 수 없습니다")
            result[key] = value
        elif values:
            result[key] = min(values)
    for doc in (common, source, limits):
        models = doc.get("allowed_models", [])
        if not isinstance(models, list) or not all(isinstance(m, str) and m for m in models):
            raise ValueError("허용 모델 목록 형식이 잘못되었습니다")
    shared = [m for m in common["allowed_models"] if m in source["allowed_models"]]
    if not set(limits.get("allowed_models", [])) <= set(shared):
        raise ValueError("공통 허용 모델을 확대할 수 없습니다")
    result["allowed_models"] = limits.get("allowed_models", shared)
    for key in GATEWAY_12_FIELDS | {"field_opening"}:
        if (key in common) != (key in source) or _canonical(common.get(key)) != _canonical(source.get(key)):
            raise ValueError(f"{key}: 상속 대상의 프로필과 추가 필드가 일치해야 합니다")
    return result


def _prepare_target(parent, row, profiles, common):
    _fields(row, {"target_ref", "environment", "draft"}, {"profile", "limits"}, "대상 선택")
    target_id = _identifier(row["target_ref"], "대상")
    profile = _identifier(row.get("profile", common), "프로필")
    if profile not in profiles:
        raise ValueError(f"{target_id}: 선택한 프로필이 없습니다")
    gateway = profiles[profile]
    environment = _input(parent, row["environment"], "환경")
    draft = _input(parent, row["draft"], "초안")
    target, deployment, registration = _target(environment)
    revision = environment.get("revision")
    if type(revision) is not int or revision < 1:
        raise ValueError(f"{target_id}: 저장된 환경 판본 번호가 필요합니다")
    environment_ref = {
        "id": _identifier(environment["environment_id"], "환경"),
        "revision": revision,
        "sha256": row["environment"]["sha256"],
    }
    if (
        draft.get("schema_version") != "byul-policy/0.1"
        or draft.get("status") != "DRAFT"
        or "approval" not in draft or draft["approval"] is not None
    ):
        raise ValueError(f"{target_id}: 승인 기록이 없는 DRAFT 정책이 필요합니다")
    if target_id != draft.get("target_ref") or target_id != target["target_id"] or environment_ref != draft.get("environment_ref"):
        raise ValueError(f"{target_id}: 대상 ID 또는 초안의 기준 환경 판본이 다릅니다")
    policy_id = _identifier(draft.get("policy_id"), "정책")
    runtime = _fields(draft.get("runtime"), {"gateway", "enforcement", "exec_exceptions"}, set(), "runtime")
    enforcement = runtime["enforcement"]
    if enforcement is None:
        intent = deployment.get("enforcement_intent")
    else:
        enforcement = _fields(enforcement, {"intent_schema", "intent"}, set(), "대상별 집행 설정")
        intent = enforcement["intent"]
        if enforcement["intent_schema"] != "runtime-enforcement-intent/1.1":
            raise ValueError(f"{target_id}: 고객용 대상별 집행 설정은 1.1이어야 합니다")
    if intent is not None:
        parsed_intent = parse_intent(intent)
        if parsed_intent.schema != "runtime-enforcement-intent/1.1" or parsed_intent.namespace != target["kubernetes"].namespace:
            raise ValueError(f"{target_id}: 집행 설정 스키마 또는 대상 네임스페이스가 다릅니다")
    source_gateway = _fields(runtime["gateway"], GATEWAY_FIELDS, GATEWAY_12_FIELDS | {"max_context_tokens", "field_opening"}, "초안 Gateway")
    if "limits" in row:
        if "profile" in row:
            raise ValueError("프로필 교체와 공통 상속을 동시에 지정할 수 없습니다")
        gateway = _inherit_limits(gateway, source_gateway, row["limits"])
    models, source_models = gateway["allowed_models"], source_gateway["allowed_models"]
    if (
        not isinstance(models, list) or not isinstance(source_models, list)
        or not all(isinstance(model, str) and model for model in models + source_models)
        or target["model_id"] not in models or not set(models) <= set(source_models)
    ):
        raise ValueError(f"{target_id}: 선택 정책의 허용 모델이 이 대상의 초안 범위와 다릅니다")
    schema = deployment.get("gateway_schema_version")
    server = {"schema_version": "runtime-bundle-server-values/1.0", "target": registration,
              "gateway_schema_version": schema}
    if schema != "runtime-mvp/1.1" and "gateway_cache_isolation" in deployment:
        server["gateway_cache_isolation"] = deployment["gateway_cache_isolation"]
    validated_server_target(server, gateway, target_id)
    if "field_opening" in source_gateway and schema != "runtime-mvp/1.3":
        raise ValueError("초안의 field_opening은 Gateway 정책 1.3이 필요합니다")
    if schema == "runtime-mvp/1.3" and "limits" not in row:
        # A whole profile must also retain all access constraints in a 1.3 draft.
        if _canonical(_inherit_limits(gateway, source_gateway, {})) != _canonical(gateway):
            raise ValueError(f"{target_id}: 초안의 Gateway 상한을 완화할 수 없습니다")
    _check_no_replace(gateway, f"{target_id} Gateway 프로필")
    preview = _gateway_policy_document(draft, gateway, schema, deployment, approval_ref=None)
    prepared = {**draft, "runtime": {**runtime, "gateway": gateway}}
    entry = {
        "target_ref": target_id,
        "engine": target["engine_kind"],
        "environment_ref": environment_ref,
        "source_draft_sha256": row["draft"]["sha256"],
        "profile": profile,
        "profile_sha256": _sha(_canonical(gateway)),
        "policy_id": policy_id,
        "draft_path": f"targets/{target_id}/policy.json",
        "draft_sha256": _sha(_canonical(prepared)),
    }
    return (target["kubernetes"].context, target["kubernetes"].namespace), entry, prepared, preview


def prepare_target_policies(selection: Path, output: Path) -> dict:
    selection, output = Path(selection), Path(output)
    document = _fields(_read(selection), {"schema_version", "common", "profiles", "targets"}, set(), "정책 선택")
    if document["schema_version"] != SCHEMA:
        raise ValueError("대상 정책 선택 스키마가 올바르지 않습니다")
    common = _identifier(document["common"], "공통 프로필")
    profiles, rows = document["profiles"], document["targets"]
    if not isinstance(profiles, dict) or common not in profiles or not isinstance(rows, list) or not rows:
        raise ValueError("공통 프로필과 하나 이상의 대상이 필요합니다")
    for name, rules in profiles.items():
        _identifier(name, "프로필")
        _fields(rules, GATEWAY_FIELDS, GATEWAY_12_FIELDS | {"max_context_tokens", "field_opening"}, "Gateway 프로필")
    targets = [_prepare_target(selection.parent, row, profiles, common) for row in rows]
    for name, values in (
        ("대상", [entry["target_ref"] for _, entry, _, _ in targets]),
        ("정책 ID", [entry["policy_id"] for _, entry, _, _ in targets]),
        ("Gateway 배치", [scope for scope, _, _, _ in targets]),
    ):
        if len(set(values)) != len(values):
            raise ValueError(f"중복 {name} 선택은 허용되지 않습니다")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"출력 경로가 이미 있습니다: {output}")
    index = {
        "schema_version": SCHEMA,
        "selection_sha256": _sha(_canonical(document)),
        "common": common,
        "targets": [entry for _, entry, _, _ in targets],
    }
    with tempfile.TemporaryDirectory(prefix=".target-policy-", dir=output.parent) as temporary:
        stage = Path(temporary)
        runtime_preview = stage / ".gateway-preview.json"
        for _, entry, draft, preview in targets:
            runtime_preview.write_bytes(_bytes(preview))
            loaded = load_policy(runtime_preview)
            if not loaded.ok:
                raise ValueError(f"{entry['target_ref']}: 고객 Gateway 정책을 읽을 수 없습니다: {loaded.error_message}")
            require_product_gateway_profile(loaded.policy)
            if loaded.policy.schema_version != "runtime-mvp/1.3" and loaded.policy.profile != "default":
                raise ValueError(f"{entry['target_ref']}: 고객 Gateway에는 default 정책만 사용할 수 있습니다")
            path = stage / entry["draft_path"]
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            path.write_bytes(_bytes(draft))
            path.chmod(0o600)
        runtime_preview.unlink()
        index_path = stage / "selection.json"
        index_path.write_bytes(_bytes(index))
        index_path.chmod(0o600)
        _rename_new(stage, output)
    return index
