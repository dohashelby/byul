"""Validate policy bundle source documents and translate Gateway policy fields."""

from __future__ import annotations

import hashlib
import json
import re

from serving_runtime.policy.policy import DEFAULT_CACHE_ISOLATION


BUNDLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_REPLACE = re.compile(r"\bREPLACE(?:_[A-Z0-9]+)*\b")


def pretty_bundle_json(value: dict) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def canonical_json(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def reject_placeholder_values(value: object, where: str) -> None:
    if _REPLACE.search(json.dumps(value, ensure_ascii=False)):
        raise ValueError(f"{where}: REPLACE 자리값이 남았습니다")


def checked_fields(value: object, required: set[str], optional: set[str], where: str) -> dict:
    if not isinstance(value, dict) or required - value.keys() or value.keys() - required - optional:
        raise ValueError(f"{where}: 필수/허용 필드가 맞지 않습니다")
    return value


def gateway_policy_document(policy, gateway, schema, server, approval_ref):
    doc = {
        "schema_version": schema,
        "policy_id": policy["policy_id"],
        "policy_version": policy["policy_version"],
        "target_id": policy["target_ref"],
    }
    for name in ("allowed_models", "output_default_tokens", "output_max_tokens", "max_body_bytes"):
        doc[name] = gateway[name]
    doc.update(
        {
            "valid_from": policy["validity"]["valid_from"],
            "valid_until": policy["validity"]["valid_until"],
            "approval_ref": approval_ref,
        }
    )
    if "max_context_tokens" in gateway:
        doc["max_context_tokens"] = gateway["max_context_tokens"]
    if schema in {"runtime-mvp/1.2", "runtime-mvp/1.3"}:
        for name in ("profile", "max_n", "extra_fields"):
            if name in gateway:
                doc[name] = gateway[name]
        doc["cache_isolation"] = server.get("gateway_cache_isolation", DEFAULT_CACHE_ISOLATION)
    if schema == "runtime-mvp/1.3" and "field_opening" in gateway:
        doc["field_opening"] = gateway["field_opening"]
    return doc


class BundleInputError(ValueError):
    """A fixed, operator-facing bundle validation diagnostic."""


def validated_server_target(server: dict, gateway: dict, target_ref: str) -> tuple[str, dict]:
    """Validate the server schema and its target against the platform policy."""
    checked_fields(server, {"schema_version", "gateway_schema_version", "target"}, {"gateway_cache_isolation"}, "서버 값")
    if server["schema_version"] != "runtime-bundle-server-values/1.0" or server["gateway_schema_version"] not in {
        "runtime-mvp/1.1",
        "runtime-mvp/1.2",
        "runtime-mvp/1.3",
    }:
        raise BundleInputError("서버 값 schema_version 또는 gateway_schema_version 미지원")
    schema = server["gateway_schema_version"]
    if "field_opening" in gateway and schema != "runtime-mvp/1.3":
        raise BundleInputError("field_opening은 Gateway 정책 1.3이 필요합니다")
    if schema == "runtime-mvp/1.1" and set(gateway) & {"profile", "max_n", "extra_fields"}:
        raise BundleInputError("1.1로 변환할 수 없는 gateway 1.2 필드가 있습니다")
    if schema == "runtime-mvp/1.1" and "gateway_cache_isolation" in server:
        raise BundleInputError("gateway_cache_isolation은 1.2 전용입니다")
    if schema in {"runtime-mvp/1.2", "runtime-mvp/1.3"} and server.get("gateway_cache_isolation", DEFAULT_CACHE_ISOLATION) not in {
        "off", "per_principal",
    }:
        raise BundleInputError("1.2 이상에서 gateway_cache_isolation은 off 또는 per_principal이어야 합니다")
    target = checked_fields(
        server["target"],
        {"schema_version", "target_id", "engine", "model", "kubernetes"},
        {"target_ref", "baseline_ref", "launch_settings"},
        "서버 target",
    )
    if target["schema_version"] != "runtime-target/1.0" or target["target_id"] != target_ref:
        raise BundleInputError("서버 target_id가 플랫폼 target_ref와 다릅니다")
    if not isinstance(target["engine"], dict) or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", str(target["engine"].get("image_digest"))
    ):
        raise BundleInputError("서버 engine.image_digest에 실제 SHA-256이 필요합니다")
    if not isinstance(target["model"], dict) or target["model"].get("id") not in gateway["allowed_models"]:
        raise BundleInputError("서버 model.id가 허용 모델과 다르거나 모호합니다")
    return schema, target


def validated_platform_policy(
    policy: dict, policy_sha256: str
) -> tuple[dict, dict, dict, dict]:
    """Validate the confirmed platform policy and its canonical input digest."""
    checked_fields(
        policy,
        {
            "schema_version",
            "policy_id",
            "policy_version",
            "created_at",
            "data_origin",
            "status",
            "target_ref",
            "environment_ref",
            "validity",
            "approval",
            "verification",
            "runtime",
        },
        {"framework_values", "update_verification"},
        "플랫폼 정책",
    )
    if policy["schema_version"] != "byul-policy/0.1" or policy["status"] != "CONFIRMED":
        raise BundleInputError("byul-policy/0.1 CONFIRMED 원본만 받을 수 있습니다")
    if not isinstance(policy["data_origin"], str) or policy["data_origin"] not in {"MEASURED", "DECLARED", "EXAMPLE"}:
        raise BundleInputError("플랫폼 data_origin이 유효하지 않습니다")
    checked_fields(policy["verification"], {"pack", "values", "scope", "exceptions"}, set(), "verification")
    if (
        not isinstance(policy_sha256, str)
        or not SHA256_HEX.fullmatch(policy_sha256)
        or sha256_hex(canonical_json(policy)) != policy_sha256
    ):
        raise BundleInputError("플랫폼 정책 정규 JSON SHA-256이 입력 해시와 다릅니다")
    if not isinstance(policy["policy_version"], str) or not 1 <= len(policy["policy_version"]) <= 64:
        raise BundleInputError("policy_version이 유효하지 않습니다")
    for key in ("policy_id", "target_ref"):
        if not isinstance(policy[key], str) or not BUNDLE_ID.fullmatch(policy[key]):
            raise ValueError(f"{key}가 유효하지 않습니다")
    approval = checked_fields(policy["approval"], {"approved_by", "approved_at", "approval_ref"}, set(), "approval")
    validity = checked_fields(policy["validity"], {"valid_from", "valid_until"}, set(), "validity")
    runtime = checked_fields(policy["runtime"], {"gateway", "enforcement", "exec_exceptions"}, set(), "runtime")
    gateway = checked_fields(
        runtime["gateway"],
        {"allowed_models", "output_default_tokens", "output_max_tokens", "max_body_bytes"},
        {"max_context_tokens", "profile", "max_n", "extra_fields", "field_opening"},
        "runtime.gateway",
    )
    if runtime["exec_exceptions"]:
        raise BundleInputError("runtime.exec_exceptions 비어 있지 않음: 예외 파일 변환은 미지원")
    return approval, validity, runtime, gateway
