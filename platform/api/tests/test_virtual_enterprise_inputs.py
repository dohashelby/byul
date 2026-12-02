"""가공 시험 기업 VE-NURI 가상헬프데스크(가공 회사·시험용) 입력 문서의 계약·변환 회귀.

update/examples/virtual-enterprise-ve-nuri의 환경·정책 문서는 data_origin EXAMPLE이며
실제 고객 결정이 아니다. 엔진을 실행하지 않고 계약 검증과 오프라인 변환만 확인한다.
guard는 CI의 `uv run --with ../../update` overlay로 설치한다.
"""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path

import pytest

from byul_platform.contracts import canonical_sha256
from guard.models import load_pack


ROOT = Path(__file__).resolve().parents[3]
PACK_PATH = ROOT / "update" / "packs" / "PACK-BASELINE"
EXAMPLE_DIR = ROOT / "update" / "examples" / "virtual-enterprise-ve-nuri"
AMENDMENT = ROOT / "update" / "docs" / "dev-1" / "mvp-enterprise-policy-20261202.json"
AS_OF = datetime(2026, 12, 3, tzinfo=timezone.utc)
SIDES = ("vllm0300", "vllm0310")
# 실행 때 제품이 계산하거나 운영자 선언으로 채우는 키. 정책 값에 null로도 두지 않는다.
OMITTED = {
    ("REQ-05", "allowed_principal_sha256"), ("REQ-05", "denied_principal_sha256"),
    ("REQ-05", "selected_model_grants"), ("PLT-05", "supply_allowed_identities"),
    ("LIF-11", "recovery_validity_start"), ("LIF-11", "recovery_validity_end"),
    ("LIF-11", "recovery_required_absent_after"), ("PLT-12", "copy_treatments"),
}
# Pack에서 폐기(retired)된 점검. 회사 입장은 provenance에만 RETIRED_NOT_ENTERED로 남긴다.
RETIRED = {"OBS-07", "OBS-08", "SUP-01", "SUP-02", "SUP-14"}

spec = importlib.util.spec_from_file_location("byul_input_boundary", ROOT / "update/tools/import_byul_inputs.py")
boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boundary)


@pytest.fixture(scope="module")
def current_pack():
    return load_pack(PACK_PATH)


def _load(name: str) -> dict | list:
    return json.loads((EXAMPLE_DIR / name).read_text(encoding="utf-8"))


def _side(side: str) -> tuple[dict, dict]:
    return _load(f"environment-{side}.json"), _load(f"policy-{side}.json")


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


def _no_floats(node) -> bool:
    if isinstance(node, float):
        return False
    if isinstance(node, dict):
        return all(_no_floats(value) for value in node.values())
    if isinstance(node, list):
        return all(_no_floats(value) for value in node)
    return True


def _valid(value, kind: str) -> bool:
    """platform inputs._valid와 같은 Pack 타입 규칙(복제가 아니라 기대값 명시)."""
    if kind == "bool":
        return type(value) is bool
    if kind == "int":
        return type(value) is int
    if kind == "str":
        return type(value) is str
    if kind.startswith("list["):
        return type(value) is list and all(_valid(item, kind[5:-1]) for item in value)
    if kind == "dict[str,int]":
        return type(value) is dict and all(type(k) is str and type(v) is int for k, v in value.items())
    if kind == "dict":
        return type(value) is dict and all(type(k) is str for k in value)
    return False


@pytest.mark.parametrize("side", SIDES)
def test_documents_are_schema_valid_and_bound_to_their_environment(contracts, current_pack, side):
    env, pol = _side(side)
    assert contracts.errors("environment", env) == []
    assert contracts.errors("policy", pol) == []
    assert env["data_origin"] == pol["data_origin"] == "EXAMPLE"
    assert _no_floats(env) and _no_floats(pol)
    assert pol["environment_ref"] == {"id": env["environment_id"], "revision": env["revision"],
                                      "sha256": canonical_sha256(env)}
    assert pol["target_ref"] == env["target"]["target_ref"]
    assert pol["verification"]["pack"] == {"id": current_pack.ref().id, "revision": current_pack.ref().revision}
    assert env["target"]["model"]["id"] == "Qwen/Qwen2-VL-2B-Instruct"
    assert pol["approval"]["approved_by"] == "VE-NURI 정보보호책임자(가공 역할명·시험용)"


@pytest.mark.parametrize("side", SIDES)
def test_convert_documents_keeps_example_origin(contracts, current_pack, side):
    env, pol = _side(side)
    guard_env, guard_pol, mapping = boundary.convert_documents(env, pol, current_pack, contracts, as_of=AS_OF, version=2)
    assert guard_env.hash_ok() and guard_pol.hash_ok()
    assert guard_env.data_origin.value == guard_pol.data_origin.value == "EXAMPLE"
    assert guard_pol.values == pol["verification"]["values"]
    assert mapping["environment_ref"] == pol["environment_ref"]
    assert mapping["byul_policy_ref"]["sha256"] == canonical_sha256(pol)


@pytest.mark.parametrize("side", SIDES)
def test_every_policy_value_is_a_declared_pack_param(current_pack, side):
    _, pol = _side(side)
    values = pol["verification"]["values"]
    assert values
    for check_id, row in values.items():
        assert check_id in current_pack.checks, check_id
        params = {param.key: param.type for param in current_pack.checks[check_id].policy_params}
        for key, value in row.items():
            assert key in params, f"{check_id}.{key}"
            assert value is not None, f"{check_id}.{key}"
            assert _valid(value, params[key]), f"{check_id}.{key}"
            assert (check_id, key) not in OMITTED


@pytest.mark.parametrize("side", SIDES)
def test_policy_values_use_only_active_pack_checks(current_pack, side):
    """폐기(retired) 점검의 값은 platform resolve_policy가 받지 않으므로 정책 값에 두지 않는다."""
    _, pol = _side(side)
    active = {check.id for check in current_pack.active_checks()}
    retired = {cid for cid, check in current_pack.checks.items() if check.retired}
    assert RETIRED <= retired
    for check_id in pol["verification"]["values"]:
        assert check_id in active, check_id
        assert check_id not in retired, check_id


@pytest.mark.parametrize("side", SIDES)
def test_as_of_is_within_policy_validity(side):
    _, pol = _side(side)
    valid_from = datetime.fromisoformat(pol["validity"]["valid_from"].replace("Z", "+00:00"))
    valid_until = datetime.fromisoformat(pol["validity"]["valid_until"].replace("Z", "+00:00"))
    assert pol["validity"]["valid_from"] == pol["approval"]["approved_at"]
    assert valid_from <= AS_OF <= valid_until


def test_sides_differ_only_in_policy_id_and_environment_ref():
    env_a, pol_a = _side("vllm0300")
    env_b, pol_b = _side("vllm0310")
    assert {key for key in pol_a if pol_a[key] != pol_b[key]} == {"policy_id", "environment_ref"}
    assert (pol_a["policy_id"], pol_b["policy_id"]) == ("ve-nuri-policy-vllm0300", "ve-nuri-policy-vllm0310")
    assert env_a["facts"] == env_b["facts"]
    assert json.dumps(env_a["facts"], sort_keys=True) == json.dumps(env_b["facts"], sort_keys=True)
    assert env_a["target"]["model"] == env_b["target"]["model"]
    assert env_a["target"]["runtime"] == env_b["target"]["runtime"]
    assert env_a["deployment"] == env_b["deployment"]
    assert env_a["target"]["engine"]["version"] == "0.30.0"
    assert env_b["target"]["engine"]["version"] == "0.31.0"
    assert env_a["target"]["engine"]["image_digest"] != env_b["target"]["engine"]["image_digest"]


def test_no_placeholders_in_examples():
    documents = [_load(path.name) for path in sorted(EXAMPLE_DIR.glob("*.json"))]
    documents.append(json.loads(AMENDMENT.read_text(encoding="utf-8")))
    for document in documents:
        for text in _strings(document):
            assert text != "__VALUES__"
            assert "REPLACE" not in text
            assert "__ENV_SHA256__" not in text
    intent = _load("enforcement-intent.json")
    assert intent["assets"]["cache_generation"]["model_revision"] == "895c3a49bc3fa70a340399125c650a463535e71c"


def test_provenance_covers_every_param_and_amendment_skips_omitted(current_pack):
    provenance = _load("values-provenance.json")
    declared = {(cid, param.key) for cid, check in current_pack.checks.items() for param in check.policy_params}
    rows = {(row["check_id"], row["key"]): row for row in provenance}
    assert set(rows) == declared
    retired = {cid for cid, check in current_pack.checks.items() if check.retired}
    _, pol = _side("vllm0300")
    for (cid, key), row in rows.items():
        if (cid, key) in OMITTED:
            assert row["value"] is None
            assert row["origin"] in {"RUNTIME_COMPUTED", "OMITTED_OPERATOR_DECLARED"}
            assert key not in pol["verification"]["values"].get(cid, {})
        elif cid in retired:
            assert row["value"] is None
            assert row["origin"] == "RETIRED_NOT_ENTERED"
            assert row["rationale"]
            assert cid not in pol["verification"]["values"]
        else:
            assert row["origin"] != "RETIRED_NOT_ENTERED"
            assert pol["verification"]["values"][cid][key] == row["value"]
    amendment = json.loads(AMENDMENT.read_text(encoding="utf-8"))
    assert amendment["schema"] == "byul-owned-mvp-policy-amendment/1"
    assert amendment["engine_executed"] is False
    decided = {(row["check_id"], row["key"]) for row in amendment["decisions"]}
    assert decided and not decided & OMITTED
    assert not {cid for cid, _ in decided} & retired
    for row in amendment["decisions"]:
        assert pol["verification"]["values"][row["check_id"]][row["key"]] == row["value"]
