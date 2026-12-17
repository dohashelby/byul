"""Policy and observation acceptance cases."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
from typing import Any

from serving_runtime.devtools.demo_names import DEMO_MODEL_NAME
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.policy.policy import load_policy
from serving_runtime.observation.store import JsonlStore

from .acceptance_runner import EXAMPLE_POLICY, AcceptanceResult, AcceptanceRunner, wait_for, final_record
from .acceptance_s4_auth import LOCAL_EXPORT_TOKEN, write_s4_auth


def _write_s2_policy(path: Path, policy_id: str, version: str, **updates: Any) -> None:
    document: dict[str, Any] = {
        "schema_version": "runtime-mvp/1.1",
        "policy_id": policy_id,
        "policy_version": version,
        "target_id": "mock-engine-001",
        "allowed_models": [DEMO_MODEL_NAME],
        "output_default_tokens": 128,
        "output_max_tokens": 128,
        "max_body_bytes": 65536,
    }
    document.update(updates)
    path.write_text(json.dumps(document), encoding="utf-8")


def run_s2_01(runner: AcceptanceRunner) -> AcceptanceResult:
    policy_a = runner.data_dir / "s2-policy-a.json"
    policy_b = runner.data_dir / "s2-policy-b.json"
    _write_s2_policy(policy_a, "policy-a", "1")
    _write_s2_policy(policy_b, "policy-b", "2")
    runner.start(policy_path=policy_a)
    a_status, a_id, _ = runner.post_chat()
    a_record = wait_for(lambda: final_record(runner, a_id)) if a_id else None
    _, a_detail = runner.get_json(f"/api/requests/{a_id}")
    runner.start_gateway(policy_b)
    b_status, b_id, _ = runner.post_chat()
    b_record = wait_for(lambda: final_record(runner, b_id)) if b_id else None
    _, policy = runner.get_json("/api/policy")
    history = policy.get("history", [])
    newest = history[0] if history else {}
    previous_sha = newest.get("previous", {}).get("sha256")
    passed = (
        a_status == b_status == 200
        and len(history) >= 2
        and newest.get("policy_id") == "policy-b"
        and previous_sha == (a_record or {}).get("policy", {}).get("sha256")
        and (a_record or {}).get("policy", {}).get("policy_id") == "policy-a"
        and (b_record or {}).get("policy", {}).get("policy_id") == "policy-b"
        and (a_record or {}).get("policy", {}).get("sha256") != (b_record or {}).get("policy", {}).get("sha256")
        and a_detail.get("final_state", {}).get("result") == "ALLOWED"
    )
    return AcceptanceResult(
        "S2-01",
        "정책 A 요청 후 같은 data_dir에서 정책 B로 Gateway 재시작·요청",
        "이력 previous=A, 요청 기록 SHA-256으로 A/B 각각 추적",
        {
            "http": [a_status, b_status],
            "history_count": len(history),
            "previous_sha": previous_sha,
            "request_policy_ids": [
                (a_record or {}).get("policy", {}).get("policy_id"),
                (b_record or {}).get("policy", {}).get("policy_id"),
            ],
        },
        passed,
        [item for item in (a_id, b_id) if item],
    )


def run_s2_02(runner: AcceptanceRunner) -> AcceptanceResult:
    missing = runner.data_dir / "s2-missing.json"
    damaged = runner.data_dir / "s2-damaged.json"
    damaged.write_text("{", encoding="utf-8")
    expired = runner.data_dir / "s2-expired.json"
    _write_s2_policy(
        expired,
        "expired-policy",
        "1",
        valid_until=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
    )
    active = runner.data_dir / "s2-active.json"
    _write_s2_policy(active, "revoked-policy", "1")
    active_state = load_policy(active)
    revocations = runner.data_dir / "s2-revocations.json"
    revocations.write_text(
        json.dumps(
            {
                "schema_version": "runtime-mvp-revocations/1.0",
                "revoked": [
                    {
                        "policy_id": "revoked-policy",
                        "policy_version": "1",
                        "sha256": active_state.sha256,
                        "revoked_at": datetime.now(timezone.utc).isoformat(),
                        "reason": "acceptance",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    broken_revocations = runner.data_dir / "s2-revocations-broken.json"
    broken_revocations.write_text("[]", encoding="utf-8")
    cases = (
        ("missing", missing, None, "POLICY_UNAVAILABLE"),
        ("damaged", damaged, None, "POLICY_UNAVAILABLE"),
        ("expired", expired, None, "POLICY_EXPIRED"),
        ("revoked", active, revocations, "POLICY_REVOKED"),
        ("revocation_unknown", active, broken_revocations, "POLICY_REVOCATION_UNKNOWN"),
    )
    actual: dict[str, Any] = {}
    request_ids: list[str] = []
    passed = True
    if runner.engine is None:
        runner.start()
    for label, policy_path, revocation_path, expected in cases:
        if runner.engine is None:
            raise RuntimeError("mock engine is not running")
        before = len(runner.engine.receipts)
        runner.start_gateway(policy_path, revocations_path=revocation_path)
        status, request_id, body = runner.post_chat()
        _, policy = runner.get_json("/api/policy")
        after = len(runner.engine.receipts)
        reason = body.get("error", {}).get("code")
        actual[label] = {
            "http": status,
            "reason_code": reason,
            "gateway_active": policy.get("gateway_active"),
            "engine_receipts_before_after": [before, after],
        }
        passed = (
            passed and status == 503 and reason == expected and not policy.get("gateway_active") and before == after
        )
        if request_id:
            request_ids.append(request_id)
    return AcceptanceResult(
        "S2-02",
        "정책 부재·손상·만료·철회·철회 파일 손상 각각 신규 요청",
        "각 503 구분 코드, gateway_active=false, 엔진 미호출",
        actual,
        passed,
        request_ids,
    )


def run_s2_03(runner: AcceptanceRunner) -> AcceptanceResult:
    policy = runner.data_dir / "s2-same-version.json"
    _write_s2_policy(policy, "same-policy", "7", allowed_models=[DEMO_MODEL_NAME])
    runner.start(policy_path=policy)
    first_sha = load_policy(policy).sha256
    _write_s2_policy(policy, "same-policy", "7", allowed_models=[DEMO_MODEL_NAME, "other"])
    second_sha = load_policy(policy).sha256
    runner.start_gateway(policy)
    _, current = runner.get_json("/api/policy")
    newest = current.get("history", [{}])[0]
    passed = (
        first_sha != second_sha
        and current.get("current", {}).get("sha256") == second_sha
        and newest.get("same_version_content_changed") is True
        and newest.get("previous", {}).get("sha256") == first_sha
    )
    return AcceptanceResult(
        "S2-03",
        "같은 policy_id·policy_version 파일 내용을 바꿔 재시작",
        "same_version_content_changed=true, 현재 SHA-256 표시",
        {
            "first_sha": first_sha,
            "second_sha": second_sha,
            "current_sha": current.get("current", {}).get("sha256"),
            "same_version_content_changed": newest.get("same_version_content_changed"),
        },
        passed,
        [],
    )


def run_s2_04(runner: AcceptanceRunner) -> AcceptanceResult:
    baseline = runner.data_dir / "s2-baseline.json"
    manifest = runner.data_dir / "s2-manifest.json"
    baseline.write_text(
        json.dumps(
            {
                "schema_version": "runtime-mvp-baseline/1.0",
                "fields": {
                    "engine.kind": "mock",
                    "engine.version": "expected-other-version",
                    "option.max_model_len": 2048,
                    "unsupported.field": "value",
                },
            }
        ),
        encoding="utf-8",
    )
    manifest.write_text(
        json.dumps(
            {
                "schema_version": "runtime-mvp-baseline/1.0",
                "fields": {"engine.kind": "mock"},
            }
        ),
        encoding="utf-8",
    )
    runner.start(
        baseline_path=baseline,
        manifest_path=manifest,
        collector_interval_s=0.05,
        collector_stale_after_s=0.2,
    )
    _, compared = runner.get_json("/api/baseline")
    states = {f"{row.get('field')}:{row.get('source')}": row.get("state") for row in compared.get("rows", [])}
    passed = {
        "match",
        "drift",
        "missing",
        "not_collected",
    }.issubset(set(states.values())) and "weight" in compared.get("model_id_limit", "")
    return AcceptanceResult(
        "S2-04",
        "baseline·manifest와 모의 엔진 관측값 비교",
        "match/drift/missing/not_collected 분리",
        states,
        passed,
        [],
    )


def _collector_with_state(runner: AcceptanceRunner, expected: str) -> dict[str, Any] | None:
    _, payload = runner.get_json("/api/collectors")
    return next(
        (
            item
            for item in payload.get("collectors", [])
            if item.get("source") == "engine_info" and item.get("state") == expected
        ),
        None,
    )


def run_s2_05(runner: AcceptanceRunner) -> AcceptanceResult:
    runner.start(collector_interval_s=0.04, collector_stale_after_s=0.15)
    if runner.engine is None:
        raise RuntimeError("mock engine is not running")
    engine_port = runner.engine.address[1]
    ok = wait_for(lambda: _collector_with_state(runner, "ok"))
    runner.engine.stop()
    runner.engine = None
    error = wait_for(lambda: _collector_with_state(runner, "error"))
    stale = wait_for(lambda: _collector_with_state(runner, "stale"))
    restarted = MockEngine(
        port=engine_port,
        receipts_path=runner.data_dir / "engine_receipts.jsonl",
    ).start()
    runner.engine = restarted
    recovered = wait_for(lambda: _collector_with_state(runner, "ok"))
    passed = (
        ok is not None
        and error is not None
        and stale is not None
        and recovered is not None
        and error.get("last_success_at") == ok.get("last_success_at")
        and error.get("last_value") == ok.get("last_value")
        and recovered.get("last_error") is None
    )
    return AcceptanceResult(
        "S2-05",
        "짧은 수집 주기에서 정상→엔진 중지→stale→같은 포트 재시작",
        "ok→error(마지막 성공 유지)→stale→ok",
        {
            "states": [item.get("state") if item else None for item in (ok, error, stale, recovered)],
            "success_retained": bool(ok and error and error.get("last_success_at") == ok.get("last_success_at")),
            "value_retained": bool(ok and error and error.get("last_value") == ok.get("last_value")),
        },
        passed,
        [],
    )


def run_s2_06(runner: AcceptanceRunner) -> AcceptanceResult:
    auth_path = runner.data_dir / "legacy-read-auth.json"
    write_s4_auth(auth_path, protect_reads=True, allow_export=True)
    runner.start(auth_config_path=auth_path)
    old_id = "e" * 32
    JsonlStore(runner.data_dir / "gateway_records.jsonl").append(
        {
            "phase": "final",
            "request_id": old_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "policy": {"policy_id": "old", "policy_version": "1"},
            "decision": {"result": "ERROR", "reason_code": "OLD", "http_status": 503},
            "request": {},
            "delivery": {},
        }
    )
    old_status, _, old_detail = runner.json_request(
        "GET", f"/api/requests/{old_id}/evidence", headers={"Authorization": f"Bearer {LOCAL_EXPORT_TOKEN}"}
    )
    old_records = old_detail.get("gateway_records", [])
    old_policy = old_records[0].get("policy", {}) if old_records else {}
    blocker = runner.data_dir / "s2-history-blocker"
    blocker.write_text("x", encoding="utf-8")
    runner.start_gateway(EXAMPLE_POLICY, data_dir=blocker / "sub")
    _, failed_policy = runner.get_json("/api/policy")
    history_state = failed_policy.get("history_storage", {}).get("state")
    runner.start_gateway(EXAMPLE_POLICY, data_dir=runner.data_dir)
    regular_status, regular_id, _ = runner.post_chat()
    passed = (
        old_status == 200 and old_detail.get("request_id") == old_id
        and "schema_version" in old_policy and old_policy["schema_version"] is None
        and history_state == "error" and regular_status == 200
    )
    return AcceptanceResult(
        "S2-06",
        "schema_version 없는 과거 기록 조회·이력 저장 실패·정상 data_dir 재시작",
        "과거 필드 None, 저장 상태 error, 기존 일반 요청 200",
        {
            "legacy_request_http": old_status,
            "old_schema_version": old_policy.get("schema_version"),
            "history_storage_state": history_state,
            "regular_http": regular_status,
        },
        passed,
        [item for item in (old_id, regular_id) if item],
    )
