"""Self-contained MVP acceptance run and human/machine-readable reports."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import sys
import tempfile
from typing import Any

from serving_runtime.devtools.demo_names import (
    DEMO_MODEL_NAME,
    DEMO_BACKEND_MODEL_NAME as DEMO_BACKEND_MODEL_NAME,
)
from serving_runtime.gateway.app import GatewayApp as GatewayApp
from serving_runtime.target.assets import snapshot as snapshot_assets
from serving_runtime.gateway.auth import (
    CHAT_ROUTE as CHAT_ROUTE,
    EVIDENCE_EXPORT_ROUTE as EVIDENCE_EXPORT_ROUTE,
    token_digest as token_digest,
)
from serving_runtime.gateway.backend import load_backend_config as load_backend_config
from serving_runtime.gateway.management_listener import AccessRecorder as AccessRecorder
from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.demo import DemoConnectionError, DemoResult as DemoResult, run_demo_cases
from serving_runtime.devtools.mock_engine import MockEngine as MockEngine
from serving_runtime.devtools.fake_backend import FakeBackend as FakeBackend
from serving_runtime.policy.policy import load_policy as load_policy
from serving_runtime.observation.store import JsonlStore

from .acceptance_runner import (
    EXAMPLE_POLICY as _EXAMPLE_POLICY,
    AcceptanceResult,
    demo_group as _demo_group,
    AcceptanceRunner as _Runner,
    wait_for as _wait_for,
    final_record as _final_record,
    write_reports,
)
from .acceptance_s1 import (
    run_s1_01 as _run_s1_01,
    run_s1_02 as _run_s1_02,
    run_s1_03 as _run_s1_03,
    run_s1_04 as _run_s1_04,
    run_s1_05 as _run_s1_05,
    run_s1_06 as _run_s1_06,
)
from .acceptance_s2 import (
    run_s2_01 as _run_s2_01,
    run_s2_02 as _run_s2_02,
    run_s2_03 as _run_s2_03,
    run_s2_04 as _run_s2_04,
    run_s2_05 as _run_s2_05,
    run_s2_06 as _run_s2_06,
)
from .acceptance_s3 import (
    run_s3a_01 as _run_s3a_01,
    run_s3a_02 as _run_s3a_02,
    run_s3a_03 as _run_s3a_03,
    run_s3a_04 as _run_s3a_04,
    run_s3a_05 as _run_s3a_05,
    run_s3a_06 as _run_s3a_06,
    run_s3a_07 as _run_s3a_07,
    run_s3a_08 as _run_s3a_08,
    run_sgl_01 as _run_sgl_01,
    run_sgl_02 as _run_sgl_02,
)
from .acceptance_s4_auth import (
    S4_INFERENCE_TOKEN as _S4_INFERENCE_TOKEN,
    S4_VIEWER_TOKEN as _S4_VIEWER_TOKEN,
    LOCAL_EXPORT_TOKEN as _LOCAL_EXPORT_TOKEN,
    write_s4_auth as _write_s4_auth,
    run_s4_01 as _run_s4_01,
    run_s4_02 as _run_s4_02,
    run_s4_03 as _run_s4_03,
    run_s4_04 as _run_s4_04,
    run_s4_05 as _run_s4_05,
)
from .acceptance_s4_recovery import run_s4_07 as _run_s4_07, run_s4_06 as _run_s4_06


def _run_07(runner: _Runner) -> AcceptanceResult:
    if runner.engine is None:
        raise RuntimeError("mock engine is not running")
    runner.engine.stop()
    runner.engine = None
    stopped_status, stopped_id, stopped_body = runner.post_chat()
    detail_status, stopped_detail = runner.get_json(f"/api/requests/{stopped_id}")
    stopped_evidence = stopped_detail.get("evidence_state")

    runner.start(response_delay_s=0.2, relay_timeout_s=0.05)
    timeout_status, timeout_id, timeout_body = runner.post_chat()
    passed = (
        stopped_status == 502
        and stopped_body.get("error", {}).get("code") == "ENGINE_UNREACHABLE"
        and detail_status == 200
        and stopped_evidence == "unknown"
        and timeout_status == 504
        and timeout_body.get("error", {}).get("code") == "ENGINE_TIMEOUT"
    )
    return AcceptanceResult(
        "MVP-07",
        "모의 엔진 정지 후 POST; 응답 지연을 timeout보다 길게 설정 후 POST",
        "502 ENGINE_UNREACHABLE와 증거 unknown; 504 ENGINE_TIMEOUT",
        {
            "stopped": {
                "http": stopped_status,
                "error": stopped_body.get("error"),
                "detail_http": detail_status,
                "evidence_state": stopped_evidence,
            },
            "delayed": {"http": timeout_status, "error": timeout_body.get("error")},
        },
        passed,
        [item for item in (stopped_id, timeout_id) if item],
    )


def _run_08(runner: _Runner) -> AcceptanceResult:
    missing = runner.data_dir / "missing-policy.json"
    invalid = runner.data_dir / "invalid-policy.json"
    invalid.write_text("{}\n", encoding="utf-8")
    actual: dict[str, Any] = {}
    request_ids: list[str] = []
    passed = True
    for label, policy_path in (("missing", missing), ("invalid", invalid)):
        runner.start_gateway(policy_path)
        inference, request_id, body = runner.post_chat()
        status_code, _ = runner.get_json("/api/status")
        requests_code, _ = runner.get_json("/api/requests")
        actual[label] = {
            "inference_http": inference,
            "error": body.get("error"),
            "status_http": status_code,
            "requests_http": requests_code,
        }
        if request_id:
            request_ids.append(request_id)
        passed = passed and inference == 503 and status_code == 200 and requests_code == 200
    return AcceptanceResult(
        "MVP-08",
        "정책 없음/잘못된 정책으로 Gateway 시작 후 추론·현황·목록 조회",
        "각 추론 503; /api/status와 /api/requests 200",
        actual,
        passed,
        request_ids,
    )


def _run_09(runner: _Runner) -> AcceptanceResult:
    runner.start()
    first_session = runner.gateway.observation_session_id if runner.gateway else None
    _, denied_id, _ = runner.post_chat(129)
    _, allowed_id, _ = runner.post_chat(64)
    runner.stop()
    runner.start()
    second_session = runner.gateway.observation_session_id if runner.gateway else None
    list_status, listed = runner.get_json("/api/requests")
    detail_status, detail = runner.get_json(f"/api/requests/{denied_id}")
    listed_ids = [item.get("request_id") for item in listed.get("requests", [])]
    previous_item = next(
        (item for item in listed.get("requests", []) if item.get("request_id") == denied_id),
        {},
    )
    passed = (
        list_status == 200
        and detail_status == 200
        and first_session != second_session
        and denied_id in listed_ids
        and allowed_id in listed_ids
        and previous_item.get("current_session") is False
        and detail.get("evidence_state") == "unknown"
    )
    return AcceptanceResult(
        "MVP-09",
        "같은 data_dir에서 Gateway·모의 엔진 중지 후 재시작; 이전 목록·상세 조회",
        "이전 요청 유지; 세션 ID 변경; 이전 거부 요청 current_session=false, 증거 unknown",
        {
            "list_http": list_status,
            "detail_http": detail_status,
            "first_session": first_session,
            "second_session": second_session,
            "listed_request_ids": listed_ids,
            "previous_current_session": previous_item.get("current_session"),
            "evidence_state": detail.get("evidence_state"),
        },
        passed,
        [item for item in (denied_id, allowed_id) if item],
    )


def _run_10(runner: _Runner) -> AcceptanceResult:
    if runner.gateway is None or runner.engine is None:
        raise RuntimeError("servers are not running")
    gateway_store = JsonlStore(runner.data_dir / "gateway_records.jsonl")
    before_summary_status, before_summary = runner.get_json("/api/summary")
    with gateway_store.path.open("ab") as output:
        output.write(b"{broken acceptance line\n")
    incomplete_id = "f" * 32
    gateway_store.append(
        {
            "phase": "started",
            "request_id": incomplete_id,
            "observation_session_id": runner.gateway.observation_session_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "decision": {"result": "ALLOWED", "reason_code": "REQUEST_ALLOWED", "http_status": 200},
            "request": {"model": DEMO_MODEL_NAME, "max_tokens": 64},
            "delivery": {"attempted": False, "backend_receipt": "not_queried"},
        }
    )
    summary_status, summary = runner.get_json("/api/summary")
    incomplete_status, incomplete_list = runner.get_json("/api/requests?result=INCOMPLETE")

    blocker = runner.data_dir / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    receipt_count = len(runner.engine.receipts)
    original_gateway = runner.gateway
    original_gateway.stop()
    runner.gateway = None
    runner.start_gateway(_EXAMPLE_POLICY, data_dir=blocker / "sub")
    store_status, unavailable_id, unavailable_body = runner.post_chat()
    receipt_count_after = len(runner.engine.receipts)
    corrupt_before = before_summary.get("corrupt_lines", {}).get("gateway", 0)
    corrupt_after = summary.get("corrupt_lines", {}).get("gateway", 0)
    detail_lines = summary.get("corrupt_details", {}).get("gateway", [])
    incomplete_ids = [item.get("request_id") for item in incomplete_list.get("requests", [])]
    passed = (
        before_summary_status == 200
        and summary_status == 200
        and corrupt_after == corrupt_before + 1
        and any(item.get("line") for item in detail_lines)
        and incomplete_status == 200
        and incomplete_id in incomplete_ids
        and store_status == 503
        and unavailable_body.get("error", {}).get("code") == "STORE_UNAVAILABLE"
        and receipt_count_after == receipt_count
    )
    return AcceptanceResult(
        "MVP-10",
        "gateway JSONL 손상 줄·started-only 추가 후 조회; 기록 경로를 파일 아래로 지정 후 POST",
        "손상 수·위치 증가, INCOMPLETE 조회, 저장 불가 503 STORE_UNAVAILABLE, 엔진 미호출",
        {
            "summary_http": summary_status,
            "corrupt_before": corrupt_before,
            "corrupt_after": corrupt_after,
            "corrupt_details": detail_lines,
            "incomplete_http": incomplete_status,
            "incomplete_request_ids": incomplete_ids,
            "store_http": store_status,
            "store_error": unavailable_body.get("error"),
            "engine_receipts_before_after": [receipt_count, receipt_count_after],
        },
        passed,
        [incomplete_id] + ([unavailable_id] if unavailable_id else []),
    )


def _run_11(runner: _Runner) -> AcceptanceResult:
    auth_path = runner.data_dir / "mvp-11-auth.json"
    _write_s4_auth(auth_path, protect_reads=True, allow_export=True)
    runner.start(auth_config_path=auth_path)
    viewer = {"Authorization": f"Bearer {_S4_VIEWER_TOKEN}"}
    exporter = {"Authorization": f"Bearer {_LOCAL_EXPORT_TOKEN}"}
    prompt = '<script>alert("mvp")</script>'
    post_status, request_id, _ = runner.post_chat(
        prompt=prompt, headers={"Authorization": f"Bearer {_S4_INFERENCE_TOKEN}"}
    )
    final_record = _wait_for(lambda: _final_record(runner, request_id)) if request_id else None
    list_status, _, listed = runner.json_request("GET", "/api/requests?result=ALLOWED", headers=viewer)
    detail_status, _, detail = runner.json_request("GET", f"/api/requests/{request_id}", headers=viewer)
    evidence_status, _, evidence_body = runner.request(
        "GET", f"/api/requests/{request_id}/evidence", headers=exporter
    )
    try:
        evidence = json.loads(evidence_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        evidence = {}
    item = next(
        (entry for entry in listed.get("requests", []) if entry.get("request_id") == request_id),
        {},
    )
    raw_records = b""
    for name in ("gateway_records.jsonl", "engine_receipts.jsonl"):
        path = runner.data_dir / name
        if path.exists():
            raw_records += path.read_bytes()
    policy_id = (final_record or {}).get("policy", {}).get("policy_id")
    evidence_records = evidence.get("gateway_records", [])
    evidence_policy_id = (
        evidence_records[-1].get("policy", {}).get("policy_id")
        if evidence_records and isinstance(evidence_records[-1], dict)
        else None
    )
    passed = (
        post_status == 200
        and list_status == 200
        and detail_status == 200
        and evidence_status == 200
        and item.get("request_id") == request_id
        and item.get("result") == "ALLOWED"
        and detail.get("request_id") == request_id
        and detail.get("final_state", {}).get("result") == "ALLOWED"
        and policy_id is not None
        and evidence.get("request_id") == request_id
        and evidence.get("final_state", {}).get("result") == "ALLOWED"
        and evidence_policy_id == policy_id
        and prompt.encode("utf-8") not in raw_records
    )
    return AcceptanceResult(
        "MVP-11",
        "스크립트 문자열 포함 요청 후 ALLOWED 필터·상세·증거 JSON·기록 파일 대조",
        "request_id/정책/결과 일치; 프롬프트 원문 미기록",
        {
            "post_http": post_status,
            "list_http": list_status,
            "detail_http": detail_status,
            "evidence_http": evidence_status,
            "list_result": item.get("result"),
            "detail_result": detail.get("final_state", {}).get("result"),
            "evidence_result": evidence.get("final_state", {}).get("result"),
            "policy_id": policy_id,
            "prompt_found_in_records": prompt.encode("utf-8") in raw_records,
        },
        passed,
        [request_id] if request_id else [],
    )


def execute_acceptance(data_dir: Path) -> list[AcceptanceResult]:
    """Run MVP, S1/S2/S3A, fake-SGLang, and S4 acceptance cases."""

    runner = _Runner(data_dir)
    results: list[AcceptanceResult] = []
    try:
        runner.start()
        demo_results = run_demo_cases(runner.base_url)
        results.extend(
            _demo_group(case_id, demo_results)
            for case_id in ("MVP-01", "MVP-02", "MVP-03", "MVP-04", "MVP-05", "MVP-06")
        )
        results.append(_run_07(runner))
        results.append(_run_08(runner))
        results.append(_run_09(runner))
        results.append(_run_10(runner))
        results.append(_run_11(runner))
        results.append(_run_s1_01(runner))
        results.append(_run_s1_02(runner))
        results.append(_run_s1_03(runner))
        results.append(_run_s1_04(runner))
        results.append(_run_s1_05(runner))
        results.append(_run_s1_06(runner))
        results.append(_run_s2_01(runner))
        results.append(_run_s2_02(runner))
        results.append(_run_s2_03(runner))
        results.append(_run_s2_04(runner))
        results.append(_run_s2_05(runner))
        results.append(_run_s2_06(runner))
        results.append(_run_s3a_01(runner))
        results.append(_run_s3a_02(runner))
        results.append(_run_s3a_03(runner))
        results.append(_run_s3a_04(runner))
        results.append(_run_s3a_05(runner))
        results.append(_run_s3a_06(runner))
        results.append(_run_s3a_07(runner))
        results.append(_run_s3a_08(runner))
        results.append(_run_sgl_01(runner))
        results.append(_run_sgl_02(runner))
        results.append(_run_s4_01(runner))
        results.append(_run_s4_02(runner))
        results.append(_run_s4_03(runner))
        results.append(_run_s4_04(runner))
        results.append(_run_s4_05(runner))
        results.append(_run_s4_06(runner))
        results.append(_run_s4_07(runner))
        return results
    finally:
        runner.stop()


def run_cli(report_dir: str | None = None) -> int:
    target_report_dir = (
        Path(report_dir).expanduser()
        if report_dir is not None
        else Path(MVPConfig().data_dir).expanduser() / "acceptance"
    )
    try:
        with tempfile.TemporaryDirectory(prefix="serving-runtime-acceptance-") as temporary:
            data_dir = Path(temporary)
            results = execute_acceptance(data_dir)
            json_path, md_path = write_reports(target_report_dir, data_dir, results)
    except (OSError, RuntimeError, DemoConnectionError) as error:
        print(f"수용 시험 실행 실패: {error}", file=sys.stderr)
        return 1
    for result in results:
        print(f"{result.case_id}: {'통과' if result.passed else '실패'}")
    print(f"JSON 보고서: {json_path}")
    print(f"Markdown 보고서: {md_path}")
    return 0 if all(result.passed for result in results) else 1
