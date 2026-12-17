"""Authentication and request boundary acceptance cases."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import http.client
import json
import threading
from typing import Any
from unittest.mock import patch

from serving_runtime.devtools.demo_names import DEMO_MODEL_NAME
from serving_runtime.gateway.auth import CHAT_ROUTE, EVIDENCE_EXPORT_ROUTE, token_digest
from serving_runtime.observation.store import JsonlStore

from .acceptance_runner import (
    EXAMPLE_POLICY,
    AcceptanceResult,
    AcceptanceRunner,
    wait_for,
    final_record,
    collector_source,
)


S4_INFERENCE_TOKEN = "s4-inference-token-acceptance-0001"
S4_VIEWER_TOKEN = "s4-viewer-token-acceptance-000001"
LOCAL_EXPORT_TOKEN = "local-mvp-11-export-token"
_S4_WRONG_TOKEN = "s4-wrong-token-acceptance-0000001"


def write_s4_auth(path: Path, *, protect_reads: bool = False, allow_export: bool = False) -> None:
    route_roles: dict[str, list[str]] = {CHAT_ROUTE: ["inference"]}
    if protect_reads:
        route_roles["GET /api/*"] = ["viewer"]
    document = {
        "schema_version": "runtime-auth/1.0",
        "auth_ref": "S4-ACCEPTANCE",
        "principals": [
            {
                "principal_id": "s4-client",
                "roles": ["inference"],
                "token_sha256": token_digest(S4_INFERENCE_TOKEN),
                "allowed_models": [DEMO_MODEL_NAME],
            },
            {
                "principal_id": "s4-viewer",
                "roles": ["viewer"],
                "token_sha256": token_digest(S4_VIEWER_TOKEN),
            },
        ],
        "route_roles": route_roles,
    }
    if allow_export:
        route_roles[EVIDENCE_EXPORT_ROUTE] = ["evidence_exporter"]
        document["principals"].append({
            "principal_id": "mvp-11-exporter",
            "roles": ["evidence_exporter"],
            "token_sha256": token_digest(LOCAL_EXPORT_TOKEN),
        })
    path.write_text(json.dumps(document), encoding="utf-8")


def _records_in(data_dir: Path) -> list[dict[str, Any]]:
    records, corrupt = JsonlStore(data_dir / "gateway_records.jsonl").read_all()
    if corrupt:
        return []
    return records


def finals_in(data_dir: Path) -> list[dict[str, Any]]:
    return [record for record in _records_in(data_dir) if record.get("phase") == "final"]


def _auth_case_observation(
    runner: AcceptanceRunner, token: str | None, model: str
) -> tuple[str | None, dict[str, Any]]:
    headers = {"Authorization": f"Bearer {token}"} if token is not None else None
    request_body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": "acceptance"}],
            "max_tokens": 64,
            "stream": False,
        }
    ).encode("utf-8")
    status, response_headers, body = runner.json_request(
        "POST", "/v1/chat/completions", body=request_body, headers=headers
    )
    request_id = response_headers.get("X-Request-ID")
    # The client can read the complete response before the Gateway appends the delivery audit.
    final = wait_for(lambda: final_record(runner, request_id)) if request_id else None
    auth = (final or {}).get("auth", {})
    delivery_attempted = (final or {}).get("delivery", {}).get("attempted")
    return request_id, {
        "http": status,
        "code": body.get("error", {}).get("code"),
        "www_authenticate": response_headers.get("WWW-Authenticate", "").startswith("Bearer"),
        "auth_state": auth.get("state"),
        "principal_id": auth.get("principal_id"),
        "delivery_attempted": delivery_attempted,
    }


def _start_s4_auth_gateway(runner: AcceptanceRunner, data_dir: Path) -> None:
    auth_path = runner.data_dir / "s4-01-auth.json"
    policy_path = runner.data_dir / "s4-01-policy.json"
    write_s4_auth(auth_path)
    policy_document = json.loads(EXAMPLE_POLICY.read_text(encoding="utf-8"))
    policy_document["allowed_models"] = [DEMO_MODEL_NAME, "other-model"]
    policy_path.write_text(json.dumps(policy_document), encoding="utf-8")
    runner.start(
        policy_path=policy_path,
        data_dir=data_dir,
        auth_config_path=auth_path,
    )
    if runner.engine is None:
        raise RuntimeError("backend fixture is not running")


def _s4_auth_final_audit(
    data_dir: Path, request_ids: dict[str, str | None], status_text: str
) -> tuple[bool, dict[str, Any]]:
    finals = finals_in(data_dir)
    known_ids = {request_id for request_id in request_ids.values() if request_id}
    counts = Counter(record["request_id"] for record in finals if isinstance(record.get("request_id"), str))
    final_counts = {label: counts[request_id] for label, request_id in request_ids.items()}
    unexpected_count = sum(
        not isinstance(record.get("request_id"), str) or record["request_id"] not in known_ids
        for record in finals
    )
    allowed_id = request_ids["allowed"]
    allowed = next(
        (record for record in finals if allowed_id and record.get("request_id") == allowed_id),
        {},
    )
    allowed_auth = allowed.get("auth", {})
    journal_path = data_dir / "gateway_records.jsonl"
    try:
        stored = journal_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        stored = ""
    tokens = (S4_INFERENCE_TOKEN, S4_VIEWER_TOKEN, _S4_WRONG_TOKEN)
    sensitive = (*tokens, *(token_digest(token) for token in tokens))
    sensitive_found = any(value in stored or value in status_text for value in sensitive)
    non_delivery_count = sum(record.get("delivery", {}).get("attempted") is False for record in finals)
    passed = (
        len(known_ids) == len(request_ids)
        and all(count == 1 for count in final_counts.values())
        and unexpected_count == 0
        and non_delivery_count == 4
        and allowed.get("decision", {}).get("reason_code") == "REQUEST_ALLOWED"
        and allowed_auth.get("principal_id") == "s4-client"
        and allowed_auth.get("method") == "bearer_sha256"
        and not sensitive_found
    )
    return passed, {
        "final_counts": final_counts,
        "unexpected_final_count": unexpected_count,
        "non_delivery_records": non_delivery_count,
        "allowed_principal_id": allowed_auth.get("principal_id"),
        "token_or_token_digest_found": sensitive_found,
    }


def run_s4_01(runner: AcceptanceRunner) -> AcceptanceResult:
    data_dir = runner.data_dir / "s4-01"
    _start_s4_auth_gateway(runner, data_dir)

    # Each request pairs its HTTP outcome with the identity expected in its final audit.
    cases = [
        ("missing", None, DEMO_MODEL_NAME, 401, "AUTH_REQUIRED", ("missing", None)),
        ("invalid", _S4_WRONG_TOKEN, DEMO_MODEL_NAME, 401, "AUTH_INVALID", ("invalid", None)),
        ("role", S4_VIEWER_TOKEN, DEMO_MODEL_NAME, 403, "ROLE_NOT_ALLOWED", ("authenticated", "s4-viewer")),
        (
            "principal_model",
            S4_INFERENCE_TOKEN,
            "other-model",
            403,
            "PRINCIPAL_MODEL_NOT_ALLOWED",
            ("authenticated", "s4-client"),
        ),
        ("allowed", S4_INFERENCE_TOKEN, DEMO_MODEL_NAME, 200, None, ("authenticated", "s4-client")),
    ]
    actual: dict[str, Any] = {}
    request_ids: dict[str, str | None] = {}
    passed = True
    for label, token, model, expected_status, expected_code, expected_auth in cases:
        request_id, observed = _auth_case_observation(runner, token, model)
        request_ids[label] = request_id
        actual[label] = observed
        passed = (
            passed
            and observed["http"] == expected_status
            and observed["code"] == expected_code
            and (observed["auth_state"], observed["principal_id"]) == expected_auth
            and observed["delivery_attempted"] is (label == "allowed")
        )

    status_text = json.dumps(runner.gateway.status()) if runner.gateway else ""
    backend_receipts = len(runner.engine.receipts)
    # A successful poll sees the first final. Drain the fixture before counting all finals.
    runner.stop()
    audit_passed, audit = _s4_auth_final_audit(data_dir, request_ids, status_text)
    passed = passed and actual["missing"]["www_authenticate"] and backend_receipts == 1 and audit_passed
    return AcceptanceResult(
        "S4-01",
        "인증 없음·불일치·역할 불허·주체 모델 불허·정상 요청과 기록 대조",
        "401/401/403/403/200, 401 challenge, 거부 요청 backend 미전달, 주체 ID만 기록",
        {
            "requests": actual,
            "backend_receipts": backend_receipts,
            **audit,
        },
        passed,
        [request_id for request_id in request_ids.values() if request_id],
    )


def run_s4_02(runner: AcceptanceRunner) -> AcceptanceResult:
    data_dir = runner.data_dir / "s4-02"
    auth_path = runner.data_dir / "s4-02-broken-auth.json"
    auth_path.write_text('{"schema_version":"runtime-auth/1.0"}\n', encoding="utf-8")
    runner.start(data_dir=data_dir, auth_config_path=auth_path)
    if runner.engine is None:
        raise RuntimeError("backend fixture is not running")
    inference_status, request_id, body = runner.post_chat(headers={"Authorization": f"Bearer {S4_INFERENCE_TOKEN}"})
    status_status, _, status_body = runner.json_request("GET", "/api/status")
    list_status, _, list_body = runner.json_request("GET", "/api/requests")
    final = next(
        (record for record in reversed(finals_in(data_dir)) if record.get("request_id") == request_id),
        {},
    )
    backend_receipts = len(runner.engine.receipts)

    runner.start_gateway(EXAMPLE_POLICY, data_dir=data_dir)
    summary_status, summary = runner.get_json("/api/summary")
    counts = summary.get("counts", {})
    passed = (
        inference_status == 503
        and body.get("error", {}).get("code") == "AUTH_UNAVAILABLE"
        and status_status == list_status == 503
        and status_body.get("error", {}).get("code") == "AUTH_UNAVAILABLE"
        and list_body.get("error", {}).get("code") == "AUTH_UNAVAILABLE"
        and final.get("decision", {}).get("result") == "ERROR"
        and final.get("auth", {}).get("state") == "unavailable"
        and final.get("delivery", {}).get("attempted") is False
        and backend_receipts == 0
        and summary_status == 200
        and counts.get("DENIED") == 0
        and counts.get("ERROR") == 1
    )
    return AcceptanceResult(
        "S4-02",
        "깨진 인증 설정으로 추론·상태·목록 조회 후 인증 없이 같은 기록 집계 조회",
        "추론·조회 503 AUTH_UNAVAILABLE, backend 미전달, DENIED 0·ERROR 1",
        {
            "inference": [inference_status, body.get("error", {}).get("code")],
            "reads": [
                [status_status, status_body.get("error", {}).get("code")],
                [list_status, list_body.get("error", {}).get("code")],
            ],
            "record": {
                "result": final.get("decision", {}).get("result"),
                "auth_state": final.get("auth", {}).get("state"),
                "delivery_attempted": final.get("delivery", {}).get("attempted"),
            },
            "backend_receipts": backend_receipts,
            "summary_counts": counts,
        },
        passed,
        [request_id] if request_id else [],
    )


def _duplicate_authorization_get(
    runner: AcceptanceRunner, path: str, first: str, second: str
) -> tuple[int, dict[str, str], dict[str, Any]]:
    if runner.gateway is None:
        raise RuntimeError("gateway is not running")
    connection = http.client.HTTPConnection(*runner.gateway.address, timeout=3)
    try:
        connection.putrequest("GET", path)
        connection.putheader("Authorization", f"Bearer {first}")
        connection.putheader("Authorization", f"Bearer {second}")
        connection.endheaders()
        response = connection.getresponse()
        body = response.read()
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            document = {}
        return response.status, dict(response.headers), document
    finally:
        connection.close()


def run_s4_03(runner: AcceptanceRunner) -> AcceptanceResult:
    data_dir = runner.data_dir / "s4-03"
    auth_path = runner.data_dir / "s4-03-auth.json"
    write_s4_auth(auth_path, protect_reads=True)
    runner.start(data_dir=data_dir, auth_config_path=auth_path)
    if runner.engine is None:
        raise RuntimeError("backend fixture is not running")
    missing_status, missing_headers, missing_body = runner.json_request("GET", "/api/status")
    viewer_status, _, viewer_body = runner.json_request(
        "GET",
        "/api/status",
        headers={"Authorization": f"Bearer {S4_VIEWER_TOKEN}"},
    )
    duplicate_status, duplicate_headers, duplicate_body = _duplicate_authorization_get(
        runner, "/api/status", S4_VIEWER_TOKEN, S4_INFERENCE_TOKEN
    )
    backend_receipts = len(runner.engine.receipts)
    gateway_records = len(_records_in(data_dir))
    passed = (
        missing_status == 401
        and missing_body.get("error", {}).get("code") == "AUTH_REQUIRED"
        and missing_headers.get("WWW-Authenticate", "").startswith("Bearer")
        and viewer_status == 200
        and viewer_body.get("auth", {}).get("state") == "ok"
        and duplicate_status == 401
        and duplicate_body.get("error", {}).get("code") == "AUTH_INVALID"
        and duplicate_headers.get("WWW-Authenticate", "").startswith("Bearer")
        and backend_receipts == 0
        and gateway_records == 0
    )
    return AcceptanceResult(
        "S4-03",
        "GET /api/* 보호 설정에서 무토큰·조회 역할·중복 Authorization으로 상태 조회",
        "401 AUTH_REQUIRED, 200, 401 AUTH_INVALID; backend·추론 기록 변화 없음",
        {
            "missing": [missing_status, missing_body.get("error", {}).get("code")],
            "viewer_http": viewer_status,
            "duplicate": [
                duplicate_status,
                duplicate_body.get("error", {}).get("code"),
            ],
            "backend_receipts": backend_receipts,
            "gateway_request_records": gateway_records,
        },
        passed,
        [],
    )


def _headers_only_chat(runner: AcceptanceRunner, *, authorization: str | None) -> tuple[int, dict[str, str], dict[str, Any]]:
    if runner.gateway is None:
        raise RuntimeError("gateway is not running")
    connection = http.client.HTTPConnection(*runner.gateway.address, timeout=3)
    try:
        connection.putrequest("POST", "/v1/chat/completions")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", "4096")
        if authorization is not None:
            connection.putheader("Authorization", authorization)
        connection.endheaders()
        response = connection.getresponse()
        payload = response.read()
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            document = {}
        return response.status, dict(response.headers), document
    finally:
        connection.close()


def run_s4_04(runner: AcceptanceRunner) -> AcceptanceResult:
    data_dir = runner.data_dir / "s4-04"
    auth_path = runner.data_dir / "s4-04-auth.json"
    target_path = runner.data_dir / "s4-04-target.json"
    write_s4_auth(auth_path)
    target_path.write_text(
        json.dumps(
            {
                "schema_version": "runtime-target/1.0",
                "target_id": "other-target",
                "engine": {"kind": "mock", "version": "mock-1.0"},
                "model": {"id": DEMO_MODEL_NAME},
            }
        ),
        encoding="utf-8",
    )
    runner.start(
        data_dir=data_dir,
        auth_config_path=auth_path,
        target_path=target_path,
        request_body_timeout_s=0.4,
    )
    if runner.engine is None:
        raise RuntimeError("backend fixture is not running")
    target_status, target_headers, target_body = _headers_only_chat(
        runner, authorization=f"Bearer {S4_INFERENCE_TOKEN}"
    )
    auth_status, auth_headers, auth_body = _headers_only_chat(runner, authorization=None)
    target_id = target_headers.get("X-Request-ID")
    auth_id = auth_headers.get("X-Request-ID")
    finals = {record.get("request_id"): record for record in finals_in(data_dir)}
    target_record = finals.get(target_id, {})
    auth_record = finals.get(auth_id, {})
    backend_receipts = len(runner.engine.receipts)
    passed = (
        target_status == 503
        and target_body.get("error", {}).get("code") == "TARGET_MISMATCH"
        and target_record.get("auth", {}).get("principal_id") == "s4-client"
        and target_record.get("request", {}).get("model") is None
        and target_record.get("delivery", {}).get("attempted") is False
        and auth_status == 401
        and auth_body.get("error", {}).get("code") == "AUTH_REQUIRED"
        and auth_record.get("decision", {}).get("reason_code") == "AUTH_REQUIRED"
        and auth_record.get("target", {}).get("registration") == "ok"
        and auth_record.get("delivery", {}).get("attempted") is False
        and backend_receipts == 0
    )
    return AcceptanceResult(
        "S4-04",
        "대상 불일치에서 본문 0바이트 전송 요청을 인증 토큰 유무로 두 번 실행",
        "인증 성공은 503 TARGET_MISMATCH·주체 기록, 인증 없음은 먼저 401; backend 미전달",
        {
            "authenticated": {
                "http": target_status,
                "code": target_body.get("error", {}).get("code"),
                "principal_id": target_record.get("auth", {}).get("principal_id"),
                "recorded_model": target_record.get("request", {}).get("model"),
                "body_bytes_sent": 0,
                "delivery_attempted": target_record.get("delivery", {}).get("attempted"),
            },
            "unauthenticated": {
                "http": auth_status,
                "code": auth_body.get("error", {}).get("code"),
                "body_bytes_sent": 0,
                "delivery_attempted": auth_record.get("delivery", {}).get("attempted"),
            },
            "backend_receipts": backend_receipts,
        },
        passed,
        [item for item in (target_id, auth_id) if item],
    )


class _AcceptanceFakeProcess:
    def __init__(self) -> None:
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        if self.returncode is None:
            self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9


def run_s4_05(runner: AcceptanceRunner) -> AcceptanceResult:
    from tools import k8s_observation_feed as helper

    data_dir = runner.data_dir / "s4-05"
    live_dir = data_dir / "live"
    live_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    feed_path = live_dir / "tetragon.jsonl"
    heartbeat_path = live_dir / "tetragon.heartbeat.json"
    gap_path = live_dir / "tetragon.gaps.jsonl"
    now = [1000.0]
    started: list[_AcceptanceFakeProcess] = []
    commands: list[list[str]] = []

    with feed_path.open("ab") as sink:
        group = helper._FeedGroup(
            "tetragon",
            feed_path=feed_path,
            heartbeat_path=heartbeat_path,
            gap_path=gap_path,
            children=[
                helper._Child(
                    "tetragon",
                    lambda since: helper.tetragon_command(context="kind-runtime-lab", since_time=since),
                    sink,
                    sink,
                )
            ],
        )
        supervisor = helper._Supervisor(
            [group],
            context="kind-runtime-lab",
            stop_requested=threading.Event(),
            clock=lambda: now[0],
        )

        def fake_start(argv: Any, _output: Any, _error: Any) -> _AcceptanceFakeProcess:
            commands.append(list(argv))
            process = _AcceptanceFakeProcess()
            started.append(process)
            return process

        with (
            patch.object(helper, "_start", side_effect=fake_start),
            patch.object(helper, "assert_safe_context") as context_check,
        ):
            supervisor.start_group(group, since=None)
            supervisor.write()
            runner.start(
                data_dir=data_dir,
                collector_interval_s=0.04,
                # This case drives explicit ok -> error -> ok transitions.
                # Keep the success snapshot fresh during a loaded full-suite
                # run instead of letting scheduler delay turn it into stale.
                collector_stale_after_s=30.0,
                observation_feeds=(("tetragon", str(feed_path)),),
                observation_heartbeats=(("tetragon", str(heartbeat_path)),),
                kube_context="kind-runtime-lab",
                observation_origin="synthetic",
            )
            running = wait_for(
                lambda: collector_source(runner, "observation_feed_tetragon", "ok"),
                timeout=10.0,
            )
            if running is None:
                raise RuntimeError("S4-05 initial observation collector did not reach ok")
            started[0].returncode = 0
            supervisor.tick()
            supervisor.write()
            reconnecting = wait_for(
                lambda: collector_source(runner, "observation_feed_tetragon", "error"),
                timeout=10.0,
            )
            status_http, status_body = runner.get_json("/api/status")
            now[0] += 1.0
            supervisor.tick()
            supervisor.write()
            recovered = wait_for(
                lambda: collector_source(runner, "observation_feed_tetragon", "ok"),
                timeout=10.0,
            )
            context_calls = context_check.call_count
        helper._stop_children(group)

    gaps = [json.loads(line) for line in gap_path.read_text(encoding="utf-8").splitlines()]
    backend_receipts = len(runner.engine.receipts) if runner.engine else -1
    gateway_records = len(_records_in(data_dir))
    writer = (recovered or {}).get("last_value", {}).get("writer", {})
    passed = (
        running is not None
        and reconnecting is not None
        and "reconnecting" in str(reconnecting.get("last_error"))
        and status_http == 200
        and status_body.get("collectors", {}).get("observation_feed_tetragon") == "error"
        and [item.get("schema") for item in gaps] == [helper.GAP_SCHEMA, helper.GAP_SCHEMA]
        and [item.get("event") for item in gaps] == ["gap_opened", "gap_closed"]
        and recovered is not None
        and writer.get("reconnect_count") == 1
        and writer.get("last_gap", {}).get("backfill") == "requested_unverified"
        and len(commands) == 2
        and any(part.startswith("--since-time=") for part in commands[1])
        and context_calls == 1
        and backend_receipts == 0
        and gateway_records == 0
    )
    return AcceptanceResult(
        "S4-05",
        "가짜 관측 자식 종료 후 heartbeat·gap 기록을 거쳐 재연결",
        "reconnecting 중 Gateway 수집원 error, gap 열림·닫힘, backfill 인자 재시작",
        {
            "initial_collector": (running or {}).get("state"),
            "reconnecting_collector": (reconnecting or {}).get("state"),
            "gateway_observation_state": status_body.get("collectors", {}).get("observation_feed_tetragon"),
            "gap_events": [item.get("event") for item in gaps],
            "gap_schemas": [item.get("schema") for item in gaps],
            "recovered_collector": (recovered or {}).get("state"),
            "reconnect_count": writer.get("reconnect_count"),
            "backfill_requested": any(part.startswith("--since-time=") for part in commands[1])
            if len(commands) > 1
            else False,
            "backend_receipts": backend_receipts,
            "gateway_request_records": gateway_records,
            "real_kubectl_executed": False,
        },
        passed,
        [],
    )
