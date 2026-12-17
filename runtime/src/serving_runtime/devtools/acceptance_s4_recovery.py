"""Relay recovery and emergency policy acceptance cases."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import io
import json
import os
from typing import Any
from contextlib import redirect_stdout

from serving_runtime.devtools.demo_names import DEMO_MODEL_NAME
from serving_runtime.gateway.management_listener import AccessRecorder

from .acceptance_runner import RUNTIME_ROOT, AcceptanceResult, AcceptanceRunner, wait_for, collector_source
from .acceptance_s4_auth import finals_in


class _RelayClock:
    """Relay clock that runs behind real time by `lag_s`, so a short cut ages the relayed heartbeat past the Gateway's limit."""

    def __init__(self, lag_s: float) -> None:
        self.lag_s = lag_s

    def __call__(self) -> datetime:
        return datetime.now(timezone.utc) - timedelta(seconds=self.lag_s)


class _FakeEngineNode:
    """Engine-node files plus an in-process stand-in for `kubectl exec <reader>`; `cut` makes every pull time out."""

    def __init__(self, directory: Path) -> None:
        from tools import node_agent_reader as reader
        from tools import node_observation_relay as relay_module

        self._reader, self._failure = reader, relay_module.PullFailure
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory, self.cut = directory, False
        scope = {"target_ref": "engine-a", "policy_ref": "policy-a", "environment": "lab", "run_id": "s4-07"}
        self.recorder = AccessRecorder(
            directory / "access.jsonl", heartbeat_path=directory / "heartbeat.json", scope=scope
        )
        self.recorder.start_heartbeat()
        self.record()

    def record(self) -> None:
        self.recorder.record(allowed=True, path="/v1/models", status_code=200, method="GET")

    def __call__(self, args: list[str], stdin: bytes | None = None) -> dict[str, Any]:
        if self.cut:
            raise self._failure("TIMEOUT")
        out = io.StringIO()
        with redirect_stdout(out):
            self._reader.main(list(args), roots={"management_access": str(self.directory)})
        return json.loads(out.getvalue())


def _wait_feed(runner: AcceptanceRunner, state: str, timeout: float) -> dict[str, Any] | None:
    """S4-07 leaves collector_stale_after_s at its 15 s default: the Gateway's heartbeat limit follows it, so the
    cut is judged by the production rule."""
    return wait_for(lambda: collector_source(runner, "observation_feed_management_listener", state), timeout=timeout)


def run_s4_07(runner: AcceptanceRunner) -> AcceptanceResult:
    from tools import node_observation_relay as relay_module

    data_dir = runner.data_dir / "s4-07"
    live, state_dir = data_dir / "live", data_dir / "relay-state"
    for directory in (live, state_dir):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    node = _FakeEngineNode(data_dir / "engine-node")
    try:
        clock = _RelayClock(lag_s=10.0)
        relay = relay_module.Relay(
            node, node="engine-node-1", management_dir=live, state_dir=state_dir, expect_uid=os.geteuid(), clock=clock
        )
        first = relay.run_once()
        runner.start(
            data_dir=data_dir,
            collector_interval_s=0.04,
            observation_feeds=(("management_listener", str(live / "access.jsonl")),),
            observation_heartbeats=(("management_listener", str(live / "heartbeat.json")),),
            observation_origin="synthetic",
        )
        running = _wait_feed(runner, "ok", 4.0)
        node.cut = True
        during = relay.run_once()
        open_gaps = json.loads(json.dumps(relay.state["gaps"]))
        # The relayed heartbeat is no longer refreshed; the Gateway's own 15 s rule marks it stale.
        interrupted = _wait_feed(runner, "error", 15.0)
        status_http, status_body = runner.get_json("/api/status")
        request_status, request_id, _ = runner.post_chat()
        node.cut = False
        clock.lag_s = 0.0
        node.record()
        after = relay.run_once()
        recovered = _wait_feed(runner, "ok", 10.0)
    finally:
        node.recorder.close()
    closed_gap = relay.state["last_gap"] or {}
    recovered_age = ((recovered or {}).get("last_value", {}).get("writer", {}) or {}).get("age_s")
    gateway_state = status_body.get("collectors", {}).get("observation_feed_management_listener")
    passed = (
        first["ok"]
        and first["heartbeat_refreshed"]
        and running is not None
        and (during["ok"], during["transport_failed"], during["heartbeat_refreshed"], during["gaps_open"])
        == (False, True, False, 1)
        and interrupted is not None
        and (status_http, gateway_state, request_status) == (200, "error", 200)
        and after["ok"] is True
        and after["gaps_open"] == 0
        and recovered is not None
        and isinstance(recovered_age, (int, float))
        and recovered_age < 5.0
        and [(item["cause"][0]["name"], item["cause"][0]["error"]) for item in open_gaps] == [("transport", "TIMEOUT")]
        and closed_gap.get("closed_at") is not None
        and closed_gap.get("backfill") == "resumed_from_saved_offset"
        and relay.state["reconnect_count"] == 1
    )
    return AcceptanceResult(
        "S4-07",
        "가짜 엔진 노드 전달 끊김 후 relay gap·heartbeat 중단, Gateway 수집원 error에도 요청 통과, 복구",
        "끊김 중 gap 열림·heartbeat 갱신 없음·Gateway 수집원 error·일반 요청 200, 복구 후 gap 닫힘·수집원 ok",
        {
            "initial_collector": (running or {}).get("state"),
            "interrupted_collector": (interrupted or {}).get("state"),
            "gateway_observation_state": gateway_state,
            "request_during_cut_http": request_status,
            "relay_failures_during_cut": during["failures"],
            "heartbeat_refreshed_during_cut": during["heartbeat_refreshed"],
            "gaps_open_during_cut": during["gaps_open"],
            "gap_causes": [[[c.get("name"), c.get("error")] for c in item.get("cause", [])] for item in open_gaps],
            "gap_closed": closed_gap.get("closed_at") is not None,
            "gap_backfill": closed_gap.get("backfill"),
            "recovered_collector": (recovered or {}).get("state"),
            "recovered_heartbeat_age_s": recovered_age,
            "real_kubectl_executed": False,
        },
        passed,
        [request_id] if request_id else [],
    )


def _post_zeroday_candidate(
    runner: AcceptanceRunner, n: int, marker: str
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    body = json.dumps(
        {
            "model": DEMO_MODEL_NAME,
            "messages": [{"role": "user", "content": "zeroday acceptance"}],
            "max_tokens": 16,
            "n": n,
            "temperature": 0.7,
            "cache_salt": marker,
        }
    ).encode("utf-8")
    return runner.json_request("POST", "/v1/chat/completions", body=body)


def _wait_s4_06_finals(
    data_dir: Path, request_ids: dict[str, str | None]
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    expected = {request_id for request_id in request_ids.values() if request_id}
    found: dict[str, dict[str, Any]] = {}

    def read_finals() -> bool:
        nonlocal found
        found = {
            record["request_id"]: record
            for record in finals_in(data_dir)
            if isinstance(record.get("request_id"), str) and record["request_id"] in expected
        }
        return expected <= found.keys()

    if expected:
        wait_for(read_finals)
    evidence = {}
    status = {}
    for label, request_id in request_ids.items():
        record = found.get(request_id) if request_id else None
        evidence[label] = record or {}
        status[label] = "found" if record is not None else ("missing_final" if request_id else "missing_request_id")
    return evidence, status


def run_s4_06(runner: AcceptanceRunner) -> AcceptanceResult:
    data_dir = runner.data_dir / "s4-06"
    policy_path = runner.data_dir / "s4-06-policy.json"
    document = json.loads((RUNTIME_ROOT / "examples" / "mvp" / "policy-v1.2-zeroday-lab.json").read_text(encoding="utf-8"))
    document["max_n"] = 2
    policy_path.write_text(json.dumps(document), encoding="utf-8")
    runner.start_vllm(policy_path=policy_path, data_dir=data_dir)
    if runner.fake_backend is None:
        raise RuntimeError("fake backend is not running")
    marker = "s4-value-must-not-be-recorded"
    normal_status, normal_headers, _ = _post_zeroday_candidate(runner, 2, marker)
    normal_id = normal_headers.get("X-Request-ID")
    rejected_status, rejected_headers, rejected_document = _post_zeroday_candidate(runner, 3, marker)
    rejected_id = rejected_headers.get("X-Request-ID")
    finals, final_status = _wait_s4_06_finals(data_dir, {"normal": normal_id, "rejected": rejected_id})
    normal_final, rejected_final = finals["normal"], finals["rejected"]
    upstream_id = normal_final.get("upstream_request_id")
    normal_matches = [
        item
        for item in runner.fake_backend.requests
        if upstream_id is not None and item.get("request_id") == upstream_id
    ]
    normal_received = normal_matches[0] if len(normal_matches) == 1 else {}
    try:
        stored = (data_dir / "gateway_records.jsonl").read_text(encoding="utf-8")
    except FileNotFoundError:
        stored = ""
    backend_count = runner.fake_backend.request_count
    expected_fields = [
        {"name": "cache_salt", "mode": "passthrough"},
        {"name": "temperature", "mode": "validate"},
    ]
    values = normal_received.get("extra_values", {})
    passed = (
        all(status == "found" for status in final_status.values())
        and normal_status == 200
        and normal_received.get("n") == 2
        and values.get("temperature") == 0.7
        and values.get("cache_salt") == marker
        and normal_final.get("policy", {}).get("profile") == "zeroday-lab"
        and normal_final.get("request", {}).get("n") == 2
        and normal_final.get("request", {}).get("extra_fields") == expected_fields
        and normal_final.get("delivery", {}).get("attempted") is True
        and marker not in stored
        and rejected_status == 400
        and rejected_document.get("error", {}).get("code") == "N_UNSUPPORTED"
        and rejected_final.get("decision", {}).get("reason_code") == "N_UNSUPPORTED"
        and rejected_final.get("delivery", {}).get("attempted") is False
        and backend_count == 1
    )
    return AcceptanceResult(
        "S4-06",
        "정책 1.2 zeroday-lab에서 validate·passthrough 필드와 n=2 정상, n=3 거부 요청",
        "정상 요청만 fake backend 1회 전달, 이름·모드·n만 기록, n=3은 400 미전달",
        {
            "normal_http": normal_status,
            "final_audit": final_status,
            "backend_request_id_matches_recorded_upstream": len(normal_matches) == 1,
            "backend_values_match": (
                values.get("temperature") == 0.7
                and values.get("cache_salt") == marker
                and normal_received.get("n") == 2
            ),
            "recorded_extra_fields": normal_final.get("request", {}).get("extra_fields"),
            "recorded_n": normal_final.get("request", {}).get("n"),
            "value_found_in_gateway_records": marker in stored,
            "rejected": [
                rejected_status,
                rejected_document.get("error", {}).get("code"),
            ],
            "rejected_delivery_attempted": rejected_final.get("delivery", {}).get("attempted"),
            "backend_chat_count": backend_count,
        },
        passed,
        [item for item in (normal_id, rejected_id) if item],
    )
