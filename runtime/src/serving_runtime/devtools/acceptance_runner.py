"""Run local acceptance fixtures and collect their observations."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
import json
import platform
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from serving_runtime.devtools.demo_names import DEMO_MODEL_NAME, DEMO_BACKEND_MODEL_NAME
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.backend import load_backend_config
from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.demo import DemoConnectionError, DemoResult
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.policy.policy import load_policy
from serving_runtime.observation.store import JsonlStore


RUNTIME_ROOT = Path(__file__).resolve().parents[3]
EXAMPLE_POLICY = RUNTIME_ROOT / "examples" / "mvp" / "policy.json"
_VLLM_METRICS_DOC = "https://docs.vllm.ai/en/latest/usage/metrics/"


@dataclass
class AcceptanceResult:
    case_id: str
    command: str
    expected: str
    actual: Any
    passed: bool
    evidence_request_ids: list[str]


def demo_group(case_id: str, results: list[DemoResult]) -> AcceptanceResult:
    selected = [result for result in results if result.case_id == case_id or result.case_id.startswith(case_id)]
    return AcceptanceResult(
        case_id,
        "POST /v1/chat/completions; GET /api/requests/{request_id}",
        "; ".join(result.expected for result in selected),
        [asdict(result) for result in selected],
        bool(selected) and all(result.passed for result in selected),
        [result.request_id for result in selected if result.request_id is not None],
    )


class AcceptanceRunner:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.engine: MockEngine | None = None
        self.fake_backend: FakeBackend | None = None
        self.gateway: GatewayApp | None = None
        self._backend_config_index = 0

    def stop(self) -> None:
        if self.gateway is not None:
            self.gateway.stop()
            self.gateway = None
        if self.engine is not None:
            self.engine.stop()
            self.engine = None
        if self.fake_backend is not None:
            self.fake_backend.stop()
            self.fake_backend = None

    def _external_document(self, flavor: str, **updates: Any) -> dict[str, Any]:
        if self.fake_backend is None:
            raise RuntimeError("fake backend is not running")
        if flavor not in {"vllm", "sglang"}:
            raise ValueError("acceptance backend flavor must be vllm or sglang")
        metric = "vllm:num_requests_running" if flavor == "vllm" else "sglang:num_running_reqs"
        source_doc = (
            _VLLM_METRICS_DOC
            if flavor == "vllm"
            else "https://github.com/sgl-project/sglang/blob/v0.5.22/python/sglang/srt/observability/metrics_collector.py"
        )
        document: dict[str, Any] = {
            "schema_version": "runtime-backend/1.0",
            "kind": flavor,
            "base_url": self.fake_backend.base_url,
            "model_map": {DEMO_MODEL_NAME: DEMO_BACKEND_MODEL_NAME},
            "health_path": "/health" if flavor == "vllm" else "/ready",
            "models_path": "/v1/models",
            "version_path": "/version" if flavor == "vllm" else None,
            "metrics_url": (f"http://{self.fake_backend.address[0]}:{self.fake_backend.address[1]}/metrics"),
            "timeouts": {
                "relay_timeout_s": 0.2,
                "stream_idle_timeout_s": 0.3,
                "request_deadline_s": 2,
            },
            "metrics_map": {
                "requests.running": {
                    "metric": metric,
                    "type": "gauge",
                    "unit": "requests",
                    "source_doc": source_doc,
                    "verified": False,
                },
                "requests.absent": {
                    "metric": f"{flavor}:not_in_fake_response",
                    "type": "gauge",
                    "unit": "requests",
                    "source_doc": source_doc,
                    "verified": False,
                },
            },
        }
        document.update(updates)
        return document

    def start_external(
        self,
        flavor: str,
        *,
        policy_path: Path = EXAMPLE_POLICY,
        fake_options: dict[str, Any] | None = None,
        backend_updates: dict[str, Any] | None = None,
        credential_environ: dict[str, str] | None = None,
        data_dir: Path | None = None,
        collector_interval_s: float = 0.05,
        collector_stale_after_s: float = 1.0,
        baseline_path: Path | None = None,
        manifest_path: Path | None = None,
        asset_manifest_path: Path | None = None,
        asset_interval_s: float = 0.05,
    ) -> None:
        self.stop()
        active_data_dir = data_dir or self.data_dir
        options = dict(fake_options or {})
        options["flavor"] = flavor
        self.fake_backend = FakeBackend(port=0, **options).start()
        document = self._external_document(flavor, **(backend_updates or {}))
        self._backend_config_index += 1
        path = active_data_dir / f"backend-{flavor}-{self._backend_config_index}.json"
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(json.dumps(document), encoding="utf-8")
        config = MVPConfig(
            gateway_port=0,
            backend=flavor,
            backend_config_path=str(path),
            policy_path=str(policy_path),
            data_dir=str(active_data_dir),
            collector_interval_s=collector_interval_s,
            collector_stale_after_s=collector_stale_after_s,
            baseline_path=str(baseline_path) if baseline_path else None,
            manifest_path=str(manifest_path) if manifest_path else None,
            asset_manifest_path=(str(asset_manifest_path) if asset_manifest_path else None),
            asset_interval_s=asset_interval_s,
        )
        backend = load_backend_config(path, environ=credential_environ or {})
        self.gateway = GatewayApp(
            config,
            load_policy(policy_path),
            backend_config=backend,
        ).start()

    def start_vllm(
        self,
        *,
        policy_path: Path = EXAMPLE_POLICY,
        fake_options: dict[str, Any] | None = None,
        backend_updates: dict[str, Any] | None = None,
        credential_environ: dict[str, str] | None = None,
        data_dir: Path | None = None,
        collector_interval_s: float = 0.05,
        collector_stale_after_s: float = 1.0,
    ) -> None:
        self.start_external(
            "vllm",
            policy_path=policy_path,
            fake_options=fake_options,
            backend_updates=backend_updates,
            credential_environ=credential_environ,
            data_dir=data_dir,
            collector_interval_s=collector_interval_s,
            collector_stale_after_s=collector_stale_after_s,
        )

    def start(
        self,
        *,
        policy_path: Path = EXAMPLE_POLICY,
        response_delay_s: float = 0,
        relay_timeout_s: float = 0.5,
        stream_idle_timeout_s: float = 1.0,
        request_deadline_s: float = 5.0,
        max_concurrent_requests: int = 2,
        data_dir: Path | None = None,
        engine_options: dict[str, Any] | None = None,
        revocations_path: Path | None = None,
        baseline_path: Path | None = None,
        manifest_path: Path | None = None,
        collector_interval_s: float = 5.0,
        collector_stale_after_s: float = 15.0,
        request_body_timeout_s: float = 10.0,
        auth_config_path: Path | None = None,
        target_path: Path | None = None,
        observation_feeds: tuple[tuple[str, str], ...] = (),
        observation_heartbeats: tuple[tuple[str, str], ...] = (),
        kube_context: str | None = None,
        observation_origin: str = "real",
    ) -> None:
        self.stop()
        active_data_dir = data_dir or self.data_dir
        self.engine = MockEngine(
            port=0,
            response_delay_s=response_delay_s,
            receipts_path=active_data_dir / "engine_receipts.jsonl",
            **(engine_options or {}),
        ).start()
        config = MVPConfig(
            gateway_port=0,
            engine_port=0,
            policy_path=str(policy_path),
            relay_timeout_s=relay_timeout_s,
            stream_idle_timeout_s=stream_idle_timeout_s,
            request_deadline_s=request_deadline_s,
            max_concurrent_requests=max_concurrent_requests,
            data_dir=str(active_data_dir),
            revocations_path=str(revocations_path) if revocations_path else None,
            baseline_path=str(baseline_path) if baseline_path else None,
            manifest_path=str(manifest_path) if manifest_path else None,
            collector_interval_s=collector_interval_s,
            collector_stale_after_s=collector_stale_after_s,
            request_body_timeout_s=request_body_timeout_s,
            auth_config_path=str(auth_config_path) if auth_config_path else None,
            target_path=str(target_path) if target_path else None,
            observation_feeds=observation_feeds,
            observation_heartbeats=observation_heartbeats,
            kube_context=kube_context,
            observation_origin=observation_origin,
        )
        self.gateway = GatewayApp(config, load_policy(policy_path), self.engine.address).start()

    def start_gateway(
        self,
        policy_path: Path,
        *,
        data_dir: Path | None = None,
        relay_timeout_s: float = 0.5,
        stream_idle_timeout_s: float = 1.0,
        request_deadline_s: float = 5.0,
        max_concurrent_requests: int = 2,
        revocations_path: Path | None = None,
        baseline_path: Path | None = None,
        manifest_path: Path | None = None,
        collector_interval_s: float = 5.0,
        collector_stale_after_s: float = 15.0,
        auth_config_path: Path | None = None,
        target_path: Path | None = None,
    ) -> None:
        if self.engine is None:
            raise RuntimeError("mock engine is not running")
        if self.gateway is not None:
            self.gateway.stop()
        active_data_dir = data_dir or self.data_dir
        config = MVPConfig(
            gateway_port=0,
            engine_port=0,
            policy_path=str(policy_path),
            relay_timeout_s=relay_timeout_s,
            stream_idle_timeout_s=stream_idle_timeout_s,
            request_deadline_s=request_deadline_s,
            max_concurrent_requests=max_concurrent_requests,
            data_dir=str(active_data_dir),
            revocations_path=str(revocations_path) if revocations_path else None,
            baseline_path=str(baseline_path) if baseline_path else None,
            manifest_path=str(manifest_path) if manifest_path else None,
            collector_interval_s=collector_interval_s,
            collector_stale_after_s=collector_stale_after_s,
            auth_config_path=str(auth_config_path) if auth_config_path else None,
            target_path=str(target_path) if target_path else None,
        )
        self.gateway = GatewayApp(config, load_policy(policy_path), self.engine.address).start()

    @property
    def base_url(self) -> str:
        if self.gateway is None:
            raise RuntimeError("gateway is not running")
        host, port = self.gateway.address
        return f"http://{host}:{port}"

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/json",
        timeout: float = 3,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], bytes]:
        request_headers = {"Content-Type": content_type} if body is not None else {}
        request_headers.update(headers or {})
        request = Request(
            self.base_url + path,
            data=body,
            headers=request_headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=timeout) as response:
                return response.status, dict(response.headers), response.read()
        except HTTPError as error:
            with error:
                return error.code, dict(error.headers), error.read()
        except (URLError, TimeoutError, OSError) as error:
            raise DemoConnectionError(str(error)) from error

    def json_request(self, method: str, path: str, **kwargs: Any) -> tuple[int, dict[str, Any], dict[str, Any]]:
        status, headers, body = self.request(method, path, **kwargs)
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            document = {"_invalid_json": body.decode("utf-8", errors="replace")}
        if not isinstance(document, dict):
            document = {"_value": document}
        return status, headers, document

    def post_chat(
        self,
        max_tokens: int = 64,
        *,
        prompt: str = "acceptance",
        stream: bool = False,
        model: str = DEMO_MODEL_NAME,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str | None, dict[str, Any]]:
        body = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": max_tokens,
                "stream": stream,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        status, headers, document = self.json_request("POST", "/v1/chat/completions", body=body, headers=headers)
        return status, headers.get("X-Request-ID"), document

    def get_json(self, path: str) -> tuple[int, dict[str, Any]]:
        status, _, document = self.json_request("GET", path)
        return status, document


def stream_body(*, max_tokens: int = 64, model: str = DEMO_MODEL_NAME) -> bytes:
    return json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": "stream acceptance"}],
            "max_tokens": max_tokens,
            "stream": True,
        }
    ).encode("utf-8")


def wait_for(get_value: Any, *, timeout: float = 3.0) -> Any:
    deadline = time.monotonic() + timeout
    wake = threading.Event()
    while time.monotonic() < deadline:
        value = get_value()
        if value:
            return value
        wake.wait(0.02)
    return None


def final_record(runner: AcceptanceRunner, request_id: str | None) -> dict[str, Any] | None:
    if request_id is None:
        return None
    data_dir = Path(runner.gateway.config.data_dir) if runner.gateway else runner.data_dir
    records, _ = JsonlStore(data_dir / "gateway_records.jsonl").read_all()
    return next(
        (
            record
            for record in reversed(records)
            if record.get("request_id") == request_id and record.get("phase") == "final"
        ),
        None,
    )


def collector_source(runner: AcceptanceRunner, source: str, expected: str) -> dict[str, Any] | None:
    _, payload = runner.get_json("/api/collectors")
    return next(
        (
            item
            for item in payload.get("collectors", [])
            if item.get("source") == source and item.get("state") == expected
        ),
        None,
    )


def _timestamp() -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    return now.isoformat(), now.strftime("%Y%m%dT%H%M%S.%fZ")


def _md(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text.replace("|", "\\|").replace("\n", "<br>")


def write_reports(
    report_dir: str | Path,
    data_dir: Path,
    results: list[AcceptanceResult],
) -> tuple[Path, Path]:
    executed_at, filename = _timestamp()
    directory = Path(report_dir).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    common = {
        "executed_at": executed_at,
        "python_version": platform.python_version(),
        "os": platform.platform(),
        "data_dir": str(data_dir),
        "s3a_backend_fixture": ("fake_backend_test; this report does not contain a real vLLM execution"),
        "s4_06_backend_fixture": ("fake_backend_test; this report does not contain a real vLLM execution"),
        "sglang_backend_fixture": ("fake_sglang_test_only; this report does not contain a real SGLang execution"),
        "passed": all(result.passed for result in results),
        "cases": [asdict(result) for result in results],
    }
    json_path = directory / f"{filename}.json"
    md_path = directory / f"{filename}.md"
    json_path.write_text(json.dumps(common, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# 런타임 통제 MVP 수용 시험",
        "",
        f"- 실행 시각(UTC): {executed_at}",
        f"- Python: {platform.python_version()}",
        f"- OS: {platform.platform()}",
        f"- 임시 data_dir: `{data_dir}`",
        "- S3A backend: `fake_backend_test` (실제 vLLM 실행·검증 아님)",
        "- S4-06 backend: `fake_backend_test` (실제 vLLM 실행·검증 아님)",
        "- SGL-01~02 backend: `fake_sglang_test_only` (실제 SGLang 실행·검증 아님)",
        f"- 전체 결과: {'통과' if common['passed'] else '실패'}",
        "",
        "| 사례 | 명령 | 기대 | 실제 | 결과 | 증거 요청 ID |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for result in results:
        lines.append(
            "| "
            + " | ".join(
                (
                    result.case_id,
                    _md(result.command),
                    _md(result.expected),
                    _md(result.actual),
                    "통과" if result.passed else "실패",
                    "<br>".join(result.evidence_request_ids) or "–",
                )
            )
            + " |"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path
