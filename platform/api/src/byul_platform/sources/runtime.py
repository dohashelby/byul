"""runtime 조회 API 읽기 전용 어댑터.

- runtime에는 GET만 보낸다. 추론 요청(POST /v1/chat/completions)은 보내지 않는다.
- runtime 내부 형식은 이 어댑터와 변환 모듈에서만 다룬다. 밖으로는 계약 형식(runtime-event,
  runtime-status, revalidation-request)과 그 native 원본에서 꺼낸 값만 내보낸다.
- 변환 규칙은 contracts/README.md의 "변환 규칙" 표를 그대로 따른다.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

from .checklist_data import CHECKS
from .checklist_scope import engine_scope as checklist_engine_scope
from .runtime_events import (
    DETAIL_SCHEMA,
    EVENT_SCHEMA,
    LAB_SCHEMA,
    REVALIDATION_SCHEMA,
    STATUS_SCHEMA,
    _REQUEST_ID,
    _local_id,
    _d,
    _int,
    _str_or_none,
    gateway_event,
    gateway_outcome,
    gateway_summary_event,
    grade,
    observation_detail,
    observation_event,
    observation_outcome,
    pick_gateway_record,
    request_row,
)
from .runtime_observation_scope import NEW_FILTERS, legacy_window, rejects_new_filters
from .runtime_status import (
    _collector_detail as _collector_detail,
    runtime_status,
)
from .runtime_details import (
    _comparison_rows as _comparison_rows,
    comparisons,
    lab_report_doc,
    request_detail_doc,
    revalidation_request,
)


# runtime /api/summary 결과 키 → 계약 outcome
SUMMARY_RESULT_TO_OUTCOME = {
    "ALLOWED": "allowed",
    "DENIED": "denied",
    "INVALID": "invalid",
    "ENGINE_REJECTED": "engine_rejected",
    "ERROR": "error",
}


class RuntimeUnavailable(RuntimeError):
    """runtime에 연결하지 못했거나 runtime이 오류를 돌려줌."""


class RuntimeInvalidResponse(RuntimeUnavailable):
    """The upstream endpoint responded, but its response could not be used."""


class RuntimeUnsupportedObservationFilters(RuntimeUnavailable):
    """The Gateway explicitly rejected the newer observation constraints."""


class RuntimeUnauthorized(RuntimeError):
    """조회 토큰이 없거나 거부됨."""


class RuntimeNotFound(LookupError):
    pass


class RuntimeWindowIncomplete(LookupError):
    """One UUID was not found inside a bounded search; Runtime remains available."""


# --- 출처 인터페이스 ----------------------------------------------------------------


@dataclass
class EventBatch:
    candidates: list[Any]
    truncated: bool = False
    source_windows: dict[str, dict[str, Any]] = field(default_factory=dict)
    checklist_engine_scope: dict[str, Any] | None = None


@dataclass
class DetailResult:
    event: dict[str, Any] | None
    detail: dict[str, Any] | None  # runtime-request-detail 후보(검증 전)


@dataclass
class Summary:
    counts: dict[str, int]
    total: int
    corrupt_lines: int | None
    generated_at: str | None
    counts_lower_bound: bool = False
    history_truncated: bool = False
    trend: list[dict[str, Any]] | None = None


def _trend(data, counts, total):
    if "trend" not in data:
        return None
    source = data["trend"]
    if not isinstance(source, list) or len(source) != total or total > 4096:
        raise RuntimeInvalidResponse("invalid trend length")
    mapped = {**SUMMARY_RESULT_TO_OUTCOME, "INCOMPLETE": "unknown"}
    observed = dict.fromkeys(counts, 0)
    rows = []
    for point in source:
        if not isinstance(point, dict):
            raise RuntimeInvalidResponse("invalid trend point")
        result = point.get("result")
        stamp = point.get("recorded_at")
        if not isinstance(result, str) or result not in mapped or not isinstance(stamp, str) or len(stamp) > 40:
            raise RuntimeInvalidResponse("invalid trend values")
        try:
            if datetime.fromisoformat(stamp).tzinfo is None:
                raise ValueError
        except ValueError:
            raise RuntimeInvalidResponse("invalid trend timestamp") from None
        reason = point.get("reason_code")
        if not isinstance(reason, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", reason):
            reason = None
        observed[mapped[result]] += 1
        rows.append({"recorded_at": stamp, "outcome": mapped[result], "reason_code": reason})
    if observed != counts:
        raise RuntimeInvalidResponse("trend and summary differ")
    return rows


class RuntimeSource(Protocol):
    mode: str
    detail: str | None

    def events(self) -> EventBatch: ...
    def request_detail(self, request_id: str) -> DetailResult: ...
    def request_evidence(self, request_id: str) -> bytes: ...
    def summary(self) -> Summary: ...
    def status(self) -> Any: ...
    def lab_report(self) -> Any: ...
    def revalidation(self) -> list[Any]: ...
    def ping(self) -> str: ...
    def phase_timeline(self) -> dict[str, Any]: ...
    def tetragon_status(self) -> dict[str, Any]: ...
    def gpu_status(self) -> dict[str, Any]: ...


def summary_from_events(events: Iterable[dict[str, Any]]) -> Summary:
    counts = {k: 0 for k in ("allowed", "denied", "invalid", "engine_rejected", "error", "unknown")}
    for e in events:
        if isinstance(e, dict) and e.get("source") == "gateway" and e.get("outcome") in counts:
            counts[e["outcome"]] += 1
    return Summary(counts=counts, total=sum(counts.values()), corrupt_lines=None, generated_at=None)


class ExampleRuntimeSource:
    """예시 폴더(contracts/examples 또는 데모 자료)를 읽는 예시 모드. 전부 EXAMPLE 등급."""

    mode = "example"

    def __init__(self, examples_dir: Path) -> None:
        self.dir = examples_dir
        self.detail = str(examples_dir)

    def _json(self, name: str, default: Any = None) -> Any:
        path = self.dir / name
        if not path.is_file():
            return default
        return json.loads(path.read_text(encoding="utf-8"))

    def _events(self) -> list[Any]:
        lines = (self.dir / "runtime-events.jsonl").read_text(encoding="utf-8").splitlines()
        out: list[Any] = []
        for line in lines:
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as error:
                out.append({"_unparsed": line, "_error": str(error)})
        return out

    def events(self) -> EventBatch:
        return EventBatch(self._events())

    def _details(self) -> list[Any]:
        data = self._json("runtime-request-detail.json", [])
        return data if isinstance(data, list) else [data]

    def request_detail(self, request_id: str) -> DetailResult:
        event = next((e for e in self._events() if isinstance(e, dict) and e.get("event_id") == f"req:{request_id}"), None)
        detail = next((d for d in self._details() if isinstance(d, dict) and d.get("request_id") == request_id), None)
        if event is None and detail is None:
            raise RuntimeNotFound(request_id)
        return DetailResult(event=event, detail=detail)

    def request_evidence(self, request_id: str) -> bytes:
        detail = self.request_detail(request_id).detail
        if not isinstance(detail, dict):
            raise RuntimeNotFound(request_id)
        # 예시 모드에는 runtime 증거 파일이 없으므로 상세의 원본을 그대로 내려준다.
        return json.dumps({"example": True, "request_id": request_id, **detail.get("native", {})}, ensure_ascii=False, indent=2).encode("utf-8")

    def summary(self) -> Summary:
        return summary_from_events(self._events())

    def status(self) -> Any:
        return self._json("runtime-status.json")

    def tetragon_status(self) -> dict[str, Any]:
        return {"schema_version": "runtime-tetragon-state/1.0", "state": "not_configured", "fresh": False}

    def gpu_status(self) -> dict[str, Any]:
        # 예시 모드는 GPU 수치를 만들지 않는다(가짜 사용률을 실측처럼 보이지 않게).
        return {"schema_version": "runtime-gpu-status/1.0", "state": "not_configured", "fresh": False, "gpus": []}

    def lab_report(self) -> Any:
        doc = self._json("runtime-lab-report.json")
        if doc is not None:
            return doc
        return {"schema_version": LAB_SCHEMA, "generated_at": "2026-10-25T00:00:00Z", "state": "not_configured",
                "configured_path": None, "path": None, "error": None, "report": None}

    def revalidation(self) -> list[Any]:
        data = self._json("revalidation-request.json", [])
        return data if isinstance(data, list) else [data]

    def ping(self) -> str:
        return "example"

    def phase_timeline(self) -> dict[str, Any]:
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        records = self._events() if (self.dir / "runtime-events.jsonl").is_file() else []
        observed = [datetime.fromisoformat(event["occurred_at"]).astimezone(timezone.utc)
                    for event in records if isinstance(event, dict) and event.get("source") == "tetragon"
                    and event.get("data_origin") == "EXAMPLE" and isinstance(event.get("occurred_at"), str)]
        first = min(observed) if observed else now
        last = max(observed) if observed else now
        at = lambda base, minutes: (base + timedelta(minutes=minutes)).isoformat()
        return {
            "entries": [
                {"phase": "loading", "from": at(first, -10), "until": at(first, -6), "basis": "engine_signal"},
                {"phase": "compiling", "from": at(first, -6), "until": at(first, -2), "basis": "engine_signal"},
                {"phase": "inferring", "from": at(first, -2), "until": at(last, 2), "basis": "engine_signal"},
            ],
            "collector": {"state": "example", "written_at": now.isoformat(), "fresh": True},
            "extraction": {"engine": "sglang", "support_level": "example", "limitations": ["합성 시간표이며 실제 엔진 기록이 아닙니다."]},
            "data_origin": "synthetic",
        }


class RuntimeClient:
    """runtime 조회 API 클라이언트. GET 외의 메서드는 보내기 전에 막는다."""

    ALLOWED_METHODS = frozenset({"GET"})

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 5.0,
    ) -> None:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            event_hooks={"request": [self._guard]},
        )

    def _guard(self, request: httpx.Request) -> None:
        base = self._http.base_url
        if (request.url.scheme, request.url.host, request.url.port) != (base.scheme, base.host, base.port):
            raise PermissionError("runtime 조회는 등록한 원본 서버에만 보냅니다")
        if request.method not in self.ALLOWED_METHODS:
            raise PermissionError(f"runtime에는 GET만 보낸다: {request.method} {request.url.path}")
        if not request.url.path.startswith("/api/"):
            raise PermissionError(f"runtime 조회 API 밖 경로는 부르지 않는다: {request.url.path}")

    def close(self) -> None:
        self._http.close()

    def _response(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        try:
            response = self._http.get(path, params=params)
        except httpx.HTTPError as error:
            # 오류 문자열에 헤더가 섞이지 않게 종류만 남긴다.
            raise RuntimeUnavailable(type(error).__name__) from None
        if response.status_code in (401, 403):
            raise RuntimeUnauthorized(str(response.status_code))
        if response.status_code == 404:
            raise RuntimeNotFound(path)
        if response.status_code == 400 and path in {"/api/observations", "/api/observations/evidence"}:
            if params and NEW_FILTERS.intersection(params) and len(response.content) <= 8192:
                try:
                    error = _d(_d(response.json()).get("error"))
                except ValueError:
                    error = {}
                if rejects_new_filters(error, params):
                    raise RuntimeUnsupportedObservationFilters(path)
        if response.status_code==503 and re.fullmatch(r'/api/requests/[0-9a-f]{32}(?:/evidence)?',path) and len(response.content)<=8192:
            try:
                payload=response.json()
                detail=payload.get('error',payload.get('detail')) if isinstance(payload,dict) else None
                code=detail.get('code') if isinstance(detail,dict) else payload.get('code') if isinstance(payload,dict) else None
                if code=='REQUEST_WINDOW_INCOMPLETE':raise RuntimeWindowIncomplete(path)
            except ValueError:pass
        if not 200 <= response.status_code < 300:
            raise RuntimeUnavailable(f"HTTP {response.status_code}")
        return response

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        response = self._response(path, params)
        try:
            return response.json()
        except ValueError:
            raise RuntimeInvalidResponse("invalid JSON") from None

    def get_bytes(self, path: str) -> bytes:
        return self._response(path).content


class _TTLCache:
    def __init__(self, ttl: float) -> None:
        self.ttl = ttl
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, Any]] = {}

    def get(self, key: str, load: Callable[[], Any]) -> Any:
        now = time.monotonic()
        with self._lock:
            hit = self._data.get(key)
            if hit and now - hit[0] < self.ttl:
                return hit[1]
        value = load()
        with self._lock:
            self._data[key] = (now, value)
        return value


class LiveRuntimeSource:
    mode = "live"
    REQUEST_LIMIT = 200
    DETAIL_WORKERS = 8
    FINAL_EVENT_TTL = 60.0

    def __init__(
        self, client: RuntimeClient, base_url: str, cache_ttl: float = 2.5, *,
        evidence_client: RuntimeClient | None = None, protect_evidence_export: bool = False,
        target_ref: str | None = None,
    ) -> None:
        self.client = client
        self._evidence_client = evidence_client if protect_evidence_export else client
        self.detail = base_url
        # target_ref is accepted for compatibility with configured connection labels.
        self._cache = _TTLCache(cache_ttl)
        # 목록 전용 캐시: 상세/증거를 보관하지 않고 현재 목록의 final 사건만 유지한다.
        self._final_events: dict[str, tuple[float, Any]] = {}
        self._final_lock = threading.Lock()
        self._events_lock = threading.Lock()
        self._final_generation = 0

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        key = path + "?" + json.dumps(params or {}, sort_keys=True)
        return self._cache.get(key, lambda: self.client.get(path, params))

    def _invalidate_final_events(self, request_id: str | None = None) -> None:
        with self._final_lock:
            self._final_generation += 1
            if request_id is None:
                self._final_events.clear()
            else:
                self._final_events.pop(request_id, None)

    def _detail(self, request_id: str) -> Any:
        # 상세/증거는 매번 원천의 보존 상태와 권한을 확인한다.
        try:
            return self.client.get(f"/api/requests/{request_id}")
        except (RuntimeNotFound,RuntimeWindowIncomplete):
            self._invalidate_final_events(request_id)
            raise
        except (RuntimeUnauthorized, RuntimeUnavailable):
            self._invalidate_final_events()
            raise

    def request_rows(self) -> EventBatch:
        """Read the summary projection without exporting raw audit records."""
        return self._project_request_rows(self.client.get("/api/requests", {"dashboard": 1}))

    def evidence_request_rows(self) -> EventBatch:
        if self._evidence_client is None:
            raise RuntimeUnauthorized("missing evidence client")
        listed = self._evidence_client.get("/api/request-list/evidence")
        return self._project_request_rows(listed, identities=True)

    def _project_request_rows(self, listed, *, identities=False) -> EventBatch:
        limit = 4096
        if identities and (not isinstance(listed, dict) or listed.get("detail_level") != "summary"
                           or _d(listed.get("window")).get("max_requests") != 4096):
            raise RuntimeInvalidResponse("invalid private request summary")
        # Older gateways ignore unknown parameters and return the default page.
        if isinstance(listed, dict) and listed.get("detail_level") == "summary" and "max_requests" not in _d(listed.get("window")):
            identities = False
            limit = 1000
            listed = self.client.get("/api/requests", {"limit": limit})
        if not isinstance(listed, dict) or listed.get("detail_level") != "summary":
            return self._gateway_events()
        views = listed.get("requests")
        if not isinstance(views, list):
            raise RuntimeUnavailable("invalid request summary")
        rows = []
        for view in views[:limit]:
            if not isinstance(view, dict):
                continue
            event = gateway_summary_event(view)
            principal = _local_id(view.get("principal_id")) if identities else None
            if principal and event["scope"]["request_id"] and view.get("result") != "INCOMPLETE":
                event["native"]["record"]["auth"] = {
                    "principal_id": principal, "group_id": _local_id(view.get("group_id")),
                }
            rows.append(event)
        window = _d(listed.get("window"))
        cut = (len(rows) != len(views) or window.get("counts_lower_bound") is True
               or window.get("truncated", len(views) >= limit) is not False)
        return EventBatch(rows, truncated=cut)

    def _gateway_events(self) -> EventBatch:
        # 동시 목록 갱신을 직렬화해 오래된 목록/상세가 새 캐시를 덮지 못하게 한다.
        with self._events_lock:
            with self._final_lock:
                generation = self._final_generation
            try:
                # 권한 변경과 삭제를 TTL 대기 없이 확인한다.
                listed = self.client.get("/api/requests", {"limit": self.REQUEST_LIMIT, "include_records": 1})
            except (RuntimeNotFound, RuntimeUnauthorized, RuntimeUnavailable):
                self._invalidate_final_events()
                raise
            views = listed.get("requests", []) if isinstance(listed, dict) else []
            active_ids = {v.get("request_id") for v in views[:self.REQUEST_LIMIT] if isinstance(v, dict)
                          and isinstance(v.get("request_id"), str) and _REQUEST_ID.fullmatch(v["request_id"])}
            with self._final_lock:
                self._final_events = {rid: hit for rid, hit in self._final_events.items()
                                      if rid in active_ids and time.monotonic() - hit[0] < self.FINAL_EVENT_TTL}
            out: list[Any] = []
            detail_window_limited=False
            def fetch(rid: str) -> tuple[Any, Exception | None]:
                with self._final_lock:
                    hit = self._final_events.get(rid)
                if hit is not None:
                    return hit[1], None
                try:
                    detail = self._detail(rid)
                except (RuntimeNotFound, RuntimeWindowIncomplete) as error:
                    return None, error
                record = pick_gateway_record(detail.get("gateway_records", []) if isinstance(detail, dict) else [])
                event = gateway_event(record) if record is not None else detail
                if record is not None and record.get("phase") == "final":
                    with self._final_lock:
                        if generation == self._final_generation:
                            self._final_events[rid] = (time.monotonic(), event)
                return event, None

            valid = list(dict.fromkeys(v.get("request_id") for v in views[:self.REQUEST_LIMIT]
                         if isinstance(v, dict) and isinstance(v.get("request_id"), str)
                         and _REQUEST_ID.fullmatch(v["request_id"])))
            inline = listed.get("gateway_records") if isinstance(listed, dict) else None
            if isinstance(listed, dict) and listed.get("detail_level") == "summary":
                details = {view["request_id"]: (gateway_summary_event(view), None)
                           for view in views[:self.REQUEST_LIMIT]
                           if isinstance(view, dict) and view.get("request_id") in active_ids}
            elif isinstance(inline, dict):
                # New Gateways return records from the very same fresh bounded
                # list read. Prefer them over cached finals and detail fanout.
                details = {}
                for rid in valid:
                    records = inline.get(rid)
                    if (not isinstance(records, list) or not records
                            or any(not isinstance(record, dict) or record.get("request_id") != rid
                                   for record in records)):
                        self._invalidate_final_events(rid)
                        details[rid] = (None, RuntimeWindowIncomplete(rid))
                        continue
                    record = pick_gateway_record(records)
                    if record is None:
                        self._invalidate_final_events(rid)
                    details[rid] = ((gateway_event(record), None) if record is not None
                                    else (None, RuntimeWindowIncomplete(rid)))
            else:
                # Older Gateways ignore the optional flag. Retain their existing
                # fresh-authorized list + bounded event-only detail cache path.
                with ThreadPoolExecutor(max_workers=self.DETAIL_WORKERS) as pool:
                    details = dict(zip(valid, pool.map(fetch, valid)))
            for view in views[:self.REQUEST_LIMIT]:
                rid = view.get("request_id") if isinstance(view, dict) else None
                if not isinstance(rid, str) or not _REQUEST_ID.fullmatch(rid):
                    out.append(view)
                    continue
                event, error = details[rid]
                if error is not None:
                    if isinstance(error, RuntimeWindowIncomplete):
                        detail_window_limited = True
                    continue
                out.append(event)
            window=_d(listed.get('window')) if isinstance(listed,dict) else {}
            listed_cut=window['truncated'] if isinstance(window.get('truncated'),bool) else len(views)>=self.REQUEST_LIMIT
            cut=detail_window_limited or listed_cut
            lower=window.get('counts_lower_bound') is True
            return EventBatch(out, truncated=cut, source_windows={
                "gateway": {"returned": len(out), "total":_int(window.get("total_lower_bound")) if not lower else None, "limit": self.REQUEST_LIMIT,
                            "truncated": cut,
                            **({'total_lower_bound':_int(window.get('total_lower_bound')) or len(views)} if lower else {})}})

    def scoped_events(self, scope: dict[str, str], *, evidence: bool = False) -> EventBatch:
        return self._observation_events(evidence=evidence, scope=scope)

    def _observation_events(self, *, evidence: bool = False, scope: dict[str, str] | None = None) -> EventBatch:
        def fetch(params):
            if evidence:
                if self._evidence_client is None:
                    raise RuntimeUnauthorized("missing evidence client")
                return self._evidence_client.get("/api/observations/evidence", params)
            # Arbitrary IDs and timestamps must not accumulate in the fixed-feed cache.
            if scope:
                return self.client.get("/api/observations", params)
            return self._get("/api/observations", params)

        def read(params):
            try:
                return fetch(params)
            except RuntimeUnsupportedObservationFilters:
                compatible = {key: val for key, val in params.items() if key not in NEW_FILTERS}
                if params.get("flow") in ("dropped", "policy_denied"):
                    # The old Hubble collector stores DROPPED as 'dropped'.
                    compatible["verdict"] = "dropped"
                payload = fetch(compatible)
                if not isinstance(_d(payload).get("observations"), list):
                    raise RuntimeInvalidResponse("invalid observation feed")
                return legacy_window(payload, params)

        out: list[Any] = []
        windows: dict[str, dict[str, Any]] = {}
        engine_scope = None
        sources = (scope["source"],) if scope else ("hubble", "tetragon", "management_listener", "engine_health")
        for source in sources:
            try:
                payload = read(scope or {"source": source})
            except RuntimeNotFound:
                if source!="engine_health":raise
                # Older Gateways can lack this new observation source. Its
                # coverage stays unknown while existing event feeds remain readable.
                payload = {}
            records = _d(payload).get("observations")
            if not isinstance(records, list):
                if scope:
                    raise RuntimeInvalidResponse("invalid observation feed")
                records = []
            if source == "hubble" and any(
                    isinstance(r, dict) and r.get("traffic_direction") in ("INGRESS", "EGRESS")
                    and isinstance(r.get("dst" if r["traffic_direction"] == "INGRESS" else "src"), dict)
                    for r in records):
                try:
                    engine_scope = checklist_engine_scope(self._get("/api/target"))
                except (RuntimeNotFound, RuntimeUnavailable):
                    engine_scope = None
                # RuntimeUnauthorized propagates: never hide a permission failure.
            rule_cut = False
            rule_history_limited = False
            limit = 50
            if source == "tetragon" and not (scope and scope.get("event_id")):
                # Exact-ID lookups use the base query alone. Keep the general feed, then reserve ten recent observations
                # per checklist rule within Gateway's protected 4MiB/4096-row
                # tail. New Gateways batch five rules into one tail read; older
                # ones retain their exact rule_id filter and parallel fanout.
                rules = sorted({rule for check in CHECKS for rule in check["rules"]
                                if rule.startswith("TG-")})
                limit += 10 * len(rules)
                capabilities = _d(_d(payload.get("window")).get("rule_groups")) if isinstance(payload, dict) else {}
                grouped = capabilities.get("max_rules") == 5 and capabilities.get("per_rule_limit") == 10
                groups = [rules[i:i + 5] for i in range(0, len(rules), 5)] if grouped else [[r] for r in rules]
                def fetch_rules(group):
                    return read({**{k: v for k, v in (scope or {}).items() if k in ("from", "to")}, "source": source,
                                     "rule_ids" if grouped else "rule_id": ",".join(group)})
                if len(groups) == 1:
                    group_payloads = [fetch_rules(groups[0])]
                else:
                    with ThreadPoolExecutor(max_workers=5) as pool:
                        group_payloads = list(pool.map(fetch_rules, groups))
                rule_payloads = [extra for group, extra in zip(groups, group_payloads) for _ in group]
                base_records = records
                records = []
                seen: set[str] = set()
                for record in base_records:
                    if isinstance(record, dict):
                        key = observation_event(record)["event_id"]
                        if key in seen:
                            continue
                        seen.add(key)
                    records.append(record)
                for rule, extra in zip(rules, rule_payloads):
                    candidates = extra.get("observations", []) if isinstance(extra, dict) else []
                    candidates = [r for r in candidates if isinstance(r, dict)
                                  and r.get("source") == source and r.get("rule_id") == rule]
                    rule_window = _d(extra.get("window")) if isinstance(extra, dict) else {}
                    counts = _d(extra.get("counts")) if isinstance(extra, dict) else {}
                    rule_total = _int(_d(counts.get("rule_id")).get(rule)) if grouped else _int(counts.get("total"))
                    rule_history_limited |= (rule_window.get("truncated") is True
                                             or rule_window.get("counts_lower_bound") is True)
                    for record in candidates[:10]:
                        key = observation_event(record)["event_id"]
                        if key not in seen:
                            records.append(record)
                            seen.add(key)
                    represented = sum(isinstance(r, dict) and r.get("source") == source
                                      and r.get("rule_id") == rule for r in records)
                    rule_cut |= len(candidates) > represented or (rule_total is not None and rule_total > represented)
                records.sort(key=lambda r: (str(r.get("observed_at", "")), observation_event(r)["event_id"])
                             if isinstance(r, dict) else ("", ""), reverse=True)
            for record in records:
                out.append(observation_event(record, engine_scope=engine_scope) if isinstance(record, dict) else record)
            total = _int(_d(payload.get("counts")).get("total")) if isinstance(payload, dict) else None
            window=_d(payload.get('window')) if isinstance(payload,dict) else {}
            lower=window.get('counts_lower_bound') is True or window.get('truncated') is True
            lower = lower or rule_history_limited or (total is not None and total < len(records))
            windows[source] = {"returned": len(records), "total": None if lower else total, "limit": limit,
                               "truncated": True if lower or rule_cut else total > len(records) if total is not None else None,
                               **({'total_lower_bound':max(total, len(records))} if lower and total is not None else {})}
        return EventBatch(out, truncated=any(w["truncated"] is True for w in windows.values()), source_windows=windows, checklist_engine_scope=engine_scope)

    def events(self) -> EventBatch:
        gateway = self._gateway_events()
        observations = self._observation_events()
        return EventBatch(gateway.candidates + observations.candidates,
                          truncated=gateway.truncated or observations.truncated,
                          source_windows={**gateway.source_windows, **observations.source_windows},
                          checklist_engine_scope=observations.checklist_engine_scope)

    def evidence_events(self) -> EventBatch:
        gateway = self._gateway_events()
        observations = self._observation_events(evidence=True)
        return EventBatch(gateway.candidates + observations.candidates,
                          truncated=gateway.truncated or observations.truncated,
                          source_windows={**gateway.source_windows, **observations.source_windows},
                          checklist_engine_scope=observations.checklist_engine_scope)

    def asset_history(self) -> dict[str, Any]:
        if self._evidence_client is None:
            raise RuntimeUnauthorized("missing evidence client")
        return self._evidence_client.get("/api/assets/evidence")

    def evidence_detail(self, request_id: str) -> DetailResult:
        if self._evidence_client is None:
            raise RuntimeUnauthorized("missing evidence client")
        if not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeNotFound(request_id)
        detail = self._evidence_client.get(f"/api/requests/{request_id}/evidence")
        record = pick_gateway_record(detail.get("gateway_records", []))
        return DetailResult(event=gateway_event(record) if record is not None else None,
                            detail=request_detail_doc(detail))

    def request_detail(self, request_id: str) -> DetailResult:
        if not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeNotFound(request_id)
        detail = self._detail(request_id)
        record = pick_gateway_record(detail.get("gateway_records", []))
        if detail.get("detail_level") == "summary" and isinstance(detail.get("final_state"), dict):
            event = gateway_summary_event(detail["final_state"])
        else:
            event = gateway_event(record) if record is not None else None
        return DetailResult(
            event=event,
            detail=request_detail_doc(detail) if isinstance(detail, dict) else detail,
        )

    def request_evidence(self, request_id: str) -> bytes:
        if not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeNotFound(request_id)
        if self._evidence_client is None:
            raise RuntimeUnavailable("request evidence export credential is unavailable")
        try:
            return self._evidence_client.get_bytes(f"/api/requests/{request_id}/evidence")
        except (RuntimeNotFound,RuntimeWindowIncomplete):
            self._invalidate_final_events(request_id)
            raise
        except (RuntimeUnauthorized, RuntimeUnavailable):
            self._invalidate_final_events()
            raise

    def summary(self) -> Summary:
        # Match the list's fresh read and recheck the viewer credential each poll.
        data = self.client.get("/api/summary", {"trend": 1})
        if not isinstance(data, dict) or not isinstance(raw := data.get("counts"), dict):
            raise RuntimeInvalidResponse("invalid request summary")
        counts = {outcome: raw.get(result, 0) for result, outcome in SUMMARY_RESULT_TO_OUTCOME.items()}
        counts["unknown"] = data.get("incomplete", 0)
        total = data.get("total")
        if any(type(value) is not int or value < 0 for value in (*counts.values(), total)):
            raise RuntimeInvalidResponse("invalid request summary counts")
        corrupt = data.get("corrupt_lines")
        corrupt_total = sum(v for v in corrupt.values() if isinstance(v, int)) if isinstance(corrupt, dict) else None
        return Summary(
            counts=counts,
            trend=_trend(data, counts, total),
            total=total,
            corrupt_lines=corrupt_total,
            generated_at=_str_or_none(data.get("generated_at")),
            counts_lower_bound=_d(data.get("window")).get("counts_lower_bound") is True,
            history_truncated=_d(data.get("window")).get("truncated") is True,
        )

    def checklist_evidence(self, *, include_route_details: bool = False) -> list[dict[str, Any]]:
        """Read existing side records without adding fabricated runtime events."""
        from .checklist_evidence import supporting_evidence
        documents = {}
        unavailable = []
        for path, source, check in (
            ("/api/route-rejections", "route_audit", "REQ-02"),
            ("/api/collectors", "collectors", "OBS-11"),
        ):
            if source == "route_audit" and not include_route_details:
                unavailable.append(dict(check_id=check, kind="availability", source=source,
                                        observed_at=None, state="restricted"))
                continue
            try:
                documents[source] = self._get(path, {"limit": 100} if source == "route_audit" else None)
            except (RuntimeNotFound, RuntimeUnavailable) as error:
                unavailable.append(dict(check_id=check, kind="availability", source=source,
                    observed_at=None, state="unsupported" if isinstance(error, RuntimeNotFound) else "unavailable"))
            # Authorization failures remain explicit and are never converted to unknown.
        return supporting_evidence(documents.get("route_audit"), documents.get("collectors")) + unavailable

    def status(self) -> Any:
        try:
            target = self._get("/api/target")
        except RuntimeNotFound:
            target = None  # target 지원 전 Gateway
        return runtime_status(
            self._get("/api/status"),
            self._get("/api/policy"),
            self._get("/api/collectors"),
            target=target,
            summary=self._get("/api/summary"),
            revalidation=self._get("/api/revalidation"),
            observations=self._observation_counts(),
            baseline=self._get("/api/baseline"),
        )

    def _observation_counts(self) -> Any:
        try:
            return self._get("/api/observations", {"counts_only": "1"})
        except RuntimeUnavailable as error:
            if str(error) != "HTTP 400":
                raise
            return self._get("/api/observations")  # older Gateway

    def phase_timeline(self) -> dict[str, Any]:
        return self._get("/api/phase-timeline")

    def tetragon_status(self) -> dict[str, Any]:
        try:
            return self._get("/api/tetragon-status")
        except RuntimeNotFound:
            return {"schema_version": "runtime-tetragon-state/1.0", "state": "not_configured", "fresh": False,
                    "error": "연결된 Gateway가 Tetragon 상태 조회를 지원하지 않습니다"}

    def gpu_status(self) -> dict[str, Any]:
        try:
            return self._get("/api/gpu-status")
        except RuntimeNotFound:
            return {"schema_version": "runtime-gpu-status/1.0", "state": "not_configured", "fresh": False, "gpus": []}

    def lab_report(self) -> Any:
        return lab_report_doc(self._get("/api/lab-report"))

    def revalidation(self) -> list[Any]:
        data = self._get("/api/revalidation")
        items = data.get("requests", []) if isinstance(data, dict) else []
        return [revalidation_request(i) if isinstance(i, dict) else i for i in items]

    def ping(self) -> str:
        try:
            self.client.get("/api/summary")
        except RuntimeUnauthorized:
            return "unauthorized"
        except RuntimeUnavailable:
            return "disconnected"
        return "connected"
