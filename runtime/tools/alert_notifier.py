"""Runtime alerts -> webhook (Slack / Discord / generic JSON). Off by default; dry-run unless --send.

Reads only the Gateway read API and sends short Korean summaries when
  - the Gateway denies requests (DENIED),
  - Tetragon observes suspicious exec or protected file access, or Hubble reports a dropped flow,
  - a collector / Tetragon status / GPU status / record store / the Gateway itself goes down, and when it recovers.

Never sent: prompts, responses, tokens, IP addresses, Pod or node names, file paths, request IDs.
Only counts, reason codes, rule IDs and fixed state words leave the host.

Event alerts are cursor based: the first run records the current position and does not
replay the backlog. Health alerts are edge triggered (ok -> bad, bad -> ok). Undelivered
alerts stay in a bounded queue in the 0600 state file and are retried on the next cycle.
The same state keeps bounded HTTP acceptance receipts for local inspection.
"""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Any, Callable, NamedTuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

SCHEMA = "runtime-alert/1.0"
STATE_SCHEMA = "runtime-alert-state/1.0"
MAX_PENDING = 200
MAX_RECEIPTS = 32
RECEIPT_OUTCOMES = ("receiver_accepted", "receiver_unconfirmed")
ALERT_REF = re.compile(r"[a-f0-9]{24}")
MAX_KEYS = 500
GATEWAY_FAILURES_BEFORE_ALERT = 2
SUSPICIOUS_EXEC = {"deny_attempted", "outside_allowlist", "suspect_binary", "exec_from_cache"}
BAD_HEALTH = {"stale", "error"}
GAP_SOURCES = frozenset({"observation_feed_tetragon", "observation_feed_hubble", "observation_feed_management_listener"})
GAP_BACKFILL = {
    "requested_unverified": "되채움 요청, 완전성 미확인",
    "not_available": "되채움 불가",
}
# A character-class check also accepts credentials, Pod names and addresses.
# Only known protocol vocabulary may leave the host, including in generic JSON.
REASON_CODES = frozenset(
    {
        "REQUEST_ALLOWED",
        "POLICY_MODEL_NOT_ALLOWED",
        "MODEL_NOT_ALLOWED",
        "MAX_TOKENS_EXCEEDED",
        "PRINCIPAL_MODEL_NOT_ALLOWED",
        "ROLE_NOT_ALLOWED",
        "AUTH_REQUIRED",
        "AUTH_INVALID",
        "AUTH_UNAVAILABLE",
        "CONTEXT_LIMIT_EXCEEDED",
        "CONCURRENCY_LIMIT",
        "CONNECTION_LIMIT",
        "POLICY_UNAVAILABLE",
        "POLICY_EXPIRED",
        "POLICY_REVOKED",
        "POLICY_NOT_YET_VALID",
        "CACHE_ISOLATION_UNAVAILABLE",
        "ASSET_INTEGRITY_FAILED",
        "ASSET_INTEGRITY_UNAVAILABLE",
        "APPROVAL_REQUIRED",
        "REVALIDATION_REQUIRED",
        "STORE_UNAVAILABLE",
    }
)
RULE_IDS = frozenset(
    {"TG-EXEC-01", "TG-SECRET-01", "TG-ASSET-01", "TG-ASSET-02", "TG-CACHE-01", "TG-DENY-01", "TG-HEALTH-01"}
)
DROP_REASONS = frozenset(
    {
        "POLICY_DENIED",
        "Policy denied",
        "POLICY_DENY",
        "INVALID_SOURCE_IP",
        "CT_TRUNCATED_OR_INVALID_HEADER",
        "CT_MISSING_TCP_ACK_FLAG",
        "UNKNOWN_L3_TARGET_ADDR",
    }
)
ORIGINS = frozenset({"real", "live", "synthetic"})
STATES = frozenset(
    {"ok", "degraded", "stale", "error", "missing", "never", "partial", "disconnected", "not_configured"}
)
SOURCES = frozenset(
    {
        "engine_health",
        "engine_info",
        "metrics",
        "record_retention",
        "asset_integrity",
        "cache_integrity",
        "native_receipt_observer",
        "observation_feed_tetragon",
        "observation_feed_hubble",
        "observation_feed_management_listener",
        "cilium_policy",
        "target_pods",
    }
)
FAILURE_REASONS = frozenset({"UNREACHABLE", "RESPONSE_TOO_LARGE", "INVALID_JSON", "PORT_FORWARD_FAILED"})
LABEL = re.compile(r"[A-Za-z0-9_.-]{1,40}")
FORMATS = ("slack", "discord", "generic")


class GatewayUnavailable(Exception):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - never follow redirects (token/webhook leak)
        return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _code(value: object, allowed: frozenset[str] | set[str] = REASON_CODES) -> str:
    return value if isinstance(value, str) and value in allowed else "OTHER"


def _timestamp(value: object) -> str:
    """Normalize before comparing; never persist or send arbitrary timestamp text."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else None
        if parsed is not None and parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        pass
    return ""


def read_env_file(path: Path) -> dict[str, str]:
    info = path.stat()
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise SystemExit("env file must not be readable by group/other (chmod 600)")
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in {"ALERT_WEBHOOK_URL", "RUNTIME_VIEWER_TOKEN"}:
            values[key.strip()] = value.strip().strip("\"'")
    return values


def check_webhook_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        raise SystemExit("ALERT_WEBHOOK_URL is invalid") from None
    if not host or parts.fragment or any(c.isspace() or ord(c) < 32 for c in url) or port == 0:
        raise SystemExit("ALERT_WEBHOOK_URL is invalid")
    local = host == "localhost"
    try:
        local = local or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise SystemExit("ALERT_WEBHOOK_URL must be https (http only for loopback tests)")
    if parts.username or parts.password:
        raise SystemExit("ALERT_WEBHOOK_URL must not contain credentials before the host")
    return url


# ---------------------------------------------------------------- Gateway reads


class GatewayReader:
    def __init__(self, base_url: str, token: str | None = None, timeout: float = 10, opener=None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.opener = opener or build_opener(_NoRedirect())

    def get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        url = self.base_url + path + ("?" + urlencode(params) if params else "")
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        try:
            with self.opener.open(Request(url, headers=headers), timeout=self.timeout) as response:
                body = response.read(8 * 1024 * 1024 + 1)
        except HTTPError as error:
            raise GatewayUnavailable(f"HTTP_{error.code}") from None
        except (URLError, OSError, TimeoutError):
            raise GatewayUnavailable("UNREACHABLE") from None
        if len(body) > 8 * 1024 * 1024:
            raise GatewayUnavailable("RESPONSE_TOO_LARGE")
        try:
            value = json.loads(body)
        except ValueError:
            raise GatewayUnavailable("INVALID_JSON") from None
        if not isinstance(value, dict):
            raise GatewayUnavailable("INVALID_JSON")
        return value


# ---------------------------------------------------------------- alert building


def _alert(
    kind: str,
    severity: str,
    title: str,
    *,
    count: int | None = None,
    details: dict[str, Any] | None = None,
    first_at: str | None = None,
    last_at: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "severity": severity,
        "title": title,
        "count": count,
        "details": details or {},
        "first_at": first_at,
        "last_at": last_at,
        "created_at": _now(),
    }


def _new_items(
    items: list[dict[str, Any]], at_key: str, key_fn: Callable[[dict], str], cursor: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Remember a bounded set of visible keys, including late arrivals behind the watermark."""
    dated = [(at, key_fn(item), item) for item in items if (at := _timestamp(item.get(at_key)))]
    if cursor is None:  # first run: remember the position, do not replay history
        latest = max((at for at, _, _ in dated), default="")
        return [], {
            "at": latest,
            "keys": sorted(k for at, k, _ in dated if at == latest)[:MAX_KEYS],
            "recent_keys": list(dict.fromkeys(k for _, k, _ in dated))[-MAX_KEYS:],
        }
    seen_at, seen_keys = _timestamp(cursor.get("at")), set(cursor.get("keys", []))
    recent = cursor.get("recent_keys")
    seen = set(recent) if recent is not None else seen_keys.copy()
    # Polling sources may deliver an earlier event late. Remember the whole
    # visible page, rather than discarding everything behind a time watermark.
    fresh = []
    for at, key, item in dated:
        eligible = recent is not None or at >= seen_at
        if eligible and key not in seen:
            fresh.append((at, key, item))
            seen.add(key)
    latest = max([seen_at] + [at for at, _, _ in dated])
    keys = {k for at, k, _ in dated if at == latest}
    if latest == seen_at:
        keys |= seen_keys
    remembered = list(dict.fromkeys((recent or []) + [k for _, k, _ in dated]))[-MAX_KEYS:]
    return [item for _, _, item in fresh], {"at": latest, "keys": sorted(keys)[:MAX_KEYS], "recent_keys": remembered}


def _fingerprint(item: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(item, sort_keys=True, default=str).encode()).hexdigest()[:24]


def _observation_fingerprint(item: dict[str, Any]) -> str:
    # Request attribution is assembled at read time and can change while
    # the underlying observation and its alert remain the same.
    return _fingerprint({key: value for key, value in item.items() if key != "request_attribution"})


def _span(items: list[dict[str, Any]], key: str) -> tuple[str | None, str | None]:
    times = sorted(at for item in items if (at := _timestamp(item.get(key))))
    return (times[0], times[-1]) if times else (None, None)


def denied_alerts(response: dict[str, Any], cursor, limit: int):
    items = [item for item in response.get("requests", []) if isinstance(item, dict)]

    def request_key(item):
        rid = item.get("request_id")
        # Keep compatibility with existing cursors without retaining arbitrary text.
        return rid if isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{32}", rid) else _fingerprint({"id": rid})

    new, cursor = _new_items(items, "recorded_at", request_key, cursor)
    if not new:
        return [], cursor
    reasons = Counter(_code(item.get("reason_code")) for item in new)
    first, last = _span(new, "recorded_at")
    details = {"reason_codes": dict(reasons.most_common(10))}
    if len(items) >= limit and len(new) == len(items):
        details["truncated"] = True  # more may exist beyond one page
    return [
        _alert(
            "gateway_denied",
            "warning",
            "Gateway 요청 차단",
            count=len(new),
            details=details,
            first_at=first,
            last_at=last,
        )
    ], cursor


def _tetragon_class(item: dict[str, Any]) -> str | None:
    if item.get("kind") == "process_exec":
        return "exec" if item.get("exec_verdict") in SUSPICIOUS_EXEC else None
    if item.get("kind") == "file_access":
        return "file"
    return None


def observation_alerts(response: dict[str, Any], source: str, cursor, total_before: int | None):
    items = [item for item in response.get("observations", []) if isinstance(item, dict)]
    new, cursor = _new_items(items, "observed_at", _observation_fingerprint, cursor)
    total = (response.get("counts") or {}).get("total")
    alerts = []
    if source == "tetragon":
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for item in new:
            cls = _tetragon_class(item)
            if cls:
                mode = "enforce" if item.get("action_mode") == "enforce" else "monitor"
                groups.setdefault((cls, mode), []).append(item)
        for (cls, mode), group in sorted(groups.items()):
            blocked = mode == "enforce"
            name = {"exec": "허용 목록 밖 실행", "file": "보호 파일 접근"}[cls]
            first, last = _span(group, "observed_at")
            alerts.append(
                _alert(
                    f"tetragon_{cls}_{'blocked' if blocked else 'detected'}",
                    "critical" if blocked else "warning",
                    (
                        "Tetragon 실행 차단 시도"
                        if cls == "exec" and blocked
                        else f"Tetragon {name} {'차단' if blocked else '탐지'}"
                    ),
                    count=len(group),
                    details={
                        "rule_ids": dict(Counter(_code(i.get("rule_id"), RULE_IDS) for i in group).most_common(10)),
                        **(
                            {
                                "exec_verdicts": dict(
                                    Counter(_code(i.get("exec_verdict"), SUSPICIOUS_EXEC) for i in group)
                                )
                            }
                            if cls == "exec"
                            else {}
                        ),
                        "data_origin": sorted({_code(i.get("data_origin"), ORIGINS) for i in group}),
                    },
                    first_at=first,
                    last_at=last,
                )
            )
    else:
        dropped = [item for item in new if item.get("verdict") == "dropped"]
        if dropped:
            first, last = _span(dropped, "observed_at")
            alerts.append(
                _alert(
                    "hubble_dropped",
                    "critical",
                    "Cilium 네트워크 차단",
                    count=len(dropped),
                    details={
                        "reasons": dict(Counter(_code(i.get("reason"), DROP_REASONS) for i in dropped).most_common(10)),
                        "data_origin": sorted({_code(i.get("data_origin"), ORIGINS) for i in dropped}),
                    },
                    first_at=first,
                    last_at=last,
                )
            )
    if (
        alerts
        and isinstance(total, int)
        and isinstance(total_before, int)
        and len(items) >= 50
        and len(new) == len(items)
        and total - total_before > len(new)
    ):
        for alert in alerts:
            alert["details"]["truncated"] = True  # only the latest 50 are visible per poll
    return alerts, cursor, total if isinstance(total, int) else total_before


def health_states(
    status: dict, collectors: dict, summary: dict, tetragon: dict | None, gpu: dict | None
) -> dict[str, str]:
    states: dict[str, str] = {}
    for item in collectors.get("collectors", []):
        if isinstance(item, dict) and item.get("source"):
            states["collector:" + _code(item["source"], SOURCES)] = _code(item.get("state"), STATES)
    store = summary.get("record_store") or {}
    states["record_store"] = "ok" if store.get("ok") is True else "error"
    if tetragon is not None:
        states["tetragon_status"] = _code(tetragon.get("state"), STATES)
    if gpu is not None:
        states["gpu_status"] = _code(gpu.get("state"), STATES)
    gateway = _code(status.get("status"), STATES)
    states["gateway"] = "ok" if gateway == "ok" else gateway
    return states


HEALTH_NAMES = {
    "record_store": "요청 기록 저장소",
    "tetragon_status": "Tetragon 상태 수집",
    "gpu_status": "GPU 지표 수집",
    "gateway": "Gateway 상태",
}


def _health_name(key: str) -> str:
    return HEALTH_NAMES.get(key) or ("수집기 " + key.split(":", 1)[1] if key.startswith("collector:") else key)


def _is_bad(key: str, value: str) -> bool:
    if key == "gateway":
        return value != "ok"
    return value in BAD_HEALTH


def health_alerts(previous: dict[str, str], current: dict[str, str], first_run: bool) -> list[dict[str, Any]]:
    alerts = []
    for key in sorted(set(previous) | set(current)):
        before, after = previous.get(key), current.get(key)
        if after is None:
            continue
        before = _code(before, STATES) if before is not None else None
        if _is_bad(key, after) and (first_run or before is None or not _is_bad(key, before) or before != after):
            alerts.append(
                _alert(
                    "health_down",
                    "critical",
                    f"{_health_name(key)} 이상: {after}",
                    details={"target": key, "state": after, "previous": before},
                )
            )
        elif after == "ok" and before is not None and _is_bad(key, before):
            alerts.append(
                _alert(
                    "health_recovered",
                    "info",
                    f"{_health_name(key)} 복구: {after}",
                    details={"target": key, "state": after, "previous": before},
                )
            )
    return alerts


def closed_gap_alerts(collectors: dict, state: dict[str, Any]) -> list[dict[str, Any]]:
    """Alert when a writer reports a new closed gap, even after it becomes healthy."""
    cursors = state.get("closed_gaps")
    if not isinstance(cursors, dict):
        cursors = {}
    state["closed_gaps"] = cursors
    alerts = []
    for item in collectors.get("collectors", []):
        if not isinstance(item, dict) or _code(item.get("source"), GAP_SOURCES) == "OTHER":
            continue
        source = item["source"]
        observed = item.get("last_value")
        writer = observed.get("writer") if isinstance(observed, dict) else None
        if not isinstance(writer, dict) or writer.get("configured") is not True:
            continue
        updated = _timestamp(writer.get("updated_at"))
        if not updated:
            continue
        gap = writer.get("last_gap")
        if gap is None:
            cursors.setdefault(source, "")
            continue
        if not isinstance(gap, dict):
            continue
        opened = _timestamp(gap.get("opened_at"))
        closed = _timestamp(gap.get("closed_at"))
        if not opened or not closed or not opened <= closed <= updated:
            continue
        backfill = gap.get("backfill")
        if not isinstance(backfill, str) or backfill not in GAP_BACKFILL:
            continue
        previous = cursors.get(source)
        if previous is not None and closed <= _timestamp(previous):
            continue
        cursors[source] = closed
        if previous is None:
            continue  # Baseline the latest historical gap on first observation.
        origins = {_code(value, ORIGINS) for value in (item.get("data_origin"), observed.get("data_origin"))}
        alerts.append(
            _alert(
                "observation_gap",
                "warning",
                f"{_health_name('collector:' + source)} 수집 공백: {GAP_BACKFILL[backfill]}",
                details={"target": "collector:" + source, "backfill": backfill,
                         "data_origin": sorted(origins - {"OTHER"})},
                first_at=opened,
                last_at=closed,
            )
        )
    return alerts


# ---------------------------------------------------------------- one cycle


def empty_state() -> dict[str, Any]:
    return {
        "schema_version": STATE_SCHEMA,
        "initialized": False,
        "cursors": {},
        "totals": {},
        "health": {},
        "closed_gaps": {},
        "gateway_failures": 0,
        "gateway_down_alerted": False,
        "pending": [],
        "dropped": 0,
        "mode": None,
        "delivery_receipts": [],
    }


def unreachable(state: dict[str, Any], reason: str, threshold: int = GATEWAY_FAILURES_BEFORE_ALERT) -> list[dict[str, Any]]:
    """Count a failed cycle; alert once after consecutive failures (edge triggered)."""
    state["gateway_failures"] = int(state.get("gateway_failures", 0)) + 1
    if state["gateway_failures"] >= threshold and not state.get("gateway_down_alerted"):
        state["gateway_down_alerted"] = True
        return [
            _alert(
                "gateway_unreachable",
                "critical",
                "Gateway 조회 실패",
                details={
                    "reason": (
                        reason if re.fullmatch(r"HTTP_[1-5][0-9]{2}", reason) else _code(reason, FAILURE_REASONS)
                    ),
                    "consecutive_failures": state["gateway_failures"],
                },
            )
        ]
    return []


def _optional_health(reader, path):
    try:
        return reader.get(path)
    except GatewayUnavailable:
        return {"state": "error"}


def collect(
    reader: GatewayReader,
    state: dict[str, Any],
    *,
    request_limit: int = 200,
    tetragon: bool = True,
    gpu: bool = True,
    health_only: bool = False,
    failure_threshold: int = GATEWAY_FAILURES_BEFORE_ALERT,
) -> list[dict[str, Any]]:
    """Advance state and return new alerts. Gateway failures become one edge-triggered alert."""
    first_run = not state.get("initialized")
    try:
        status = reader.get("/api/status")
        collectors = reader.get("/api/collectors")
        summary = reader.get("/api/summary")
        if not health_only:
            denied = reader.get("/api/requests", {"result": "DENIED", "limit": str(request_limit)})
            obs = {source: reader.get("/api/observations", {"source": source}) for source in ("tetragon", "hubble")}
    except GatewayUnavailable as error:
        return unreachable(state, str(error), failure_threshold)
    tetragon_state = _optional_health(reader, "/api/tetragon-status") if tetragon else None
    gpu_state = _optional_health(reader, "/api/gpu-status") if gpu else None
    alerts = []
    if state.get("gateway_down_alerted"):
        alerts.append(_alert("gateway_reachable", "info", "Gateway 조회 복구"))
    state["gateway_failures"], state["gateway_down_alerted"] = 0, False

    if not health_only:
        cursors = state.setdefault("cursors", {})
        totals = state.setdefault("totals", {})
        found, cursors["denied"] = denied_alerts(denied, None if first_run else cursors.get("denied"), request_limit)
        alerts += found
        for source in ("tetragon", "hubble"):
            found, cursors[source], totals[source] = observation_alerts(
                obs[source], source, None if first_run else cursors.get(source), totals.get(source)
            )
            alerts += found
    current = health_states(status, collectors, summary, tetragon_state, gpu_state)
    previous = state.get("health", {})
    alerts += health_alerts(previous, current, first_run)
    alerts += closed_gap_alerts(collectors, state)
    # Keep a known outage open through incomplete/no observation. Emit a
    # recovery only after the same source reports healthy again.
    for key, before in previous.items():
        after = current.get(key)
        if _is_bad(key, before) and after != "ok" and (after is None or not _is_bad(key, after)):
            current[key] = before
    state["health"] = current
    state["initialized"] = True
    return alerts


# ---------------------------------------------------------------- delivery


def render_text(alerts: list[dict[str, Any]], label: str) -> str:
    icon = {"critical": "🔴", "warning": "🟠", "info": "🟢"}
    lines = [f"[byul runtime · {label}] 알림 {len(alerts)}건"]
    for alert in alerts:
        count = f" {alert['count']}건" if alert.get("count") is not None else ""
        extra = []
        for key in ("reason_codes", "rule_ids", "reasons", "exec_verdicts"):
            if alert["details"].get(key):
                extra.append(", ".join(f"{k} {v}" for k, v in alert["details"][key].items()))
        if alert["details"].get("truncated"):
            extra.append("일부만 집계됨")
        if "synthetic" in alert["details"].get("data_origin", []):
            extra.append("합성 자료 포함")
        when = f" ({alert['first_at']} ~ {alert['last_at']})" if alert.get("first_at") else ""
        lines.append(
            f"{icon.get(alert['severity'], '•')} {alert['title']}{count}{when}"
            + (f" — {' / '.join(extra)}" if extra else "")
        )
    return "\n".join(lines)


def payload(alerts: list[dict[str, Any]], label: str, fmt: str) -> dict[str, Any]:
    text = render_text(alerts, label)
    if fmt == "slack":
        return {"text": text}
    if fmt == "discord":
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    return {
        "schema_version": SCHEMA, "label": label, "sent_at": _now(), "alerts": alerts,
        "alert_refs": [_fingerprint(alert) for alert in alerts], "text": text,
    }


def deliver(url: str, body: dict[str, Any], opener=None, timeout: float = 10) -> bool:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    request = Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "byul-runtime-alerts"})
    try:
        with (opener or build_opener(_NoRedirect())).open(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except (HTTPError, URLError, OSError, TimeoutError):
        return False


def queue(state: dict[str, Any], alerts: list[dict[str, Any]]) -> None:
    pending = state.setdefault("pending", []) + alerts
    overflow = max(0, len(pending) - MAX_PENDING)
    state["pending"] = pending[overflow:]
    state["dropped"] = int(state.get("dropped", 0)) + overflow


def flush(
    state: dict[str, Any],
    send: Callable[[list[dict[str, Any]]], bool],
    batch: int = 20,
    *,
    checkpoint: Callable[[list[dict[str, Any]], bool, str], None] | None = None,
) -> int:
    """Send pending alerts in batches; stop at the first failure and keep the rest."""
    sent = 0
    if state.get("dropped"):
        state["pending"].insert(
            0, _alert("alerts_dropped", "warning", "전송 대기 초과로 일부 알림 누락", count=state["dropped"])
        )
        state["dropped"] = 0
    while state.get("pending"):
        part = state["pending"][:batch]
        attempted_at = _now()
        accepted = send(part)
        if accepted:
            state["pending"] = state["pending"][batch:]
            sent += len(part)
        if checkpoint is not None:
            checkpoint(part, accepted, attempted_at)
        if not accepted:
            break
    return sent


def record_delivery(state: dict[str, Any], alerts: list[dict[str, Any]], accepted: bool, attempted_at: str) -> None:
    receipts = state["delivery_receipts"]
    receipts.append({
        "attempted_at": attempted_at,
        "recorded_at": _now(),
        "outcome": "receiver_accepted" if accepted else "receiver_unconfirmed",
        "alert_refs": [_fingerprint(alert) for alert in alerts],
    })
    del receipts[:-MAX_RECEIPTS]


def delivery_status(state: dict[str, Any]) -> dict[str, Any]:
    receipts = []
    for item in state["delivery_receipts"][-MAX_RECEIPTS:]:
        if not isinstance(item, dict) or item.get("outcome") not in RECEIPT_OUTCOMES:
            continue
        attempted, recorded = _timestamp(item.get("attempted_at")), _timestamp(item.get("recorded_at"))
        refs = item.get("alert_refs")
        if (
            not attempted or not recorded or not isinstance(refs, list) or not 0 < len(refs) <= 20
            or not all(isinstance(ref, str) and ALERT_REF.fullmatch(ref) for ref in refs)
        ):
            continue
        receipts.append({
            "attempted_at": attempted, "recorded_at": recorded, "outcome": item["outcome"], "alert_refs": refs,
        })
    return {
        "schema_version": "runtime-alert-delivery-status/1.0",
        "mode": state["mode"] if state["mode"] in ("send", "preview") else "unknown",
        "pending": len(state["pending"]),
        "pending_alert_refs": [_fingerprint(item) for item in state["pending"][:MAX_PENDING] if isinstance(item, dict)],
        "recent_delivery_attempts": receipts,
    }


@contextmanager
def state_lock(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    with os.fdopen(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as file:
        fcntl.flock(file.fileno(), fcntl.LOCK_EX)
        yield


# ---------------------------------------------------------------- state file


def load_state(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return empty_state()
    except (OSError, ValueError):
        return empty_state()  # unreadable state: restart from the current position, never replay
    if not isinstance(value, dict) or value.get("schema_version") != STATE_SCHEMA:
        return empty_state()
    state = {**empty_state(), **value}
    for key in ("delivery_receipts", "pending"):
        if not isinstance(state[key], list):
            state[key] = []
    return state


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".next")
    temporary.unlink(missing_ok=True)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as target:
        os.fchmod(target.fileno(), 0o600)
        json.dump(state, target, ensure_ascii=False, separators=(",", ":"))
        target.flush()
        os.fsync(target.fileno())
    temporary.replace(path)


# ---------------------------------------------------------------- CLI


class ManagedChannel(NamedTuple):
    name: str
    format: str
    endpoint: str
    draining: bool
    failure_threshold: int


def managed_channel(root: Path, state: dict) -> ManagedChannel:
    """Resolve the preconfigured channel. Never route queued alerts to a new recipient."""
    info = root.lstat()
    if not root.is_absolute() or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("invalid notification directory")

    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate notification field")
        return dict(pairs)

    def read(name):
        fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                    or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_nlink != 1 or meta.st_size > 65536):
                raise ValueError("invalid notification file")
            data = json.loads(os.read(fd, 65537), object_pairs_hook=unique)
            if not isinstance(data, dict):
                raise ValueError("invalid notification object")
            return data
        finally:
            os.close(fd)

    selection = read("settings.json")
    selected = selection["channel"]
    count = selection.get("failure_threshold", GATEWAY_FAILURES_BEFORE_ALERT)
    if type(count) is not int or not 1 <= count <= 100 or selection.keys() - {"channel", "failure_threshold"}:
        raise ValueError("invalid notification settings")
    key = state.get("channel") if state["pending"] else selected
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", key):
        raise ValueError("invalid or missing channel")
    entry = read("channels.json")[key]
    if not isinstance(entry, dict) or entry["format"] not in FORMATS or not isinstance(entry["url"], str):
        raise ValueError("invalid channel entry")
    try:
        url = check_webhook_url(entry["url"])
    except SystemExit:
        raise ValueError("invalid channel address") from None
    return ManagedChannel(key, entry["format"], url, key != selected, count)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--gateway-url", help="Gateway 주소(예: 포트포워드한 http://127.0.0.1:18080)")
    target.add_argument("--context", help="kubectl context(매 주기 Gateway 포트포워드)")
    target.add_argument("--delivery-status", action="store_true", help="전송 상태 파일의 수신 결과를 로컬에서 조회")
    parser.add_argument("--namespace", default=os.environ.get("BYUL_NAMESPACE", "serving"))
    parser.add_argument("--kubeconfig")
    parser.add_argument("--env-file", type=Path, help="0600 파일: ALERT_WEBHOOK_URL, 선택 RUNTIME_VIEWER_TOKEN")
    parser.add_argument("--state", type=Path, default=Path("/var/lib/serving-runtime/alert-state.json"))
    parser.add_argument("--format", choices=FORMATS, default="slack")
    parser.add_argument("--label", default=os.environ.get("BYUL_ALERT_LABEL", "gateway"), help="메시지 앞 서버 구분 이름(영문·숫자)")
    parser.add_argument("--send", action="store_true", help="실제 웹훅 전송. 없으면 보낼 내용만 출력")
    parser.add_argument(
        "--health-only", action="store_true", help="가용성·수집 상태·기록 저장소만 조회하고 사건 목록은 읽지 않음"
    )
    parser.add_argument("--no-tetragon", action="store_true")
    parser.add_argument("--no-gpu", action="store_true")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--interval", type=float, default=30)
    args = parser.parse_args(argv)
    if args.delivery_status:
        if args.send or args.watch:
            parser.error("--delivery-status is a local read and cannot watch or send")
        print(json.dumps(delivery_status(load_state(args.state)), ensure_ascii=False))
        return 0
    if not LABEL.fullmatch(args.label):
        parser.error("label must be 1-40 letters, digits, '.', '_' or '-'")
    if not math.isfinite(args.interval) or args.interval < 5:
        parser.error("interval must be at least 5 seconds and finite")
    env = read_env_file(args.env_file) if args.env_file else {}
    webhook = None
    directory = os.environ.get("BYUL_NOTIFY_DIR")
    if args.send and not directory:
        if not env.get("ALERT_WEBHOOK_URL"):
            parser.error("--send requires --env-file with ALERT_WEBHOOK_URL")
        webhook = check_webhook_url(env["ALERT_WEBHOOK_URL"])
    token = env.get("RUNTIME_VIEWER_TOKEN") or None

    def send(alerts: list[dict[str, Any]]) -> bool:
        body = payload(alerts, args.label, args.format)
        if webhook is None:
            print(json.dumps(body, ensure_ascii=False), flush=True)
            return True
        return deliver(webhook, body)

    transient = None
    while True:
        with state_lock(args.state):
            state = load_state(args.state)
            threshold = GATEWAY_FAILURES_BEFORE_ALERT
            if directory:
                try:
                    key, args.format, endpoint, draining, threshold = managed_channel(Path(directory), state)
                except (OSError, KeyError, ValueError, RecursionError):
                    print("Notification channel unavailable; check local settings", file=sys.stderr)
                    if not args.watch:
                        return 1
                    time.sleep(args.interval)
                    continue
                webhook = endpoint if args.send else None
                state["channel"] = key
            if webhook and state["mode"] == "preview":
                parser.error("send mode needs a separate state file")
            persist = bool(webhook) or state["mode"] == "preview" or not args.state.exists()
            if not persist:
                # Treat existing unmarked files as possible delivery state.
                # Preview can still watch with its own in-memory cursors.
                if transient is None:
                    transient = empty_state()
                state = transient
                if directory:
                    state["channel"] = key
            state["mode"] = "send" if webhook else "preview"
            if directory:
                save_state(Path(directory) / "current.json", {
                    "channel": key, "mode": state["mode"], "checked_at": _now(), "failure_threshold": threshold,
                })
            if directory and draining:
                connection = nullcontext(None)
            elif args.gateway_url:
                connection = nullcontext(args.gateway_url)
            else:
                from serving_runtime.common.kube_context import gateway_port
                from serving_runtime.operations.bundle_tools import _port_forward

                connection = _port_forward(args.context, args.namespace, args.kubeconfig, gateway_port())
            try:
                with connection as url:
                    alerts = [] if url is None else collect(
                        GatewayReader(url, token),
                        state,
                        tetragon=not args.no_tetragon,
                        gpu=not args.no_gpu,
                        health_only=args.health_only, failure_threshold=threshold,
                    )
            except (
                OSError,
                RuntimeError,
                subprocess.SubprocessError,
            ):  # port-forward could not start (StatusUnavailable is a RuntimeError)
                alerts = unreachable(state, "PORT_FORWARD_FAILED", threshold)
            queue(state, alerts)
            if persist:
                save_state(args.state, state)  # Persist cursors and retry queue before network delivery.

            def checkpoint(part, accepted, attempted_at):
                record_delivery(state, part, accepted, attempted_at)
                save_state(args.state, state)

            sent = flush(state, send, checkpoint=checkpoint if webhook else None)
            if persist and not webhook:
                save_state(args.state, state)
            print(
                json.dumps(
                    {
                        "new": len(alerts),
                        "sent": sent,
                        "pending": len(state["pending"]),
                        "mode": "send" if webhook else "dry_run",
                    }
                ),
                file=sys.stderr,
                flush=True,
            )
        if not args.watch:
            return 0 if not state["pending"] else 1
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
