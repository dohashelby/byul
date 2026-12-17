"""Gather and correlate enforcement observations."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Callable, Mapping
from urllib.error import URLError
from urllib.parse import urlencode

from serving_runtime.observation.observation_feed import HEARTBEAT_SCHEMA
from serving_runtime.enforcement.execpolicy import phase_evidence_trust

from .aws_evidence import (
    CASE_TITLES,
    CASE_RT_IDS,
    OBSERVATION_SOURCES,
    HTTPResponse,
    utc_now,
    parse_timestamp,
    occurred_after,
    safe_exception,
)
from .aws_verdicts import evaluate_case


class ObservationEvidence:
    @staticmethod
    def _normalized_raw(source: str, document: object) -> dict[str, Any] | None:
        if not isinstance(document, dict):
            return None
        if source == "hubble":
            flow = document.get("flow")
            if not isinstance(flow, dict):
                return None
            src = flow.get("source") if isinstance(flow.get("source"), dict) else {}
            dst = flow.get("destination") if isinstance(flow.get("destination"), dict) else {}
            ip = flow.get("IP") if isinstance(flow.get("IP"), dict) else {}
            l4 = flow.get("l4") if isinstance(flow.get("l4"), dict) else {}
            tcp = l4.get("TCP") if isinstance(l4.get("TCP"), dict) else {}
            return {
                "observed_at": flow.get("time"),
                "verdict": str(flow.get("verdict", "")).lower(),
                "src": {"namespace": src.get("namespace"), "pod": src.get("pod_name")},
                "dst": {
                    "namespace": dst.get("namespace"),
                    "pod": dst.get("pod_name"),
                    "ip": ip.get("destination"),
                    "port": tcp.get("destination_port"),
                },
            }
        event = document.get("process_kprobe")
        if not isinstance(event, dict):
            return None
        path = None
        for argument in event.get("args") or []:
            if not isinstance(argument, dict):
                continue
            file_arg = argument.get("file_arg")
            if isinstance(file_arg, dict) and isinstance(file_arg.get("path"), str):
                path = file_arg["path"]
        policy = event.get("policy_name")
        if not isinstance(policy, str):
            return None
        match = re.search(r"TG-[A-Z]+-\d+", policy.upper())
        return {
            "observed_at": document.get("time"),
            "rule_id": match.group(0) if match else None,
            "policy_name": policy,
            "path": path,
        }

    def _observation_refs(
        self,
        source: str,
        since: str,
        predicate: Callable[[Mapping[str, Any]], bool],
    ) -> tuple[bool, list[dict[str, Any]]]:
        path = self.observation_dir / f"{source}.jsonl"
        refs: list[dict[str, Any]] = []
        local_read = False
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                local_read = True
                for number, line in enumerate(handle, 1):
                    try:
                        document = json.loads(line)
                    except (json.JSONDecodeError, RecursionError):
                        continue
                    item = self._normalized_raw(source, document)
                    if item and occurred_after(item.get("observed_at"), since) and predicate(item):
                        refs.append(
                            {
                                "reference": f"{path}:{number}",
                                "observed_at": item.get("observed_at"),
                                "verdict": item.get("verdict"),
                                "rule_id": item.get("rule_id"),
                            }
                        )
        except OSError:
            pass
        if refs:
            return True, refs[:10]
        try:
            response, document = self._get_json("/api/observations?" + urlencode({"source": source}))
        except (OSError, URLError, TimeoutError):
            return local_read, []
        observations = document.get("observations") if document else None
        if response.status == 200 and isinstance(observations, list):
            for item in observations:
                if isinstance(item, dict) and occurred_after(item.get("observed_at"), since) and predicate(item):
                    refs.append(
                        {
                            "reference": f"GET /api/observations?source={source}",
                            "observed_at": item.get("observed_at"),
                            "verdict": item.get("verdict"),
                            "rule_id": item.get("rule_id"),
                        }
                    )
            return True, refs[:10]
        return local_read, []

    def _wait_observation_refs(
        self,
        source: str,
        since: str,
        predicate: Callable[[Mapping[str, Any]], bool],
    ) -> tuple[bool, list[dict[str, Any]]]:
        available = False
        for attempt in range(8):
            current_available, refs = self._observation_refs(source, since, predicate)
            available = available or current_available
            if refs:
                return True, refs
            if attempt < 7:
                self.sleep(2.0)
        return available, []

    def _tetragon_observations(self, since: str) -> tuple[bool, list[dict[str, Any]]]:
        """Use Gateway-normalized observations for verdict and cache generation."""
        try:
            response, document = self._get_json("/api/observations?" + urlencode({"source": "tetragon"}))
        except (OSError, URLError, TimeoutError):
            return False, []
        rows = document.get("observations") if document else None
        if response.status != 200 or not isinstance(rows, list):
            return False, []
        recent = [item for item in rows if isinstance(item, dict) and occurred_after(item.get("observed_at"), since)]
        counts = document.get("counts") if isinstance(document.get("counts"), dict) else {}
        total = counts.get("total")
        # The query returns only the latest 50 rows. Never claim zero warnings
        # if the requested interval may extend beyond that page.
        complete = not (isinstance(total, int) and total > len(rows) and len(rows) >= 50 and len(recent) == len(rows))
        return complete, recent

    def _tetragon_gaps_clear(self, since: str) -> bool:
        if not self.observation_dir.is_dir():
            return False
        path = self.observation_dir / "tetragon.gaps.jsonl"
        if not path.exists():
            return True
        try:
            gaps: dict[str, tuple[str | None, str | None]] = {}
            with path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    item = json.loads(line)
                    if not isinstance(item, dict) or item.get("kind") != "tetragon":
                        return False
                    gap_id = item.get("gap_id")
                    if not isinstance(gap_id, str):
                        return False
                    if item.get("event") == "gap_opened":
                        gaps[gap_id] = (item.get("opened_at"), None)
                    elif item.get("event") == "gap_closed":
                        opened, _ = gaps.get(gap_id, (item.get("opened_at"), None))
                        gaps[gap_id] = (opened, item.get("closed_at"))
            boundary = parse_timestamp(since)
            if boundary is None:
                return False
            return all(
                parse_timestamp(opened) is not None and parse_timestamp(closed) is not None and parse_timestamp(closed) < boundary
                for opened, closed in gaps.values()
            )
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
            return False

    def _tetragon_collector_ok(self) -> bool:
        try:
            response, collectors = self._collectors()
        except (OSError, URLError, TimeoutError, ValueError):
            return False
        return response.status == 200 and collectors.get("observation_feed_tetragon", {}).get("state") == "ok"

    def _wait_tetragon(
        self, since: str, predicate: Callable[[Mapping[str, Any]], bool]
    ) -> tuple[bool, dict[str, Any] | None]:
        available = False
        for attempt in range(8):
            readable, rows = self._tetragon_observations(since)
            available = available or readable
            match = next((item for item in rows if predicate(item)), None)
            if match is not None:
                return True, match
            if attempt < 7:
                self.sleep(2.0)
        return available, None

    def _engine_event(self, item: Mapping[str, Any], pod_name: str) -> bool:
        pod = item.get("pod")
        return isinstance(pod, Mapping) and pod.get("namespace") == self.namespace and pod.get("pod") == pod_name

    @staticmethod
    def _event_summary(item: Mapping[str, Any] | None, started_at: str) -> dict[str, Any] | None:
        if item is None:
            return None
        start, observed = parse_timestamp(started_at), parse_timestamp(item.get("observed_at"))
        return {
            "observed_at": item.get("observed_at"),
            "binary": item.get("binary"),
            "path": item.get("path"),
            "pod": item.get("pod"),
            "rule_id": item.get("rule_id"),
            "access": item.get("access"),
            "action_mode": item.get("action_mode"),
            "exec_verdict": item.get("exec_verdict"),
            "code_load_verdict": item.get("code_load_verdict"),
            "cache_generation": item.get("cache_generation"),
            "phase": item.get("phase"),
            "phase_evidence_trust": phase_evidence_trust(item)
            if "phase" in item or item.get("kind") == "process_exec"
            else "not_applicable",
            "phase_basis": item.get("phase_basis"),
            "phase_timeline_fresh": item.get("phase_timeline_fresh"),
            "detection_delay_s": round((observed - start).total_seconds(), 3) if start and observed else None,
        }

    def _case_result(
        self,
        case_id: str,
        started_at: str,
        command_start: int,
        http_start: int,
        facts: Mapping[str, Any],
        evidence: Mapping[str, Any],
    ) -> None:
        result, reason = evaluate_case(case_id, facts)
        case_http = self.http_events[http_start:]
        case_evidence: dict[str, Any] = {
            "request_ids": [event["request_id"] for event in case_http if isinstance(event.get("request_id"), str)],
            "http_codes": [event.get("status") for event in case_http],
            "record_fields_used": None,
            "observation_references": [],
        }
        case_evidence.update(evidence)
        item = {
            "case_id": case_id,
            "title": CASE_TITLES[case_id],
            "rt_ids": CASE_RT_IDS[case_id],
            "started_at": started_at,
            "ended_at": utc_now(),
            "result": result,
            "reason": reason,
            "commands": self.runner.history[command_start:],
            "http": case_http,
            "facts": dict(facts),
            "evidence": case_evidence,
        }
        self.cases.append(item)
        labels = {"passed": "통과", "failed": "실패", "not_run": "미실행", "unknown": "확인 불가"}
        print(f"{case_id} {CASE_TITLES[case_id]}: {labels[result]} — {reason}")

    def _run_case(self, case_id: str, function: Callable[[], tuple[dict[str, Any], dict[str, Any]]]) -> None:
        started_at = utc_now()
        command_start = len(self.runner.history)
        http_start = len(self.http_events)
        try:
            facts, evidence = function()
        except Exception as error:
            facts = {"unknown_reason": f"사례 실행 오류({safe_exception(error)})"}
            evidence = {}
        self._case_result(case_id, started_at, command_start, http_start, facts, evidence)


    def _collectors(self) -> tuple[HTTPResponse, dict[str, dict[str, Any]]]:
        response, document = self._get_json("/api/collectors")
        items = document.get("collectors") if document else None
        mapped = {
            item["source"]: item
            for item in items or []
            if isinstance(item, dict) and isinstance(item.get("source"), str)
        }
        return response, mapped

    def _wait_collectors_ok(self, timeout: float) -> tuple[bool, dict[str, dict[str, Any]]]:
        deadline = self.monotonic() + timeout
        latest: dict[str, dict[str, Any]] = {}
        while True:
            try:
                response, latest = self._collectors()
            except (OSError, URLError, TimeoutError):
                response = HTTPResponse(0, {}, b"")
            if response.status == 200 and all(
                latest.get(source, {}).get("state") == "ok" for source in OBSERVATION_SOURCES
            ):
                return True, latest
            if self.monotonic() >= deadline:
                return False, latest
            self.sleep(min(2.0, max(0.0, deadline - self.monotonic())))

    def _wait_collectors_not_ok(self, timeout: float) -> tuple[bool, dict[str, dict[str, Any]], float]:
        started = self.monotonic()
        deadline = started + timeout
        latest: dict[str, dict[str, Any]] = {}
        while True:
            try:
                response, latest = self._collectors()
            except (OSError, URLError, TimeoutError):
                response = HTTPResponse(0, {}, b"")
            if response.status == 200 and all(
                source in latest and latest[source].get("state") != "ok" for source in OBSERVATION_SOURCES
            ):
                return True, latest, self.monotonic() - started
            if self.monotonic() >= deadline:
                return False, latest, self.monotonic() - started
            self.sleep(min(2.0, max(0.0, deadline - self.monotonic())))

    def _heartbeat_snapshot(self, since: str) -> tuple[bool, bool, dict[str, dict[str, Any]]]:
        readable = True
        snapshots: dict[str, dict[str, Any]] = {}
        for kind in ("hubble", "tetragon"):
            path = self.observation_dir / f"{kind}.heartbeat.json"
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
                readable = False
                snapshots[kind] = {
                    "reference": str(path),
                    "read_error": safe_exception(error),
                }
                continue
            valid = (
                isinstance(document, dict)
                and document.get("schema") == HEARTBEAT_SCHEMA
                and document.get("kind") == kind
            )
            if not valid:
                readable = False
                snapshots[kind] = {
                    "reference": str(path),
                    "read_error": "invalid heartbeat schema or kind",
                }
                continue
            updated_at = document.get("updated_at")
            snapshots[kind] = {
                "reference": str(path),
                "state": document.get("state"),
                "updated_at": updated_at,
                "updated_after_stop_request": occurred_after(updated_at, since),
            }
        stopped = readable and all(
            snapshots[kind].get("state") == "stopped" and snapshots[kind].get("updated_after_stop_request") is True
            for kind in ("hubble", "tetragon")
        )
        return readable, stopped, snapshots

    def _wait_heartbeats_stopped(
        self, since: str, timeout: float
    ) -> tuple[bool | None, dict[str, dict[str, Any]], float]:
        started = self.monotonic()
        deadline = started + timeout
        latest: dict[str, dict[str, Any]] = {}
        readable_seen = False
        while True:
            readable, stopped, latest = self._heartbeat_snapshot(since)
            readable_seen = readable_seen or readable
            if stopped:
                return True, latest, self.monotonic() - started
            if self.monotonic() >= deadline:
                return (False if readable_seen else None), latest, self.monotonic() - started
            self.sleep(min(0.25, max(0.0, deadline - self.monotonic())))

    def _gap_positions(self) -> tuple[bool, dict[Path, int]]:
        positions: dict[Path, int] = {}
        if not self.observation_dir.is_dir():
            return False, {}
        try:
            paths = set(self.observation_dir.glob("*.gaps.jsonl"))
        except OSError:
            return False, {}
        paths.update(
            {
                self.observation_dir / "hubble.gaps.jsonl",
                self.observation_dir / "tetragon.gaps.jsonl",
            }
        )
        for path in sorted(paths):
            if not path.exists():
                positions[path] = 0
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    positions[path] = sum(1 for _ in handle)
            except OSError:
                return False, positions
        return True, positions

    @staticmethod
    def _new_gap_refs(positions: Mapping[Path, int]) -> tuple[bool, list[dict[str, Any]]]:
        refs: list[dict[str, Any]] = []
        for path, old_lines in positions.items():
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    for number, line in enumerate(handle, 1):
                        if number <= old_lines:
                            continue
                        try:
                            document = json.loads(line)
                        except (json.JSONDecodeError, RecursionError):
                            continue
                        if isinstance(document, dict) and document.get("event") in {"gap_opened", "gap_closed"}:
                            refs.append(
                                {
                                    "reference": f"{path}:{number}",
                                    "event": document.get("event"),
                                    "kind": document.get("kind"),
                                    "gap_id": document.get("gap_id"),
                                }
                            )
            except OSError:
                return False, refs
        return True, refs
