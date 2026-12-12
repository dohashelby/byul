"""The bounded incident query shared by the Gateway and the local CLI."""

from dataclasses import dataclass
from pathlib import Path

from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.incident_clock import (
    gateway_clock_scope, load_incident_clock_index, resolve_incident_clock_window,
)
from serving_runtime.observation.plugin_attribution import query_stage_latency_window
from serving_runtime.observation.request_attribution import attribute_incident_window
from serving_runtime.observation.window_reader import WindowReadOptions, read_gateway_window


@dataclass(frozen=True)
class IncidentQuery:
    gateway_records: str | Path
    engine_audit: str | Path | None
    observation_records: str | Path
    read_options: WindowReadOptions
    clock_snapshot: str | Path | None = None
    clock_context: str | None = None

    def attribute(self, *, start_at, end_at, pod=None):
        return attribute_incident_window(
            gateway_records_path=self.gateway_records, engine_audit_path=self.engine_audit,
            observation_records_path=self.observation_records, start_at=start_at, end_at=end_at,
            pod=pod, read_options=self.read_options, clock_snapshot_path=self.clock_snapshot,
            clock_context=self.clock_context,
        )

    def stage_latency(self, *, start_at, end_at, pod=None, min_stage_duration_ms=100):
        start, end = timestamp(start_at), timestamp(end_at)
        if start is None or end is None or start > end:
            raise ValueError("invalid incident time window")
        options = self.read_options
        rows, _ = read_gateway_window(
            self.gateway_records, start_dt=start, end_dt=end, margin_s=options.gateway_margin_s,
            max_read_bytes=options.max_read_bytes,
        )
        scope = gateway_clock_scope(rows, pod, end)
        index = load_incident_clock_index(
            self.observation_records, start_dt=start, end_dt=end, session=scope[1] if scope else None,
            snapshot_path=self.clock_snapshot, context=self.clock_context,
            require_observation_index=options.require_observation_index,
        )
        return query_stage_latency_window(
            self.gateway_records, self.engine_audit, start_at=start_at, end_at=end_at,
            min_stage_duration_ms=min_stage_duration_ms, pod=pod, read_options=options,
            clock_window=resolve_incident_clock_window(index, start, end, scope),
        )
