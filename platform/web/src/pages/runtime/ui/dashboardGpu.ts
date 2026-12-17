import { useState } from "react";
import type { GpuStatusResponse, RuntimeStatus } from "../../../api/types";

const unknownTime = -Infinity;

function timestamp(value?: string | null): number {
  const parsed = Date.parse(value ?? "");
  if (!Number.isFinite(parsed)) return unknownTime;
  // Gateway scope marks retain microseconds, while Date.parse rounds to milliseconds.
  const submillis = value?.match(/\.\d{3}(\d+)(?:Z|[+-]\d{2}:\d{2})$/i)?.[1];
  return submillis ? parsed + Number(`0.${submillis}`) : parsed;
}

function resourceScope(status?: RuntimeStatus | null): string | null {
  return status ? JSON.stringify([
    status.target.target_ref, status.target.target_id,
    status.observation_session_id, status.environment, status.run_id, status.backend.kind,
  ]) : null;
}

export function resourceIdentity(status?: RuntimeStatus | null): string | null {
  if (!status) return null;
  const marker = timestamp(status.target.scope_started_at);
  return JSON.stringify([resourceScope(status), Number.isFinite(marker) ? marker : status.target.instance_id]);
}

type Cursor = {
  statusTime: number;
  floor: number;
  marker: number;
  blockedMarker: number;
  latestSample: number;
  status?: RuntimeStatus | null;
  accepted?: GpuStatusResponse;
};

const empty: Cursor = {
  statusTime: unknownTime, floor: unknownTime, marker: unknownTime,
  blockedMarker: unknownTime, latestSample: unknownTime,
};

function advance(cursor: Cursor, status: RuntimeStatus | null | undefined, response?: GpuStatusResponse): Cursor {
  let next = cursor;
  const statusTime = timestamp(status?.generated_at);
  const statusMarker = timestamp(status?.target.scope_started_at);
  const previousStatusMarker = timestamp(cursor.status?.target.scope_started_at);
  const gpuMarker = timestamp(response?.item.scope_started_at);
  const collected = timestamp(response?.item.collected_at);

  if (status && statusTime >= cursor.statusTime
      && (resourceScope(status) !== resourceScope(cursor.status) || statusMarker >= previousStatusMarker)
      && (statusTime !== cursor.statusTime || resourceIdentity(status) !== resourceIdentity(cursor.status))) {
    next = { ...next, status, statusTime };
    if (cursor.status && resourceIdentity(status) !== resourceIdentity(cursor.status) && !Number.isFinite(statusMarker)) {
      // Older Gateways cannot identify the shared boundary. Keep their conservative cutoff.
      const observed = timestamp(status.target.instance_observed_at);
      const boundary = observed > cursor.latestSample && observed <= statusTime ? observed : statusTime;
      next = {
        ...next,
        floor: Math.max(cursor.floor, cursor.latestSample + 1, Number.isFinite(boundary) ? boundary : Date.now()),
        blockedMarker: cursor.marker,
        accepted: undefined,
      };
    }
  }

  // Either response can establish the new scope. Further observations of it only update status.
  const boundary = Math.max(timestamp(next.status?.target.scope_started_at), gpuMarker);
  if (boundary > next.marker) {
    next = { ...next, marker: boundary, floor: boundary, blockedMarker: unknownTime,
      latestSample: unknownTime, accepted: undefined };
  }

  if (!response || gpuMarker < next.marker
      || (Number.isFinite(next.blockedMarker) && gpuMarker <= next.blockedMarker)) return next;
  const item = response.item;
  const reportedValue = item.state === "ok" && item.fresh;
  if ((reportedValue || Number.isFinite(collected)) && collected < next.floor) return next;
  if (Number.isFinite(collected) && collected < next.latestSample) return next;
  if (next.accepted === response) return next;
  return { ...next, accepted: response, latestSample: Math.max(next.latestSample, collected) };
}

export function useDashboardGpu(status: RuntimeStatus | null | undefined, response?: GpuStatusResponse) {
  const [cursor, setCursor] = useState(empty);
  const example = response?.source.mode === "example";
  const next = advance(cursor, status, example ? undefined : response);
  if (next !== cursor) setCursor(next);
  const observedStatus = status ? next.status : status;
  const statusMarker = timestamp(observedStatus?.target.scope_started_at);
  return {
    gpu: example ? response : response ? next.accepted : undefined,
    epoch: next.floor,
    observedStatus,
    kvScope: Number.isFinite(timestamp(next.status?.target.scope_started_at)) ? next.marker : null,
    kvScopePending: Number.isFinite(statusMarker) && statusMarker < next.marker,
  };
}
