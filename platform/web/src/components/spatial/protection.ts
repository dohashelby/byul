import { useEffect, useRef, useState } from "react";
import type { PolicyDoc, RequestRow, RuntimeEvent, RuntimeStatus } from "../../api/types";
import type { ReportRef } from "../../lib/reportRef";

type Binding = NonNullable<PolicyDoc["update_verification"]>;
export function observed(status: RuntimeStatus | null | undefined, field: string) {
  const value = status?.comparisons?.target?.rows.find((r) => r.field === field)?.observed;
  return typeof value === "string" && value.trim() ? value : undefined;
}
export const engineLabel = (name?: string | null) =>
  name === "vllm" ? "vLLM" : name === "sglang" ? "SGLang" : name === "mock" ? "예시 엔진" : name;

// runtime-status.schema.json references the policy fragment. Some generated clients
// resolve that fragment to the entire policy. Never infer a binding from the newest report.
function inlineBinding(value: unknown): value is Binding {
  if (!value || typeof value !== "object" || !("state" in value) || !("engine" in value)) return false;
  return (
    !!value.engine &&
    typeof value.engine === "object" &&
    (value.state === "unverified_allowed" || value.state === "report_found")
  );
}
export function verification(status?: RuntimeStatus | null, expected?: ReportRef) {
  const raw = status?.update_verification;
  const binding = inlineBinding(raw) ? raw : raw?.update_verification;
  const ref = binding?.report_ref;
  const boundTarget = raw && !inlineBinding(raw) ? raw.target_ref : undefined;
  const engine = binding?.engine;
  const name = observed(status, "engine.kind") ?? status?.backend?.kind;
  const version = observed(status, "engine.version");
  const digest = observed(status, "engine.image_digest");
  let label = "검증 정보 미수집";
  let linked: ReportRef | undefined;
  if (binding?.state === "unverified_allowed") label = "업데이트 미검증 판본";
  else if (binding) {
    if (
      !ref?.id ||
      ref.kind !== "RPT" ||
      !Number.isInteger(ref.revision) ||
      ref.revision < 1 ||
      !/^[a-f0-9]{64}$/.test(ref.sha256) ||
      !status?.target?.target_ref ||
      !name ||
      !version ||
      !engine?.name ||
      !engine.version ||
      (engine.image_digest && !digest)
    )
      label = "판본 확인 불가";
    else if (
      (boundTarget && boundTarget !== status.target.target_ref) ||
      name !== engine.name ||
      version !== engine.version ||
      (engine.image_digest && engine.image_digest !== digest) ||
      (expected && (ref.id !== expected.id || ref.revision !== expected.revision || ref.sha256 !== expected.sha256))
    ) {
      label = "검증 대상 불일치";
    } else {
      label = "검증 판본 일치";
      linked = ref;
    }
  }
  return { label, linked, engine };
}

export function sensor(event: RuntimeEvent) {
  if (event.source === "hubble") return "network";
  if (event.source !== "tetragon") return;
  switch (event.observation?.kind) {
    case "process_exec":
    case "process_exit":
      return "process";
    case "file_access":
      return "file";
  }
}

type Feed = { requests?: RequestRow[]; events?: RuntimeEvent[]; status?: RuntimeStatus | null };
type Cursor = { time: number; ids: Set<string> };
type History = { requests?: Cursor; events?: Cursor; errors?: Set<string> };
// A new filter, first response, or the recovery of an unavailable feed establishes
// a baseline. Keep only IDs at the high-water timestamp, never the entire history.
function advance<T extends { event_id: string; recorded_at: string | null }>(
  before: Cursor | undefined,
  rows: T[] | undefined,
  mark: (row: T) => void,
) {
  if (!rows) return;
  const next = { time: before?.time ?? -Infinity, ids: new Set(before?.ids) };
  for (const row of rows) {
    const t = Date.parse(row.recorded_at ?? "");
    if (!row.event_id || !Number.isFinite(t)) continue;
    if (before && (t > before.time || (t === before.time && !before.ids.has(row.event_id)))) mark(row);
    if (t > next.time) {
      next.time = t;
      next.ids.clear();
    }
    if (t === next.time) next.ids.add(row.event_id);
  }
  return next;
}
export function activity(history: History, { requests, events, status }: Feed) {
  const ids = new Set<string>();
  history.requests = advance(history.requests, requests, (row) => {
    ids.add("gateway");
    if (row.delivery_attempted === false) ids.add("stop");
    if (row.delivery_attempted === true && row.target_ref && row.target_ref === status?.target?.target_ref)
      ids.add("delivery");
  });
  history.events = advance(history.events, events, (event) => {
    const id = sensor(event);
    if (id) ids.add(id);
    if (event.evidence_refs?.length) ids.add("evidence");
  });
  const errors = status?.collectors.filter((c) => c.state === "error").map((c) => c.source);
  if (history.errors)
    for (const source of errors ?? []) {
      if (history.errors.has(source)) continue;
      if (source === "observation_feed_hubble") ids.add("network");
      if (source === "observation_feed_tetragon") {
        ids.add("process");
        ids.add("file");
      }
      ids.add("collector");
    }
  history.errors = errors && new Set(errors);
  return [...ids];
}
export function useActivity(scope: string, data: Feed) {
  const history = useRef<{ scope: string; cursor: History }>({ scope, cursor: {} });
  const [pulse, setPulse] = useState<string[]>([]);
  useEffect(() => {
    if (history.current.scope !== scope) {
      history.current = { scope, cursor: {} };
      setPulse([]);
    }
    const changed = activity(history.current.cursor, data);
    if (changed.length && !document.hidden) setPulse(changed);
  }, [scope, data.requests, data.events, data.status]);
  useEffect(() => {
    if (!pulse.length) return;
    const timer = window.setTimeout(() => setPulse([]), 950);
    return () => window.clearTimeout(timer);
  }, [pulse]);
  return pulse;
}
