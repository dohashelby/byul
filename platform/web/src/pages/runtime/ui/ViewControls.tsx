import { useQuery } from "@tanstack/react-query";
import { getJson } from "../../../api/client";
import { useDocList } from "../../../api/hooks";
import type { GpuStatusResponse, Overview, RequestList, RuntimeEventList } from "../../../api/types";
import { useGlobalFilters, useParams } from "../../../lib/url";
import { formatLocal } from "../../../lib/time";
import s from "./runtime-ui.module.css";

const periods = { "15m": "최근 15분", "1h": "최근 1시간", "6h": "최근 6시간", "24h": "최근 24시간", all: "전체", "7d": "최근 7일", custom: "직접 지정" };
const durations: Record<string, number> = { "15m": 15, "1h": 60, "6h": 360, "24h": 1440, "7d": 10080 };
const refreshOptions = { "0": "끔", "10000": "10초", "30000": "30초", "60000": "1분" };

export function useRuntimeView() {
  const [params, patch] = useParams();
  const global = useGlobalFilters();
  const period = params.get("window") ?? global.period;
  const interval = params.get("refresh") ?? "30000";
  const refresh: Refresh = Object.hasOwn(refreshOptions, interval) ? Number(interval) || false : 30000;
  const environments = useDocList("environments").data?.items ?? [];
  const environmentTarget = global.env ? environments.find((entry) => entry.doc_id === global.env)?.target_ref : null;
  const selectedTarget = params.get("target") ?? environmentTarget;
  const match = (target: string | null | undefined) => !global.env && !selectedTarget
    || selectedTarget != null && target === selectedTarget;
  const offset = durations[period];
  const range = offset ? { from: Date.now() - offset * 60_000, to: null } : global.range;
  function selectRange(from: number, to: number) {
    patch({ window: null, period: "custom", from: new Date(from).toISOString(), to: new Date(to).toISOString() });
  }
  function selectPeriod(next: string) {
    const local = next === "15m" || next === "6h";
    patch({ window: local ? next : null, period: local ? "custom" : next,
      from: local ? new Date(Date.now() - durations[next] * 60_000).toISOString() : null, to: null, page: null });
  }
  return { params, patch, range, refresh, interval, environments, selectedTarget, match, selectRange, selectPeriod, period, env: global.env };
}

type View = ReturnType<typeof useRuntimeView>;

export function Toolbar({ view, updated, targets, retry }: { view: View; updated: number; targets: (string | null | undefined)[]; retry: () => void }) {
  const choices = [...new Set([...targets, view.selectedTarget].filter((value): value is string => Boolean(value)))];
  const options = Object.entries(periods).filter(([key]) => key !== "7d" && key !== "custom" || key === view.period);
  return <div className={s.toolbar} aria-label="런타임 조회 범위">
    <label>환경<select value={view.env ?? ""} onChange={(e) => view.patch({ env: e.target.value || null, target: null, page: null })}>
      <option value="">전체 환경</option>
      {view.environments.map((entry) => <option key={entry.doc_id} value={entry.doc_id}>{entry.doc_id}</option>)}
    </select></label>
    <label>대상<select value={view.selectedTarget ?? ""} disabled={Boolean(view.env)}
      onChange={(e) => view.patch({ target: e.target.value || null, page: null })}>
      <option value="">전체 대상</option>
      {choices.map((target) => <option key={target} value={target}>{target}</option>)}
    </select></label>
    <label className={s.toolbarEnd}>기간<select value={view.period} onChange={(e) => view.selectPeriod(e.target.value)}>
      {options.map(([value, title]) => <option value={value} key={value}>{title}</option>)}
    </select></label>
    <label>새로고침<select value={view.interval} onChange={(e) => view.patch({ refresh: e.target.value })}>
      {Object.entries(refreshOptions).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
    </select></label>
    <button type="button" onClick={retry}>지금 갱신</button>
    {updated > 0 && <time dateTime={new Date(updated).toISOString()}>마지막 갱신 {formatLocal(new Date(updated).toISOString())}</time>}
  </div>;
}

type Refresh = number | false;

function useViewQuery<T>(queryKey: readonly unknown[], path: string, refresh: Refresh) {
  return useQuery({ queryKey, queryFn: () => getJson<T>(path), refetchInterval: refresh, refetchIntervalInBackground: false, refetchOnWindowFocus: false });
}

export const useViewEvents = (refresh: Refresh) => useViewQuery<RuntimeEventList>(["runtime", "events"], "/api/runtime/events", refresh);
export const useViewRequests = (refresh: Refresh) => useViewQuery<RequestList>(["runtime", "requests"], "/api/runtime/requests", refresh);
export const useViewGpu = (refresh: Refresh) => useViewQuery<GpuStatusResponse>(["runtime", "gpu-status"], "/api/runtime/gpu-status", refresh);
export const useViewOverview = (env: string | null, refresh: Refresh) =>
  useViewQuery<Overview>(["overview", env], env ? `/api/overview?environment_id=${encodeURIComponent(env)}` : "/api/overview", refresh);
