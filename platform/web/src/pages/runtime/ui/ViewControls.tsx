import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { getJson } from "../../../api/client";
import { useDocList } from "../../../api/hooks";
import type { GpuStatusResponse, Overview, RequestList, RuntimeEventList } from "../../../api/types";
import { useGlobalFilters, useParams } from "../../../lib/url";
import { formatLocal } from "../../../lib/time";
import s from "./runtime-ui.module.css";

const refreshOptions = [
  ["10000", "10초 (기본)"], ["30000", "30초"], ["60000", "1분"], ["0", "끔"],
] as const;
const defaultRefresh = refreshOptions[0][0];

export function useRuntimeView() {
  const [params, patch] = useParams();
  const global = useGlobalFilters();
  const requestedInterval = params.get("refresh");
  const interval = refreshOptions.find(([value]) => value === requestedInterval)?.[0] ?? defaultRefresh;
  const refresh: Refresh = Number(interval) || false;
  const environments = useDocList("environments").data?.items ?? [];
  const environmentTarget = global.env ? environments.find((entry) => entry.doc_id === global.env)?.target_ref : null;
  const selectedTarget = global.env ? environmentTarget : params.get("target");
  const match = (target: string | null | undefined) => !global.env && !selectedTarget
    || selectedTarget != null && target === selectedTarget;
  function selectRange(from: number, to: number) {
    patch({ window: null, period: "custom", from: new Date(from).toISOString(), to: new Date(to).toISOString() });
  }
  return { params, patch, range: global.range, refresh, interval, selectedTarget, match, selectRange, env: global.env };
}

type View = ReturnType<typeof useRuntimeView>;

export function Toolbar({ view, updated, targets, retry, children }: {
  view: View; updated: number; targets: (string | null | undefined)[]; retry: () => void; children: ReactNode;
}) {
  const choices = [...new Set([...targets, view.selectedTarget].filter((value): value is string => Boolean(value)))];
  return <div className={s.toolbar} aria-label="런타임 조회 범위">
    <label>대상<select value={view.selectedTarget ?? ""} disabled={Boolean(view.env)}
      onChange={(e) => view.patch({ target: e.target.value || null, page: null })}>
      <option value="">전체 대상</option>
      {choices.map((target) => <option key={target} value={target}>{target}</option>)}
    </select></label>
    {children}
    <label className={s.toolbarEnd}>자동 갱신<select value={view.interval} onChange={(e) => view.patch({ refresh: e.target.value })}>
      {refreshOptions.map(([value, title]) => <option key={value} value={value}>{title}</option>)}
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
