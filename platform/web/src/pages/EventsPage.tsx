import { useAuth } from "../api/auth";
import type { RuntimeEvent } from "../api/types";
import { type Column } from "../components/DataTable";
import { Time } from "../components/Value";
import { PHASE } from "../lib/labels";
import { bucketize, inRange } from "../lib/time";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { EventPanel } from "./runtime/ui/EventPanel";
import { attributionFor, categoryText, eventResult, eventTitle, RESULT_SERIES, ruleText, isExample, outcomeText, sourceText } from "./runtime/ui/eventDisplay";
import { CopyId, RuntimeState } from "./runtime/ui/Panels";
import { SeriesPlot } from "./runtime/ui/SeriesPanel";
import { useRuntimeView, useViewEvents } from "./runtime/ui/ViewControls";
import s from "./runtime/ui/runtime-ui.module.css";
import m from "./runtime/ui/mantine-runtime.module.css";
import { MaintainedSeries, MantineAttribution, MantineResult, MantineRuntime, RuntimeSection, RuntimeTitle, TargetFilter } from "./runtime/ui/MantineRuntime";
import { RuntimeEventTable } from "./runtime/ui/RuntimeEventTable";

export function eventMatches(e: RuntimeEvent, f: Record<string, string | null>): boolean {
  return (
    (!f.source || e.source === f.source) &&
    (!f.category || e.category === f.category) &&
    (!f.outcome || e.outcome === f.outcome) &&
    (!f.result || eventResult(e) === f.result) &&
    (!f.rule || e.rule_ref === f.rule) &&
    (!f.run || e.scope.run_id === f.run) &&
    (!f.request || e.scope.request_id === f.request) &&
    (!f.policy || e.policy_ref?.sha256 === f.policy) &&
    (!f.check || (e.related_checks ?? []).includes(f.check))
  );
}

const filters = [
  { key: "source", label: "출처", read: (e: RuntimeEvent) => e.source, text: sourceText },
  { key: "category", label: "분류", read: (e: RuntimeEvent) => e.category, text: categoryText },
  { key: "result", label: "결과", read: eventResult, text: outcomeText },
] as const;

const extraFilters = { rule: "규칙", run: "실행", request: "요청", policy: "정책 해시", check: "관련 점검" };

export function EventsPage() {
  const view = useRuntimeView();
  const q = useViewEvents(view.refresh);
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const data = q.data;
  const selected = view.params.get("sel");
  const all = data?.items ?? [];
  const scoped = all.filter((event) => inRange(event.recorded_at, view.range) && view.match(event.target_ref));
  const values = Object.fromEntries([...filters.map((filter) => filter.key), ...Object.keys(extraFilters), "outcome"]
    .map((key) => [key, view.params.get(key)]));
  const rows = scoped.filter((event) => eventMatches(event, values));
  const current = all.find((event) => event.event_id === selected);
  const chart = bucketize(rows, (event) => event.recorded_at, eventResult, RESULT_SERIES.map((series) => series.key), view.range);
  const unknown = view.env || view.selectedTarget ? all.filter((event) => !event.target_ref && inRange(event.recorded_at, view.range)).length : 0;
  const retry = () => void q.refetch();
  const cols: Column<RuntimeEvent>[] = [
    { id: "occurred_at", header: "발생 시각", cell: (e) => <Time iso={e.occurred_at ?? e.recorded_at} />, sort: (e) => e.occurred_at ?? e.recorded_at },
    { id: "source", header: "출처", cell: (e) => sourceText(e.source), sort: (e) => e.source },
    { id: "category", header: "분류", cell: (e) => categoryText(e.category), sort: (e) => e.category },
    { id: "title", header: "사건", cell: eventTitle, sort: eventTitle },
    { id: "outcome", header: "결과", cell: (e) => <MantineResult event={e} />, sort: (e) => e.outcome },
    ...(rows.some((e) => attributionFor(e)) ? [{ id: "attribution", header: "귀속", cell: (e: RuntimeEvent) => {
      const attribution = attributionFor(e);
      return attribution && <MantineAttribution state={attribution.state} />;
    } }] : []),
    ...(rows.some((e) => e.phase) ? [{ id: "phase", header: "단계", hidden: true, cell: (e: RuntimeEvent) => e.phase ? PHASE[e.phase] ?? "확인 안 됨" : null, sort: (e: RuntimeEvent) => e.phase }] : []),
    ...(rows.some((e) => e.rule_ref) ? [{ id: "rule_ref", header: "규칙", hidden: true, cell: (e: RuntimeEvent) => e.rule_ref && ruleText(e.rule_ref), sort: (e: RuntimeEvent) => e.rule_ref }] : []),
    ...(rows.some((e) => e.recorded_at) ? [{ id: "recorded_at", header: "기록 시각", hidden: true, cell: (e: RuntimeEvent) => <Time iso={e.recorded_at} />, sort: (e: RuntimeEvent) => e.recorded_at }] : []),
    ...(exporter ? [{ id: "id", header: "사건 해시", hidden: true, cell: (e: RuntimeEvent) => <CopyId value={e.event_id} /> }] : []),
    ...(exporter && rows.some((e) => e.target_ref) ? [{ id: "target", header: "대상", hidden: true, cell: (e: RuntimeEvent) => e.target_ref && <span data-identifier>{e.target_ref}</span>, sort: (e: RuntimeEvent) => e.target_ref }] : []),
  ];

  return <MantineRuntime label="사건 로그">
    <RuntimeTitle title="사건 로그" example={all.some(isExample) || data?.source?.mode === "example"}
      view={view} updated={q.dataUpdatedAt} retry={retry} />
    <div className={m.filters} aria-label="사건 필터" data-runtime-align="filters">
      <TargetFilter view={view} targets={all.map((event) => event.target_ref)} />
      {filters.map((filter) => {
        const options = [...new Set([...scoped.map(filter.read), values[filter.key]].filter((value): value is string => Boolean(value)))];
        return <label key={filter.key}>{filter.label}<select value={values[filter.key] ?? ""} onChange={(e) => view.patch({ [filter.key]: e.target.value || null, page: null })}>
          <option value="">전체</option>{options.map((option) => <option key={option} value={option}>{filter.text(option)}</option>)}
        </select></label>;
      })}
      {values.outcome && <button type="button" onClick={() => view.patch({ outcome: null })}>{outcomeText(values.outcome)} 필터 해제</button>}
      {Object.entries(extraFilters).filter(([key]) => values[key]).map(([key, name]) =>
        <button type="button" key={key} onClick={() => view.patch({ [key]: null, page: null })}>{name} 필터 해제</button>)}
      {unknown > 0 && <span className={s.muted}>대상 미확인 {unknown}건</span>}
      {(data?.truncated || Object.keys(data?.source_windows ?? {}).length > 0) && <details className={s.statusDetails} data-technical>
        <summary>조회 범위</summary><EventWindowNote data={data} />
      </details>}
    </div>
    {q.isPending || q.isError && !data ? <RuntimeState state={q.isPending ? "loading" : "error"} retry={retry} /> : <>
      {rows.length > chart.untimed && <RuntimeSection title="시간별 사건" info="막대 구간을 드래그하면 해당 기간을 조회합니다." kind="chart">
        <SeriesPlot {...chart} series={MaintainedSeries} onSelect={view.selectRange} height={120} />
      </RuntimeSection>}
      {rows.length > 0 ? <RuntimeSection title="사건 목록" info="행을 선택하면 상세 서랍이 열립니다." kind="table">
          <RuntimeEventTable columns={cols} rows={rows} rowKey={(e) => e.event_id} selectedKey={selected}
            onRowClick={(e) => view.patch({ sel: e.event_id })} initialSort={{ id: "occurred_at", dir: "desc" }} storageKey="events" />
      </RuntimeSection> : <RuntimeState state="empty" retry={retry} />}
    </>}
    {Boolean(data?.invalid?.length) && <details className={s.technical} data-technical>
      <summary>형식 오류 {data!.invalid.length}건</summary>
      {exporter && <ul>{data!.invalid.map((issue, index) => <li key={index}>{issue.errors.join(" · ")}</li>)}</ul>}
    </details>}
    {selected && (current ? <EventPanel event={current} all={all} params={view.params} onClose={() => view.patch({ sel: null })} />
      : data && <RuntimeState state="empty" retry={retry} />)}
  </MantineRuntime>;
}
