import { Banner, errorKind } from "../components/Misc";
import { useAuth } from "../api/auth";
import type { RuntimeEvent } from "../api/types";
import { type Column } from "../components/DataTable";
import { Time } from "../components/Value";
import { PHASE } from "../lib/labels";
import { bucketize, inRange } from "../lib/time";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { EventPanel } from "./runtime/ui/EventPanel";
import { attributionFor, categoryText, eventResult, eventTitle, RESULT_SERIES, ruleText, isExample, sourceText } from "./runtime/ui/eventDisplay";
import { CopyId, RuntimeState } from "./runtime/ui/Panels";
import { ResultTrend } from "./runtime/ui/ResultTrend";
import { useRuntimeView } from "./runtime/ui/ViewControls";
import { useRuntimeEvents } from "../api/hooks";
import { EventFilters, eventFilterValues, eventMatches } from "./runtime/ui/EventFilters";
import s from "./runtime/ui/runtime-ui.module.css";
import m from "./runtime/ui/mantine-runtime.module.css";
import { MantineAttribution, MantineResult, MantineRuntime, RuntimeSection, RuntimeTitle, TargetFilter } from "./runtime/ui/MantineRuntime";
import { RuntimeEventTable } from "./runtime/ui/RuntimeEventTable";

export function EventsPage() {
  const view = useRuntimeView();
  const source = view.params.get("source");
  const selected = view.params.get("sel");
  const pinned = view.params.get("event_id");
  const requested = selected ?? pinned;
  const custom = view.params.get("period") === "custom";
  const q = useRuntimeEvents(true, source === "tetragon" || source === "hubble" ? {
    source,
    from: custom && view.range.from !== null ? new Date(view.range.from).toISOString() : null,
    to: custom && view.range.to !== null ? new Date(view.range.to).toISOString() : null,
    event_id: requested,
  } : undefined, view.refresh);
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const data = q.data;
  const all = data?.items ?? [];
  const scoped = all.filter((event) => inRange(event.recorded_at, view.range) && view.match(event.target_ref));
  const values = eventFilterValues(view.params);
  const rows = scoped.filter((event) => (!pinned || event.event_id === pinned) && eventMatches(event, values));
  const current = all.find((event) => event.event_id === selected);
  const chart = bucketize(rows, (event) => event.recorded_at, eventResult, RESULT_SERIES.map((series) => series.key), view.range);
  const unknown = view.env || view.selectedTarget ? all.filter((event) => !event.target_ref && inRange(event.recorded_at, view.range)).length : 0;
  const retry = () => void q.refetch();
  const cachedTimes = q.isError && data ? rows.map((row) => row.recorded_at).sort((a, b) => Date.parse(a) - Date.parse(b)) : [];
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
    {q.isError && data && <Banner kind="unofficial">
      <strong>사건 갱신 실패</strong> · 마지막 정상 갱신 <Time iso={new Date(q.dataUpdatedAt).toISOString()} />
      {cachedTimes.length > 0 && <> · 표시 중인 기록 <Time iso={cachedTimes[0]} />–<Time iso={cachedTimes.at(-1)} /></>}
    </Banner>}
    <div className={m.filters} aria-label="사건 필터" data-runtime-align="filters">
      <TargetFilter view={view} targets={all.map((event) => event.target_ref)} />
      <EventFilters view={view} scoped={scoped} />
      {pinned && <button type="button" onClick={() => view.patch({ event_id: null, sel: null, page: null })}>
        사건 ID 필터 해제
      </button>}
      {unknown > 0 && <span className={s.muted}>대상 미확인 {unknown}건</span>}
      {(data?.truncated || Object.keys(data?.source_windows ?? {}).length > 0) && <details className={s.statusDetails} data-technical>
        <summary>조회 범위</summary><EventWindowNote data={data} />
      </details>}
    </div>
    {q.isPending || q.isError && !data ? <RuntimeState state={q.isPending ? "loading" : errorKind(q.error) === "forbidden" ? "forbidden" : "error"} retry={retry} /> : <>
      {rows.length > chart.untimed && <RuntimeSection title="시간별 사건" info="막대 구간을 드래그하면 해당 기간을 조회합니다." kind="chart">
        <ResultTrend {...chart} onSelect={view.selectRange} height={120} />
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
    {selected && current && <EventPanel event={current} all={all} params={view.params} onClose={() => view.patch({ sel: null })} />}
    {requested && data && !rows.some((row) => row.event_id === requested) && !current && <Banner kind="unofficial">
        선택한 사건을 현재 조회 결과에서 찾지 못했습니다. 기간과 출처를 확인하세요.
        {data.truncated && " 원천 조회 범위를 벗어난 기록은 표시되지 않을 수 있습니다."}
      </Banner>}
  </MantineRuntime>;
}
