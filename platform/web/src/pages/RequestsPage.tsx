import { useMemo, useState } from "react";
import { useRequests, useRuntimeStatus } from "../api/hooks";
import type { RequestRow } from "../api/types";
import { Badge, EnumBadge, OriginBadge } from "../components/Badges";
import { DataTable, type Column } from "../components/DataTable";
import { FilterBar, FilterSelect, InvalidRows, PageHead, Query, SearchField, Segmented } from "../components/Misc";
import { CopyValue, Time, Value } from "../components/Value";
import { GATEWAY_REASON, REQUEST_RESULT, label } from "../lib/labels";
import { counts, Ranking, Split } from "../components/Insights";
import { ChartCard, REQUEST_SERIES, TimeLine, type RequestKey } from "../components/StackedBars";
import { RequestDrawer } from "./runtime/RequestDrawer";
import { ScopeBadges } from "./runtime/parts";
import { matchesTarget, uniq, useEnvTarget } from "../lib/filters";
import { inRange, bucketize, sliceRange } from "../lib/time";
import { useGlobalFilters, useParams } from "../lib/url";

const FILTER_KEYS = ["q", "outcome", "model", "reason", "stream", "run"] as const;

const filterLabels = { q: "검색", outcome: "결과", model: "모델", reason: "사유", stream: "스트리밍", run: "실행 회차" };
type Saved = { name: string; query: string };

function loadSaved(): Saved[] {
  try {
    return JSON.parse(localStorage.getItem("saved-filters:requests") ?? "[]") as Saved[];
  } catch {
    return [];
  }
}

function columns(sessionId: string | null | undefined): Column<RequestRow>[] {
  return [
    // runtime 대시보드 요청 목록과 같은 열·순서
    { id: "recorded_at", header: "시각", cell: (r) => <Time iso={r.recorded_at} />, sort: (r) => r.recorded_at },
    {
      id: "request_id",
      header: "요청 ID",
      cell: (r) => (
        <span className="mono" title={r.request_id}>
          <CopyValue value={r.request_id} n={8} label="요청 ID"/>
          {sessionId && r.observation_session_id && r.observation_session_id !== sessionId && (
            <span style={{ marginLeft: 6 }}>
              <Badge tone="muted">이전 실행</Badge>
            </span>
          )}
        </span>
      ),
      sort: (r) => r.request_id,
    },
    { id: "scope", header: "환경·실행", cell: (r) => <ScopeBadges environment={r.environment} runId={r.run_id} />, sort: (r) => r.environment, hidden: true },
    {
      id: "model",
      header: "모델",
      cell: (r) => (
        <>
          <Value v={r.model} />
          {r.stream && (
            <span style={{ marginLeft: 6 }}>
              <Badge tone="muted">stream</Badge>
            </span>
          )}
        </>
      ),
      sort: (r) => r.model,
    },
    { id: "max_tokens", header: "max_tokens", cell: (r) => <Value v={r.max_tokens} />, sort: (r) => r.max_tokens, hidden: true },
    { id: "outcome", header: "결과", cell: (r) => <EnumBadge table={REQUEST_RESULT} value={r.outcome} />, sort: (r) => r.outcome },
    { id: "reason_code", header: "사유", cell: (r) => label(GATEWAY_REASON, r.reason_code), sort: (r) => r.reason_code },
    { id: "delivery_attempted", header: "엔진 전달", cell: (r) => r.delivery_attempted === true ? "전달" : r.delivery_attempted === false ? "미전달" : "–", sort: (r) => r.delivery_attempted },
    // platform 추가 열(기본 숨김)
    { id: "http_status", header: "HTTP", numeric: true, cell: (r) => <Value v={r.http_status} />, sort: (r) => r.http_status },
    { id: "engine_http_status", header: "엔진 HTTP", numeric: true, cell: (r) => <Value v={r.engine_http_status} />, sort: (r) => r.engine_http_status, hidden: true },
    { id: "backend_kind", header: "백엔드", cell: (r) => <Value v={r.backend_kind} />, sort: (r) => r.backend_kind, hidden: true },
    { id: "data_origin", header: "자료 등급", cell: (r) => <OriginBadge origin={r.data_origin} detail={r.origin_detail} />, sort: (r) => r.data_origin, hidden: true },
  ];
}

export function filterRequests(rows: RequestRow[], f: Record<string, string | null>): RequestRow[] {
  const q = f.q?.trim().toLowerCase();
  return rows.filter(
    (r) =>
      (!q || r.request_id.includes(q) || (r.model ?? "").toLowerCase().includes(q)) &&
      (!f.outcome || r.outcome === f.outcome) &&
      (!f.model || r.model === f.model) &&
      (!f.reason || r.reason_code === f.reason) &&
      (!f.stream || String(r.stream) === f.stream) &&
      (!f.run || r.run_id === f.run),
  );
}

export function RequestsPage() {
  const q = useRequests();
  const status = useRuntimeStatus();
  const [params, patch] = useParams();
  const { range } = useGlobalFilters();
  const { env, targetRef } = useEnvTarget();
  const selected = params.get("sel");
  const [saved, setSaved] = useState<Saved[]>(loadSaved);
  const filters = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k)]));

  const all = useMemo(
    () => (q.data?.items ?? []).filter((r) => inRange(r.recorded_at, range) && matchesTarget(r.target_ref, env, targetRef)),
    [q.data, range, env, targetRef],
  );
  const rows = filterRequests(all, filters);
  const keys = REQUEST_SERIES.map(s => s.key);
  const trend = bucketize(rows, r => r.recorded_at, r => r.outcome as RequestKey, keys, range);
  const models = counts(rows, r => r.model ?? "").slice(0, 5);
  const outcomes = counts(rows, r => r.outcome);

  const persist = (next: Saved[]) => {
    setSaved(next);
    try {
      localStorage.setItem("saved-filters:requests", JSON.stringify(next));
    } catch {
      /* 저장 못 해도 이번 화면에는 남는다 */
    }
  };
  const saveCurrent = () => {
    const query = new URLSearchParams(FILTER_KEYS.flatMap((k) => (filters[k] ? [[k, filters[k]!]] : []))).toString();
    if (!query) return;
    const name = window.prompt("저장할 필터 이름", query);
    if (name) persist([...saved.filter((s) => s.name !== name), { name, query }]);
  };
  const applySaved = (query: string) => {
    const sp = new URLSearchParams(query);
    patch(Object.fromEntries(FILTER_KEYS.map((k) => [k, sp.get(k)])));
  };

  const opt = (vals: string[], tbl?: Record<string, string>) => vals.map((v) => ({ value: v, label: tbl ? label(tbl, v) : v }));

  return (
    <div className="page">
      <Query q={q}>
        {(data) => (
          <>
            <PageHead title="요청 목록">
              <Segmented value={filters.outcome} onChange={(v) => patch({ outcome: v })} options={REQUEST_SERIES.map((x) => ({ value: x.key, label: x.label }))} />
            </PageHead>
            {data.truncated && <div className="notice">최근 요청 중 일부만 표시합니다.</div>}
            <FilterBar>
              <SearchField type="text" label="검색" placeholder="요청 ID 또는 모델 검색"
                value={filters.q ?? ""} onChange={(q) => patch({ q: q || null })} />
              <details>
                <summary>추가 필터</summary>
                <FilterBar>
              <FilterSelect label="모델" value={filters.model} onChange={(v) => patch({ model: v })} options={opt(uniq(all.map((r) => r.model)))} />
              <FilterSelect label="사유" value={filters.reason} onChange={(v) => patch({ reason: v })} options={opt(uniq(all.map((r) => r.reason_code)), GATEWAY_REASON)} />
              <FilterSelect label="스트리밍" value={filters.stream} onChange={(v) => patch({ stream: v })} options={[{ value: "true", label: "예" }, { value: "false", label: "아니오" }]} />
              <FilterSelect label="실행 회차" value={filters.run} onChange={(v) => patch({ run: v })} options={opt(uniq(all.map((r) => r.run_id)))} />
              <button className="btn btn-small" type="button" onClick={saveCurrent}>
                필터 저장
              </button>
              {saved.length > 0 && (
                <select className="select" value="" onChange={(e) => e.target.value && applySaved(e.target.value)} aria-label="저장된 필터">
                  <option value="">저장된 필터</option>
                  {saved.map((s) => (
                    <option key={s.name} value={s.query}>
                      {s.name}
                    </option>
                  ))}
                </select>
              )}
                </FilterBar>
              </details>
              {FILTER_KEYS.some((k) => filters[k]) && (
                <button className="btn btn-small btn-ghost" type="button" onClick={() => patch(Object.fromEntries(FILTER_KEYS.map((k) => [k, null])))}>
                  필터 지우기
                </button>
              )}
            </FilterBar>
            {FILTER_KEYS.some(k => filters[k]) && <div className="row wrap" aria-label="적용한 조건">
              {FILTER_KEYS.map(k => {
                const value = filters[k];
                if (!value) return null;
                const text = k === "outcome" ? REQUEST_RESULT[value]?.label ?? value : k === "reason" ? label(GATEWAY_REASON, value)
                  : k === "stream" ? (value === "true" ? "예" : "아니오") : value;
                return <button type="button" key={k} className="btn btn-small" aria-label={filterLabels[k] + " 필터 해제"}
                  onClick={() => patch({[k]: null})}>{filterLabels[k]} · {text} <span aria-hidden>×</span></button>;
              })}
            </div>}
            {!!rows.length && <Split wide>
              <ChartCard title="시간별 요청" total={rows.length} note={trend.untimed ? `건 · 시각 미기록 ${trend.untimed}건 제외` : "건"}>
                <TimeLine {...trend} keys={keys} height={155} onSelectRange={(from, to) => patch(sliceRange(range,from,to))} />
                <div className="row wrap">{outcomes.map(([key,n]) =>
                  <button type="button" className="btn btn-small" key={key} aria-pressed={filters.outcome === key}
                    onClick={() => patch({outcome: filters.outcome === key ? null : key})}>
                    {REQUEST_SERIES.find(item => item.key === key)?.label ?? key} {n}건
                  </button>)}</div>
              </ChartCard>
              <article className="card card-pad stack">
                <h3>모델별 요청 <span className="small muted">상위 5개</span></h3>
                <Ranking data={models.map(([model, value]) => ({
                  label:model || "모델 미기록", value, active:filters.model === model,
                  select:model ? () => patch({model:filters.model === model ? null : model}) : undefined,
                }))} />
              </article>
            </Split>}
            <div>
              <DataTable
                columns={columns(status.data?.item?.observation_session_id)}
                rows={rows}
                rowKey={(r) => r.request_id}
                onRowClick={(r) => patch({ sel: r.request_id })}
                selectedKey={selected}
                initialSort={{ id: "recorded_at", dir: "desc" }}
                storageKey="requests-v3"
                empty={<p className="muted" style={{ margin: 0, padding: "24px 0", textAlign: "center" }}>{filters.outcome ? `${REQUEST_RESULT[filters.outcome]?.label ?? filters.outcome} 요청 기록 없음. 필터와 기간을 확인하세요.` : FILTER_KEYS.some(k => filters[k]) ? "조건에 맞는 요청이 없습니다. 검색어나 필터를 변경하세요." : "요청 기록 없음. 수집 상태와 기간을 확인하세요."}</p>}
              />
              {selected && <RequestDrawer id={selected} onClose={() => patch({ sel: null })} />}
            </div>
            <InvalidRows items={data.invalid} what="요청 기록" />
          </>
        )}
      </Query>
    </div>
  );
}

