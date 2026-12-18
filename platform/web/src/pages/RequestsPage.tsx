import { RuntimeCheckLinks } from "./runtime/RuntimeCheckLinks";
import { isIssue } from "./runtime/requestStats";
import { Panel } from "./runtime/ui/Panels";
import { RuntimeOrigin as OriginBadge } from "./runtime/ui/RuntimeChrome";
import { ResultBadge, ruleText } from "./runtime/ui/eventDisplay";
import runtimeUi from "./runtime/ui/runtime-ui.module.css";
import { RuntimeQuery as Query } from "./runtime/ui/RuntimeChrome";
import { UnknownTargetNotice, unknownTargetCount } from "../components/UnknownTargetNotice";
import { useMemo, useState, type FormEvent } from "react";
import { useAuth } from "../api/auth";
import { useRequests, useRuntimeStatus } from "../api/hooks";
import type { RequestRow } from "../api/types";
import { Badge } from "./runtime/ui/RuntimeIndicator";
import { DataTable, type Column } from "../components/DataTable";
import { counts, Ranking, Split } from "../components/Insights";
import { FilterBar, FilterSelect, InvalidRows, PageHead, Segmented } from "../components/Misc";
import { CopyValue, Time, Value } from "../components/Value";
import { REQUEST_RESULT, label } from "../lib/labels";
import { ChartCard, REQUEST_SERIES, TimeLine, type RequestKey } from "../components/StackedBars";
import { RequestDrawer } from "./runtime/RequestDrawer";
import { ScopeBadges } from "./runtime/parts";
import { matchesTarget, uniq, useEnvTarget } from "../lib/filters";
import { bucketize, inRange, sliceRange } from "../lib/time";
import { useGlobalFilters, useParams } from "../lib/url";

const REQUEST_ID = /^[0-9a-f]{32}$/;
const FILTER_KEYS = ["q", "outcome", "model", "reason", "stream", "run", "issue"] as const;

const filterLabels = { issue:"거부·오류", q: "검색", outcome: "결과", model: "모델", reason: "사유", stream: "스트리밍", run: "실행 회차" };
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
    { id: "principal_id", header: "사용자 ID", cell: r => r.principal_id ?? "미확인", sort: r => r.principal_id },
    { id: "department", header: "부서", cell: r => r.department ?? "미확인", sort: r => r.department },
    { id: "scope", header: "환경·실행", cell: (r) => <ScopeBadges environment={r.environment} runId={r.run_id} />, sort: (r) => r.environment, hidden: true },
    {
      id: "model",
      header: "모델",
      cell: (r) => (
        <>
          {r.model && <Value v={r.model} />}
          {r.stream && (
            <span style={{ marginLeft: 6 }}>
              <Badge tone="muted">stream</Badge>
            </span>
          )}
        </>
      ),
      sort: (r) => r.model,
    },
    { id: "max_tokens", header: "최대 출력 토큰", cell: (r) => r.max_tokens != null ? <Value v={r.max_tokens} /> : null, sort: (r) => r.max_tokens, hidden: true },
    { id: "outcome", header: "결과", cell: (r) => <ResultBadge outcome={r.outcome} />, sort: (r) => r.outcome },
    { id: "reason_code", header: "사유", cell: (r) => r.reason_code ? ruleText(r.reason_code) : null, sort: (r) => r.reason_code },
    { id: "delivery_attempted", header: "엔진 전달", cell: (r) => r.delivery_attempted === true ? "전달" : r.delivery_attempted === false ? "미전달" : "–", sort: (r) => r.delivery_attempted },
    // platform 추가 열(기본 숨김)
    { id: "http_status", header: "HTTP", cell: (r) => r.http_status != null ? <Value v={r.http_status} /> : null, sort: (r) => r.http_status },
    { id: "engine_http_status", header: "엔진 HTTP", cell: (r) => <Value v={r.engine_http_status} />, sort: (r) => r.engine_http_status, hidden: true },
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
      (!f.issue || isIssue(r)) &&
      (!f.stream || String(r.stream) === f.stream) &&
      (!f.run || r.run_id === f.run),
  );
}

export function RequestsPage() {
  const auth = useAuth();
  const observer = auth.status === "signed_in" && auth.user.role === "evidence_exporter" ? auth.user.id : null;
  return <Records key={JSON.stringify(observer)} observer={observer} />;
}

function Records({ observer }: { observer: string | null }) {
  const q = useRequests(true, observer);
  // Keep identity filters out of URLs and saved searches.
  const [identity, setIdentity] = useState("");
  const status = useRuntimeStatus();
  const [params, patch] = useParams();
  const { range } = useGlobalFilters();
  const { env, targetRef } = useEnvTarget();
  const linkedId = params.get("sel");
  const selected = linkedId && REQUEST_ID.test(linkedId) ? linkedId : null;
  const [lookup, setLookup] = useState("");
  const [lookupError, setLookupError] = useState(false);
  const openRequest = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const id = lookup.trim().toLowerCase();
    if (!REQUEST_ID.test(id)) {
      setLookupError(true);
      return;
    }
    setLookupError(false);
    patch({ sel: id });
  };
  const [saved, setSaved] = useState<Saved[]>(loadSaved);
  const filters = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k)]));

  const all = useMemo(
    () => (q.data?.items ?? []).filter((r) => inRange(r.recorded_at, range) && matchesTarget(r.target_ref, env, targetRef)),
    [q.data, range, env, targetRef],
  );
  const canSearchIdentity = observer !== null && q.data?.items.some(r => r.principal_id || r.department);
  const needle = canSearchIdentity ? identity.trim().toLowerCase() : "";
  const rows = filterRequests(all, filters).filter(r => !needle ||
    [r.principal_id, r.department].some(v => v?.toLowerCase().includes(needle)));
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
    <div className={runtimeUi.surface}>
      <UnknownTargetNotice environment={env} count={unknownTargetCount(q.data?.items, range)} />
      <PageHead title="요청 목록">
        <Segmented value={filters.outcome} onChange={(v) => patch({ outcome: v })} options={REQUEST_SERIES.map((x) => ({ value: x.key, label: x.label }))} />
        <form onSubmit={openRequest} className={runtimeUi.lookup}>
          <input
            className="input mono"
            placeholder="32자리 요청 ID"
            aria-label="전체 요청 ID"
            aria-invalid={lookupError || undefined}
            aria-describedby={lookupError ? "request-id-error" : undefined}
            value={lookup}
            spellCheck={false}
            onChange={(event) => {
              setLookup(event.target.value);
              setLookupError(false);
            }}
          />
          <button className="btn btn-primary" type="submit">ID로 조회</button>
        </form>
      </PageHead>
      <RuntimeCheckLinks />
      {(lookupError || (linkedId !== null && !selected)) && (
        <p id="request-id-error" className="small notice" role="alert">요청 ID는 32자리 16진수입니다.</p>
      )}
      <Query q={q}>
        {(data) => (
          <>
            <FilterBar>
              <input
                className="input"
                style={{ width: "min(360px, 100%)", height: 32 }}
                placeholder="요청 ID 또는 모델 검색"
                value={filters.q ?? ""}
                onChange={(e) => patch({ q: e.target.value || null })}
                aria-label="검색"
              />
              {canSearchIdentity && <input type="search" className="input" autoComplete="off"
                placeholder="사용자 ID 또는 부서 검색" aria-label="사용자 ID 또는 부서 검색"
                value={identity} onChange={e => { setIdentity(e.target.value); patch({ page: null }); }} />}
              <details>
                <summary>추가 필터</summary>
                <FilterBar>
              <FilterSelect label="모델" value={filters.model} onChange={(v) => patch({ model: v })} options={opt(uniq(all.map((r) => r.model)))} />
              <FilterSelect label="사유" value={filters.reason} onChange={(v) => patch({ reason: v })} options={uniq(all.map((r) => r.reason_code)).map((code) => ({ value: code, label: ruleText(code) }))} />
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
              {(needle || FILTER_KEYS.some((k) => filters[k])) && (
                <button className="btn btn-small btn-ghost" type="button" onClick={() => { setIdentity(""); patch(Object.fromEntries(FILTER_KEYS.map((k) => [k, null]))); }}>
                  필터 지우기
                </button>
              )}
            </FilterBar>
            {FILTER_KEYS.some(k => filters[k]) && <div className="row wrap" aria-label="적용한 조건">
              {FILTER_KEYS.map(k => {
                const value = filters[k];
                if (!value) return null;
                const text = k === "outcome" ? REQUEST_RESULT[value]?.label ?? value : k === "reason" ? ruleText(value)
                  : k === "issue" ? "해당 요청" : k === "stream" ? (value === "true" ? "예" : "아니오") : value;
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
            {data.truncated && <details data-technical><summary>조회 범위</summary>최근 요청 중 일부만 표시합니다.</details>}
            <Panel title="요청 기록" info="요청을 선택하면 판정과 처리 기록을 확인할 수 있습니다.">
              <div className={`${runtimeUi.tableFrame} ${runtimeUi.panelTable}`}>
              <DataTable
                columns={columns(status.data?.item?.observation_session_id).filter((column) => {
                  if (column.id === "principal_id" || column.id === "department") return !!canSearchIdentity;
                  const optional: Record<string, keyof RequestRow> = {
                    model: "model", max_tokens: "max_tokens", http_status: "http_status", engine_http_status: "engine_http_status",
                    backend_kind: "backend_kind", data_origin: "data_origin", reason_code: "reason_code",
                  };
                  const key = optional[column.id];
                  return !key || rows.some((row) => row[key] != null && row[key] !== "");
                })}
                rows={rows}
                rowKey={(r) => r.request_id}
                onRowClick={(r) => patch({ sel: r.request_id })}
                selectedKey={selected}
                initialSort={{ id: "recorded_at", dir: "desc" }}
                storageKey="requests-v3"
                empty={<p className="muted" style={{ margin: 0, padding: "24px 0", textAlign: "center" }}>{filters.outcome ? `${REQUEST_RESULT[filters.outcome]?.label ?? filters.outcome} 요청 기록 없음. 필터와 기간을 확인하세요.` : needle || FILTER_KEYS.some(k => filters[k]) ? "조건에 맞는 요청이 없습니다. 검색어나 필터를 변경하세요." : "요청 기록 없음. 수집 상태와 기간을 확인하세요."}</p>}
              />
              </div>
            </Panel>
            <InvalidRows items={data.invalid} what="요청 기록" />
          </>
        )}
      </Query>
      {selected && <RequestDrawer key={selected} id={selected} onClose={() => patch({ sel: null })} />}
    </div>
  );
}
