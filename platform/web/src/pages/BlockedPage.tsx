import { RuntimeCheckLinks } from "./runtime/RuntimeCheckLinks";
import { isStopped } from "./runtime/requestStats";
import { FilterBar, PageHead, SearchField } from "../components/Misc";
import { RuntimeOrigin as OriginBadge } from "./runtime/ui/RuntimeChrome";
import { EvidenceBadge } from "./runtime/ui/Panels";
import { ruleText } from "./runtime/ui/eventDisplay";
import runtimeUi from "./runtime/ui/runtime-ui.module.css";
import { RuntimeQuery as Query } from "./runtime/ui/RuntimeChrome";
import { UnknownTargetNotice, unknownTargetCount } from "../components/UnknownTargetNotice";
import { useMemo } from "react";
import { Link, useLocation } from "react-router-dom";
import { useRequests, useRuntimeEvents } from "../api/hooks";
import type { RequestRow, RuntimeEvent } from "../api/types";
import { counts, Ranking, Split } from "../components/Insights";
import { ChartCard, TimeLine } from "../components/StackedBars";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { GATEWAY_REASON } from "../lib/labels";
import { Pagination, usePagination } from "../components/Pagination";
import { Time } from "../components/Value";
import { matchesTarget, useEnvTarget } from "../lib/filters";
import { bucketize, inRange, sliceRange } from "../lib/time";
import { isTetragonBlockAttempt, isTetragonExecAttempt, tetragonBlockAction } from "../lib/tetragon";
import { carry, useGlobalFilters, useParams } from "../lib/url";
import ui from "../components/ui.module.css";
import { isNetworkDrop, isPolicyDenied, networkDropCounts } from "./runtime/presentation";
import rt from "./runtime/runtime.module.css";
import p from "./pages.module.css";

/** 표시 집계에만 사용한다. 탐지와 미확인 전달 상태는 차단 내역에 넣지 않는다. */
export function blockedRows(requests: RequestRow[], events: RuntimeEvent[]) {
  return {
    requests: requests.filter(isStopped),
    network: events.filter(isNetworkDrop),
    files: events.filter((e) => isTetragonBlockAttempt(e) && !isTetragonExecAttempt(e)),
    execs: events.filter(isTetragonExecAttempt),
  };
}

function workloadLink(event: RuntimeEvent) {
  const { src_namespace, dst_namespace, src_pod, dst_pod } = event.observation ?? {};
  const workload = (namespace?: string | null, pod?: string | null) => [namespace, pod].filter(Boolean).join("/");
  const source = workload(src_namespace, src_pod);
  const destination = workload(dst_namespace, dst_pod);
  return source || destination ? `${source || "미수집"} → ${destination || "미수집"}` : null;
}

export function BlockedPage() {
  const requests = useRequests();
  const events = useRuntimeEvents();
  const { range } = useGlobalFilters();
  const { env, targetRef } = useEnvTarget();
  const [params, patch] = useParams();
  const { hash } = useLocation();
  const selected = params.get("section") ?? hash.replace(/^#blocked-/, "");
  const active = selected === "network" || selected === "files" || selected === "execs" ? selected : "requests";
  const allRows = useMemo(() => blockedRows(
    (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, range) && matchesTarget(r.target_ref, env, targetRef)),
    (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, range) && matchesTarget(e.target_ref, env, targetRef)),
  ), [requests.data, events.data, range, env, targetRef]);

  const search = params.get("q") ?? "";
  const term = search.trim().toLowerCase();
  const rows = useMemo(() => {
    if (!term) return allRows;
    const match = (...items: unknown[]) => items.some(value => typeof value === "string" && value.toLowerCase().includes(term));
    const eventMatches = (e: RuntimeEvent) => match(e.event_id, e.rule_ref, e.observation?.reason, e.observation?.rule_id,
      e.observation?.path, e.observation?.src_pod, e.observation?.dst_pod, e.observation?.dst_ip);
    return {
      requests: allRows.requests.filter(r => match(r.request_id, r.model, r.reason_code, r.reason_code && GATEWAY_REASON[r.reason_code])),
      network: allRows.network.filter(eventMatches), files: allRows.files.filter(eventMatches), execs: allRows.execs.filter(eventMatches),
    };
  }, [term, allRows]);
  const entries: (RuntimeEvent | RequestRow)[] = rows[active];
  const trend = bucketize(entries, r => r.recorded_at, () => "count" as const, ["count"], range);
  const reasons = counts(entries, r => "observation" in r
    ? isPolicyDenied(r) ? "네트워크 정책 차단" : isNetworkDrop(r) ? "기타 드롭"
      : r.observation?.rule_id || r.rule_ref ? ruleText(r.observation?.rule_id || r.rule_ref!) : "사유 미기록"
    : r.reason_code ? GATEWAY_REASON[r.reason_code] ?? r.reason_code : "사유 미기록");
  const drops = networkDropCounts(rows.network);
  const dropLabel = `정책 차단 ${drops.policy}건 / 기타 드롭 ${drops.other}건`;
  const showWorkloads = rows.network.some(workloadLink);
  const pagination = usePagination(rows[active].length);
  const scope: Record<string, string> = !env && targetRef ? { target: targetRef } : {};
  const networkLink = `/runtime/blocked${carry(params, { ...scope, section: "network" })}`;
  const sectionClass = `${runtimeUi.panel} card-pad ${p.blockedSection}`;
  const eventLink = (e: RuntimeEvent) => `/runtime/events${carry(params, { ...scope, sel: e.event_id })}`;
  return <div className={runtimeUi.surface}><PageHead title="차단 내역" />
    <RuntimeCheckLinks /><Query q={requests}>{() => <Query q={events}>{() => <>
    <section className={p.networkSummary} aria-label="네트워크 차단 집계">
      <strong>네트워크</strong>
      <span>정책 차단 <Link to={networkLink} aria-label="정책 차단 목록 보기">{drops.policy}</Link>건</span>
      <span>기타 드롭 <Link to={networkLink} aria-label="기타 드롭 목록 보기">{drops.other}</Link>건</span>
      <button type="button" className={runtimeUi.info} aria-label="드롭 분류 기준"
        title="Hubble의 POLICY_DENIED만 정책 차단으로 집계합니다. 나머지는 기타 드롭입니다.">ⓘ</button>
    </section>
    <UnknownTargetNotice environment={env} count={unknownTargetCount(events.data?.items, range)} />
    <FilterBar>
      <SearchField label="차단 내역 검색" placeholder="ID, 모델, 사유, 경로 검색" value={search} onChange={value => patch({ q: value || null, page: null })} />
      {term && <button type="button" className="btn btn-small" onClick={() => patch({q:null, page:null})}>검색 지우기</button>}
    </FilterBar>
    <div className={`${ui.cardTabs} ${p.blockedTabs}`} role="tablist" aria-label="차단 내역 구역">
      {([ ["requests", "엔진에 전달되지 않은 요청", rows.requests.length], ["network", dropLabel, null], ["files", "파일 차단 시도", rows.files.length], ["execs", "실행 거부 시도", rows.execs.length] ] as const).map(([id, label, count]) =>
        <button key={id} type="button" role="tab" className={ui.cardTab} aria-selected={active === id} aria-controls={`blocked-${id}`} onClick={() => patch({ section: id, page: null })}>{label}{count !== null && ` ${count}건`}</button>
      )}
    </div>
    {active === "requests" ? requests.data?.truncated && <p className="notice">최근 요청 중 일부만 표시합니다.</p> : <EventWindowNote data={events.data} />}
    {term && <p role="status" className="small muted">
      {entries.length ? `선택한 유형 ${allRows[active].length}건 중 검색 결과 ${entries.length}건`
        : "이 유형에 검색 결과가 없습니다. 검색어와 기간을 확인하세요."}
    </p>}
    {!!entries.length && <Split wide>
      <ChartCard title="시간별 발생" total={entries.length} note={trend.untimed ? `건 · 시각 미기록 ${trend.untimed}건 제외` : "건 · 선택한 유형"}>
        <TimeLine {...trend} keys={["count"]} label="발생" height={148}
          onSelectRange={(from,to) => patch({...sliceRange(range,from,to), page:null})} />
      </ChartCard>
      <article className="card card-pad stack"><h3>주요 사유·규칙</h3>
        <Ranking data={reasons.slice(0,5).map(([label,value]) => ({label,value,tone:"amber"}))} />
      </article>
    </Split>}
    {active === "requests" && <section id="blocked-requests" className={sectionClass} aria-label="엔진에 전달되지 않은 요청">
      <h2>요청 내역</h2>
      {rows.requests.length ? <table className={p.blockedTable}><thead><tr><th>시각</th><th>요청 ID</th><th>사유</th><th>자료</th></tr></thead><tbody>
        {rows.requests.slice(pagination.start, pagination.end).map((r) => <tr key={r.request_id}><td><Time iso={r.recorded_at} /></td><td><Link className="mono" to={`/runtime/requests${carry(params, { ...scope, sel: r.request_id })}`}>{r.request_id}</Link></td><td>{r.reason_code ? ruleText(r.reason_code) : "사유 미기록"}</td><td><OriginBadge origin={r.data_origin} detail={r.origin_detail} /></td></tr>)}
      </tbody></table> : !term && <p className="small muted">엔진에 전달되지 않은 요청이 없습니다.</p>}
      <Pagination state={pagination} />
    </section>}
    {active === "network" && <section id="blocked-network" className={sectionClass} aria-label="네트워크 차단">
      <h2>네트워크 차단 기록 <button type="button" className={runtimeUi.info} title="Hubble이 POLICY_DENIED로 기록한 행만 정책 차단으로 셉니다." aria-label="네트워크 정책 차단 집계 기준">ⓘ</button></h2>
      {rows.network.length ? <table className={p.blockedTable}><thead><tr><th>시각</th>{showWorkloads && <th>출발 → 도착</th>}<th>판정·사유</th><th>자료</th></tr></thead><tbody>
        {rows.network.slice(pagination.start, pagination.end).map((e) => {
          const policyDenied = isPolicyDenied(e);
          const reason = policyDenied ? "네트워크 정책 차단" : e.observation?.reason ? "기타 드롭" : "기타 드롭 · 사유 미기록";
          return <tr key={e.event_id} className={policyDenied ? rt.policyDeniedRow : undefined}>
            <td><Time iso={e.occurred_at ?? e.recorded_at} /></td>
            {showWorkloads && <td>{workloadLink(e)}</td>}
            <td><Link to={eventLink(e)}><EvidenceBadge variant={policyDenied ? "policy" : "unknown"}>{reason}</EvidenceBadge></Link></td>
            <td><OriginBadge origin={e.data_origin} detail={e.origin_detail} /></td>
          </tr>;
        })}
      </tbody></table> : !term && <p className="small muted">선택한 기간·환경에 Hubble DROPPED 기록이 없습니다. 수집 상태도 확인하세요.</p>}
      <Pagination state={pagination} />
    </section>}
    {active === "execs" && <section id="blocked-execs" className={sectionClass} aria-label="실행 거부 시도">
      <h2>실행 거부 시도 <span className={p.blockedCount}>{rows.execs.length}건</span></h2>
      {rows.execs.length ? <table className={p.blockedTable}><thead><tr><th>시각</th><th>실행 대상</th><th>규칙</th><th>자료</th></tr></thead><tbody>
        {rows.execs.slice(pagination.start, pagination.end).map((e) => <tr key={e.event_id}>
          <td><Time iso={e.occurred_at ?? e.recorded_at} /></td><td><Link className="mono" to={eventLink(e)}>{e.observation?.binary ?? e.observation?.path ?? "확인 안 됨"}</Link></td>
          <td>TG-EXEC-01 · {tetragonBlockAction(e)}</td><td><OriginBadge origin={e.data_origin} detail={e.origin_detail} /></td>
        </tr>)}
      </tbody></table> : !term && <p className="small muted">실행 거부 시도 기록이 없습니다.</p>}
      <Pagination state={pagination} />
      <Link to="/runtime/enforce/tetragon">실제 실행 거부 시험 보기</Link>
    </section>}
    {active === "files" && <section id="blocked-files" className={sectionClass} aria-label="파일 차단 시도">
      <h2>파일 차단 시도 (Tetragon Override·Sigkill) <span className={p.blockedCount}>{rows.files.length}건</span></h2>
      {rows.files.length ? <table className={p.blockedTable}><thead><tr><th>시각</th><th>파일 경로</th><th>규칙·행위</th><th>자료</th></tr></thead><tbody>
        {rows.files.slice(pagination.start, pagination.end).map((e) => <tr key={e.event_id}><td><Time iso={e.occurred_at ?? e.recorded_at} /></td><td><Link className="mono" to={eventLink(e)}>{e.observation?.path ?? "경로 미기록"}</Link></td><td>{e.observation?.rule_id ?? "규칙 미기록"} · {tetragonBlockAction(e)}</td><td><OriginBadge origin={e.data_origin} detail={e.origin_detail} />{e.origin_detail === "synthetic" && <span className="small muted"> 예시 자료</span>}</td></tr>)}
      </tbody></table> : !term && <p className="small muted">선택한 기간·환경에 Tetragon 파일 차단 시도 기록이 없습니다. 탐지 이벤트는 포함하지 않습니다.</p>}
      <Pagination state={pagination} />
      <button className={runtimeUi.info} type="button" title="파일 행위는 차단 시도 기록입니다. 실제 읽기 거부·프로세스 종료는 정책 시험 근거에서 확인합니다." aria-label="파일 차단 시도 안내">ⓘ</button>
      <Link to="/runtime/enforce/tetragon">현재 정책 모드·시험 근거 확인</Link>
    </section>}
  </>}</Query>}</Query></div>;
}
