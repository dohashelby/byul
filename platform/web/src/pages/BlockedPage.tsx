import { PageHead } from "../components/Misc";
import { RuntimeOrigin as OriginBadge } from "./runtime/ui/RuntimeChrome";
import { EvidenceBadge, Stat } from "./runtime/ui/Panels";
import { ruleText } from "./runtime/ui/eventDisplay";
import runtimeUi from "./runtime/ui/runtime-ui.module.css";
import { RuntimeQuery as Query } from "./runtime/ui/RuntimeChrome";
import { UnknownTargetNotice, unknownTargetCount } from "../components/UnknownTargetNotice";
import { useMemo } from "react";
import { Link, useLocation } from "react-router-dom";
import { useRequests, useRuntimeEvents } from "../api/hooks";
import type { RequestRow, RuntimeEvent } from "../api/types";

import { Pagination, usePagination } from "../components/Pagination";
import { Time } from "../components/Value";
import { matchesTarget, useEnvTarget } from "../lib/filters";
import { inRange } from "../lib/time";
import { isTetragonBlockAttempt, isTetragonExecAttempt, tetragonBlockAction } from "../lib/tetragon";
import { carry, useGlobalFilters, useParams } from "../lib/url";
import ui from "../components/ui.module.css";
import { isNetworkDrop, isPolicyDenied, networkDropCounts } from "./runtime/presentation";
import rt from "./runtime/runtime.module.css";
import p from "./pages.module.css";

/** 표시 집계에만 사용한다. 탐지와 미확인 전달 상태는 차단 내역에 넣지 않는다. */
export function blockedRows(requests: RequestRow[], events: RuntimeEvent[]) {
  return {
    requests: requests.filter((r) => r.delivery_attempted === false && ["denied", "invalid", "error"].includes(r.outcome)),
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
  const rows = useMemo(() => blockedRows(
    (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, range) && matchesTarget(r.target_ref, env, targetRef)),
    (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, range) && matchesTarget(e.target_ref, env, targetRef)),
  ), [requests.data, events.data, range, env, targetRef]);

  const drops = networkDropCounts(rows.network);
  const dropLabel = `정책 차단 ${drops.policy}건 / 기타 드롭 ${drops.other}건`;
  const showWorkloads = rows.network.some(workloadLink);
  const pagination = usePagination(rows[active].length);
  const networkLink = `/runtime/blocked${carry(params, { section: "network" })}`;
  const sectionClass = `${runtimeUi.panel} card-pad ${p.blockedSection}`;
  const eventLink = (e: RuntimeEvent) => `/runtime/events${carry(params, { sel: e.event_id })}`;
  return <div className={runtimeUi.surface}><PageHead title="차단 내역" /><Query q={requests}>{() => <Query q={events}>{() => <>
    <section className={runtimeUi.grid} aria-label="네트워크 차단 집계">
      <Stat title="정책 차단" info="선택 범위에서 네트워크 정책이 차단한 기록입니다." value={drops.policy} tone="policy" span={12} to={networkLink} />
      <Stat title="기타 드롭" info="정책 차단으로 분류되지 않은 네트워크 드롭 기록입니다." value={drops.other} span={12} to={networkLink} />
    </section>
    <UnknownTargetNotice environment={env} count={unknownTargetCount(events.data?.items, range)} />
    <div className={`${ui.cardTabs} ${p.blockedTabs}`} role="tablist" aria-label="차단 내역 구역">
      {([ ["requests", "엔진에 전달되지 않은 요청", rows.requests.length], ["network", dropLabel, null], ["files", "파일 차단 시도", rows.files.length], ["execs", "실행 거부 시도", rows.execs.length] ] as const).map(([id, label, count]) =>
        <button key={id} type="button" role="tab" className={ui.cardTab} aria-selected={active === id} aria-controls={`blocked-${id}`} onClick={() => patch({ section: id, page: null })}>{label}{count !== null && ` ${count}건`}</button>
      )}
    </div>
    {active === "requests" && <section id="blocked-requests" className={sectionClass} aria-label="엔진에 전달되지 않은 요청">
      <h2>엔진에 전달되지 않은 요청 <span className={p.blockedCount}>{rows.requests.length}건</span></h2>
      {rows.requests.length ? <table className={p.blockedTable}><thead><tr><th>시각</th><th>요청 ID</th><th>사유</th><th>자료</th></tr></thead><tbody>
        {rows.requests.slice(pagination.start, pagination.end).map((r) => <tr key={r.request_id}><td><Time iso={r.recorded_at} /></td><td><Link className="mono" to={`/runtime/requests${carry(params, { sel: r.request_id })}`}>{r.request_id}</Link></td><td>{r.reason_code ? ruleText(r.reason_code) : "사유 미기록"}</td><td><OriginBadge origin={r.data_origin} detail={r.origin_detail} /></td></tr>)}
      </tbody></table> : <p className="small muted">선택한 기간·환경에 엔진 미전달 거부·입력 오류·처리 오류 요청이 없습니다.</p>}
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
      </tbody></table> : <p className="small muted">선택한 기간·환경에 Hubble DROPPED 기록이 없습니다. 수집 상태도 확인하세요.</p>}
      <Pagination state={pagination} />
    </section>}
    {active === "execs" && <section id="blocked-execs" className={sectionClass} aria-label="실행 거부 시도">
      <h2>실행 거부 시도 <span className={p.blockedCount}>{rows.execs.length}건</span></h2>
      {rows.execs.length ? <table className={p.blockedTable}><thead><tr><th>시각</th><th>실행 대상</th><th>규칙</th><th>자료</th></tr></thead><tbody>
        {rows.execs.slice(pagination.start, pagination.end).map((e) => <tr key={e.event_id}>
          <td><Time iso={e.occurred_at ?? e.recorded_at} /></td><td><Link className="mono" to={eventLink(e)}>{e.observation?.binary ?? e.observation?.path ?? "확인 안 됨"}</Link></td>
          <td>TG-EXEC-01 · {tetragonBlockAction(e)}</td><td><OriginBadge origin={e.data_origin} detail={e.origin_detail} /></td>
        </tr>)}
      </tbody></table> : <p className="small muted">실행 거부 시도 기록이 없습니다.</p>}
      <Pagination state={pagination} />
      <Link to="/runtime/enforce/tetragon">실제 실행 거부 시험 보기</Link>
    </section>}
    {active === "files" && <section id="blocked-files" className={sectionClass} aria-label="파일 차단 시도">
      <h2>파일 차단 시도 (Tetragon Override·Sigkill) <span className={p.blockedCount}>{rows.files.length}건</span></h2>
      {rows.files.length ? <table className={p.blockedTable}><thead><tr><th>시각</th><th>파일 경로</th><th>규칙·행위</th><th>자료</th></tr></thead><tbody>
        {rows.files.slice(pagination.start, pagination.end).map((e) => <tr key={e.event_id}><td><Time iso={e.occurred_at ?? e.recorded_at} /></td><td><Link className="mono" to={eventLink(e)}>{e.observation?.path ?? "경로 미기록"}</Link></td><td>{e.observation?.rule_id ?? "규칙 미기록"} · {tetragonBlockAction(e)}</td><td><OriginBadge origin={e.data_origin} detail={e.origin_detail} />{e.origin_detail === "synthetic" && <span className="small muted"> 예시 자료</span>}</td></tr>)}
      </tbody></table> : <p className="small muted">선택한 기간·환경에 Tetragon 파일 차단 시도 기록이 없습니다. 탐지 이벤트는 포함하지 않습니다.</p>}
      <Pagination state={pagination} />
      <button className={runtimeUi.info} type="button" title="파일 행위는 차단 시도 기록입니다. 실제 읽기 거부·프로세스 종료는 정책 시험 근거에서 확인합니다." aria-label="파일 차단 시도 안내">ⓘ</button>
      <Link to="/runtime/enforce/tetragon">현재 정책 모드·시험 근거 확인</Link>
    </section>}
  </>}</Query>}</Query></div>;
}
