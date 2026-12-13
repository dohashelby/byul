import { RuntimeConsole } from "../components/spatial/RuntimeConsole";
import { useSpatialMode } from "../components/spatial/Stage";
import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Scope, CollectorGrid, RecentEvents, issues } from "./runtime/LiveSummary";
import { Split } from "../components/Insights";
import { useOverview, useRuntimeStatus, useRequests, useRuntimeEvents } from "../api/hooks";
import { OriginBadge, VerdictBadge } from "../components/Badges";
import { KeyValue } from "../components/DetailPanel";
import { MetricCard, Query, StateView } from "../components/Misc";
import { ChartCard, Donut, EVENT_SERIES, REQUEST_SERIES, TimeBars, TimeLine, eventKey, type EventKey, type RequestKey } from "../components/StackedBars";
import { AREA, GATEWAY_REASON, GATEWAY_PRE_ENGINE_REASONS } from "../lib/labels";
import { matchesTarget, useEnvTarget } from "../lib/filters";
import { bucketize, inRange, sliceRange } from "../lib/time";
import { carry, useGlobalFilters } from "../lib/url";
import s from "./DashboardPage.module.css";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { GpuPanel } from "./runtime/GpuPanel";

const AREAS = ["SUP", "REQ", "PLT", "LIF", "OBS"] as const;

export function DashboardPage() {
  const mode = useSpatialMode("runtime");
  const [part,setPart] = useState("");
  const overview = useOverview();
  const live = useRuntimeStatus();
  const requests = useRequests();
  const events = useRuntimeEvents();
  const { range } = useGlobalFilters();
  const { env, targetRef } = useEnvTarget();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [requestMode, setRequestMode] = useState("total");
  const go = (path: string, extra: Record<string, string> = {}) => navigate(`${path}${carry(params, extra)}`);
  const reqRows = useMemo(() => (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, range) && matchesTarget(r.target_ref, env, targetRef)), [requests.data, range, env, targetRef]);
  const evRows = useMemo(() => (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, range) && matchesTarget(e.target_ref, env, targetRef)), [events.data, range, env, targetRef]);
  const requestUnavailable = requests.isError ? "요청을 불러오지 못했습니다." : "요청을 불러오는 중입니다.";
  const observationRows = evRows.filter((e) => e.source === "hubble" || e.source === "tetragon");
  const blockedRequests = reqRows.filter((r) => r.delivery_attempted === false && ["denied", "invalid", "error"].includes(r.outcome)).length;
  const dropped = evRows.filter((e) => e.source === "hubble" && e.observation?.verdict?.toLowerCase() === "dropped").length;
  const process = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "process_exec").length;
  const files = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "file_access").length;
  const processDetected = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "process_exec" && e.outcome === "detected").length;
  const fileDetected = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "file_access" && e.outcome === "detected").length;
  const reqChart = bucketize(reqRows, (r) => r.recorded_at, (r) => r.outcome as RequestKey, REQUEST_SERIES.map((x) => x.key), range);
  const evChart = bucketize(observationRows, (e) => e.recorded_at, (e) => eventKey(e.outcome), EVENT_SERIES.map((x) => x.key), range);
  const openRequests = (from: number, to: number) => go("/runtime/requests", sliceRange(range, from, to));
  const reasons = new Map<string, number>();
  for (const r of reqRows) if (["denied", "invalid", "engine_rejected", "error"].includes(r.outcome) && r.reason_code) reasons.set(r.reason_code, (reasons.get(r.reason_code) ?? 0) + 1);
  const topReasons = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const resultCounts = new Map(REQUEST_SERIES.map((series) => [series.key, reqRows.filter((r) => r.outcome === series.key).length]));

  return <div className={`page ${s.dashboard} ${mode.enabled?'sp-compact':''}`}>
    <div className="sp-heading"><h1 className={s.title}>운영 대시보드</h1>{mode.toggle}</div>
    <Query q={overview}>{(o) => {
    const status = live.data ? live.data.item : o.status?.item;
    const pending = status?.revalidation?.open_count ?? o.open_revalidation;
    const connected = status?.collectors.filter((c) => c.state === "ok").length ?? 0;
    const total = status?.collectors.length ?? 0;
    const verification = o.latest_verification;
    const requestPartial = requests.data?.truncated || o.requests?.counts_lower_bound || o.requests?.history_truncated;
    const attention = issues(status, pending);
    const detected = evRows.filter(e => e.outcome === "detected").length;
    if (detected) attention.push({label:`조회 범위 내 탐지 ${detected}건`, path:"/runtime/events"});
    const summary = <section className={s.section} aria-labelledby="control-observation-heading">
        <span className="small muted">요청·이벤트는 선택한 환경과 기간 기준입니다. 정책·수집기·재검증은 운영 전체 기준입니다.</span>
        <h2 id="control-observation-heading">통제·관측 현황</h2>
        <div className={s.metrics}>
          <MetricCard title="요청 통제" value={requests.data ? blockedRequests : "–"} caption="엔진 미전달" dot={requests.data ? blockedRequests ? "bad" : "ok" : "none"} onClick={() => go("/runtime/blocked", { section: "requests" })} label="차단 내역의 엔진 미전달 요청 보기" />
          <MetricCard title="네트워크 드롭 관측" value={events.data ? dropped : "–"} caption="Hubble DROPPED" dot="none" onClick={() => go("/runtime/blocked", { section: "network" })} label="Hubble 드롭 관측 내역 보기" />
          <MetricCard title="프로세스 이벤트" value={events.data ? process : "–"} caption={processDetected ? `탐지 ${processDetected}건` : "Tetragon"} dot={processDetected ? "warn" : "none"} onClick={() => go("/runtime/observe/tetragon", { kind: "process_exec" })} label="프로세스 이벤트 보기" />
          <MetricCard title="파일 이벤트" value={events.data ? files : "–"} caption={fileDetected ? `탐지 ${fileDetected}건` : "Tetragon"} dot={fileDetected ? "warn" : "none"} onClick={() => go("/runtime/observe/tetragon", { kind: "file_access" })} label="파일 이벤트 보기" />
          <MetricCard title="수집 상태" value={total ? `${connected}/${total}` : "–"} caption={!status ? "미확인" : !total ? "미등록" : connected === total ? "연결 정상" : "연결 상태 보기"} dot={total && connected === total ? "ok" : "warn"} onClick={() => go("/runtime/observe/collectors")} label="수집 상태 보기" />
        </div>
      </section>;
    const latest = <RecentEvents rows={evRows} message={events.isError ? "이벤트 조회 실패" : !events.data ? "이벤트 불러오는 중" : undefined} />;
    return <>
      <Scope status={status} updated={Math.min(requests.dataUpdatedAt, events.dataUpdatedAt)} />
      {(live.isError || o.status_error) && <p className="notice">운영 상태를 갱신하지 못했습니다. 수집기와 정책은 마지막 조회 기준입니다.</p>}
      {env && !targetRef && <p className="notice">선택한 환경의 대상을 확인할 수 없어 요청과 관측 집계를 표시할 수 없습니다.</p>}
      {(requests.isError || events.isError) && <StateView kind="disconnected" detail="실시간 관측에 문제가 있어 일부 집계가 빠졌을 수 있습니다. 수집 상태를 확인해 주세요." />}
      {requestPartial && <p className="notice" aria-label="대시보드 집계 범위">선택한 기간·환경·대상의 요청 이력 중 일부만 조회했습니다. 표시된 건수는 확인된 최소 건수입니다.</p>}
      <EventWindowNote data={events.data} />
      {attention.length > 0 && <section className={s.attention} aria-labelledby="attention-heading">
        <h2 id="attention-heading"><span aria-hidden="true">!</span>현재 확인할 항목</h2>
        <ul>{attention.map((item) => <li key={item.label}>
          <Link to={`${item.path}${carry(params, item.path === "/runtime/events" ? {outcome:"detected"} : {})}`}>{item.label} <span aria-hidden="true">→</span></Link>
        </li>)}</ul>
      </section>}
      {mode.enabled && <RuntimeConsole status={status} requests={requests.data && (!env || targetRef) ? reqRows : undefined}
        events={events.data && (!env || targetRef) ? evRows : undefined}
        active={part} select={setPart} reasons={topReasons} blocked={blockedRequests} dropped={dropped}
        process={process} files={files} processDetected={processDetected} fileDetected={fileDetected} />}
      {(!env || !!targetRef) && <>
      {!mode.enabled && summary}
      <div className={mode.enabled ? "sp-summary" : undefined}>
      <section className={s.section} aria-labelledby="traffic-heading">
        <h2 id="traffic-heading">트래픽과 이벤트</h2>
        <div className={s.charts}>
          <ChartCard
            title="요청 추이"
            tabs={[
              { id: "total", label: "전체" },
              { id: "results", label: "결과별" },
            ]}
            active={requestMode}
            onTab={setRequestMode}
            total={requests.data ? reqRows.length : "–"}
            note="건"
          >
            {!requests.data ? <p className={s.empty}>{requestUnavailable}</p>
              : requestMode === "total"
                ? <TimeLine buckets={reqChart.buckets} size={reqChart.size} keys={REQUEST_SERIES.map((x) => x.key)} height={184} onSelectRange={openRequests} />
                : <TimeBars buckets={reqChart.buckets} size={reqChart.size} series={[...REQUEST_SERIES]} height={184} onSelectRange={openRequests} />}
          </ChartCard>
          <ChartCard title="요청 처리 결과">
            {requests.data
              ? <Donut onSelectItem={outcome => go("/runtime/requests", {outcome})} items={REQUEST_SERIES.map((series) => ({ ...series, value: resultCounts.get(series.key) ?? 0 }))} compact />
              : <p className={s.empty}>{requestUnavailable}</p>}
          </ChartCard>
          <ChartCard title="시간별 관측 이벤트" total={events.data ? observationRows.length : "–"} note="건">
            {events.data
              ? <TimeBars<EventKey> buckets={evChart.buckets} size={evChart.size} series={[...EVENT_SERIES]} height={168} onSelectRange={(from, to) => go("/runtime/events", { ...sliceRange(range, from, to), scope: "observation" })} />
              : <p className={s.empty}>{events.isError ? "이벤트를 불러오지 못했습니다." : "이벤트를 불러오는 중입니다."}</p>}
          </ChartCard>
          <ChartCard title="거부·오류 사유">
            {topReasons.length ? <ol className={s.reasons}>{topReasons.map(([reason, count]) => {
              const label = GATEWAY_REASON[reason] ?? "사유 확인 필요";
              const undelivered = label.endsWith(" (엔진 미전달)") || GATEWAY_PRE_ENGINE_REASONS.has(reason);
              return <li key={reason}><button type="button" title={undelivered ? "엔진에 전달하기 전에 거부된 요청" : undefined} onClick={() => go("/runtime/requests", { reason })}>
                <span>{label.replace(/ \(엔진 미전달\)$/, "")}</span>{" "}
                <span className={s.reasonCount}>{count}건</span>
                <span className={s.reasonTrack} aria-hidden="true"><span style={{ width: `${count / topReasons[0][1] * 100}%` }} /></span>
              </button></li>;
            })}</ol> : <p className={s.empty}>{requests.data ? "거부·오류 사유가 없습니다." : requestUnavailable}</p>}
          </ChartCard>
        </div>
      </section>
        {mode.enabled && latest}
      </div>
      {mode.enabled && summary}
      {mode.enabled ? <CollectorGrid status={status} /> : <Split>{latest}<CollectorGrid status={status} /></Split>}
      </>}
      <GpuPanel />
      {status && <details className={`card ${s.policy}`}><summary>요청 통제 정책 보기</summary><KeyValue items={[["Gateway 활성", status.policy.gateway_active ? "활성" : "비활성"], ["사용자별 캐시 분리", <span style={status.policy.cache_isolation.mode === "per_principal" && !status.policy.cache_isolation.ready ? { color: "var(--error)" } : undefined}>{status.policy.cache_isolation.mode === "off" ? "비활성 (사용자 간 prefix cache 공유)" : status.policy.cache_isolation.mode === "per_principal" ? status.policy.cache_isolation.ready ? "활성" : `준비 불가(${status.policy.cache_isolation.unavailable_reason_code ?? "unknown"})` : "확인 안 됨"}</span>]]} /></details>}
      <section className={s.section} aria-labelledby="verification-heading">
        <h2 id="verification-heading">최신 업데이트 검증</h2>
        <div className={s.verification}>
          <MetricCard title="최신 검증 결과" dot="none" onClick={() => go("/update/results")} label="업데이트 검증 결과 보기">{verification ? <div className={s.verificationAreas}>{AREAS.map((a) => <div key={a}>{AREA[a]} <VerdictBadge verdict={verification.summary.by_area[a]?.security ?? null} /></div>)}<OriginBadge origin={verification.data_origin} /></div> : <span className="muted">검증 결과가 없습니다.</span>}</MetricCard>
          <MetricCard title="재검증 요청" value={pending ?? "–"} caption="미처리 요청" dot={pending ? "warn" : "none"} onClick={() => go("/runtime/revalidation")} label="재검증 요청 보기" />
        </div>
      </section>
    </>;
  }}</Query></div>;
}
