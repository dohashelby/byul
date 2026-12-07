import { UnknownTargetNotice, unknownTargetCount } from "../components/UnknownTargetNotice";
import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useOverview, useRequests, useRuntimeEvents } from "../api/hooks";
import { OriginBadge, VerdictBadge } from "../components/Badges";
import { KeyValue } from "../components/DetailPanel";
import { MetricCard, Query, StateView, ui } from "../components/Misc";
import { ChartCard, Donut, TimeBars, eventKey, type EventKey, type RequestKey } from "../components/StackedBars";
import { AREA, GATEWAY_REASON, GATEWAY_PRE_ENGINE_REASONS } from "../lib/labels";
import { matchesTarget, useEnvTarget } from "../lib/filters";
import { bucketize, inRange } from "../lib/time";
import { carry, useGlobalFilters } from "../lib/url";
import p from "./pages.module.css";
import { EventWindowNote } from "./runtime/EventWindowNote";
import rt from "./runtime/runtime.module.css";
import { isNetworkDrop, networkDropCounts, RUNTIME_REQUEST_SERIES as REQUEST_SERIES, RUNTIME_EVENT_SERIES as EVENT_SERIES } from "./runtime/presentation";
import { eventRequestAttribution } from "../lib/tetragonAttribution";
import { GpuPanel } from "./runtime/GpuPanel";

const AREAS = ["SUP", "REQ", "PLT", "LIF", "OBS"] as const;

export function DashboardPage() {

  const requests = useRequests();
  const events = useRuntimeEvents();
  const { range } = useGlobalFilters();
  const { env, targetRef } = useEnvTarget();
  const overview = useOverview(env);
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [requestMode, setRequestMode] = useState("total");
  const go = (path: string, extra: Record<string, string> = {}) => navigate(`${path}${carry(params, extra)}`);
  const reqRows = useMemo(() => (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, range) && matchesTarget(r.target_ref, env, targetRef)), [requests.data, range, env, targetRef]);
  const evRows = useMemo(() => (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, range) && matchesTarget(e.target_ref, env, targetRef)), [events.data, range, env, targetRef]);
  const observationRows = evRows.filter((e) => e.source === "hubble" || e.source === "tetragon");
  const blockedRequests = reqRows.filter((r) => r.delivery_attempted === false && ["denied", "invalid", "error"].includes(r.outcome)).length;
  const drops = networkDropCounts(evRows.filter(isNetworkDrop));
  const sole = evRows.filter((e) => e.source === "tetragon" && eventRequestAttribution(e.native?.record, false)?.state === "sole").length;
  const process = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "process_exec").length;
  const files = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "file_access").length;
  const processDetected = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "process_exec" && e.outcome === "detected").length;
  const fileDetected = evRows.filter((e) => e.source === "tetragon" && e.observation?.kind === "file_access" && e.outcome === "detected").length;
  const reqChart = bucketize(reqRows, (r) => r.recorded_at, (r) => r.outcome as RequestKey, REQUEST_SERIES.map((x) => x.key), range);
  const totals = reqChart.buckets.map((bucket) => ({
    start: bucket.start, label: bucket.label, total: REQUEST_SERIES.reduce((sum, series) => sum + bucket[series.key], 0),
  }));
  const evChart = bucketize(observationRows, (e) => e.recorded_at, (e) => eventKey(e.outcome), EVENT_SERIES.map((x) => x.key), range);
  const openRequests = (from: number, to: number) => go("/runtime/requests", { period: "custom", from: new Date(from).toISOString(), to: new Date(to).toISOString() });
  const reasons = new Map<string, number>();
  for (const r of reqRows) if (["denied", "invalid", "engine_rejected", "error"].includes(r.outcome) && r.reason_code) reasons.set(r.reason_code, (reasons.get(r.reason_code) ?? 0) + 1);
  const topReasons = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const resultCounts = new Map(REQUEST_SERIES.map((series) => [series.key, reqRows.filter((r) => r.outcome === series.key).length]));

  return <div className="page"><Query q={overview}>{(o) => {
    const status = o.status?.item;
    const connected = status?.collectors.filter((c) => c.state === "ok").length ?? 0;
    const total = status?.collectors.length ?? 0;
    const verification = o.latest_verification;
    const requestPartial = requests.data?.truncated || o.requests?.counts_lower_bound || o.requests?.history_truncated;
    const attention: { label: string; path: string }[] = [];
    if (status?.policy.gateway_active === false) attention.push({ label: "요청 통제 꺼짐", path: "/runtime/policy" });
    if (status && !["not_configured", "verified"].includes(status.policy.approval_state)) attention.push({ label: "정책 승인 확인 필요", path: "/runtime/policy" });
    const collectorProblems = status?.collectors.filter((collector) => !["ok", "disconnected"].includes(collector.state)
      || (collector.state === "disconnected" && collector.source.startsWith("observation_feed"))).length ?? 0;
    if (collectorProblems) attention.push({ label: `수집기 ${collectorProblems}개 확인 필요`, path: "/runtime/observe/collectors" });
    if (o.open_revalidation) attention.push({ label: `재검증 대기 ${o.open_revalidation}건`, path: "/runtime/revalidation" });
    return <>
      <UnknownTargetNotice environment={env} count={unknownTargetCount(events.data?.items, range)} />
      {(requests.isError || events.isError) && <StateView kind="disconnected" detail="실시간 관측에 문제가 있어 일부 집계가 빠졌을 수 있습니다. 수집 상태를 확인해 주세요." />}
      {requestPartial && <p className="notice" aria-label="대시보드 집계 범위">선택한 기간·환경·대상의 요청 이력 중 일부만 조회했습니다. 표시된 건수는 확인된 최소 건수입니다.</p>}
      <EventWindowNote data={events.data} />
      {attention.length > 0 && <section className={`card card-pad ${p.attentionPanel}`} aria-label="현재 확인할 항목">
        <h2><span className={p.attentionIcon} aria-hidden="true">!</span>현재 확인할 항목</h2>
        <ul style={{ margin: 0, paddingLeft: 20 }}>{attention.map((item) => <li key={item.label} style={{ margin: "6px 0" }}>
          <Link to={`${item.path}${carry(params)}`}>{item.label}</Link>
        </li>)}</ul>
      </section>}
      <section className={p.statusPanel} aria-labelledby="control-observation-heading">
        <div className={p.statusPanelHead}><h2 id="control-observation-heading">통제·관측 현황</h2></div>
        <div className={rt.metricCards}>
        <MetricCard title="요청 통제" value={`엔진 미전달 ${blockedRequests} / 전체 ${reqRows.length}`} dot="none" onClick={() => go("/runtime/blocked", { section: "requests" })} label="차단 내역의 엔진 미전달 요청 보기" />
        <MetricCard title="정책 차단 (POLICY_DENIED)" value={drops.policy} caption={`기타 드롭 ${drops.other}건`} dot="none" onClick={() => go("/runtime/blocked", { section: "network" })} label="Hubble 드롭 관측 내역 보기" />
        <MetricCard title="단독 귀속 사건" value={sole} dot="none" onClick={() => go("/runtime/events")} label="사건 로그 보기" />
        <MetricCard title="프로세스 이벤트" value={process} caption={processDetected ? `탐지 ${processDetected}건` : undefined} dot={processDetected ? "warn" : "none"} onClick={() => go("/runtime/observe/tetragon")} label="프로세스 이벤트 보기" />
        <MetricCard title="파일 이벤트" value={files} caption={fileDetected ? `탐지 ${fileDetected}건` : undefined} dot={fileDetected ? "warn" : "none"} onClick={() => go("/runtime/observe/tetragon")} label="파일 이벤트 보기" />
        <MetricCard title="수집 상태" value={`${connected}/${total}`} caption={total && connected === total ? undefined : "확인 필요"} dot={total && connected === total ? "ok" : "warn"} onClick={() => go("/runtime/observe/collectors")} label="수집 상태 보기" />
        </div>
      </section>
      <div className={`${p.chartRow} ${p.dashboardChartRow}`}>
        <div className={p.chartSide}>
          <ChartCard
            title="요청 추이"
            tabs={[
              { id: "total", label: "전체" },
              { id: "results", label: "결과별" },
            ]}
            active={requestMode}
            onTab={setRequestMode}
            total={reqRows.length}
          >
            {requestMode === "total"
              ? <TimeBars buckets={totals} size={reqChart.size} series={[{ key: "total", label: "전체 요청", color: "#667085" }]} onSelectRange={openRequests} />
              : <TimeBars buckets={reqChart.buckets} size={reqChart.size} series={[...REQUEST_SERIES]} onSelectRange={openRequests} />}
          </ChartCard>
          <ChartCard title="시간별 관측 이벤트">
            <div className={p.chartSubhead}><span className="small muted">관측 이벤트 {observationRows.length}건</span></div>
            <TimeBars<EventKey> buckets={evChart.buckets} size={evChart.size} series={[...EVENT_SERIES]} onSelectRange={(from, to) => go("/runtime/events", { period: "custom", from: new Date(from).toISOString(), to: new Date(to).toISOString() })} />
          </ChartCard>
        </div>
        <div className={p.chartSide}>
          <ChartCard title="거부·오류 사유">
            {topReasons.length ? <ol className={p.reasonList}>{topReasons.map(([reason, count], index) => {
              const label = GATEWAY_REASON[reason] ?? "사유 확인 필요";
              const undelivered = label.endsWith(" (엔진 미전달)") || GATEWAY_PRE_ENGINE_REASONS.has(reason);
              return <li key={reason}><button type="button" title={undelivered ? "엔진에 전달하기 전에 거부된 요청" : undefined} onClick={() => go("/runtime/requests", { reason })}>
                <span className={`${p.reasonRank} ${index === 0 ? p.reasonRankFirst : ""}`} aria-hidden="true">{index + 1}</span>
                <span className={p.reasonLabel}>{label.replace(/ \(엔진 미전달\)$/, "")}</span>
                <span className={p.reasonCount}><strong>{count}</strong>건</span>
              </button></li>;
            })}</ol> : <p className="small muted">거부·오류 사유가 없습니다. 요청 내역에서 전체 결과를 확인하세요.</p>}
          </ChartCard>
          <ChartCard title="요청 처리 결과" total={reqRows.length}>
            <Donut items={REQUEST_SERIES.map((series) => ({ ...series, value: resultCounts.get(series.key) ?? 0 }))} />
          </ChartCard>
        </div>
      </div>
      <GpuPanel />
      {status && <details className="card" style={{ padding: 16 }}><summary>요청 통제 정책 보기</summary><KeyValue items={[["Gateway 활성", status.policy.gateway_active ? "활성" : "비활성"], ["사용자별 캐시 분리", <span style={status.policy.cache_isolation.mode === "per_principal" && !status.policy.cache_isolation.ready ? { color: "var(--error)" } : undefined}>{status.policy.cache_isolation.mode === "off" ? "비활성 (사용자 간 prefix cache 공유)" : status.policy.cache_isolation.mode === "per_principal" ? status.policy.cache_isolation.ready ? "활성" : `준비 불가(${status.policy.cache_isolation.unavailable_reason_code ?? "unknown"})` : "확인 안 됨"}</span>]]} /></details>}
      <h2 className={ui.blockTitle}>최신 업데이트 검증</h2>
      <div className={ui.cardGrid}>
        {o.update_verification_label && <p role="status">{o.update_verification_label}</p>}
        <MetricCard title="최신 검증 결과" dot={verification ? "ok" : "none"} onClick={() => go("/update/results")} label="업데이트 검증 결과 보기">{verification ? <div className="stack">{AREAS.map((a) => <div key={a}>{AREA[a]} <VerdictBadge verdict={verification.summary.by_area[a]?.security ?? null} /></div>)}<OriginBadge origin={verification.data_origin} /></div> : <span className="muted">검증 결과가 없습니다. 검증 결과에서 새 보고서를 확인하세요.</span>}</MetricCard>
        <MetricCard title="재검증 요청" value={o.open_revalidation ?? "–"} caption="미처리 요청" dot={o.open_revalidation ? "warn" : "none"} onClick={() => go("/runtime/revalidation")} label="재검증 요청 보기" />
      </div>
    </>;
  }}</Query></div>;
}
