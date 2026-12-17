import { RequestDistribution, RequestTrend, Observations } from "./runtime/ui/RequestAnalysis";
import { requestBreakdown, reasonScope } from "./runtime/requestStats";
import { reportSearch } from "../lib/reportRef";
import { verification } from "../components/spatial/protection";
import { RuntimeConsole } from "../components/spatial/RuntimeConsole";
import { AccountActivityPanel } from "./runtime/AccountActivityPanel";
import { useSpatialMode } from "../components/spatial/Stage";
import { useState } from "react";
import { isNetworkDrop } from "./runtime/presentation";
import { errorKind } from "../components/Misc";
import { MantineRuntime, ProtectionBadge, RecentEvents, RuntimeMetrics, RuntimeSection, RuntimeTitle, TargetFilter } from "./runtime/ui/MantineRuntime";
import m from "./runtime/ui/mantine-runtime.module.css";
import { Link } from "react-router-dom";
import { CollectorGrid } from "./runtime/LiveSummary";
import layout from "./DashboardPage.module.css";
import { KeyValue } from "../components/DetailPanel";
import { GATEWAY_REASON, GATEWAY_PRE_ENGINE_REASONS } from "../lib/labels";
import { bucketize, inRange } from "../lib/time";
import { carry } from "../lib/url";
import { collectorNeedsAttention } from "./runtime/problems";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { engineText, healthText, ServingResourceTrends, ServingStatus, Verification } from "./runtime/ui/DashboardStatus";
import { useDashboardGpu } from "./runtime/ui/dashboardGpu";
import { EventPanel } from "./runtime/ui/EventPanel";
import { attributionFor, eventResult, RESULT_SERIES, isImportant, isExample } from "./runtime/ui/eventDisplay";
import { CopyId, Fold, RuntimeState } from "./runtime/ui/Panels";
import { ResultTrend } from "./runtime/ui/ResultTrend";
import { useRuntimeView, useViewEvents, useViewGpu, useViewOverview, useViewRequests } from "./runtime/ui/ViewControls";
import { EventFilters, eventFilterValues, eventMatches, observationMatches } from "./runtime/ui/EventFilters";
import s from "./runtime/ui/runtime-ui.module.css";

export function DashboardPage() {
  const mode = useSpatialMode("runtime");
  const [part, setPart] = useState("");
  const view = useRuntimeView();
  const scopeReady = !view.env || Boolean(view.selectedTarget);
  const requests = useViewRequests(view.refresh);
  const events = useViewEvents(view.refresh);
  const overview = useViewOverview(view.env, view.refresh);
  const gpu = useViewGpu(view.refresh);
  const o = overview.data;
  const accessDenied = [overview.error, requests.error, events.error].some((error) => errorKind(error) === "forbidden");
  const observedStatus = o?.status?.item;
  const status = scopeReady && (!view.selectedTarget || observedStatus?.target.target_ref === view.selectedTarget) ? observedStatus : null;
  const allowGpu = scopeReady && (!view.selectedTarget || status) && !gpu.isError;
  const { gpu: dashboardGpu, epoch: gpuEpoch, observedStatus: resourceStatus, kvScope, kvScopePending } =
    useDashboardGpu(observedStatus, allowGpu ? gpu.data : undefined);
  const servingStatus = scopeReady && (!view.selectedTarget || resourceStatus?.target.target_ref === view.selectedTarget)
    && !overview.isError && !o?.status_error ? resourceStatus : null;
  const binding = verification(overview.isError ? null : status);
  const qrows = (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, view.range) && view.match(r.target_ref));
  const scopedEvents = (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, view.range) && view.match(e.target_ref));
  const eventFilters = eventFilterValues(view.params);
  const erows = scopedEvents.filter((event) => eventMatches(event, eventFilters));
  const important = erows.filter(isImportant).sort((a, b) =>
    Date.parse(b.occurred_at ?? b.recorded_at) - Date.parse(a.occurred_at ?? a.recorded_at)).slice(0, 5);
  const selected = erows.find((event) => event.event_id === view.params.get("sel"));
  const link = (path: string, params: Record<string, string> = {}) => {
    const activeFilters = Object.fromEntries(Object.entries(eventFilters)
      .filter((entry): entry is [string, string] => entry[1] !== null));
    const target: Record<string, string> = !view.env && view.selectedTarget ? { target: view.selectedTarget } : {};
    const scoped = path.startsWith("/runtime/") ? target : {};
    const observation = path === "/runtime/observe/hubble" || path === "/runtime/observe/tetragon";
    const filters = path === "/runtime/events" || observation ? activeFilters : {};
    return `${path}${carry(view.params, { ...filters, ...scoped, ...(observation ? { event_time: "recorded" } : {}), ...params })}`;
  };
  const retry = () => { void overview.refetch(); void events.refetch(); void requests.refetch(); void gpu.refetch(); };

  const stats = requestBreakdown(qrows);
  const count = stats.total;
  const incidentCount = (key: string) => erows.filter((e) => eventResult(e) === key).length;
  const network = incidentCount("network");
  const denied = incidentCount("denied");
  const engineRejected = incidentCount("engine_rejected");
  const inputErrors = incidentCount("invalid");
  const blocks = denied + engineRejected + network;
  const detections = erows.filter((e) => eventResult(e) === "detected");
  const process = detections.filter((e) => ["process_exec", "process_exit"].includes(e.observation?.kind ?? "")).length;
  const files = detections.filter((e) => e.observation?.kind === "file_access").length;
  const attribution = detections.map((e) => ({ e, result: attributionFor(e) })).filter(({ result }) => result != null);
  const countAttribution = (state: string) => attribution.filter(({ result }) => result?.state === state).length;
  const chart = bucketize(erows, (e) => e.recorded_at, eventResult, RESULT_SERIES.map((item) => item.key), view.range);
  const requestChart = bucketize(qrows, (r) => r.recorded_at, () => "total" as const, ["total"], view.range);
  const top = stats.top;
  const truncated = requests.data?.truncated || o?.requests?.counts_lower_bound || o?.requests?.history_truncated;
  const unknown = view.env || view.selectedTarget ? (events.data?.items ?? []).filter((e) => !e.target_ref && inRange(e.recorded_at, view.range)).length : 0;
  const eventWindows = Object.values(events.data?.source_windows ?? {});
  const limitedEvents = events.data?.truncated || eventWindows.some((window) => window.truncated !== false);
  const collectors = status?.collectors ?? [];
  const healthy = collectors.filter((collector) => collector.state === "ok").length;
  const collectorIssues = collectors.filter(collectorNeedsAttention).length;
  const pending = o?.open_revalidation;
  const gpuIssue = gpu.isError || ["stale", "error", "missing"].includes(gpu.data?.item?.state ?? "");
  const control = [
    ...(status?.policy.gateway_active === false ? [["요청 통제 꺼짐", "/runtime/policy"]] : []),
    ...(status?.auth.state === "error" ? [["요청 인증 설정 오류", "/runtime/policy"]] : []),
    ...(status?.policy.cache_isolation.mode === "per_principal" && status.policy.cache_isolation.ready === false
      ? [["사용자별 캐시 분리 준비 안 됨", "/runtime/policy"]] : []),
  ];
  const attention = [
    ...(status?.target.gateway_hold ? [["신규 추론 요청 보류(503)", "/runtime/target"]] : []),
    ...(status?.overall === "degraded" ? [["보호 상태 확인", "/runtime/target"]] : []),
    ...(status && !["not_configured", "verified"].includes(status.policy.approval_state) ? [["정책 승인 확인", "/runtime/policy"]] : []),
    ...(collectorIssues ? [[`수집기 이상 ${collectorIssues}개`, "/runtime/observe/collectors"]] : []),
    ...(o?.status_error || o?.status?.invalid ? [["보호 상태 조회 확인", "/runtime/target"]] : []),
    ...(requests.isError || events.isError || overview.isError ? [["조회 연결 확인", "/runtime/observe/collectors"]] : []),
    ...(gpuIssue ? [["GPU 수집 확인", "/runtime/observe/collectors"]] : []),
    ...(pending ? [[`재검증 대기 ${pending}건`, "/runtime/revalidation"]] : []),
  ];
  const scopeNotice = truncated || limitedEvents || unknown > 0;
  const eventBasis = "조회된 사건 · 선택 기간·대상·사건 필터";
  const requestBasis = "조회된 요청 · 선택 기간·대상";
  const profile = ({ strict: "strict", agent: "agent", multimodal: "multimodal" } as Record<string, string>)[status?.policy.profile ?? ""];


  const [zoom, setZoom] = useState<{period:string|null; from:string|null; to:string|null}>();
  const limitRange = (from:number,to:number) => {
    setZoom(prev=>prev ?? {period:view.params.get("period"),from:view.params.get("from"),to:view.params.get("to")});
    view.selectRange(from,to);
  };
  const requestNotice = requests.isError ? "요청 조회 실패" : requests.isPending ? "요청을 불러오는 중입니다." : "대상 확인 필요";
  if (accessDenied) return <RuntimeState state="forbidden" />;

  const example = erows.some(isExample) || qrows.some((row) => row.data_origin === "EXAMPLE")
    || events.data?.source?.mode === "example" || overview.data?.status?.source?.mode === "example";
  const incidents = important.length > 0 && (
    <div className={`${m.lower} ${layout.incidents}`}>
      <RecentEvents events={important} eventPath={link("/runtime/events")} onEvent={(id) => view.patch({ sel: id })} />
    </div>
  );
  return <MantineRuntime label="현황">
    <RuntimeTitle title="운영 현황" actions={mode.toggle} example={Boolean(example)} view={view} retry={retry}
      updated={Math.max(overview.dataUpdatedAt, events.dataUpdatedAt, requests.dataUpdatedAt, gpu.dataUpdatedAt)}
      filters={
    <div className={m.filters} aria-label="런타임 조회 범위" data-runtime-align="filters">
      <TargetFilter view={view} targets={[status?.target.target_ref, ...(requests.data?.items ?? []).map((r) => r.target_ref), ...(events.data?.items ?? []).map((e) => e.target_ref)]} />
      <EventFilters view={view} scoped={scopedEvents} />
    </div>
    } />
      <section className={`${m.status} ${layout.protection}`} aria-label="통제·관측 현황" data-runtime-align="status">
        <div>보호 상태 <ProtectionBadge state={control.length ? "error" : attention.length ? "attention" : status?.overall === "ok" ? "healthy" : "unknown"} /></div>
        <div>대상 <Link to={link("/runtime/target")}>{engineText(status)}</Link><span>{healthText(status)}</span></div>
        <div className={m.policy}>정책 <Link title={status?.policy.policy_ref?.policy_version ?? undefined} to={link("/runtime/policy")}>{!status ? "미수집" : !status.policy.loaded ? "미적용" : !status.policy.gateway_active ? "통제 꺼짐" : profile ?? "적용됨"}
          {status?.policy.policy_ref?.policy_version && ` · v${status.policy.policy_ref.policy_version.replace(/^(\d+)-.+$/, "$1")}`}</Link></div>
        <div>수집기 <Link to={link("/runtime/observe/collectors")} aria-label="수집 상태 보기">{collectors.length ? `${healthy}/${collectors.length} 정상` : "미수집"}</Link></div>
        <div>검증 판본 <Link to={binding.linked ? "/update/results" + reportSearch(binding.linked) : link("/update/results")}>{o?.verification_error ? "조회 실패" : binding.linked ? binding.label : o?.update_verification_label ?? binding.label}</Link></div>
        {control.length > 0 && <details className={s.statusDetails} data-tone="alert">
          <summary>통제 장애 {control.length}</summary>
          <ul>{control.map(([message, path]) => <li key={message}><Link to={link(path)}>{message}</Link></li>)}</ul>
        </details>}
        {attention.length > 0 && <details className={s.statusDetails} data-tone="warn">
          <summary>확인 필요 {attention.length}건</summary>
          <ul>{attention.map(([message, path]) => <li key={message}><Link to={link(path)}>{message}</Link></li>)}</ul>
          {(requests.isError || events.isError) && <p>실시간 관측에 문제가 있어 일부 집계가 빠졌을 수 있습니다. 수집 상태를 확인해 주세요.</p>}
          {gpu.data?.item?.state === "stale" && <p>수집기가 멈춰 마지막 값이 오래됐습니다(현재 값 아님)</p>}
        </details>}
        {scopeNotice && <details className={s.statusDetails}>
          <summary>조회 범위 안내</summary>
          {unknown > 0 && <p>대상 미확인 {unknown}건 · 선택한 환경의 집계와 별도로 표시합니다.</p>}
          {truncated && <p aria-label="대시보드 집계 범위" data-technical>선택한 기간·환경·대상의 요청 이력 중 일부만 조회했습니다. 표시된 건수는 확인된 최소 건수입니다.</p>}
          {limitedEvents && <div data-technical><EventWindowNote data={events.data} /></div>}
        </details>}
      </section>

      {mode.enabled && <RuntimeConsole active={part} select={setPart} href={link}
        samples={truncated ? [] : requestChart.buckets.map(b=>b.total)} limited={!!truncated || !!limitedEvents}
        scope={JSON.stringify([view.env, view.selectedTarget, view.params.get("period"), view.params.get("from"), view.params.get("to"), eventFilters])}
        failed={requests.isError || events.isError || overview.isError || !!o?.status_error}
        verificationError={!!o?.verification_error} pending={overview.isError ? null : pending}
        status={overview.isError ? undefined : status}
        requests={requests.isSuccess && scopeReady ? qrows : undefined}
        events={events.isSuccess && scopeReady ? erows : undefined}
        gpu={dashboardGpu?.item}
        gpuFailed={gpu.isError} reasons={requests.isSuccess ? top : []}
        stats={stats} blocked={stats.stopped}
        dropped={erows.filter(isNetworkDrop).length}
        process={erows.filter(e => observationMatches(e, "process")).length}
        files={erows.filter(e => observationMatches(e, "file")).length}
        processDetected={process} fileDetected={files} />}

      {!mode.enabled && ((requests.isPending && events.isPending) ? <RuntimeState state="loading" /> : <>
      <div className={layout.pulse}>
        <RuntimeMetrics metrics={[
          { title: "전체 요청", basis: requestBasis, info: "선택 기간과 대상에 해당하는 조회 결과의 요청 행을 셉니다.", samples: truncated ? [] : requestChart.buckets.map((bucket) => bucket.total), valueLabel: "합계", label: "요청 목록 보기", value: requests.isSuccess && scopeReady ? qrows.length : null,
            detail: requests.isSuccess && scopeReady && `허용 ${count("allowed")} · 오류 ${count("error")}`, to: link("/runtime/requests") },
          { title:"정책 거부",basis:requestBasis,samples:[],valueLabel:"합계",label:"정책 거부 요청 보기",meaning:"denied",
            value:requests.isSuccess && scopeReady?count("denied"):null, detail:"Gateway 정책 기준",to:link("/runtime/requests",{outcome:"denied"}) },
          { title:"처리 오류",basis:requestBasis,samples:[],valueLabel:"합계",label:"처리 오류 요청 보기",meaning:"error",
            value:requests.isSuccess && scopeReady?count("error"):null, detail:"입력 오류 제외",to:link("/runtime/requests",{outcome:"error"}) },
          { title: "탐지", basis: eventBasis, info: "사건 원장의 탐지입니다. 통제 적용 시도는 기타 관측에 포함합니다.", meaning: "detected", samples: limitedEvents ? [] : chart.buckets.map((bucket) => bucket.detected), valueLabel: "합계", label: "탐지 목록 보기", value: events.isSuccess && scopeReady ? detections.length : null,
            detail: events.isSuccess && scopeReady && `프로세스 ${process} · 파일 ${files} · 기타 ${detections.length - process - files}`,
            to: link("/runtime/events", { set: "detected" }) },
        ]} />
      </div>
      {incidents}
      {zoom && view.params.get("period")==="custom" && <button type="button" className={layout.reset} onClick={()=>{view.patch(zoom); setZoom(undefined)}}>선택 구간 해제</button>}
      <div className={`${m.lower} ${layout.charts}`}>
        <RuntimeSection title="시간대별 요청 추이" to={link("/runtime/requests")} kind="chart">
          {requests.isSuccess && scopeReady ? <RequestTrend chart={requestChart} range={view.range} partial={!!truncated} href={link} select={limitRange}/> : <p role="status">{requestNotice}</p>}
        </RuntimeSection>
        <RuntimeSection title="처리 결과별 요청" to={link("/runtime/requests")}>
          {requests.isSuccess && scopeReady ? <RequestDistribution stats={stats} href={link} partial={!!truncated}/> : <p className={layout.note}>{requestNotice}</p>}
        </RuntimeSection>
      </div>
      <div className={`${m.lower} ${layout.charts}`}>
        {events.isPending ? <RuntimeState state="loading"/> : <RuntimeSection title="결과별 추이" info="사건 로그와 같은 원장과 필터를 사용합니다. 막대 구간을 드래그하면 기간이 바뀝니다."
          to={link("/runtime/events")} kind="chart">
          <div className={layout.subtitle}>사건 필터 적용{limitedEvents && " · 일부 조회"}{chart.untimed>0 && " · 시각 미기록 "+chart.untimed+"건"}</div>
          {events.isSuccess && scopeReady && erows.length>chart.untimed ? <ResultTrend {...chart} onSelect={limitRange} height={155} /> :
            <p className={layout.note}>{events.isError?"사건 조회 실패":events.isPending?"사건 조회 중":!scopeReady?"대상 확인 필요":limitedEvents?"일부 조회 · 확인된 사건 없음":"해당 시간의 사건 기록이 없습니다."}</p>}
        </RuntimeSection>}
      <RuntimeSection title="거부·오류 사유" info="빈도가 높은 사유를 최대 다섯 건 표시합니다." to={link("/runtime/requests")}>
        {!requests.isSuccess || !scopeReady ? <p className={layout.note}>{requestNotice}</p> : !top.length ? <p className={layout.note}>집계할 사유가 없습니다.</p> : <ol className={`${m.reasons} ${layout.ranks}`}>{top.map(([reason, total], index) => <li key={reason}><Link to={link("/runtime/requests", reasonScope(qrows,reason))}
          title={GATEWAY_PRE_ENGINE_REASONS.has(reason) ? "엔진에 전달하기 전에 거부된 요청" : undefined}>
          <span>{index + 1}</span><span>{(GATEWAY_REASON[reason] ?? "사유 확인 필요").replace(/ \(엔진 미전달\)$/, "")}</span><strong>{total}건</strong><i aria-hidden="true" style={{width: 100*total/top[0][1]+"%"}}/>
        </Link></li>)}</ol>}
        {requests.isSuccess && stats.missingReason>0 && <span className={layout.subtitle}>사유 미기록 {stats.missingReason}건</span>}
      </RuntimeSection>

      </div>
      <RuntimeMetrics compact metrics={[
          { title: "차단", basis: eventBasis, info: "사건 원장의 정책 거부, 엔진 거부와 네트워크 정책 차단을 합산합니다.",
            samples: [], valueLabel: "합계", label: "차단 사건 목록 보기", value: events.isSuccess && scopeReady ? blocks : null,
            detail: events.isSuccess && scopeReady && `정책 ${denied} · 엔진 ${engineRejected} · 네트워크 ${network}`,
            to: link("/runtime/events", { set:"blocks" }), meaning: "denied" },
          { title: "입력 오류", basis: eventBasis, info: "사건 원장의 입력 오류입니다.", meaning: "invalid", samples: [], valueLabel: "사건", label: "입력 오류 목록 보기", detail: events.isSuccess && scopeReady && "요청 형식·입력값 오류", value: events.isSuccess && scopeReady ? inputErrors : null,
            to: link("/runtime/events", { set:"invalid" }) },
          { title: "요청 귀속", basis: eventBasis, info: "탐지 사건 중 요청 귀속 판정이 기록된 건을 셉니다.", meaning: "sole", samples: [], valueLabel: "단독", label: "요청 귀속 목록 보기", value: events.isSuccess && scopeReady && attribution.length ? countAttribution("sole") : null,
            detail: events.isSuccess && scopeReady && `탐지 ${detections.length}건 중 · ${attribution.length ? `후보 ${countAttribution("candidate")} · 모름 ${countAttribution("unknown")}` : "귀속 판정 미수집"}`,
            to: link("/runtime/events", { set:"sole" }) },
      ]}/>
      <div className={`${m.lower} ${layout.charts}`}>
        {events.isSuccess && scopeReady && <Observations range={view.range} rows={erows} href={link} partial={!!limitedEvents}/>}
      <RuntimeSection title="서빙 상태" info="현재 수집기가 확인한 수치만 표시합니다." to={link("/runtime/target")}>
        <ServingStatus status={servingStatus} gpu={dashboardGpu} kvScopePending={kvScopePending} to={link("/runtime/observe/collectors")} />
      </RuntimeSection>
      </div>
      </>)}
      {mode.enabled && incidents}
      <AccountActivityPanel />
      <ServingResourceTrends key={JSON.stringify([view.env, view.selectedTarget])}
        identity={resourceStatus}
        live={scopeReady && (o?.status?.source?.mode === "live" || gpu.data?.source.mode === "live")}
        status={o?.status?.source?.mode === "live" && !kvScopePending ? servingStatus : null}
        gpu={dashboardGpu?.source.mode === "live" ? dashboardGpu.item : undefined} gpuEpoch={gpuEpoch} kvScope={kvScope} />
      {status && <>
        <Fold title="수집기별 마지막 수집" summary={collectors.length ? `${healthy}/${collectors.length} 정상` : "미수집"}>
          <CollectorGrid status={status} />
        </Fold>
        <Fold title="적용 정책" summary={profile ?? (status.policy.loaded ? "적용됨" : "적용 안 됨")}>
          <KeyValue items={[
            ["정책 버전", status.policy.policy_ref?.policy_version ?? "미수집"],
            ["요청 통제", status.policy.gateway_active ? "활성화됨" : "꺼짐"],
            ["사용자별 캐시 분리", status.policy.cache_isolation.mode === "off" ? "꺼짐"
              : status.policy.cache_isolation.mode === "per_principal" ? status.policy.cache_isolation.ready ? "준비됨" : "준비 안 됨" : "미수집"],
          ]} /><Link to={link("/runtime/policy")}>적용 정책 보기</Link>
        </Fold>
        <Fold title="엔진·노드 상세" summary={engineText(status)}>
          <KeyValue items={[
            ["엔진", engineText(status)],
            ...(status.target.target_ref ? [["대상", <CopyId value={status.target.target_ref} />] as const] : []),
            ...(status.target.instance_restart_count != null ? [["재시작", status.target.instance_restart_count] as const] : []),
          ].map(([key, value]) => [key, value])} /><Link to={link("/runtime/target")}>대상 상세 보기</Link>
        </Fold>
      </>}
      {o && <Fold title="업데이트 검증과 재검증" summary={o.latest_verification ? "검증 결과 있음" : "검증 결과 미수집"}>
        <Verification overview={o} link={link} />
      </Fold>}
    {overview.isError && !o && <RuntimeState state="error" retry={retry} />}
    {selected && <EventPanel event={selected} all={events.data?.items ?? []} params={view.params} onClose={() => view.patch({ sel: null })} />}
  </MantineRuntime>;
}
