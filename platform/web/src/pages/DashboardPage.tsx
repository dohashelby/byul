import { reportSearch } from "../lib/reportRef";
import { verification } from "../components/spatial/protection";
import { RuntimeConsole } from "../components/spatial/RuntimeConsole";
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
import { engineText, healthText, ServingStatus, Verification } from "./runtime/ui/DashboardStatus";
import { EventPanel } from "./runtime/ui/EventPanel";
import { attributionFor, eventResult, RESULT_SERIES, isImportant, isExample } from "./runtime/ui/eventDisplay";
import { CopyId, Fold, RuntimeState } from "./runtime/ui/Panels";
import { ResultTrend } from "./runtime/ui/ResultTrend";
import { useRuntimeView, useViewEvents, useViewGpu, useViewOverview, useViewRequests } from "./runtime/ui/ViewControls";
import { EventFilters, eventFilterValues, eventMatches } from "./runtime/ui/EventFilters";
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
  const binding = verification(overview.isError ? null : status);
  const qrows = (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, view.range) && view.match(r.target_ref));
  const scopedEvents = (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, view.range) && view.match(e.target_ref));
  const eventFilters = eventFilterValues(view.params);
  const erows = scopedEvents.filter((event) => eventMatches(event, eventFilters));
  const important = erows.filter(isImportant).sort((a, b) =>
    Date.parse(b.occurred_at ?? b.recorded_at) - Date.parse(a.occurred_at ?? a.recorded_at)).slice(0, 5);
  const selected = (events.data?.items ?? []).find((event) => event.event_id === view.params.get("sel"));
  const link = (path: string, params: Record<string, string> = {}) => {
    const activeFilters = Object.fromEntries(Object.entries(eventFilters)
      .filter((entry): entry is [string, string] => entry[1] !== null));
    const target: Record<string, string> = !view.env && view.selectedTarget ? { target: view.selectedTarget } : {};
    const scoped = path.startsWith("/runtime/") ? target : {};
    return path === "/runtime/events"
      ? `${path}${carry(view.params, { ...activeFilters, ...scoped, ...params })}`
      : `${path}${carry(view.params, { ...scoped, ...params })}`;
  };
  const retry = () => { void overview.refetch(); void events.refetch(); void requests.refetch(); void gpu.refetch(); };

  const count = (key: string) => qrows.filter((row) => row.outcome === key).length;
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
  const attributionChart = bucketize(attribution.filter(({ result }) => result?.state === "sole"), ({ e }) => e.occurred_at ?? e.recorded_at, () => "sole" as const, ["sole"], view.range, chart.size);
  const reasons = new Map<string, number>();
  for (const row of qrows) {
    if (["denied", "invalid", "engine_rejected", "error"].includes(row.outcome) && row.reason_code) {
      reasons.set(row.reason_code, (reasons.get(row.reason_code) ?? 0) + 1);
    }
  }
  const top = [...reasons].sort((a, b) => b[1] - a[1]).slice(0, 5);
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


  if (accessDenied) return <RuntimeState state="forbidden" />;

  const example = erows.some(isExample) || qrows.some((row) => row.data_origin === "EXAMPLE")
    || events.data?.source?.mode === "example" || overview.data?.status?.source?.mode === "example";
  return <MantineRuntime label="현황">
    <RuntimeTitle title="현황" actions={mode.toggle} example={Boolean(example)} view={view} retry={retry}
      updated={Math.max(overview.dataUpdatedAt, events.dataUpdatedAt, requests.dataUpdatedAt, gpu.dataUpdatedAt)}
      filters={
    <div className={m.filters} aria-label="런타임 조회 범위" data-runtime-align="filters">
      <TargetFilter view={view} targets={[status?.target.target_ref, ...(requests.data?.items ?? []).map((r) => r.target_ref), ...(events.data?.items ?? []).map((e) => e.target_ref)]} />
      <EventFilters view={view} scoped={scopedEvents} />
    </div>
    } />
      <section className={m.status} aria-label="통제·관측 현황" data-runtime-align="status">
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
        samples={requestChart.buckets.map(b=>b.total)} limited={!!truncated || !!limitedEvents}
        scope={JSON.stringify([view.env, view.selectedTarget, view.params.get("period"), view.params.get("from"), view.params.get("to"), eventFilters])}
        failed={requests.isError || events.isError || overview.isError || !!o?.status_error}
        verificationError={!!o?.verification_error} pending={overview.isError ? null : pending}
        status={overview.isError ? undefined : status}
        requests={requests.isSuccess && scopeReady ? qrows : undefined}
        events={events.isSuccess && scopeReady ? erows : undefined}
        gpu={scopeReady && (!view.selectedTarget || status) ? gpu.data?.item ?? undefined : undefined}
        gpuFailed={gpu.isError} reasons={requests.isSuccess ? top : []}
        blocked={qrows.filter(r => r.delivery_attempted === false && ["denied", "invalid", "error"].includes(r.outcome)).length}
        dropped={erows.filter(isNetworkDrop).length}
        process={erows.filter(e => e.source === "tetragon" && ["process_exec", "process_exit"].includes(e.observation?.kind ?? "")).length}
        files={erows.filter(e => e.source === "tetragon" && e.observation?.kind === "file_access").length}
        processDetected={process} fileDetected={files} />}

      {(requests.isPending && events.isPending) ? <RuntimeState state="loading" /> : <RuntimeMetrics metrics={[
          { title: "요청", basis: requestBasis, info: "선택 기간과 대상에 해당하는 조회 결과의 요청 행을 셉니다.", samples: requestChart.buckets.map((bucket) => bucket.total), valueLabel: "합계", label: "요청 목록 보기", value: requests.isSuccess && scopeReady ? qrows.length : null,
            detail: requests.isSuccess && scopeReady && `허용 ${count("allowed")} · 오류 ${count("error")}`, to: link("/runtime/requests") },
          { title: "차단", basis: eventBasis, info: "사건 원장의 정책 거부, 엔진 거부와 네트워크 정책 차단을 합산합니다.",
            secondary: <Link to={link("/runtime/blocked", { section: "network" })} aria-label="네트워크 정책 차단 내역 →">네트워크 →</Link>, samples: chart.buckets.map((bucket) => bucket.denied + bucket.engine_rejected + bucket.network), valueLabel: "합계", label: "차단 내역의 엔진 미전달 요청 보기", value: events.isSuccess && scopeReady ? blocks : null,
            detail: events.isSuccess && scopeReady && `정책 ${denied} · 엔진 ${engineRejected} · 네트워크 ${network}`,
            to: link("/runtime/blocked", { section: "requests" }), meaning: "denied" },
          { title: "입력 오류", basis: eventBasis, info: "사건 원장의 입력 오류입니다.", meaning: "invalid", samples: chart.buckets.map((bucket) => bucket.invalid), valueLabel: "사건", label: "입력 오류 목록 보기", detail: events.isSuccess && scopeReady && "요청 형식·입력값 오류", value: events.isSuccess && scopeReady ? inputErrors : null,
            to: link("/runtime/events", { result: "invalid" }) },
          { title: "탐지", basis: eventBasis, info: "사건 원장의 탐지입니다. 통제 적용 시도는 기타 관측에 포함합니다.", meaning: "detected", samples: chart.buckets.map((bucket) => bucket.detected), valueLabel: "합계", label: "탐지 목록 보기", value: events.isSuccess && scopeReady ? detections.length : null,
            detail: events.isSuccess && scopeReady && `프로세스 ${process} · 파일 ${files} · 기타 ${detections.length - process - files}`,
            to: link("/runtime/events", { result: "detected" }) },
          { title: "요청 귀속", basis: eventBasis, info: "탐지 사건 중 요청 귀속 판정이 기록된 건을 셉니다.", meaning: "sole", samples: attributionChart.buckets.map((bucket) => bucket.sole), valueLabel: "단독", label: "요청 귀속 목록 보기", value: attribution.length ? countAttribution("sole") : null,
            detail: events.isSuccess && scopeReady && `탐지 ${detections.length}건 중 · ${attribution.length ? `후보 ${countAttribution("candidate")} · 모름 ${countAttribution("unknown")}` : "귀속 판정 미수집"}`,
            to: link("/runtime/events", { source: "tetragon", result: "detected" }) },
        ]} />}
      <div className={`${m.lower} ${layout.charts}`}>
      {erows.length > chart.untimed && <RuntimeSection title="결과별 추이" info="사건 로그와 같은 원장과 필터를 사용합니다. 막대 구간을 드래그하면 기간이 바뀝니다."
        to={link("/runtime/events")} kind="chart"><ResultTrend {...chart} onSelect={view.selectRange} height={190} /></RuntimeSection>}
      <RuntimeSection title="서빙 상태" info="현재 수집기가 확인한 수치만 표시합니다." to={link("/runtime/target")}>
        <ServingStatus status={status} gpu={scopeReady && (!view.selectedTarget || status) ? gpu.data : undefined} to={link("/runtime/observe/collectors")} />
      </RuntimeSection>
      </div>
      <div className={`${m.lower} ${layout.charts}`}>
        <RecentEvents events={important} eventPath={link("/runtime/events")} onEvent={(id) => view.patch({ sel: id })} />
      {top.length > 0 && <RuntimeSection title="거부·오류 사유" info="빈도가 높은 사유를 최대 다섯 건 표시합니다." to={link("/runtime/requests")}>
        <ol className={m.reasons}>{top.map(([reason, total], index) => <li key={reason}><Link to={link("/runtime/requests", { reason })}
          title={GATEWAY_PRE_ENGINE_REASONS.has(reason) ? "엔진에 전달하기 전에 거부된 요청" : undefined}>
          <span>{index + 1}</span><span>{(GATEWAY_REASON[reason] ?? "사유 확인 필요").replace(/ \(엔진 미전달\)$/, "")}</span><strong>{total}건</strong>
        </Link></li>)}</ol>
      </RuntimeSection>}
      </div>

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
