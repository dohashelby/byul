import { MaintainedSeries, MantineRuntime, ProtectionBadge, RecentEvents, RuntimeMetrics, RuntimeSection, RuntimeTitle, TargetFilter } from "./runtime/ui/MantineRuntime";
import m from "./runtime/ui/mantine-runtime.module.css";
import { Link } from "react-router-dom";
import { KeyValue } from "../components/DetailPanel";
import { GATEWAY_REASON, GATEWAY_PRE_ENGINE_REASONS } from "../lib/labels";
import { bucketize, inRange } from "../lib/time";
import { carry } from "../lib/url";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { engineText, healthText, ServingStatus, Verification } from "./runtime/ui/DashboardStatus";
import { EventPanel } from "./runtime/ui/EventPanel";
import { attributionFor, eventResult, RESULT_SERIES, isImportant, isExample } from "./runtime/ui/eventDisplay";
import { CopyId, Fold, RuntimeState } from "./runtime/ui/Panels";
import { SeriesPlot } from "./runtime/ui/SeriesPanel";
import { useRuntimeView, useViewEvents, useViewGpu, useViewOverview, useViewRequests } from "./runtime/ui/ViewControls";
import s from "./runtime/ui/runtime-ui.module.css";

export function DashboardPage() {
  const view = useRuntimeView();
  const requests = useViewRequests(view.refresh);
  const events = useViewEvents(view.refresh);
  const overview = useViewOverview(view.env, view.refresh);
  const gpu = useViewGpu(view.refresh);
  const o = overview.data;
  const observedStatus = o?.status?.item;
  const status = !view.selectedTarget || observedStatus?.target.target_ref === view.selectedTarget ? observedStatus : null;
  const qrows = (requests.data?.items ?? []).filter((r) => inRange(r.recorded_at, view.range) && view.match(r.target_ref));
  const erows = (events.data?.items ?? []).filter((e) => inRange(e.recorded_at, view.range) && view.match(e.target_ref));
  const important = erows.filter(isImportant).sort((a, b) =>
    Date.parse(b.occurred_at ?? b.recorded_at) - Date.parse(a.occurred_at ?? a.recorded_at)).slice(0, 5);
  const selected = (events.data?.items ?? []).find((event) => event.event_id === view.params.get("sel"));
  const link = (path: string, params: Record<string, string> = {}) =>
    `${path}${carry(view.params, path === "/runtime/events" && !view.env && view.selectedTarget ? { target: view.selectedTarget, ...params } : params)}`;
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
  const collectorIssues = collectors.filter((c) => !["ok", "disconnected"].includes(c.state) || c.state === "disconnected" && c.source.startsWith("observation_feed")).length;
  const pending = o?.open_revalidation;
  const gpuIssue = gpu.isError || ["stale", "error", "missing"].includes(gpu.data?.item?.state ?? "");
  const attention = [
    ...(status?.overall === "degraded" ? [["보호 상태 확인", "/runtime/target"]] : []),
    ...(status?.policy.gateway_active === false ? [["요청 통제 꺼짐", "/runtime/policy"]] : []),
    ...(status && !["not_configured", "verified"].includes(status.policy.approval_state) ? [["정책 승인 확인", "/runtime/policy"]] : []),
    ...(collectorIssues ? [[`수집기 ${collectorIssues}개 확인`, "/runtime/observe/collectors"]] : []),
    ...(requests.isError || events.isError || overview.isError ? [["조회 연결 확인", "/runtime/observe/collectors"]] : []),
    ...(gpuIssue ? [["GPU 수집 확인", "/runtime/observe/collectors"]] : []),
    ...(truncated || limitedEvents ? [["조회 범위 확인", "/runtime/events"]] : []),
    ...(unknown ? [[`대상 미확인 ${unknown}건`, "/runtime/events"]] : []),
    ...(pending ? [["재검증 대기 확인", "/runtime/revalidation"]] : []),
  ];
  const profile = ({ strict: "strict", agent: "agent", multimodal: "multimodal" } as Record<string, string>)[status?.policy.profile ?? ""];


  const example = erows.some(isExample) || qrows.some((row) => row.data_origin === "EXAMPLE")
    || events.data?.source?.mode === "example" || overview.data?.status?.source?.mode === "example";
  return <MantineRuntime label="현황">
    <RuntimeTitle title="현황" example={Boolean(example)} view={view} retry={retry}
      updated={Math.max(overview.dataUpdatedAt, events.dataUpdatedAt, requests.dataUpdatedAt, gpu.dataUpdatedAt)} />
    <div className={m.filters} aria-label="런타임 조회 범위" data-runtime-align="filters">
      <TargetFilter view={view} targets={[status?.target.target_ref, ...(requests.data?.items ?? []).map((r) => r.target_ref), ...(events.data?.items ?? []).map((e) => e.target_ref)]} />
    </div>
      <section className={m.status} aria-label="통제·관측 현황" data-runtime-align="status">
        <div>보호 상태 <ProtectionBadge state={attention.length ? "attention" : status?.overall === "ok" ? "healthy" : "unknown"} /></div>
        <div>대상 <Link to={link("/runtime/target")}>{engineText(status)}</Link><span>{healthText(status)}</span></div>
        <div>정책 <Link to={link("/runtime/policy")}>{profile ?? (status?.policy.loaded ? "적용됨" : "미수집")}
          {status?.policy.policy_ref?.policy_version && ` · 버전 ${status.policy.policy_ref.policy_version}`}</Link></div>
        <div>수집기 <Link to={link("/runtime/observe/collectors")} aria-label="수집 상태 보기">{collectors.length ? `${healthy}/${collectors.length} 정상` : "미수집"}</Link></div>
        <div>재검증 대기 <Link to={link("/runtime/revalidation")}>{pending ?? "미수집"}</Link></div>
        <div>최신 검증 <Link to={link("/update/results")}>{o?.update_verification_label ?? (o?.latest_verification ? "결과 있음" : "미수집")}</Link></div>
        {attention.length > 0 && <details className={s.statusDetails}>
          <summary>확인 필요 {attention.length} →</summary>
          <ul>{attention.map(([message, path]) => <li key={message}><Link to={link(path)}>{message}</Link></li>)}</ul>
          {(requests.isError || events.isError) && <p>실시간 관측에 문제가 있어 일부 집계가 빠졌을 수 있습니다. 수집 상태를 확인해 주세요.</p>}
          {unknown > 0 && <p>대상 미확인 {unknown}건 · 선택한 환경의 집계와 별도로 표시합니다.</p>}
          {gpu.data?.item?.state === "stale" && <p>수집기가 멈춰 마지막 값이 오래됐습니다(현재 값 아님)</p>}
          {truncated && <p aria-label="대시보드 집계 범위" data-technical>선택한 기간·환경·대상의 요청 이력 중 일부만 조회했습니다. 표시된 건수는 확인된 최소 건수입니다.</p>}
          {limitedEvents && <div data-technical><EventWindowNote data={events.data} /></div>}
        </details>}
      </section>

      {(requests.isPending && events.isPending) ? <RuntimeState state="loading" /> : <RuntimeMetrics metrics={[
          { title: "요청", samples: requestChart.buckets.map((bucket) => bucket.total), valueLabel: "전체", label: "요청 목록 보기", value: requests.data ? qrows.length : null,
            detail: requests.data && `허용 ${count("allowed")} · 오류 ${count("error")}`, to: link("/runtime/requests") },
          { title: "막음", samples: chart.buckets.map((bucket) => bucket.denied + bucket.engine_rejected + bucket.network), valueLabel: "합계", label: "차단 내역의 엔진 미전달 요청 보기", value: events.data ? blocks : null,
            detail: events.data && `정책 거부 ${denied} · 엔진 거부 ${engineRejected} · 네트워크 차단 ${network}`,
            to: link("/runtime/blocked", { section: "requests" }), meaning: "denied" },
          { title: "입력 오류", meaning: "invalid", samples: chart.buckets.map((bucket) => bucket.invalid), valueLabel: "사건", label: "입력 오류 목록 보기", value: events.data ? inputErrors : null,
            to: link("/runtime/events", { result: "invalid" }) },
          { title: "탐지", meaning: "detected", samples: chart.buckets.map((bucket) => bucket.detected), valueLabel: "합계", label: "탐지 목록 보기", value: events.data ? detections.length : null,
            detail: events.data && `프로세스 ${process} · 파일 ${files} · 기타 ${detections.length - process - files}`,
            to: link("/runtime/events", { result: "detected" }) },
          { title: "단독 귀속", meaning: "sole", samples: attributionChart.buckets.map((bucket) => bucket.sole), valueLabel: "단독", label: "요청 귀속 목록 보기", value: attribution.length ? countAttribution("sole") : null,
            detail: events.data && `탐지 ${detections.length}건 중 · ${attribution.length ? `후보 ${countAttribution("candidate")} · 모름 ${countAttribution("unknown")}` : "귀속 판정 미수집"}`,
            to: link("/runtime/events", { source: "tetragon", result: "detected" }) },
        ]} />}
      <RecentEvents events={important} eventPath={link("/runtime/events")} onEvent={(id) => view.patch({ sel: id })} />
      <div className={m.lower}>
      {erows.length > chart.untimed && <RuntimeSection title="결과별 추이" info="사건 로그와 같은 원장과 필터를 사용합니다. 막대 구간을 드래그하면 기간이 바뀝니다."
        to={link("/runtime/events")} kind="chart"><SeriesPlot {...chart} series={MaintainedSeries} onSelect={view.selectRange} height={180} /></RuntimeSection>}
      <RuntimeSection title="서빙 상태" info="현재 수집기가 확인한 수치만 표시합니다." to={link("/runtime/target")}>
        <ServingStatus status={status} gpu={!view.selectedTarget || status ? gpu.data : undefined} to={link("/runtime/observe/collectors")} />
      </RuntimeSection>
      </div>
      {top.length > 0 && <RuntimeSection title="거부·오류 사유" info="빈도가 높은 사유를 최대 다섯 건 표시합니다." to={link("/runtime/requests")}>
        <ol className={m.reasons}>{top.map(([reason, total], index) => <li key={reason}><Link to={link("/runtime/requests", { reason })}
          title={GATEWAY_PRE_ENGINE_REASONS.has(reason) ? "엔진에 전달하기 전에 거부된 요청" : undefined}>
          <span>{index + 1}</span><span>{(GATEWAY_REASON[reason] ?? "사유 확인 필요").replace(/ \(엔진 미전달\)$/, "")}</span><strong>{total}건</strong>
        </Link></li>)}</ol>
      </RuntimeSection>}

      {status && <>
        <Fold title="적용 정책" summary={profile ?? (status.policy.loaded ? "적용됨" : "적용 안 됨")}>
          <KeyValue items={[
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
