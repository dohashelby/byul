import { RuntimeCheckLinks } from "./RuntimeCheckLinks";
import { Technical } from "./ui/RuntimeChrome";
import { EvidenceBadge } from "./ui/Panels";
import runtimeUi from "./ui/runtime-ui.module.css";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
import { useAuth } from "../../api/auth";
import { UnknownTargetNotice, unknownTargetCount } from "../../components/UnknownTargetNotice";
import { matchesTarget, useEnvTarget } from "../../lib/filters";
import { carry, useGlobalFilters, useParams } from "../../lib/url";
import { inRange } from "../../lib/time";
import { HubbleEvents } from "./HubbleEvents";
// 통신·행위 관측. 삭제된 runtime 대시보드 renderCollectors()·collectorSummary()·renderObservations()를 옮겼다.
import type { ReactNode } from "react";
import { RouteAuditPanel } from "./RouteAuditPanel";
import { Link, useParams as useRouteParams } from "react-router-dom";
import { useRuntimeEvents, useRuntimeStatus } from "../../api/hooks";
import type { Collector, RuntimeEvent } from "../../api/types";
import { Badge } from "./ui/RuntimeIndicator";
import { Pagination, usePagination } from "../../components/Pagination";
import { PageHead } from "../../components/Misc";
import { Value } from "../../components/Value";
import { CACHE_GENERATION, EXEC_VERDICT, METRIC_STATE, PARENT_ATTRIBUTION, PARENT_CHECK, PHASE, SUSPECT_CONTEXT, label } from "../../lib/labels";
import { isTetragonBlockAttempt, tetragonBlockAction } from "../../lib/tetragon";
import { collectorNeedsAttention, useRuntimeProblems } from "./problems";
import { EventWindowNote } from "./EventWindowNote";
import { RuntimeCheckScope } from "./RuntimeCheckScope";
import { eventFilterValues, eventMatches } from "./ui/EventFilters";
import { ObservationOriginBadge, ScopeBadges, StateBadge, Subtabs, TableCard, formatTime, rt } from "./parts";

const FLAGGED = ["outside_allowlist", "suspect_binary", "exec_from_cache", "phase_unknown", "phase_signal_unverified"];
function storageSize(bytes: number | null | undefined) {
  if (bytes == null) return "미확인";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}

function OperatingIdentity({ event }: { event: RuntimeEvent }) {
  const raw = event.native.record.identity;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    const verdict = event.native.record.attribution_state;
    return typeof verdict === "string" ? <div className="small muted">귀속 판정 {verdict}</div> : null;
  }
  const identity = raw as Record<string, unknown>;
  return <div className="small muted">
    {identity.state === "confirmed" ? "대상 확인" : identity.state === "conflict" ? "대상 정보 충돌" : identity.state === "ambiguous" ? "대상 후보 중복" : "대상 미확인"}
    {identity.state === "confirmed" && <><br />{pod(event.observation?.pod_namespace ?? null, event.observation?.pod_name ?? null)}<br />커널 PID {String(identity.pid ?? "미확인")}{typeof identity.ns_pid === "number" && ` · 컨테이너 PID ${identity.ns_pid}`} · {String(identity.container_name ?? "미확인")}<br /><span style={{overflowWrap:"anywhere"}}>Pod UID {String(identity.pod_uid ?? "미확인")}</span></>}
  </div>;
}

const collectorNames: Record<string, string> = {
  engine_health: "엔진 상태", engine_info: "엔진 정보", metrics: "엔진 지표",
  record_retention: "기록 보존", asset_integrity: "모델 파일 검사", engine_audit_health: "엔진 감사 상태",
  native_receipt_observer: "엔진 수신증", observation_feed_hubble: "Hubble 통신 관측",
  observation_feed_tetragon: "Tetragon 행위 관측", cache_integrity: "캐시 검사",
  observation_feed_management_listener: "관리 관측 피드",
  cilium_policy: "Cilium 정책", target_pods: "대상 Pod",
};

const collectorError: Record<string, string> = {
  stale: "최근 수집 기록이 오래됐습니다.", missing: "수집 기록이 누락됐습니다.",
  disconnected: "수집기에 연결하지 못했습니다.", partial: "일부 기록을 가져오지 못했습니다.",
  degraded: "수집 범위가 줄었습니다.", error: "기록을 수집하지 못했습니다.",
};

function CollectorError({ collector, exporter }: { collector: Collector; exporter: boolean }) {
  const managementError = collector.source === "observation_feed_management_listener" && collector.state !== "ok";
  const summary = managementError
    ? collector.last_error?.includes("OBSERVATION_FEED_PATH_MISMATCH")
      ? "관리 관측 피드 경로가 수집기 생존 신호와 일치하지 않습니다."
      : "관리 관측 피드를 읽지 못했습니다. 오류 원인을 확인하세요."
    : collectorError[collector.state];
  if (!summary && !collector.last_error) return null;
  return <div className={["stale", "missing", "error", "degraded", "partial"].includes(collector.state) ? rt.problem : undefined}>
    <span>{summary ?? "수집기가 최근 오류를 보고했습니다."}</span>
    {exporter && collector.last_error && <details className="small"><summary>오류 원문</summary><code>{collector.last_error}</code></details>}
  </div>;
}

function CollectorSummary({ c }: { c: Collector }) {
  const d = c.detail;
  if (!d) {
    return c.source === "engine_audit_health"
      ? <div className="small muted">엔진 감사 상세 미수집</div>
      : null;
  }
  const lines: [ReactNode, boolean][] = [];
  if (d.kind === "engine_audit_health") {
    const rotation = d.rotation_profiles?.map((profile) =>
      `${storageSize(profile.max_bytes)} · 보관본 ${profile.backup_count}개`).join(" / ");
    lines.push([`감사 폴더 사용량 ${storageSize(d.audit_storage_bytes)} · 회전 ${rotation || "미확인"}`, false]);
    lines.push([
      <>누락된 감사 구간 <Value v={d.dropped_spans} /> · 보고 중인 작성자 {d.active_writers}</>,
      c.state === "degraded",
    ]);
    lines.push([
      <>KV 출처 표 누락 {d.kv_prefix_omitted ?? "미수집"} · 자원 누락 {d.kv_resource_omitted ?? "미수집"}
        <br />KV 훅 오류 {d.kv_hook_errors ?? "미수집"} · 설치 오류 {d.kv_hook_install_errors ?? "미수집"}</>,
      [d.kv_prefix_omitted, d.kv_resource_omitted, d.kv_hook_errors, d.kv_hook_install_errors].some((count) => (count ?? 0) > 0),
    ]);
    lines.push([
      <>vLLM 감사 훅 오류 {d.vllm_hook_errors ?? "미수집"}</>,
      (d.vllm_hook_errors ?? 0) > 0,
    ]);
    lines.push([
      <>SGLang 감사 훅 오류 {d.sglang_hook_errors ?? "미수집"}</>,
      (d.sglang_hook_errors ?? 0) > 0,
    ]);
    if (d.unapproved_import_count !== undefined) {
      lines.push([
        <>승인 밖 모듈 적재 <Value v={d.unapproved_import_count} />종{d.import_coverage_complete === false && " · 일부만 집계"}</>,
        (d.unapproved_import_count ?? 0) > 0 || d.import_coverage_complete === false,
      ]);
    }
  }
  if (d.kind === "native_receipt") {
    const state: Record<string, string> = { active: "미봉인 관측", closed: "봉인 자료(과거)", bound_reached: "기록 한도 도달", stopped: "기록 종료", unavailable: "수집 미확인" };
    lines.push([
      <>엔진 수신증 상태 {state[d.capture_state ?? "unavailable"]} · 읽기 도구 갱신 <Value v={d.producer_updated_at ? formatTime(d.producer_updated_at) : null} /> · 수집 기록 읽기 <Value v={d.capture_observed_at ? formatTime(d.capture_observed_at) : null} /></>,
      d.capture_state !== "active",
    ]);
    lines.push([
      <>읽기 도구 최신성 <Value v={d.producer_fresh} /> · 수집 기록 최신성 <Value v={d.capture_fresh} /> · 향후 감시 가능성 <Value v={d.future_observation_available} /> · 보존된 요청 근거 <Value v={d.historical_receipts} />건 · 엔진 사건의 발생 시각 최신성 미확인</>,
      true,
    ]);
    lines.push([
      <>수집 범위 최근 최대 100요청·4MiB · 원천 기록 잘림 <Value v={d.truncated ?? null} /> · 저널 {d.historical_storage_state === "connected" ? "연결" : d.historical_storage_state === "memory_only" ? "메모리 보관" : d.historical_storage_state === "error" ? "오류" : "미확인"}</>,
      d.truncated === true || d.historical_storage_state === "error",
    ]);
    lines.push([
      <>현재 미저장 <Value v={d.historical_pending_receipts ?? null} />건 · 현재 프로세스의 미저장 폐기 <Value v={d.historical_pending_dropped ?? null} />건{d.capture_health_reason ? ` · 원인 ${d.capture_health_reason}` : ""}</>,
      (d.historical_pending_dropped ?? 0) > 0 || (d.historical_pending_receipts ?? 0) > 0,
    ]);
    lines.push([
      <>원 단조시각 {(d.source_event_times ?? []).slice(0, 3).map((e) => `PID ${e.pid}/${e.start_ticks}: ${e.monotonic_ns}ns`).join(" · ") || "미확인"} (각 프로세스의 단조시계 원값)</>,
      false,
    ]);
  }
  if (d.kind === "asset_integrity") {
    if (d.limit) lines.push([d.limit, false]);
    lines.push([
      <>
        일치 {d.match}/{d.total ?? "–"} · 변경 {d.changed} · 누락 {d.missing} · 읽기 불가 {d.unreadable} · 링크 {d.symlink} · 목록 밖 파일 <Value v={d.extra_files} /> · 목록 밖 링크 <Value v={d.extra_symlinks} /> · 순회 오류 <Value v={d.walk_errors} />
      </>,
      d.intact === false,
    ]);
  }
  if (d.kind === "observation_feed") {
    lines.push([
      `최근 처리 ${d.processed} · 저장 ${d.accepted} · 미지원 건너뜀 누적 ${d.skipped_unsupported_total} · 중복 ${d.duplicates} · 거부 ${d.rejected} · 손상 누적 ${d.corrupt_lines_total} · 실행 전 이벤트 누적 ${d.out_of_window_total}`,
      d.rejected > 0 || d.corrupt_lines_total > 0 || d.out_of_window_total > 0,
    ]);
    if (c.source === "observation_feed_management_listener") {
      lines.push([
        <>접근 기록 쓰기 실패 누적 <Value v={d.writer_write_failure_count ?? null} /> · 현재 실패 <Value v={d.writer_write_failed ?? null} /> · 최근 오류 <Value v={d.writer_last_write_error_at ? formatTime(d.writer_last_write_error_at) : null} /> · 오류 종류 <Value v={d.writer_last_write_error_class ?? null} /></>,
        d.writer_write_failed === true,
      ]);
    }
    if (c.source === "observation_feed_hubble") {
      const bySource = d.lost_events_by_source
        ? Object.entries(d.lost_events_by_source).map(([source, count]) => `${source} ${count}`).join(" · ")
        : null;
      lines.push([
        <>
          네트워크 이벤트 (Hubble) 손실 누적 <Value v={d.lost_events_total} /> · 원인별 <Value v={bySource} /> · 최근 손실 <Value v={d.last_lost_at ? formatTime(d.last_lost_at) : null} />
          {d.lost_events_total === 0 ? " (처리한 줄에서 손실 기록 미관측; 무손실 확인 아님)" : ""}
        </>,
        d.loss_detected === true,
      ]);
    }
    if (c.source === "observation_feed_tetragon") {
      lines.push([
        <>정제 중 폐기 누적 <Value v={d.redaction_dropped_lines_total ?? null} /> · 현재 수집기 <Value v={d.dropped_lines_total ?? null} /> · 최근 폐기 <Value v={d.last_redaction_drop_at ? formatTime(d.last_redaction_drop_at) : null} /> · 폐기 원인 <Value v={d.last_redaction_drop_reason ?? null} /> · 오류 종류 <Value v={d.last_redaction_error_class ?? null} /></>,
        d.redaction_loss_detected === true,
      ]);
    }
    if ((d.storage_errors_total ?? 0) > 0 || d.checkpoint_pending) {
      lines.push([
        <>저장 실패 누적 <Value v={d.storage_errors_total ?? null} /> · 최근 실패 <Value v={d.last_storage_error_at ? formatTime(d.last_storage_error_at) : null} /> · {d.last_storage_operation === "checkpoint" ? "체크포인트" : d.last_storage_operation === "event_record" ? "이벤트 기록" : d.last_storage_operation ?? "저장 위치 미확인"} · <Value v={d.last_storage_error_class ?? null} />{d.checkpoint_pending ? " · 체크포인트 저장 재시도 대기" : c.state === "ok" || c.state === "partial" ? " · 최근 수집 정상" : " · 저장 상태 확인 필요"}</>,
        d.checkpoint_pending === true || c.state === "error",
      ]);
    }
    if (d.rejected_details?.length) lines.push([d.rejected_details.map((x) => `#${x.line}: ${x.reason}`).join(" · "), true]);
    lines.push([
      d.writer?.configured
        ? `수집기 ${d.writer.state} · 생존 신호 ${formatTime(d.writer.updated_at)}${d.idle ? " · 신규 이벤트 없음" : ""}`
        : "수집기 생존 신호 미설정 · 수집기 상태 확인 불가",
      !d.writer?.configured,
    ]);
    if (d.writer?.open_gap) {
      const gap = d.writer?.open_gap;
      lines.push([
        `연결 중단 ${formatTime(gap.opened_at)}부터 · 재연결 시도 ${gap.attempts ?? "–"}회 · 구간 ${gap.gap_id ?? "미확인"}`,
        true,
      ]);
    }
    if (d.writer?.last_gap) {
      const gap = d.writer?.last_gap;
      lines.push([
        `재연결 ${d.writer?.reconnect_count ?? 0}회 · 최근 연결 단절 구간 ${formatTime(gap.opened_at)} ~ ${formatTime(gap.closed_at)} · 복구 ${gap.backfill === "requested_unverified" ? "재수집 요청·완전성 미확인" : gap.backfill ?? "미확인"} · 시도 ${gap.attempts ?? "–"}회 · 구간 ${gap.gap_id ?? "미확인"}`,
        true,
      ]);
    }
  }
  if (d.kind === "record_retention") {
    lines.push([
      `${d.mode === "enforce" ? "삭제 적용" : d.mode === "report_only" ? "보고만" : "정리 방식 미확인"} · ${d.max_age_days ?? "–"}일/${storageSize(d.max_bytes)} · 저널 사용량 ${storageSize(d.current_bytes ?? d.total_bytes)} · 한도 초과 대상 ${d.removable_lines}줄`,
      d.over_size_limit || d.removable_lines > 0,
    ]);
    if (d.holds_state === "error") lines.push(["보존 목록을 읽지 못해 삭제를 건너뛰었습니다.", true]);
    if (d.errors?.length) lines.push([`기록 정리 오류 ${d.errors.length}건`, true]);
    if (d.last_deletion?.files?.length)
      lines.push([
        `최근 정리 ${formatTime(d.last_deletion.ran_at)}: ${d.last_deletion.files
          .map((f) => `${f.name} ${f.removed_lines}줄 (${formatTime(f.from)}~${formatTime(f.to)})${f.durability === "uncertain" ? " · 교체됨, 디렉터리 fsync 실패로 내구성 불확실" : ""}`)
          .join(" · ")} — 이 구간 기록은 조회되지 않음`,
        true,
      ]);
  }
  if (d.kind === "metrics") {
    for (const f of d.fields ?? []) {
      const parts = [`${f.name}: ${METRIC_STATE[f.state] ?? f.state}`, `선언 형식 ${f.declared_type ?? "없음"}`];
      if (f.counter_reset_now) parts.push("counter 감소 감지(엔진 재시작 가능성)");
      else if (f.last_counter_reset_at) parts.push(`최근 counter 감소 ${formatTime(f.last_counter_reset_at)}`);
      lines.push([parts.join(" · "), f.state !== "ok" || f.counter_reset_now]);
    }
  }
  if (d.kind === "cilium_policy") lines.push([`정책 객체 ${d.object_count}개 · 객체 존재는 실제 차단 증거가 아님`, false]);
  return (
    <>
      {lines.map(([text, problem], i) => (
        <div key={i} className={problem ? rt.problem : rt.sub}>
          {text}
        </div>
      ))}
    </>
  );
}

function pod(ns: string | null, name: string | null) {
  if (!name) return "–";
  return ns ? `${ns}/${name}` : name;
}

function tetragonKind(e: RuntimeEvent) {
  const o = e.observation!;
  let kind = o.kind === "process_exit" ? "프로세스 종료"
    : o.kind === "process_exec" ? "프로세스 실행" : `파일 ${o.access ?? ""}`.trim();
  if (o.cache_generation) kind += ` · ${CACHE_GENERATION[o.cache_generation] ?? o.cache_generation}`;
  const attr = [];
  if (o.pod_attribution === "unavailable") attr.push("pod 미확인");
  if (o.process_attribution === "unavailable" || (o.kind === "file_access" && !o.binary)) attr.push("프로세스 미확인");
  return { kind: attr.length ? `${kind} · ${attr.join(" · ")}` : kind, attr: attr.join(" · ") };
}

// 이전 Gateway의 상세 응답에서만 부모 필드가 제공된다.
function parentInfo(e: RuntimeEvent) {
  const record: Record<string, unknown> = e.native.record;
  const field = (key: string) => typeof record[key] === "string" ? record[key] as string : null;
  const check = field("parent_check");
  const attribution = field("parent_attribution");
  const context = field("suspect_context");
  return [
    check ? label(PARENT_CHECK, check) : null,
    attribution && (check !== "unavailable" || attribution !== "unavailable") ? label(PARENT_ATTRIBUTION, attribution) : null,
    context ? label(SUSPECT_CONTEXT, context) : null,
  ].filter(Boolean).join(" · ") || "–";
}

export function RuntimeObservePage() {
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const { sub = "collectors" } = useRouteParams();
  const status = useRuntimeStatus();
  const events = useRuntimeEvents();
  const problems = useRuntimeProblems();
  const { env, targetRef } = useEnvTarget();
  const { range } = useGlobalFilters();
  const [params, patch] = useParams();
  const kind = params.get("kind");
  const kindFilter = kind === "process" || kind === "file_access" || kind === "process_exec" || kind === "process_exit" ? kind : "";
  const scope: Record<string, string> = !env && targetRef ? { target: targetRef } : {};
  const useRecordedTime = params.get("event_time") === "recorded";
  const filters = eventFilterValues(params);
  const allObservations = (events.data?.items ?? []).filter((event) => event.observation);
  const tetragonAll = allObservations.filter((event) => event.source === "tetragon");
  const observations = allObservations.filter((event) =>
    matchesTarget(event.target_ref, env, targetRef)
      && inRange(useRecordedTime ? event.recorded_at : event.occurred_at ?? event.recorded_at, range)
      && eventMatches(event, filters));
  const hubble = observations.filter((e) => e.source === "hubble");
  const scoped = observations.filter((e) => e.source === "tetragon");
  const tetragon = scoped.filter((e) => kindFilter === "process"
    ? ["process_exec", "process_exit"].includes(e.observation!.kind) : !kindFilter || e.observation!.kind === kindFilter);
  const item = status.data?.item;
  const pagination = usePagination(sub === "hubble" ? hubble.length : sub === "tetragon" ? tetragon.length : item?.collectors.length ?? 0);
  return (
    <div className={runtimeUi.surface}>
      <PageHead title={sub === "checks" ? "점검 범위" : sub === "hubble" ? "네트워크 이벤트 (Hubble)" : sub === "tetragon" ? "프로세스·파일 이벤트 (Tetragon)" : "수집 상태"}>
        {sub !== "hubble" && <Technical title="관측 범위">관측 자료의 환경은 행마다 표시됩니다. 요청 화면의 엔진과 다른 환경일 수 있습니다.</Technical>}
        {sub !== "checks" && sub !== "collectors" && <EventWindowNote data={events.data} />}
        {useRecordedTime && (sub === "hubble" || sub === "tetragon") && <small>기간 기준 · 기록 시각</small>}
      </PageHead>
      <RuntimeCheckLinks />
      {sub === "collectors" && item && (
        <div className={rt.collectorStats}>
          <strong>수집기 이상 {item.collectors.filter(collectorNeedsAttention).length}개</strong>
          <span>{item.observations.counts_lower_bound ? "최근 조회 범위 · " : ""}네트워크 이벤트 {item.observations.by_source.hubble ?? 0}건 · 프로세스·파일 이벤트 {item.observations.by_source.tetragon ?? 0}건</span>
          <span>읽지 못한 기록 {item.observations.corrupt_lines}</span>
        </div>
      )}
      <Subtabs
        tabs={[
          { to: "/runtime/observe/checks", label: "점검 범위", active: sub === "checks" },
          { to: "/runtime/observe/collectors", label: "수집 상태", active: sub === "collectors" },
          { to: "/runtime/observe/hubble", label: "네트워크 이벤트 (Hubble)", count: events.isSuccess ? hubble.length : undefined, active: sub === "hubble" },
          { to: "/runtime/observe/tetragon", label: "프로세스·파일 이벤트 (Tetragon)", count: events.isSuccess ? scoped.length : undefined, badge: problems?.tetragonFlagged, title: problems?.tetragonFlagged ? `허용 목록 외 실행·의심·확인 필요 실행 ${problems.tetragonFlagged}건` : undefined, active: sub === "tetragon" },
          { to: "/runtime/observe/phases", label: "엔진 실행 단계", active: sub === "phases" },
        ]}
      />
      {sub === "checks" && <RuntimeCheckScope />}
      {sub === "collectors" && (
        <Query q={status}>
          {(res) =>
            !res.item ? (
              <StateView kind="invalid" />
            ) : (
              <section className={runtimeUi.tableSection} aria-labelledby="collector-table-heading">
                <h3 id="collector-table-heading">수집기 목록</h3>
                <div className={runtimeUi.tableBorder}>
                <table className={rt.statusTable}>
                  <thead>
                    <tr><th>관측 연결</th><th>수집 상태</th><th>최근 성공</th><th>오류</th><th>출처</th></tr>
                  </thead>
                  <tbody>
                    {res.item.collectors.slice(pagination.start, pagination.end).map((c) => (
                      <tr key={c.source}>
                        <td>
                          <strong>{collectorNames[c.source] ?? "기타 수집기"}</strong>
                          {c.detail?.kind === "asset_integrity" && (
                            <div className={c.detail.intact === false ? rt.problem : rt.sub}>
                              {c.detail.intact === false ? "무결성 확인 필요"
                                : c.state === "ok" && c.detail.intact === true ? "무결성 일치" : "무결성 미확인"}
                            </div>
                          )}
                          <Technical title="수집 정보"><code>{c.source}</code>{c.source !== "engine_audit_health" && c.detail?.kind !== "record_retention" && <CollectorSummary c={c} />}</Technical>
                          {(c.source === "engine_audit_health" || c.detail?.kind === "record_retention") && <CollectorSummary c={c} />}
                        </td>
                        <td><StateBadge value={c.state} /></td>
                        <td>{formatTime(c.last_success_at)}</td>
                        <td><CollectorError collector={c} exporter={exporter} /></td>
                        <td>
                          {c.origin_detail && <EvidenceBadge variant={["mock", "synthetic"].includes(c.origin_detail) ? "example" : "allowed"}>{({ mock: "예시", synthetic: "예시", local_file: "저장 파일", kubernetes_api: "쿠버네티스", real: "실측" } as Record<string, string>)[c.origin_detail] ?? "출처 확인 안 됨"}</EvidenceBadge>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
                <Pagination state={pagination} />
              </section>
            )
          }
        </Query>
      )}
      {sub === "collectors" && <RouteAuditPanel />}
      {sub === "hubble" && <HubbleEvents />}
      {sub === "tetragon" && (
        <Query q={events}>{() =>
        <TableCard>
          <label className="row card-pad">이벤트 종류
            <select value={kindFilter} onChange={e => patch({ kind: e.target.value || null, page: null })}>
              <option value="">전체</option>
              <option value="process">프로세스 전체</option>
              <option value="process_exec">프로세스 실행</option>
              <option value="process_exit">프로세스 종료</option>
              <option value="file_access">파일 접근</option>
            </select>
          </label>
          <UnknownTargetNotice environment={env} count={unknownTargetCount(tetragonAll, range)} />
          <table className={`${rt.statusTable} ${rt.events}`} aria-label="프로세스·파일 이벤트 (Tetragon)">
            <thead>
              <tr><th>시각·출처</th><th>환경·실행</th><th>종류·경로</th><th>판정·단계</th><th>부모 확인</th><th>규칙·행위</th></tr>
            </thead>
            <tbody>
              {tetragon.slice(pagination.start, pagination.end).map((e) => {
                const o = e.observation!;
                const flagged = o.kind === "process_exec" && (o.exec_verdict ? FLAGGED.includes(o.exec_verdict) : o.allowed_binary === false);
                const { kind, attr } = tetragonKind(e);
                const blocked = isTetragonBlockAttempt(e);
                const mode = o.action_mode === "enforce" ? "차단 시도 기록(enforce)" : o.action_mode === "monitor" ? "감시만(monitor)" : "알 수 없음";
                return (
                  <tr key={e.event_id} className={flagged ? rt.rowFlagged : undefined}>
                    <td><Link to={`/runtime/events${carry(params, { ...scope, source: "tetragon", sel: e.event_id })}`}>
                      <time>{formatTime(e.occurred_at ?? e.recorded_at)}</time>
                    </Link><ObservationOriginBadge origin={e.origin_detail} /></td>
                    <td><ScopeBadges environment={e.scope.environment} runId={e.scope.run_id} /></td>
                    <td title={attr || pod(o.pod_namespace, o.pod_name)}>
                      <div>{kind}</div>
                      {(o.path || o.binary) && <code>{o.path || o.binary}</code>}
                      <OperatingIdentity event={e} />
                    </td>
                    <td>{blocked ? <><Badge tone="caution" title="원시 차단 시도 기록; 실제 결과는 Lab 시험에서 확인">차단 시도</Badge> {tetragonBlockAction(e)}</> : o.exec_verdict ? `${label(EXEC_VERDICT, o.exec_verdict)}${o.exec_verdict === "exception" && o.exception_id ? ` · ${o.exception_id}` : ""}` : "–"}
                      {o.phases.length > 0 && <div className="small muted">{o.phases.map((phase) => label(PHASE, phase)).join(" + ")}</div>}
                    </td>
                    <td>{parentInfo(e)}</td>
                    <td className="mono" title={o.action_raw ?? "원본 action 미기록"}>{`${o.rule_id ?? "–"} · ${mode}`}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <Pagination state={pagination} />
          {tetragon.length === 0 && <p className={rt.empty}>프로세스·파일 이벤트 미수집. 수집 상태와 기간을 확인하세요.</p>}
          <p className="notice" style={{ padding: "8px 16px 12px" }}>
            Override는 차단 시도입니다. 실제 접근 거부(EPERM)는 Lab 시험 L-05에서 확인하세요.
          </p>
        </TableCard>
        }</Query>
      )}
    </div>
  );
}
