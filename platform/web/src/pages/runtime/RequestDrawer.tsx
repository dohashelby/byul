import { RuntimeOrigin as OriginBadge } from "./ui/RuntimeChrome";
import runtimeUi from "./ui/runtime-ui.module.css";
import { Technical } from "./ui/RuntimeChrome";
import { AttributionBadge, ResultBadge, ruleText } from "./ui/eventDisplay";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
import { useAuth } from "../../api/auth";
import { Link } from "react-router-dom";
// 요청 상세 드로어. 삭제된 runtime 대시보드 renderDetail()의 구성을 그대로 옮기고, platform의 증거 목록 탭을 더했다.
import type { ReactNode } from "react";
import { ApiError } from "../../api/client";
import { useRequestDetail } from "../../api/hooks";
import type { RuntimeRequestDetail } from "../../api/types";
import { DetailPanel, KeyValue } from "../../components/DetailPanel";
import { JsonView } from "../../components/JsonView";

import { CopyValue, Time } from "../../components/Value";
import { AUTH_RESULT, BACKEND_RECEIPT, CONTEXT_RESULT, ENGINE_LIVE, EXTRA_FIELD_MODE, REQUEST_RESULT, TIMELINE_PHASE, label } from "../../lib/labels";
import { ScopeBadges, formatTime, rt } from "./parts";
import { measuredSchedulerTermination, nativeTermination } from "../../lib/nativeTermination";
import { kvReuseReason } from "../../lib/kvReuse";
import { attributionCountsText, attributionReason, attributionVerdict, candidateLabel } from "../../lib/tetragonAttribution";

type Row = [string, ReactNode, { mono?: boolean; problem?: boolean }?];

function Kv({ rows }: { rows: Row[] }) {
  return (
    <KeyValue
      items={rows.filter(([, v]) => v != null && v !== "" && v !== "–").map(([k, v, o]) => [
        k,
        <span className={o?.mono ? "mono" : undefined} style={o?.problem ? { color: "var(--error)" } : undefined}>
          {v === null || v === undefined || v === "" ? "–" : v}
        </span>,
      ])}
    />
  );
}

function authText(d: RuntimeRequestDetail): string | null {
  if (!d.auth.state) return null;
  const l = AUTH_RESULT[d.auth.state] ?? d.auth.state;
  if (!d.auth.principal_id) return l;
  const account = `${l} · ${d.auth.principal_id} (${d.auth.roles.join(", ") || "역할 없음"})`;
  return d.auth.group_id ? `${account} · 요청 당시 그룹 ${d.auth.group_id}` : account;
}

export function NativeTerminationDetail({ d }: { d: RuntimeRequestDetail }) {
  const native = nativeTermination(d.request_id, d.native.engine_receipts, d.backend_kind);
  if (!native) return null;
  return <section aria-label="요청별 native 종결">
    <h4 className={rt.h4}>요청별 native 종결 · {native.verdict}</h4>
    <Kv rows={[
      ["자료", `${native.historical ? "보존된 요청 근거" : "요청 관측 근거"} · ${native.source ?? "출처 미확인"}`],
      ["수집 시각", formatTime(native.capturedAt)],
      ["판정 기한", native.deadlineMs === null ? "미확인" : `${native.deadlineMs} ms`],
      ["종결 근거", native.basis === "live_checkpoint" ? "요청 창 체크포인트" : native.basis === "sealed_capture" ? "봉인된 캡처" : "미확인"],
      ["당시 capture 상태", native.captureState],
      ["위반·미확인 사유", native.reasons.join(" · ") || (native.verdict === "미확인" ? "요청별 필수 근거 불완전" : null)],
    ]} />
    <table className={rt.statusTable}>
      <thead><tr><th>종결·회수 범위</th><th>판정</th><th>종결까지</th></tr></thead>
      <tbody>{native.scopes.map(row => <tr key={row.scope}><td>{row.label}</td><td>{row.verdict}</td><td>{row.elapsedMs === null ? "미확인" : `${row.elapsedMs.toFixed(3)} ms`}</td></tr>)}</tbody>
    </table>
    <p className="small muted">요청 기준 종결 소요시간 · <Link to="/runtime/observe/collectors">현재 센서 수집 상태</Link></p>
  </section>;
}

function RequestEvidenceSummary({ d }: { d: RuntimeRequestDetail }) {
  const termination = d.termination_observation;
  const attribution = d.tetragon_attribution;
  const attributionRows: Row[] = attribution
    ? [["요청 귀속", attribution.state === "candidate" ? `시간창이 겹친 사건 ${attribution.entries.length}건` : "모름"]]
    : [];
  if (attribution && (attribution.truncated || attribution.gateway_window !== "read" || attribution.observation_window !== "read")) {
    attributionRows.push(["조회 범위", "일부 범위만 확인"]);
  }
  if (attribution?.reasons?.length) {
    attributionRows.push(["판정 근거", attribution.reasons.map(attributionReason).join(" · ")]);
  }
  if (attribution?.coverage) {
    for (const [name, item] of [
      ["Gateway 기록", attribution.coverage.gateway], ["센서 기록", attribution.coverage.observation],
    ] as const) {
      const { earliest_at, latest_at } = item.retained_time_range;
      attributionRows.push([name, [
        earliest_at && latest_at ? `${formatTime(earliest_at)} ~ ${formatTime(latest_at)}` : undefined,
        ...item.reasons.map(attributionReason),
      ].filter(Boolean).join(" · ")]);
    }
  }
  const processState = { verified: "확인", unconfirmed: "미확인" } as const;
  const cancelDelivery = d.backend_kind === "mock" && d.backend_cancel === "mock_engine_recorded"
    ? "모의 엔진에서 기록"
    : d.backend_cancel === "not_applicable" ? "해당 없음" : "미확인";
  const scheduler = measuredSchedulerTermination(d.request_id, d.native.engine_receipts, d.backend_kind);
  const connectionState = { observed: "Gateway 관측", not_observed: "관측되지 않음", unknown: "모름" } as const;
  return <>
    {(termination || d.backend_kind === "vllm" || d.backend_kind === "sglang" || d.backend_cancel === "mock_engine_recorded") && (
      <section aria-label="연결 종료와 엔진 관측">
      <h4 className={rt.h4}>연결 종료와 엔진 관측</h4>
      <Kv rows={[
        ["클라이언트 연결 종료", connectionState[termination?.client_disconnect ?? "unknown"]],
        ["엔진 취소 전달", cancelDelivery],
        ["스케줄러 작업 종료", scheduler],
        ["엔진 작업 종료", processState[termination?.engine_termination ?? "unconfirmed"]],
        ["worker GPU 자원 회수", processState[termination?.worker_gpu_release ?? "unconfirmed"]],
      ]} />
    </section>)}
    {attribution && <section aria-label="Tetragon 요청 귀속">
      <h4 className={rt.h4}>Tetragon 요청 귀속</h4>
      <Kv rows={attributionRows} />
      {attribution.entries.length > 0 && <ul>{attribution.entries.map((event) => {
        const evidence = event.attribution_evidence;
        const verdict = attributionVerdict(evidence?.tier, event.request_state);
        const matches = evidence?.plugin_matches ?? [];
        const count = evidence?.tier === "plugin_candidates" ? matches.length : event.candidate_count;
        const limited = event.counts?.limited_to_read_window ?? attribution.gateway_window !== "read";
        const match = evidence?.tier === "plugin_matched" ? evidence.plugin_match : null;
        const action = match?.request_id === d.request_id && match.source === "sys_audit"
          && matches.length === 1 && matches[0].request_id === d.request_id
          && matches[0].audit_event === match.audit_event && matches[0].source === match.source
          ? match.audit_event === "byul.file.read" ? "파일 읽기"
            : match.audit_event === "byul.file.write" ? "파일 쓰기"
            : match.audit_event === "subprocess.Popen" ? "프로세스 실행" : null
          : null;
        const local = matches.find(row => row.request_id === d.request_id);
        const matchedElsewhere = matches.length > 0 && !matches.some((match) => match.request_id === d.request_id);
        return <li key={event.event_id}>
          <Link to={`/runtime/events?sel=${encodeURIComponent(event.event_id)}`}>사건 기록</Link>
          {" · "}{formatTime(event.observed_at)} · 실행 주체 확인{" "}
          {verdict && <span>{matchedElsewhere && "다른 요청 귀속 "}<AttributionBadge state={verdict.state} /></span>}
          {action && <span> · 감사 기록과 일치한 동작 · {action}</span>}
          {local?.stage && <span> · 실행 단계 {local.stage}</span>}
          {local?.stage_id && <span> · 단계 번호 {local.stage_id}</span>}
          {local?.batch_tick && <span> · 프로세스 내 배치 번호 {local.batch_tick}</span>}
          {verdict?.timeWindowOnly && " · 시간창만 비교"}
          {verdict?.state === "candidate" && ` · ${candidateLabel(count, limited)}`}
          {evidence?.reason && <p className="small muted">{attributionReason(evidence.reason)}</p>}
          {event.counts && <p className="small muted">{attributionCountsText(event.counts)}</p>}
        </li>;
      })}</ul>}
    </section>}
  </>;
}

function Overview({ d, canExport, recordedAt }: { d: RuntimeRequestDetail; canExport: boolean; recordedAt?: string | null }) {
  const ctx = d.request.context;
  const pod = canExport ? d.delivery.backend_pod : undefined;
  const authenticated = canExport && d.auth.state === "authenticated" && !!d.auth.principal_id;
  const reuse = authenticated ? d.request.kv_prefix_reuse : undefined;
  const response = (value: string | null | undefined) => value == null ? null : ({
    completed: "응답 완료", started: "응답 시작", none: "없음", not_sent: "없음",
    client_disconnected: "클라이언트 연결 끊김", CLIENT_DISCONNECTED: "클라이언트 연결 끊김",
  } as Record<string, string>)[value] ?? REQUEST_RESULT[value]?.label ?? value;

  const decision: Row[] = [
    ["시각", formatTime(recordedAt ?? d.timeline.find((record) => record.phase === "final")?.recorded_at ?? d.timeline[0]?.recorded_at)],
  ];
  if (d.decision.reason_code) decision.push(["사유", ruleText(d.decision.reason_code)]);
  if (d.decision.reason_code === "CODE_SELECTION_FIELD" || d.decision.reason_code === "INPUT_PROCESSOR_FIELD") {
    decision.push(["대상 필드", d.decision.message && ruleText(d.decision.message)]);
  }

  decision.push(
    ["엔진 전달", d.delivery.attempted === true ? "전달 시도" : d.delivery.attempted === false ? "전달 안 함" : "확인 안 됨"],
    ["HTTP", d.decision.http_status],
  );
  if (d.delivery.attempted === true || d.delivery.response === "completed" || d.delivery.error_code) decision.push(["추론 응답", response(d.delivery.response)]);
  if (pod) decision.push(
    ["실제 처리 Pod", `${pod.namespace}/${pod.pod_name}`],
    ["Pod UID", pod.pod_uid, { mono: true }],
    ["노드", pod.node],
  );
  if (d.request.model != null) decision.push(["모델", d.request.model]);
  if (d.http_start_status != null && d.http_start_status !== d.decision.http_status) decision.push(["응답 시작 HTTP", d.http_start_status]);
  if (d.final_outcome && d.final_outcome !== d.delivery.response) decision.push(["최종 결과", response(d.final_outcome)]);
  const termination = canExport ? nativeTermination(d.request_id, d.native.engine_receipts, d.backend_kind) : null;
  return (
    <div className="stack">
      <div className="row wrap" style={{ gap: 8 }}>
        <ResultBadge outcome={d.outcome} />

        <OriginBadge origin={d.data_origin} detail={d.origin_detail} />
        {d.policy.profile === "zeroday-lab" && <span className={rt.problem}>시험 전용 정책</span>}
      </div>
      <section aria-label="요청 판정 요약"><Kv rows={decision} />
        {(d.decision.reason_code || d.decision.message) && <Technical>
          {d.decision.reason_code && <p>판정 코드 <code>{d.decision.reason_code}</code></p>}
          {d.decision.message && <p>{d.decision.message}</p>}
        </Technical>}
      </section>
      <div className="card" style={{ padding: "10px 12px" }}>
        {canExport ? (d.evidence_summary ?? "수신 근거 확인 안 됨") : "원본·Pod·수신증·취소·귀속 연결은 반출 역할에서 확인할 수 있습니다."}
      </div>
      <details>
        <summary>요청·정책 참고</summary>
        <div className="stack" style={{ paddingTop: 12 }}>
          <ScopeBadges environment={d.environment} runId={d.run_id} />
          <Kv rows={[
            ["모델", d.request.model],
            ["스트리밍", d.stream === true ? "예" : d.stream === false ? "아니요" : null],
            ["최대 출력 토큰", d.request.max_tokens], ["응답 개수", d.request.n],
            ["캐시 분리", d.request.cache_isolation.applied === true ? "적용" : d.request.cache_isolation.applied === false ? "미적용" : "모름"],
            ["추가 필드", d.request.extra_fields.length ? d.request.extra_fields.map((x) => `${x.name}(${label(EXTRA_FIELD_MODE, x.mode)})`).join(", ") : null],
            ["사용자 ID", canExport && d.backend_kind !== "vllm" ? authText(d) : null],
            ["컨텍스트 길이 검사", ctx ? `${label(CONTEXT_RESULT, ctx.result)} · 입력 ${ctx.input_tokens ?? "–"}토큰 / 한도 ${ctx.limit ?? "–"}` : "설정 안 됨"],
            ["정책", `${d.policy.policy_id ?? "–"} · 버전 ${d.policy.policy_version ?? "–"}`],
            ["프로필", d.policy.profile === "zeroday-lab" ? "시험 전용" : d.policy.profile, { problem: d.policy.profile === "zeroday-lab" }],
            ["SHA-256", d.policy.sha256, { mono: true }],
            ["적용 규칙", d.decision.rule_id, { mono: true }],
          ]} />
        </div>
      </details>
      {canExport && d.backend_kind === "vllm" && <section aria-label="vLLM KV 출처 계측">
        <strong>vLLM KV 출처 계측</strong>
        <Kv rows={[["사용자 ID", authenticated ? authText(d) : "인증 계정 미확인"]]} />
        {reuse ? <Kv rows={[
          ["자기 계정에서 재사용", `${reuse.same_principal_blocks}블록`],
          ["다른 계정에서 재사용", `${reuse.cross_principal_blocks}블록`],
          ["출처 미확인", `${reuse.source_unknown_blocks}블록`],
        ]} /> : <p>이 요청의 재사용 블록 수는 확인되지 않았습니다.</p>}
        {kvReuseReason(d.request.kv_prefix_reuse_reason) && <p role="status">{kvReuseReason(d.request.kv_prefix_reuse_reason)}</p>}
      </section>}
      <details>
        <summary>전달·응답 기록</summary>
        <div className="stack" style={{ paddingTop: 12 }}>
          <Kv rows={[
            ["전달 시도", d.delivery.attempted === true ? "예" : d.delivery.attempted === false ? "아니요" : null],
            ["기록 시점 수신 확인", label(BACKEND_RECEIPT, d.delivery.backend_receipt)],
            ["응답", d.delivery.response], ["오류 코드", d.delivery.error_code, { mono: true }],
            ["HTTP 시작 상태", d.http_start_status], ["최종 결과", d.final_outcome, { mono: true }],
            ["엔진 HTTP", d.decision.engine_http_status],
          ]} />
          <ol className={rt.timeline}>{d.timeline.map((t, i) => <li key={i}>
            <div className={rt.phase}>{label(TIMELINE_PHASE, t.phase)}</div>
            <div className="muted small">{formatTime(t.recorded_at)}</div>
          </li>)}</ol>
        </div>
      </details>
      {canExport && <details open={Object.values(d.corrupt_lines).some((count) => (count ?? 0) > 0)}>
        <summary>엔진 수신 증거·수집 상태</summary>
        <div style={{ paddingTop: 12 }}><Kv rows={[
          ["수신 기록 파일", d.engine_receipts.count ? `${d.engine_receipts.count}건 (${formatTime(d.engine_receipts.first_received_at)})` : "없음"],
          ["실시간 조회", `${label(ENGINE_LIVE, d.engine_live.status)} · ${formatTime(d.engine_live.queried_at)}`],
          ["같은 관측 세션", d.same_observation_session ? "예" : d.same_observation_session === false ? "아니요" : null],
          ["읽지 못한 기록", `Gateway ${d.corrupt_lines.gateway ?? "–"} · 엔진 ${d.corrupt_lines.engine ?? "–"}`],
        ]} /></div>
      </details>}
      {canExport && <RequestEvidenceSummary d={d} />}
      {termination && <details open={termination.verdict === "위반"}>
        <summary>엔진 실행·종료 근거{termination.verdict === "위반" ? " · 위반" : ""}</summary>
        <NativeTerminationDetail d={d} />
      </details>}
      {canExport && (
        <a className={rt.download} href={`/api/runtime/requests/${encodeURIComponent(d.request_id)}/evidence`} download={`evidence-${d.request_id}.json`}>
          증거 파일 내려받기
        </a>
      )}
    </div>
  );
}

export function RequestDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useRequestDetail(id);
  const auth = useAuth();
  if (!q.data || q.isError) {
    const bounded = q.error instanceof ApiError && q.error.code === "REQUEST_WINDOW_INCOMPLETE";
    return <div className={`${runtimeUi.surface} ${runtimeUi.drawer}`}><DetailPanel inline
      title="요청 상세"
      subtitle={<CopyValue label="요청 ID" value={id} />}
      onClose={onClose}
      tabs={[{ id: "detail", label: "상세", content: bounded
        ? <p role="status">조회 범위에서 이 요청의 존재 여부를 확인할 수 없습니다.</p>
        : <Query q={q}>{() => null}</Query> }]}
    /></div>;
  }
  const res = q.data;
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const hasDetails = exporter && res.detail_level !== "summary" && res.can_export_evidence !== false;
  const evidence = hasDetails ? res.evidence ?? [] : [];
  return (
    <div className={`${runtimeUi.surface} ${runtimeUi.drawer}`}><DetailPanel inline
      title="요청 상세"
      subtitle={<CopyValue label="요청 ID" value={id} />}
      onClose={onClose}
      tabs={[
        {
          id: "detail",
          label: "상세",
          content: res.detail && res.detail.request_id === id ? <div className="stack">{res.event?.related_checks?.length ? <p>관련 점검 {res.event.related_checks.map((check) => <Link key={check} to={`/runtime/observe/checks?check=${encodeURIComponent(check)}`} style={{ marginRight: 8 }}>{check}</Link>)}</p> : null}<Overview d={res.detail} recordedAt={res.row?.recorded_at} canExport={hasDetails && res.can_export_evidence !== false} /></div> : <StateView kind="invalid" detail={res.detail_invalid?.errors.join(" / ")} />,
        },
        ...(hasDetails ? [{ id: "raw", label: "원본 기록", content: <Technical title="원본 기록 보기"><JsonView value={res.detail?.native ?? res.detail_invalid?.raw ?? res.event?.native ?? null} /></Technical> }] : []),
        ...(hasDetails ? [{
          id: "evidence",
          label: `증거 목록 ${evidence.length}`,
          content:
            evidence.length === 0 ? (
              <StateView kind="empty" detail="이 요청을 가리키는 증거 목록 항목이 없습니다." />
            ) : (
              <div className="stack">
                {evidence.map((ev) => (
                  <KeyValue
                    key={ev.evidence_id}
                    items={[
                      ["증거 ID", <span className="mono">{ev.evidence_id}</span>],
                      ["경로", <span className="mono">{ev.path}</span>],
                      ["SHA-256", <CopyValue label="SHA-256" value={ev.sha256} />],
                      ["수집", <Time iso={ev.collected_at} />],
                      ["자료 등급", <OriginBadge origin={ev.data_origin} />],
                    ]}
                  />
                ))}
              </div>
            ),
        }] : []),
      ]}
    /></div>
  );
}
