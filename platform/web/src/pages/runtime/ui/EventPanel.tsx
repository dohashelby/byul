import { useEffect, useRef, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../../../api/auth";
import { useResults } from "../../../api/hooks";
import type { RuntimeEvent } from "../../../api/types";
import { DetailPanel, KeyValue } from "../../../components/DetailPanel";
import { JsonView } from "../../../components/JsonView";
import { Time } from "../../../components/Value";
import { sameEventContext } from "../../../lib/eventScope";
import { PHASE, SOURCE, label } from "../../../lib/labels";
import { attributionCountsText, attributionReason, candidateLabel } from "../../../lib/tetragonAttribution";
import { carry } from "../../../lib/url";
import { attributionFor, categoryText, eventResult, eventTitle, ruleText, sourceText } from "./eventDisplay";
import { CopyId } from "./Panels";
import s from "./runtime-ui.module.css";
import m from "./mantine-runtime.module.css";
import { MantineAttribution, MantineResult } from "./MantineRuntime";

export function EventPanel({ event: e, all, params, onClose }: { event: RuntimeEvent; all: RuntimeEvent[]; params: URLSearchParams; onClose: () => void }) {
  const results = useResults();
  const shell = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement;
    shell.current?.querySelector<HTMLElement>('button[aria-label="상세 닫기"]')?.focus();
    return () => { if (previous instanceof HTMLElement && previous.isConnected) previous.focus(); };
  }, []);
  const sameContext = (x: RuntimeEvent) => sameEventContext(e, x);
  const sameRequest = e.scope.request_id ? all.filter((x) => sameContext(x) && x.scope.request_id === e.scope.request_id && x.event_id !== e.event_id) : [];
  const sameRun = e.scope.run_id ? all.filter((x) => sameContext(x) && x.scope.run_id === e.scope.run_id && x.event_id !== e.event_id) : [];
  const samePolicy = e.policy_ref ? all.filter((x) => x.policy_ref?.sha256 === e.policy_ref!.sha256 && x.event_id !== e.event_id) : [];
  const policyResults = e.policy_ref
    ? (results.data?.items ?? []).filter(
        (r) => r.byul_policy_ref?.policy_id === e.policy_ref!.policy_id && r.byul_policy_ref?.policy_version === e.policy_ref!.policy_version && r.byul_policy_ref?.sha256 === e.policy_ref!.sha256,
      )
    : [];
  const runResults = e.scope.run_id ? (results.data?.items ?? []).filter((r) => r.plan_ref.id === e.scope.run_id) : [];

  const link = (path: string, extra: Record<string, string>) => `${path}${carry(params, extra)}`;
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const attribution = attributionFor(e, exporter);
  const coverage = ({
    ok: "전부 확인됨", complete: "전부 확인됨", degraded: "일부만 확인",
    incomplete: "일부만 확인", unavailable: "조회 안 됨",
  } as Record<string, string>)[attribution?.coverage ?? ""] ?? "확인 안 됨";

  return (
    <div className={s.drawer} ref={shell}>
    <DetailPanel inline title={eventTitle(e)}
      onClose={onClose}
      tabs={[
        {
          id: "overview",
          label: "개요",
          content: (
            <div>
              <section className={m.verdict} data-result={eventResult(e)} aria-label="사건 판정">
                <h3>사건 판정</h3>
                <p><MantineResult event={e} /></p>
                {attribution && <>
                  <p>요청 귀속 <MantineAttribution state={attribution.state} /></p>
                  {attribution.timeWindowOnly && <p>시간창만 비교</p>}
                  <p>조회 범위: {coverage}</p>
                  {attribution.candidateCount !== undefined && exporter && attribution.state === "candidate" &&
                    <p>{candidateLabel(attribution.candidateCount, attribution.limited)}</p>}
                  {exporter && attribution.ids.length > 0 && <>
                    <p>{attribution.state === "sole" ? "귀속 요청" : "후보 요청"}</p>
                    <ul aria-label={attribution.state === "sole" ? "귀속 요청" : "후보 요청"}>
                      {attribution.ids.map((id) => <li key={id} data-identifier><Link className="mono" to={link("/runtime/requests", { sel: id })}>{id}</Link></li>)}
                    </ul>
                  </>}
                </>}
              </section>
              <KeyValue items={([
                ["발생 시각", e.occurred_at && <Time iso={e.occurred_at} />],
                ["기록 시각", e.recorded_at && <Time iso={e.recorded_at} />],
                ["출처", sourceText(e.source)],
                ["분류", categoryText(e.category)],
                ["규칙", (e.rule_ref ?? e.observation?.rule_id) && ruleText((e.rule_ref ?? e.observation?.rule_id)!)],
                ["단계", e.phase && (PHASE[e.phase] ?? "확인 안 됨")],
                ["환경", e.scope.environment && <span data-identifier>{e.scope.environment}</span>],
                ["정책 버전", e.policy_ref?.policy_version],
                ["관련 점검", e.related_checks?.length ? e.related_checks.map((id, i) => (
                  <Link key={id} to={`/runtime/observe/checks?check=${encodeURIComponent(id)}`}>{i > 0 && " "}{id}</Link>
                )) : null],
              ] satisfies [string, ReactNode][]).filter(([, value]) => Boolean(value))} />
              <details className={s.technical} data-technical>
                <summary>기술 정보</summary>
                <KeyValue items={([
                  ["규칙 원본", (e.rule_ref ?? e.observation?.rule_id) && <CopyId value={(e.rule_ref ?? e.observation?.rule_id)!} />],
                  ["사건 해시", <CopyId value={e.event_id} />],
                  ["대상", e.target_ref && <CopyId value={e.target_ref} />],
                  ["정책 해시", e.policy_ref?.sha256 && <CopyId value={e.policy_ref.sha256} />],
                  ["대상 인스턴스", exporter && e.target_instance_id && <CopyId value={e.target_instance_id} />],
                  ["관측 세션", exporter && e.scope.observation_session_id && <CopyId value={e.scope.observation_session_id} />],
                  ["요청 식별자", exporter && e.scope.request_id && <CopyId value={e.scope.request_id} />],
                  ["실행 주체", exporter && attribution && (attribution.actorConfirmed ? "확인됨" : "모름")],
                  ["귀속 사유", exporter && attribution?.reason && attributionReason(attribution.reason)],
                  ["연결 범위", exporter && attribution?.counts && attributionCountsText(attribution.counts)],
                ] satisfies [string, ReactNode][]).filter(([, value]) => Boolean(value))} />
              </details>
            </div>
          ),
        },
        ...(exporter ? [{
          id: "raw",
          label: "원본",
          content: (
            <details className={s.technical} data-technical><summary>원본 기록 보기</summary>
              <JsonView value={e.native.record} />
            </details>
          ),
        },
        {
          id: "links",
          label: "연결",
          content: (
            <div className="stack">
              <LinkGroup
                title="같은 요청"
                items={[
                  ...(e.scope.request_id ? [{ to: link("/runtime/requests", { sel: e.scope.request_id }), text: `요청 내역 ${e.scope.request_id.slice(0, 12)}…` }] : []),
                  ...sameRequest.map((x) => ({ to: link("/runtime/events", { sel: x.event_id }), text: `${label(SOURCE, x.source)} · ${x.event_id.slice(0, 20)}…` })),
                ]}
              />
              <LinkGroup
                title="같은 실행"
                items={[
                  ...(e.scope.run_id ? [{ to: link("/runtime/events", { run: e.scope.run_id }), text: `사건 ${sameRun.length + 1}건 모두 보기` }] : []),
                  ...runResults.map((r) => ({ to: link("/update/results", { report: r.report_ref.id }), text: `검증 결과 ${r.report_ref.id}` })),
                ]}
              />
              <LinkGroup
                title="같은 정책"
                items={[
                  ...(e.policy_ref ? [{ to: link("/runtime/events", { policy: e.policy_ref.sha256 }), text: `같은 정책 해시 사건 ${samePolicy.length + 1}건` }] : []),
                  ...policyResults.map((r) => ({ to: link("/update/results", { report: r.report_ref.id }), text: `검증 결과 ${r.report_ref.id} (정책 ID·버전 일치)` })),
                ]}
              />
              <LinkGroup title="원증거" items={e.evidence_refs.map((ref) => ({ to: `/evidence?evidence_id=${encodeURIComponent(ref.evidence_id)}${ref.sha256 ? `&sha256=${encodeURIComponent(ref.sha256)}` : ""}`, text: `${ref.evidence_id}${ref.sha256 ? ` · ${ref.sha256}` : ""}` }))} />
            </div>
          ),
        }] : []),
      ]}
    />
    </div>
  );
}

function LinkGroup({ title, items }: { title: string; items: { to: string; text: string }[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h3 style={{ marginBottom: 4 }}>{title}</h3>
        <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
          {items.map((i) => (
            <li key={i.to}>
              <Link to={i.to}>{i.text}</Link>
            </li>
          ))}
        </ul>
    </div>
  );
}
