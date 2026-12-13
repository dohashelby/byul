import { Link, useSearchParams } from "react-router-dom";
import type { RuntimeEvent, RuntimeStatus } from "../../api/types";
import { useDocList, useEnvironmentRevision } from "../../api/hooks";
import { OutcomeBadge } from "../../components/Badges";
import { CATEGORY, COLLECTOR_STATE, SOURCE, label } from "../../lib/labels";
import { formatLocal } from "../../lib/time";
import { carry, useGlobalFilters } from "../../lib/url";
import s from "./LiveSummary.module.css";

export function issues(status: RuntimeStatus | null | undefined, pending?: number | null) {
  const links: { label: string; path: string }[] = [];
  if (status?.policy.gateway_active === false) links.push({ label: "요청 통제 꺼짐", path: "/runtime/policy" });
  if (status && !["not_configured", "verified"].includes(status.policy.approval_state))
    links.push({ label: "정책 승인 확인 필요", path: "/runtime/policy" });
  const count = status?.collectors.filter(c => !["ok","disconnected"].includes(c.state)
    || (c.state === "disconnected" && c.source.startsWith("observation_feed"))).length;
  if (count) links.push({ label: `수집기 ${count}개 확인 필요`, path: "/runtime/observe/collectors" });
  if (pending) links.push({ label: `재검증 대기 ${pending}건`, path: "/runtime/revalidation" });
  return links;
}

export function Scope({ status, updated, home = false, latest }: {
  status?: RuntimeStatus | null; updated: number; home?: boolean; latest?: string | null;
}) {
  const { env } = useGlobalFilters();
  const list = useDocList("environments");
  const selected = list.data?.items.find(d => d.doc_id === env);
  const doc = useEnvironmentRevision(env, selected?.revision ?? null);
  const engine = doc.data?.document.target.engine;
  const ref = status?.policy.policy_ref;
  const policy = !status ? "상태 미확인" : !status.policy.loaded ? "미적용"
    : ref ? ref.policy_id + " · " + ref.policy_version : "판본 미기록";
  return <div className={s.scope}>
    <span>조회 환경 <strong>{env ?? "전체"}{engine && ` · ${engine.name} ${engine.version ?? ""}`}</strong></span>
    <span>운영 대상 <strong>{status?.target?.target_ref ?? status?.environment ?? "미확인"}</strong></span>
    <span>운영 정책 <strong>{policy}{status?.policy.loaded && !status.policy.gateway_active && " · 통제 꺼짐"}</strong></span>
    {home && latest !== undefined && <span>최근 검증 <strong>{latest ? formatLocal(latest) : "–"}</strong></span>}
    <span>{home ? "운영 상태 조회" : "요청·이벤트 조회"} <strong>{updated ? formatLocal(new Date(updated).toISOString()).slice(11) : "–"}</strong></span>
  </div>;
}

export function RecentEvents({ rows, message }: { rows: RuntimeEvent[]; message?: string }) {
  const [params] = useSearchParams();
  const recent = [...rows].sort((a, b) => Date.parse(b.recorded_at) - Date.parse(a.recorded_at)).slice(0, 6);
  return <section className="card card-pad stack">
    <div className="row wrap"><h3 className="grow">최근 운영 이벤트</h3><Link className="small" to={"/runtime/events" + carry(params)}>전체 보기 →</Link></div>
    {message && <p className="small muted">{message}</p>}
    <ol className={s.events}>{recent.map((e, i) =>
      <li key={e.event_id ?? i}><Link to={"/runtime/events" + carry(params, {sel:e.event_id})}>
        <time dateTime={e.recorded_at}>{e.recorded_at ? formatLocal(e.recorded_at).slice(5) : "시각 미기록"}</time>
        <span>{label(SOURCE, e.source)} · {e.category ? label(CATEGORY, e.category) : "분류 미기록"}</span>
        <OutcomeBadge outcome={e.outcome} />
      </Link></li>)}</ol>
    {!message && !recent.length && <p className="muted">조회 범위에 기록된 이벤트가 없습니다.</p>}
  </section>;
}

export function CollectorGrid({status}: {status?: RuntimeStatus | null}) {
  const [params] = useSearchParams();
  return <section className="card card-pad stack">
    <div className="row wrap"><h3 className="grow">수집기 상태</h3><Link className="small" to={"/runtime/observe/collectors" + carry(params)}>상세 보기 →</Link></div>
    <span className="small muted">운영 전체 · 수집기별 마지막 성공 시각</span>
    <div className={s.grid}>
      {status?.collectors.map(c => <div key={c.source} data-state={c.state} title={c.last_error ?? c.source}>
        <strong>{c.source}</strong>
        <span>{COLLECTOR_STATE[c.state]?.label ?? c.state} · {c.last_success_at ? formatLocal(c.last_success_at).slice(5) : "성공 기록 없음"}</span>
      </div>)}
    </div>
    {!status?.collectors.length && <span className="muted">{status ? "등록된 수집기가 없습니다." : "수집기 상태를 확인할 수 없습니다."}</span>}
  </section>;
}
