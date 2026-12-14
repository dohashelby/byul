import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { useDocList, useMeta, useResult, useResults, useRuntimeEvents, useRuntimeStatus } from "../api/hooks";
import { useUpdateRuns } from "../api/updateExecution";
import { Brand, ThemeToggle, UserMenu, PasswordChangeWarning } from "../app/Layout";
import { AREAS } from "../app/nav";
import { Split } from "../components/Insights";
import { SourceExampleBanner } from "../components/SourceExampleBanner";
import { Scope, RecentEvents, issues } from "./runtime/LiveSummary";
import { EventWindowNote } from "./runtime/EventWindowNote";
import { matchesTarget, useEnvTarget } from "../lib/filters";
import { MODE, VERDICT, label } from "../lib/labels";
import { reportSearch } from "../lib/reportRef";
import { formatLocal, inRange } from "../lib/time";
import { carry, useGlobalFilters, useParams } from "../lib/url";
import s from "./LandingPage.module.css";

export function LandingPage() {
  const meta = useMeta();
  const [params, patch] = useParams();
  const keep = carry(params);
  const { env, targetRef } = useEnvTarget();
  const { range } = useGlobalFilters();
  const environments = useDocList("environments");
  const policies = useDocList("policies");
  const results = useResults(true);
  const runs = useUpdateRuns();
  const events = useRuntimeEvents();
  const live = useRuntimeStatus();
  const status = live.data?.item;
  const envCount = environments.data?.items.length;
  const policyCount = policies.data?.items.length;
  const approved = policies.data?.items.filter(p => p.status === "CONFIRMED").length;
  const reports = (results.data?.items ?? []).filter(r => !env || r.environment_refs.some(ref => ref.id === env))
    .sort((a,b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  const latest = reports[0];
  const ref = latest?.report_ref;
  const detail = useResult(ref?.id ?? null, ref ? String(ref.revision) : null, ref?.sha256 ?? null);
  const report = detail.data?.report;
  const overall = report?.overall;
  const changed = report?.checks.filter(c => c.selected && c.comparison === "REGRESSED").length;
  const fixed = report?.checks.filter(c => c.selected && c.comparison === "FIXED").length;
  const active = runs.data?.items.find(r => r.status === "running" || r.status === "preparing");
  const pending = status?.revalidation?.open_count;
  const action = issues(status, pending);
  const scoped = (events.data?.items ?? []).filter(e => inRange(e.recorded_at,range) && matchesTarget(e.target_ref,env,targetRef));
  const detected = scoped.filter(e => e.outcome === "detected").length;
  const connected = status?.collectors.filter(c => c.state === "ok").length;
  const create = envCount === 0;
  const execute = "/update/execute" + carry(params, active ? {run:active.id} : {});
  const first = create ? ["/environments/new", "첫 환경 등록"] : policyCount === 0 ? ["/policies/new", "정책 작성"] :
    active ? [execute, "진행 상황 보기"] : [execute, "검증 실행"];
  const reportLink = (report: typeof latest) => "/update/results" + carry(params, Object.fromEntries(new URLSearchParams(reportSearch(report.report_ref))));
  const verdict = overall ? VERDICT[overall]?.label ?? overall : detail.isError || results.isError ? "조회 실패" :
    results.isPending || latest ? "조회 중" : "기록 없음";
  const errors = [environments.isError && "환경", policies.isError && "정책", runs.isError && "실행 이력",
    (results.isError || detail.isError) && "검증 결과", live.isError && "운영 상태", events.isError && "이벤트"].filter(Boolean);
  return <div className={s.shell}>
    <header className={s.top}>
      <Brand />
      <nav aria-label="작업 영역">{AREAS.map(a => <Link key={a.key} to={a.home + keep}>{a.key === "update" ? <>업데이트 · 격리 검증<span className={s.description}>엔진 업데이트를 격리 환경에서 검증합니다.</span></> : a.title}</Link>)}</nav>
      <ThemeToggle /><UserMenu />
    </header>
    <PasswordChangeWarning />
    <main className={s.main}>
      <div className="row wrap">
        <h1 className="grow">통합 현황</h1>
        <select className="select" aria-label="조회 환경" value={env ?? ""} onChange={e => patch({env:e.target.value})}>
          <option value="">전체 환경</option>
          {environments.data?.items.map(row => <option key={row.doc_id} value={row.doc_id}>{row.doc_id} · 판본 {row.revision}</option>)}
        </select>
        <Link className="btn btn-primary" to={first[0]}>{first[1]} <ArrowRight size={17} aria-hidden /></Link>
      </div>
      <Scope status={status} home updated={live.dataUpdatedAt} latest={latest?.created_at ?? null} />
      {create && <div className="notice">검증할 환경부터 등록하세요. 저장한 판본으로 정책을 작성할 수 있습니다.</div>}
      {!!errors.length && <div className="notice" role="alert">{errors.join(" · ")} 조회 실패 <button type="button" className="btn btn-small" onClick={() => {
        for (const q of [environments, policies, runs, results, detail, live, events]) if (q.isError) void q.refetch();
      }}>다시 시도</button></div>}
      <div className={s.overview}>
        <section className={s.decision} aria-label="최근 검증">
          <div className={s.line}>
            <h2>최근 검증</h2>
            {latest && <span>{label(MODE, latest.mode)} · 판본 {latest.report_ref.revision}</span>}
          </div>
          <strong data-verdict={overall}>{verdict}</strong>
          {report && <div className={s.summary}>
            <span>선정 {report.counts.selected}건</span>
            {report.mode === "update" && <><span>충족 → 미충족 {changed}건</span><span>개선 {fixed}건</span></>}
            <span>수동 시험 {report.manual_required.length}건</span>
          </div>}
          {!report && !results.isPending && !latest && !results.isError && <span>환경과 정책을 선택해 첫 검증을 준비하세요.</span>}
          <Link to={latest ? reportLink(latest) : first[0]}>{latest ? "점검 결과와 근거 보기" : "준비 단계로 이동"} <ArrowRight size={16} /></Link>
        </section>
        <section className={s.actions}>
          <div className={s.line}><h2>확인할 항목</h2><Link to={"/runtime/overview" + keep}>운영 확인 <ArrowRight size={15}/></Link></div>
          {action.map(item => <Link key={item.path} to={item.path + keep}>{item.label} <ArrowRight size={15}/></Link>)}
          {!!detected && <Link to={"/runtime/events" + carry(params,{outcome:"detected"})}>조회 범위 내 탐지 {detected}건 <ArrowRight size={15}/></Link>}
          {!status && <span className="muted">운영 상태 미확인</span>}
          {!pending && <Link to={"/runtime/revalidation" + keep}>재검증 목록 <ArrowRight size={15}/></Link>}
        </section>
      </div>
      <nav className={s.workflow} aria-label="전체 업무 흐름">
        <Link to={(create ? "/environments/new" : "/environments") + keep}><span>등록 환경</span><b>{envCount == null ? "미확인" : envCount+"개"}</b></Link>
        <Link to={(policyCount === 0 ? "/policies/new" : "/policies") + keep}><span>승인 정책 · 최신 판본</span><b>{policyCount == null ? "미확인" : approved+" / "+policyCount}</b></Link>
        <Link to={execute}><span>Update 검증</span><b>{active ? active.status === "running" ? "실행 중" : "준비 점검 중" : runs.isError ? "조회 실패" : "판본 선택"}</b></Link>
        <Link to={"/runtime/observe/collectors" + keep}><span>수집기 정상 · 운영 전체</span><b>{status?.collectors.length ? connected+" / "+status.collectors.length : status ? "미등록" : "미확인"}</b></Link>
      </nav>
      <Split>
        <section className="card card-pad stack">
          <div className="row wrap"><h3 className="grow">최근 검증 이력</h3><Link className="small" to={"/update/results" + keep}>전체 보기 →</Link></div>
          {!reports.length && <p className="muted">{results.isPending ? "결과 불러오는 중" : results.isError ? "결과 조회 실패" : "이 환경의 검증 기록이 없습니다."}</p>}
          <div className={s.history}>{reports.slice(0,5).map(r => <Link key={reportSearch(r.report_ref)} to={reportLink(r)}>
            <span>{label(MODE,r.mode)} · 판본 {r.report_ref.revision}</span>
            <time>{formatLocal(r.created_at)}</time>
            <strong>{r.report_ref.id}</strong>
          </Link>)}</div>
        </section>
        <RecentEvents rows={scoped} message={events.isError ? "이벤트 조회 실패" : events.isPending ? "기록 불러오는 중" :
          env && !targetRef ? "환경의 대상을 확인할 수 없습니다." : undefined} />
      </Split>
      <div className="small muted">환경 선택은 검증 이력과 운영 이벤트에 적용됩니다. 운영 상태와 정책 수는 전체 기준입니다.</div>
      <EventWindowNote data={events.data} />
      <SourceExampleBanner meta={meta.data} />
    </main>
  </div>;
}
