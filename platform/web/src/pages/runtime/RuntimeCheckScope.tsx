import { useState } from "react";
import type { RuntimeCheckCoverage } from "../../api/types";
import { FilterSelect, SearchField } from "../../components/Misc";
import { useAuth } from "../../api/auth";
import { Technical, RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
import { Link, useSearchParams } from "react-router-dom";
import { useRuntimeChecks } from "../../api/hooks";
import { DataTable } from "../../components/DataTable";
import { RuntimeCheckSupport } from "./RuntimeCheckSupport";
import { RuntimeCheckExecution } from "./RuntimeCheckExecution";
import { EventWindowNote } from "./EventWindowNote";

import { Time } from "../../components/Value";
import { checkFeature } from "./RuntimeCheckLinks";
import s from "./RuntimeCheckScope.module.css";

type Check = RuntimeCheckCoverage["items"][number];

const operationLabels = {
  enforced: "집행 중", monitoring: "감시 중", issue: "이상", disabled: "꺼짐",
  unknown: "미확인", expired: "자료 만료", mismatch: "대상 불일치", restricted: "권한 제한",
};

function Operation({ check }: { check: Check }) {
  const op = check.operation;
  return <div className={s.operation}>
    <strong data-state={op?.state ?? "unknown"}>{operationLabels[op?.state ?? "unknown"]}</strong>
    <span>{op?.setting}</span>
    {op?.state === "issue" && <div>{op.detail}</div>}
    {op?.observed_at && <Time iso={op.observed_at} />}

  </div>;
}

const observationLabels = {
  observed: "관측",
  declared: "선언만 연결",
  unobserved: "미관측",
};

const fieldNames = new Map([
  ["forbidden_keys", "금지 키"], ["authorization_scheme", "인증 헤더"], ["credential_assignment", "자격 증명"],
  ["private_key_header", "개인 키"], ["sk_key_pattern", "API 키 패턴"], ["prior_sessions", "이전 세션"],
  ["engine_logs", "엔진 로그"], ["exception_dumps", "예외 덤프"], ["debug", "디버그 로그"],
  ["trace", "추적 로그"], ["profiler", "프로파일러"], ["collector_copies", "수집기 사본"], ["kernel_events", "커널 사건"],
]);
const names = (values: string[]) => values.map(key => fieldNames.get(key) ?? key).join(", ");

function Evidence({ check, support }: { check: Check; support: unknown }) {
  const auth = useAuth();
  const id = check.update.id;
  const count = check.related_events ?? check.observed_events;
  const request = check.latest_request_id;
  return <div className={s.evidence}>
    {count ? <Link to={`/runtime/events?period=all&check=${encodeURIComponent(id)}`}>관련 사건 {count}건</Link>
      : <span className="muted">미관측</span>}
    {check.observation_state === "declared" && <span>선언만 연결</span>}
    {!!check.declared_events && <div className="muted">
      {!!check.observed_events && <span>관측 {check.observed_events}건</span>} <span>선언 {check.declared_events}건</span>
    </div>}
    {auth.status === "signed_in" && auth.user.role === "evidence_exporter" && request && /^[a-f0-9]{32}$/.test(request) &&
      <a href={`/api/runtime/requests/${request}/evidence`} download={`evidence-${request}.json`}>최근 요청 원증거</a>}
    {check.evidence_refs.map(ref => {
      const params = new URLSearchParams({ evidence_id: ref.evidence_id });
      if (ref.sha256) params.set("sha256", ref.sha256);
      return <Link key={params.toString()} to={`/evidence?${params}`}>{ref.evidence_id}</Link>;
    })}
    <RuntimeCheckSupport checkId={id} value={support} />
  </div>;
}

function Feature({ id }: { id: string }) {
  const feature = checkFeature(id);
  return feature ? <Link className={s.feature} to={feature.to}>{feature.label}</Link> : null;
}

function CheckDetail({ check }: { check: Check }) {
  const { update, operation } = check;
  const privacy = operation?.privacy;
  return <div className={s.detail} id={"scope-" + check.framework_id}>
    <section className={s.reading}>
      <h4>{operation?.detail || "운영 자료 없음"}</h4>
      {operation?.source && <span className="muted">{operation.source}</span>}
    </section>
    {privacy && <section className={s.privacy}>
      <h4>요청 기록 검사 · 게이트웨이 기동 이후</h4>
      <dl>
        <dt>검사 범위</dt><dd>{privacy.started_at && <Time iso={privacy.started_at} />} ~ {privacy.last_checked_at ? <Time iso={privacy.last_checked_at} /> : "기록 없음"}</dd>
        <dt>저장 전 검사</dt><dd>검사 {privacy.checked_records}행 · 필터 적용 {privacy.filtered_records}행 · 민감정보 탐지 {privacy.sensitive_records}행 · 검사 오류 {privacy.scan_errors}건</dd>
        <dt>허용 필드</dt><dd><details><summary>필드 {privacy.allowed_fields.length}개 보기</summary>{privacy.allowed_fields.join(", ")}</details></dd>
        <dt>탐지 기준</dt><dd>{names(privacy.sensitive_checks)}</dd>
        <dt>검사 제외</dt><dd>{names(privacy.excluded_sources)}</dd>
      </dl>
    </section>}
    <section className={s.criteria}>
      <Technical title="점검 원문·적용 조건">
        <h4>{check.question}</h4>
        {check.limitation && <p>{check.limitation}</p>}
        <dl>
          <dt>적용 조건</dt><dd>{check.condition || "미기록"}</dd>
          <dt>점검 판본</dt><dd>{update.id} · {update.revision}</dd>
          <dt>UPDATE 실행기</dt><dd>{update.retired ? "비활성" : update.executor || "없음"}</dd>
          <dt>수집원</dt><dd>{check.sources.join(", ") || "미연결"}</dd>
          <dt>규칙</dt><dd>{check.rules.join(", ") || "없음"}</dd>
        </dl>
      </Technical>
    </section>
  </div>;
}

export function RuntimeCheckScope() {
  const [expanded, setExpanded] = useState<string | null>(null);
  const q = useRuntimeChecks();
  const [params, setParams] = useSearchParams();
  const selected = params.get("check");
  const auth = useAuth();
  const search = params.get("check_q") ?? "";
  const term = search.trim().toLowerCase();
  const observation = params.get("observation");
  const rules = params.get("rule_link");
  const operation = params.get("operation");
  const filtered = !!(operation || search || observation || rules || selected);

  function setFilters(changes: Record<string, string | null>) {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    next.delete("scope_page");
    setExpanded(null);
    setParams(next, { replace: true });
  }

  return <Query q={q}>{(data) => {
    const rows = data.items.filter(c => {
      if (operation && (c.operation?.state ?? "unknown") !== operation) return false;
      if (selected && c.framework_id !== selected && c.update.id !== selected) return false;
      if (observation && c.observation_state !== observation) return false;
      if (rules && (rules === "linked") !== (c.rules.length > 0)) return false;
      return !term || [c.framework_id, c.update.id, checkFeature(c.update.id)?.label, c.question, c.condition, c.operation?.setting, c.operation?.detail, ...c.rules, ...c.sources]
        .some(text => text?.toLowerCase().includes(term));
    });
    const observations = Object.entries(observationLabels).map(([value, label]) => {
      const count = data.items.filter(c => c.observation_state === value).length;
      return { value, label: `${label} (${count})` };
    });
    const shared = rows.length > 1 && !!rows[0]?.operation?.detail
      && rows.every(c => c.operation?.detail === rows[0].operation.detail && c.operation.state === rows[0].operation.state);
    const unverified = rows.filter(c => c.update_execution?.state === "blocked"
      && c.update_execution.reason_codes?.[0] === "CURRENT_VERIFICATION_MISSING").length;
    const linked = data.items.filter(c => c.rules.length > 0).length;
    return <div className={s.scope}>
      <div className={s.states} role="group" aria-label="적용 상태">
        {Object.entries(operationLabels).map(([key, label]) => {
          const count = data.items.filter(c => (c.operation?.state ?? "unknown") === key).length;
          return <button key={key} type="button" aria-pressed={operation === key}
            disabled={!count && operation !== key}
            onClick={() => setFilters({ operation: operation === key ? null : key, check: null })}>
            {label} <strong>{count}</strong>
          </button>;
        })}
      </div>
      <div className={s.filters}>
        <SearchField label="점검 검색" placeholder="점검명, 번호, 규칙" value={search}
          onChange={value => setFilters({ check_q: value })} />
        <FilterSelect label="규칙 연결" value={rules} onChange={value => setFilters({ rule_link: value })}
          options={[{ value: "linked", label: `직접 연결 (${linked})` },
            { value: "separate", label: `별도 확인 (${data.items.length - linked})` }]} />
        <FilterSelect label="관측 상태" value={observation} onChange={value => setFilters({ observation: value })}
          options={observations} />
        {selected && <strong>{selected}</strong>}
        {filtered && <button type="button" className="btn btn-small"
          onClick={() => setFilters({ operation: null, check: null, check_q: null, observation: null, rule_link: null })}>필터 초기화</button>}
      </div>
      <div className={s.context}>
        {shared && <span>{rows[0].operation.detail}</span>}
        {unverified > 1 && <span>UPDATE 검증 정보 없음 · {unverified}개</span>}
        <EventWindowNote data={data} />
      </div>
      {!!data.mapping_issues?.length && <div role="status">
        <p>점검 연결 보류 {data.mapping_issues.length}건 · 대상 엔진·방향·관측 시각 확인 필요</p>
        <Technical title="연결 보류 상세"><ul>{data.mapping_issues.map((issue, index) => <li key={index}>
          {String(issue.event_id ?? "사건 ID 미기록")} · {String(issue.reason ?? "사유 미기록")}
        </li>)}</ul></Technical>
      </div>}
      <DataTable
        toolbar={<>
          <h2>점검 목록</h2>
          <span aria-live="polite">{filtered && rows.length !== data.selected_count ? `${data.selected_count}개 중 ${rows.length}개` : `${data.selected_count}개`}</span>
          <section aria-label="점검과 근거 안내">
            <Technical title="판정 기준">
              <p>UPDATE 판정 기준 · 필수 근거와 대상·판본·적용 조건 일치</p>
              <p>관측 · 규칙과 대상 일치 / 선언만 연결 · 점검 번호만 기록</p>
              {auth.status === "signed_in" && auth.user.role !== "evidence_exporter" &&
                <p>보고서와 원증거를 열려면 증거 반출 권한이 필요합니다.</p>}
              <p>선정 {data.selected_count}개, 제외 {data.excluded_count}개. 점검 묶음 버전 {data.pack_revision}, 연결표 {data.mapping_version}</p>
            </Technical>
          </section>
        </>}
        rowDetail={c => expanded === c.framework_id ? <CheckDetail check={c} /> : null}
        columns={[
          { id: "check", header: "점검", cell: c => <div className={s.cell}>
            <Feature id={c.update.id} />
            <div className={s.actions}>
              <code>{c.framework_id}</code>
              <button type="button" className={s.expand} aria-label="지원 범위"
                aria-expanded={expanded === c.framework_id} aria-controls={expanded === c.framework_id ? "scope-" + c.framework_id : undefined}
                onClick={() => setExpanded(current => current === c.framework_id ? null : c.framework_id)}>상세</button>
            </div>
          </div>, sort: c => c.framework_id },
          { id: "operation", header: "적용 상태 · 설정", cell: c => <Operation check={c} />, sort: c => c.operation?.state ?? "unknown" },
          { id: "condition", header: "적용 조건", hidden: true, cell: c => <div>{c.condition || "미기록"}</div> },
          { id: "observed", header: "사건·근거", cell: c => <Evidence check={c} support={data.supporting_evidence} />, sort: c => c.related_events ?? c.observed_events },
          { id: "update_execution", header: "UPDATE 실행 결과", cell: c => <RuntimeCheckExecution sharedMissing={unverified > 1} frameworkId={c.framework_id} value={"update_execution" in c ? c.update_execution : undefined} /> },
        ]}
        rows={rows}
        rowKey={(c) => c.framework_id}
        initialSort={{ id: "check", dir: "asc" }}
        empty={<StateView kind="empty" detail={filtered ? "조건에 맞는 점검이 없습니다. 검색어나 필터를 변경하세요." : "해당 점검의 연결 자료가 없습니다."} />}
        pageParam="scope_page"
      />
    </div>;
  }}</Query>;
}
