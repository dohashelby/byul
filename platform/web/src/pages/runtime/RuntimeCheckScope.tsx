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

import s from "./RuntimeCheckScope.module.css";

type Check = RuntimeCheckCoverage["items"][number];

const observationLabels = {
  observed: "관측",
  declared: "선언만 연결",
  unobserved: "미관측",
};

function CheckDetail({ check }: { check: Check }) {
  const { update } = check;
  return <div className={s.detail} id={"scope-" + check.framework_id}>
    <section>
      <h4>확인 범위와 한계</h4>
      <p>{check.limitation || "기록 없음"}</p>
      <dl>
        <dt>적용 조건</dt><dd>{check.condition || "미기록"}</dd>
        <dt>UPDATE 실행기</dt><dd>{update.retired ? "UPDATE 실행기 비활성" : update.executor || "없음"}</dd>
      </dl>
    </section>
    <section>
      <h4>사건 연결 기준</h4>
      <dl>
        <dt>수집 출처</dt><dd>{check.sources.join(", ") || "미연결"}</dd>
        <dt>규칙</dt><dd>{check.rules.join(", ") || "없음"}</dd>
        <dt>개발 항목 ID</dt><dd>{check.devs.join(", ") || "없음"}</dd>
      </dl>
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
  const filtered = !!(search || observation || rules || selected);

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
      if (selected && c.framework_id !== selected && c.update.id !== selected) return false;
      if (observation && c.observation_state !== observation) return false;
      if (rules && (rules === "linked") !== (c.rules.length > 0)) return false;
      return !term || [c.framework_id, c.update.id, c.question, c.condition, ...c.rules, ...c.sources]
        .some(text => text?.toLowerCase().includes(term));
    });
    const observations = Object.entries(observationLabels).map(([value, label]) => {
      const count = data.items.filter(c => c.observation_state === value).length;
      return { value, label: `${label} (${count})` };
    });
    const linked = data.items.filter(c => c.rules.length > 0).length;
    return <div className={s.scope}>
      <div className={s.filters}>
        <SearchField label="점검 검색" placeholder="점검 번호, 질문, 규칙 검색" value={search}
          onChange={value => setFilters({ check_q: value })} />
        <FilterSelect label="규칙 연결" value={rules} onChange={value => setFilters({ rule_link: value })}
          options={[{ value: "linked", label: `직접 연결 (${linked})` },
            { value: "separate", label: `별도 확인 (${data.items.length - linked})` }]} />
        <FilterSelect label="관측 상태" value={observation} onChange={value => setFilters({ observation: value })}
          options={observations} />
        {selected && <code>{selected}</code>}
        {filtered && <button type="button" className="btn btn-small"
          onClick={() => setFilters({ check: null, check_q: null, observation: null, rule_link: null })}>필터 초기화</button>}
      </div>
      <EventWindowNote data={data} />
      {!!data.mapping_issues?.length && <div role="status">
        <p>점검 연결 보류 {data.mapping_issues.length}건 · 대상 엔진·방향·관측 시각 확인 필요</p>
        <Technical title="연결 보류 상세"><ul>{data.mapping_issues.map((issue, index) => <li key={index}>
          {String(issue.event_id ?? "사건 ID 미기록")} · {String(issue.reason ?? "사유 미기록")}
        </li>)}</ul></Technical>
      </div>}
      <DataTable
        toolbar={<>
          <h2>점검 목록</h2>
          <span aria-live="polite">{filtered ? `${data.selected_count}개 중 ${rows.length}개` : `${data.selected_count}개`}</span>
          <section aria-label="점검과 근거 안내">
            <Technical title="판정 기준">
              <p>통과 여부는 UPDATE 보고서의 필수 근거와 대상·판본·적용 조건을 대조해 확인합니다.</p>
              <p>규칙과 대상이 일치한 사건은 ‘관측’, 점검 번호만 기록된 사건은 ‘선언만 연결’로 표시합니다.</p>
              <p>규칙을 직접 연결하지 않은 항목은 지원 범위에서 확인 방법을 살펴보세요.</p>
              {auth.status === "signed_in" && auth.user.role !== "evidence_exporter" &&
                <p>보고서와 원증거를 열려면 증거 반출 권한이 필요합니다.</p>}
              <p>선정 {data.selected_count}개, 제외 {data.excluded_count}개. 점검 묶음 버전 {data.pack_revision}, 연결표 {data.mapping_version}</p>
            </Technical>
          </section>
        </>}
        rowDetail={c => expanded === c.framework_id ? <CheckDetail check={c} /> : null}
        columns={[
          { id: "check", header: "점검", cell: c => <div className={s.cell}>
            <div className={s.meta}><code>{c.framework_id}</code><span>UPDATE {c.update.id} · 버전 {c.update.revision}</span></div>
            <div>{c.question}</div>
            <div className={s.actions}>
              <button type="button" className={s.expand}
                aria-expanded={expanded === c.framework_id} aria-controls={expanded === c.framework_id ? "scope-" + c.framework_id : undefined}
                onClick={() => setExpanded(current => current === c.framework_id ? null : c.framework_id)}>지원 범위</button>
              <span>{c.rules.length ? `규칙 ${c.rules.length}개` : "별도 확인"}</span>
            </div>
          </div>, sort: c => c.framework_id },
          { id: "condition", header: "적용 조건", hidden: true, cell: c => <div>{c.condition || "미기록"}</div> },
          { id: "observed", header: "관측 사건", cell: (c) => <div><span>{c.observation_state === "observed" ? `관측 ${c.observed_events}건` : c.observation_state === "declared" ? "선언만 연결" : "미관측"}</span>
            {!!c.declared_events && <div>선언 {c.declared_events}건</div>}
            {(c.related_events ?? c.observed_events) > 0 && <div><Link to={`/runtime/events?period=all&check=${encodeURIComponent(c.update.id)}`}>관련 사건 {c.related_events ?? c.observed_events}건</Link></div>}</div>, sort: (c) => c.observed_events },
          { id: "support", header: "보조 근거", cell: c => <RuntimeCheckSupport checkId={c.update.id} value={"supporting_evidence" in data ? data.supporting_evidence : undefined}/> },
          { id: "update_execution", header: "UPDATE 실행 결과", cell: c => <RuntimeCheckExecution frameworkId={c.framework_id} value={"update_execution" in c ? c.update_execution : undefined} /> },
          { id: "evidence", header: "런타임 증거", cell: (c) => c.evidence_refs.length ? <ul>{c.evidence_refs.map((ref) => <li key={`${ref.evidence_id}/${ref.sha256 ?? ""}`}><Link to={`/evidence?evidence_id=${encodeURIComponent(ref.evidence_id)}${ref.sha256 ? `&sha256=${encodeURIComponent(ref.sha256)}` : ""}`}>{ref.evidence_id}</Link></li>)}</ul> : <span className="muted">없음</span> },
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
