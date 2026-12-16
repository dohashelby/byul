import { useState } from "react";
import type { RuntimeCheckCoverage } from "../../api/types";
import { Technical } from "./ui/RuntimeChrome";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
import { Link, useSearchParams } from "react-router-dom";
import { useRuntimeChecks } from "../../api/hooks";
import { DataTable } from "../../components/DataTable";
import { RuntimeCheckSupport } from "./RuntimeCheckSupport";
import { RuntimeCheckExecution } from "./RuntimeCheckExecution";
import { EventWindowNote } from "./EventWindowNote";

import s from "./RuntimeCheckScope.module.css";

type Check = RuntimeCheckCoverage["items"][number];

function CheckDetail({ check }: { check: Check }) {
  const { update } = check;
  return <div className={s.detail} id={"scope-" + check.framework_id}>
    <section>
      <h4>지원 범위·남은 확인</h4>
      <p>{check.limitation || "기록 없음"}</p>
      <dl>
        <dt>적용 조건</dt><dd>{check.condition || "미기록"}</dd>
        <dt>UPDATE 실행기</dt><dd>{update.retired ? "UPDATE 실행기 비활성" : update.executor || "없음"}</dd>
      </dl>
    </section>
    <section>
      <h4>관측원·규칙 참고</h4>
      <dl>
        <dt>관측원</dt><dd>{check.sources.join(", ") || "미연결"}</dd>
        <dt>규칙</dt><dd>{check.rules.join(", ") || "없음"}</dd>
        <dt>개발 항목</dt><dd>{check.devs.join(", ") || "없음"}</dd>
      </dl>
    </section>
  </div>;
}

export function RuntimeCheckScope() {
  const [expanded, setExpanded] = useState<string | null>(null);
  const q = useRuntimeChecks();
  const [params, setParams] = useSearchParams();
  const selected = params.get("check");
  return <Query q={q}>{(data) => <div className={s.scope}>
    <section aria-label="점검과 근거 안내">
      <p>프레임워크는 점검 기준을 정하고, UPDATE는 해당 시험의 실행 결과를 기록합니다. 런타임은 현재 수집 자료의 사건과 증거를 연결합니다.</p>
      <p>통과 여부는 해당 실행 보고서의 필수 근거와 대상·판본·적용 조건을 함께 확인합니다. 관측은 규칙·대상 근거가 연결된 사건, 선언은 원자료에 점검 번호만 지정된 사건입니다.</p>
    </section>
    <EventWindowNote data={data} />
    {!!data.mapping_issues?.length && <div role="status">
      <p>점검 연결 보류 {data.mapping_issues.length}건 · 대상 엔진·방향·관측 시각 확인 필요</p>
      <Technical title="연결 보류 상세"><ul>{data.mapping_issues.map((issue, index) => <li key={index}>
        {String(issue.event_id ?? "사건 ID 미기록")} · {String(issue.reason ?? "사유 미기록")}
      </li>)}</ul></Technical>
    </div>}
    {selected && <p>점검 {selected} · <button type="button" onClick={() => { const next = new URLSearchParams(params); next.delete("check"); setParams(next); }}>전체 보기</button></p>}
    <DataTable
      toolbar={<>
        <h2>점검 목록</h2>
        <span>선정 <b>{data.selected_count}</b>개 · 제외 {data.excluded_count}개 · 점검 묶음 버전 {data.pack_revision}</span>
        <Technical title="연결표 정보">연결표 {data.mapping_version}</Technical>
      </>}
      rowDetail={c => expanded === c.framework_id ? <CheckDetail check={c} /> : null}
      columns={[
        { id: "check", header: "점검", cell: c => <div className={s.cell}>
          <div className={s.meta}><code>{c.framework_id}</code><span>UPDATE {c.update.id} · 버전 {c.update.revision}</span></div>
          {c.question}
        </div>, sort: c => c.framework_id },
        { id: "condition", header: "적용 조건", cell: c => <div className={s.cell}>{c.condition || "미기록"}</div> },
        { id: "limits", header: "상세", cell: c => <button type="button" className={s.expand}
          aria-expanded={expanded === c.framework_id} aria-controls={expanded === c.framework_id ? "scope-" + c.framework_id : undefined}
          onClick={() => setExpanded(current => current === c.framework_id ? null : c.framework_id)}>지원 범위</button> },
        { id: "observed", header: "수집 자료의 관련 사건", cell: (c) => <div><span>{c.observation_state === "observed" ? `관측 ${c.observed_events}건` : c.observation_state === "declared" ? "선언만 연결" : "미관측"}</span>
          {!!c.declared_events && <div>선언 {c.declared_events}건</div>}
          {(c.related_events ?? c.observed_events) > 0 && <div><Link to={`/runtime/events?period=all&check=${encodeURIComponent(c.update.id)}`}>관련 사건 {c.related_events ?? c.observed_events}건</Link></div>}</div>, sort: (c) => c.observed_events },
        { id: "support", header: "운영 보조 근거", cell: c => <RuntimeCheckSupport checkId={c.update.id} value={"supporting_evidence" in data ? data.supporting_evidence : undefined}/> },
        { id: "update_execution", header: "UPDATE 실행 결과", cell: c => <RuntimeCheckExecution frameworkId={c.framework_id} value={"update_execution" in c ? c.update_execution : undefined} /> },
        { id: "evidence", header: "런타임 연결 증거", cell: (c) => c.evidence_refs.length ? <ul>{c.evidence_refs.map((ref) => <li key={`${ref.evidence_id}/${ref.sha256 ?? ""}`}><Link to={`/evidence?evidence_id=${encodeURIComponent(ref.evidence_id)}${ref.sha256 ? `&sha256=${encodeURIComponent(ref.sha256)}` : ""}`}>{ref.evidence_id}</Link></li>)}</ul> : <span className="muted">연결된 증거 없음</span> },
      ]}
      rows={data.items.filter((c) => !selected || c.framework_id === selected || c.update.id === selected)}
      rowKey={(c) => c.framework_id}
      initialSort={{ id: "check", dir: "asc" }}
      empty={<StateView kind="empty" detail="해당 점검의 연결 자료가 없습니다." />}
      pageParam="scope_page"
    />
  </div>}</Query>;
}
