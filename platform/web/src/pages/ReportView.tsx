// update 격리 검증 보고서 화면. 삭제된 update HTML 보고서(guard/report/html.py)의 내용을 모두 옮겼고,
// 모양은 runtime에서 가져온 platform 디자인을 따른다. 판정·집계 값은 서버가 RPT에서 꺼낸 그대로 쓴다.
import type { ReportCheck, ReportView as Report } from "../api/types";
import { EnumBadge, VerdictBadge } from "../components/Badges";
import { DataTable, type Column } from "../components/DataTable";
import { KeyValue } from "../components/DetailPanel";
import { MetricCard, ui } from "../components/Misc";
import { ReportExplorer } from "./ReportExplorer";
import { Short, Time, Value } from "../components/Value";
import {
    APPLICABILITY,
    AREA,
    COMPARISON, EVIDENCE_SOURCE, FAILURE_REASON,
    FAILURE_REASON_ORDER, MODE_LONG,
    NOT_SELECTED,
    PACK_STATUS,
    POLICY_STATUS,
    SECURITY_FAILURE_TAG,
    VERDICT,
    entry,
    label
} from "../lib/labels";
import p from "./pages.module.css";

import { EXECUTION_LABELS, CHANGE_COMPARISONS, DETERMINED_COMPARISONS, VERDICT_COLOR, markText, CONFIRMED, isBinaryV2, isBinaryV3, primaryFailureReason, SecurityCell, FindingGroup, SIDE_LABEL, targetLabel, CheckDrawer } from "./ReportDetails";
export { markText, isBinaryV2, isBinaryV3, primaryPassReason, primaryFailureReason } from "./ReportDetails";

export function FullReport({ report, rawChecks, selected, onSelect }: { report: Report; rawChecks: Record<string, unknown> | null | undefined; selected: string | null; onSelect: (id: string | null) => void }) {
  const update = report.mode === "update";
  const byId = new Map(report.checks.map((c) => [c.check_id, c]));
  const selectedRows = report.checks.filter((c) => c.selected);
  const n = report.counts;
  const changed = selectedRows.filter((row) => CHANGE_COMPARISONS.has(row.comparison ?? "")).length;
  const limitations = report.limitations;
  const total = Math.max(1, n.fail + n.unknown + n.pass + n.not_applicable);
  const current = selected ? byId.get(selected) : undefined;

  // binary-v2: FAIL을 위반 확인과 PASS 미입증(대표 사유별)으로 나눠 보인다. 나눔은 서버가 태그로 정한 값이다.
  const v2 = isBinaryV2(report);
  const knownReasons: readonly string[] = FAILURE_REASON_ORDER;
  const reasonOrder = [...knownReasons, ...Object.keys(report.failures.unverified_by_reason).filter((reason) => !knownReasons.includes(reason))];
  const unverifiedByReason = reasonOrder.flatMap((reason): [string, string[]][] => {
    const ids = report.failures.unverified_by_reason[reason] ?? [];
    return ids.length ? [[reason, ids]] : [];
  });

  const priorityIds = new Set([
    ...report.focus.regressed,
    ...report.focus.fail,
    ...(v2 ? report.failures.unverified : report.focus.unknown),
  ]);
  const priorities = [...priorityIds].flatMap((id) => byId.get(id) ?? []).slice(0, 3);

  function priorityReason(check: ReportCheck) {
    const side = update ? check.candidate : check.single;
    const reason = v2 && primaryFailureReason(side);
    if (reason) return entry(FAILURE_REASON, reason).label;
    if (check.comparison === "REGRESSED") return "기준 충족 → 후보 미충족";
    if (check.comparison === "STILL_FAILING") return "두 판본 모두 미충족";
    const tag = side?.security_failure_tags?.[0];
    return tag ? entry(SECURITY_FAILURE_TAG, tag).label : entry(VERDICT, check.headline).label;
  }

  const v3 = isBinaryV3(report);
  const passWithReasons = Object.values(report.failures.pass_with_reasons ?? {}).reduce((acc, ids) => acc + ids.length, 0);
  const belowHigh = report.failures.violations_below_high?.length ?? 0;

  const verdictBars: ReadonlyArray<readonly [string, string, number]> = v3
    ? [
        ["FAIL", "위반 확인(HIGH)", report.failures.confirmed.length],
        ["PASS", "충족", n.pass],
        ["NOT_APPLICABLE", "해당 없음", n.not_applicable],
      ]
    : v2
    ? [
        ["FAIL", "위반 확인", report.failures.confirmed.length],
        ["UNVERIFIED", "PASS 미입증", report.failures.unverified.length],
        ["PASS", "충족", n.pass],
        ["NOT_APPLICABLE", "해당 없음", n.not_applicable],
      ]
    : [
        ["FAIL", "미충족", n.fail],
        ["UNKNOWN", "미확인", n.unknown],
        ["PASS", "충족", n.pass],
        ["NOT_APPLICABLE", "해당 없음", n.not_applicable],
      ];

  const evidence = Object.entries(report.evidence_counts);
  const sum = (k: string) => evidence.reduce((acc, [, c]) => acc + (c[k] ?? 0), 0);
  const comparable = selectedRows.filter((row) => DETERMINED_COMPARISONS.has(row.comparison ?? "")).length;
  const sides = update ? ["baseline", "candidate"] as const : ["single"] as const;
  const notSelectedByReason = new Map<string, string[]>();
  for (const ns of report.not_selected) notSelectedByReason.set(ns.reason ?? "–", [...(notSelectedByReason.get(ns.reason ?? "–") ?? []), ns.check_id ?? "–"]);

  const columns: Column<ReportCheck>[] = [
    { id: "check_id", header: "점검", cell: (c) => <span className="mono">{c.check_id}</span>, sort: (c) => c.check_id },
    { id: "headline", header: "대표 판정", cell: (c) => <VerdictBadge verdict={c.headline} />, sort: (c) => c.headline },
    { id: "question", header: "질문", cell: (c) => <span title={c.question ?? undefined}>{c.question}</span> },
    { id: "purpose", header: "보호 목적", cell: (c) => <span className="muted">{c.purpose}</span>, sort: (c) => c.purpose, hidden: true },
    { id: "applicability", header: "적용", cell: (c) => <EnumBadge table={APPLICABILITY} value={c.applicability} />, sort: (c) => c.applicability },
    ...(update
      ? ([
          { id: "baseline", header: "기준 보안", cell: (c) => <SecurityCell side={c.baseline} v2={v2} />, sort: (c) => c.baseline?.security },
          { id: "candidate", header: "후보 보안", cell: (c) => <SecurityCell side={c.candidate} v2={v2} />, sort: (c) => c.candidate?.security },
          { id: "comparison", header: "비교", cell: (c) => <EnumBadge table={COMPARISON} value={c.comparison} />, sort: (c) => c.comparison },
        ] as Column<ReportCheck>[])
      : ([
          { id: "security", header: "보안", cell: (c) => <SecurityCell side={c.single} v2={v2} />, sort: (c) => c.single?.security },
          // binary-v2는 기능·성능을 판정하지 않으므로 열을 두지 않는다.
          ...(v2 ? [] : [
            { id: "functional", header: "기능", cell: (c) => <VerdictBadge verdict={c.single?.functional} />, sort: (c) => c.single?.functional },
            { id: "performance", header: "성능", cell: (c) => <VerdictBadge verdict={c.single?.performance} />, sort: (c) => c.single?.performance, hidden: true },
          ] as Column<ReportCheck>[]),
        ] as Column<ReportCheck>[])),
    { id: "source", header: "증거 출처", cell: (c) => <Value v={c.evidence_source ? label(EVIDENCE_SOURCE, c.evidence_source) : null} />, sort: (c) => c.evidence_source },
    { id: "marks", header: "표시", cell: (c) => (c.marks.length ? <span className="small muted">{c.marks.map(markText).join(" · ")}</span> : <Value v={null} />), sort: (c) => c.marks.length },
  ];

  return (
    <>
      <div className="small muted" style={{overflowWrap:"anywhere"}}>
        {sides.map(key => SIDE_LABEL[key] + " · " + targetLabel(report, key)).join("　/　")}　·　검증 기준 {report.as_of ? <Time iso={report.as_of} /> : "기록 없음"}
        {update && <>　·　비교 가능 {comparable}/{selectedRows.length}건</>}　·　수동 시험 {report.manual_required.length}건
      </div>
      <ReportExplorer key={report.report_id + "@" + report.revision} report={report} rows={selectedRows} columns={columns} selected={selected} onSelect={onSelect}>
        {filter => (
          <div className={p.grid2}>
            <MetricCard title="종합 보안 판정" dot={report.overall === "FAIL" ? "bad" : report.overall === "PASS" ? "ok" : "none"} value={VERDICT[report.overall]?.label ?? report.overall} caption={`선정 ${n.selected}건`}>
              <div className={ui.barList} style={{ width: "100%" }}>
                {verdictBars.map(([k, name, v]) => (
                  <button type="button" key={k} className={`${ui.barRow} ${k === "FAIL" ? ui.isError : ""}`} disabled={!v}
                    aria-label={`${name} ${v}건 점검 보기`} onClick={() => filter(v2 && k === "FAIL" ? "CONFIRMED" : k)}>
                    <span className={ui.barLabel}>{name}</span>
                    <span className={ui.barTrack}>
                      <span className={ui.barFill} style={{ width: `${(v / total) * 100}%`, background: VERDICT_COLOR[k] }} />
                    </span>
                    <span className={ui.barCount}>{v}</span>
                  </button>
                ))}
                {v3 && (passWithReasons > 0 || belowHigh > 0) && <span className="small muted">PASS 중 사유 있음 {passWithReasons}건 · 위반 확인(FAIL 아님) {belowHigh}건</span>}
                {v2 && unverifiedByReason.length > 0 && (
                  <span className="small muted">PASS 미입증 대표 사유 · {unverifiedByReason.map(([reason, ids]) => `${entry(FAILURE_REASON, reason).label} ${ids.length}건`).join(" · ")}</span>
                )}
                {report.incomplete_areas.length > 0 && <span className="small muted">점검 목록 미완결: {report.incomplete_areas.join(", ")}</span>}
              </div>
            </MetricCard>
            <section className={`card card-pad ${p.reviewLinks}`}>
              <h3>먼저 확인할 점검</h3>
              {priorities.length ? priorities.map((check) => (
                <button type="button" key={check.check_id} onClick={() => onSelect(check.check_id)}>
                  <span className="small">{check.check_id} · {priorityReason(check)}</span>
                  <strong>{check.question || check.purpose || "판정 근거 보기"}</strong>
                  <span aria-hidden="true">›</span>
                </button>
              )) : <p className="muted">우선 확인할 점검이 없습니다. 아래에서 영역별 판정과 전체 점검을 확인하세요.</p>}
            </section>
          </div>
        )}
      </ReportExplorer>

      <section className="stack" aria-label="검증 대상 엔진 판본">
        <span className="muted mono">
          {report.report_id}@{report.revision} · {report.created_at} · {label(MODE_LONG, report.mode)}
        </span>
        <div className={p.reportSides}>
          {sides.map((side) => {
            const rows = selectedRows.map((row) => row[side]);
            const verdicts = update ? rows.flatMap((row) => row?.security ?? []) : [];
            const tagCounts = Object.entries(v2 ? FAILURE_REASON : SECURITY_FAILURE_TAG).flatMap(([tag, { label }]) => {
              const count = rows.filter((row) => row?.security_failure_tags?.some((value) => value === tag)).length;
              return count ? [`${label} ${count}건`] : [];
            });
            const measured = rows.filter((row) => row?.execution_status === "COMPLETED"
              && row.data_origin === "MEASURED" && row.evidence_ref).length;
            return (
              <article key={side} className="card stack" aria-label={`${SIDE_LABEL[side]} 환경`}>
                <strong>{SIDE_LABEL[side]}</strong>
                <span>{targetLabel(report, side)}</span>
                <span className="small">선정 {rows.length}건 · 실측 완료 {measured}건</span>
                <span className="small">{Object.entries(EXECUTION_LABELS).map(([status, name]) =>
                  `${name} ${rows.filter((row) => row?.execution_status === status).length}`).join(" · ")}
                  {" · "}상태 기록 없음 {rows.filter((row) => !row?.execution_status).length}</span>
                {verdicts.length > 0 && (
                  <span className="small muted">
                    보안 {(v2 ? ["PASS", "FAIL"] : ["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"]).map((value) =>
                      `${VERDICT[value].label} ${verdicts.filter((verdict) => verdict === value).length}`,
                    ).join(" · ")}
                    {v2 && ` (위반 확인 ${rows.filter((row) => primaryFailureReason(row) === CONFIRMED).length} · PASS 미입증 ${rows.filter((row) => { const reason = primaryFailureReason(row); return reason !== null && reason !== CONFIRMED; }).length})`}
                  </span>
                )}
                {tagCounts.length > 0 && (
                  <span className="small muted">{v2 ? "보안 FAIL 사유 태그별 집계" : "보안 미충족 사유별 집계"} · {tagCounts.join(" · ")}</span>
                )}
              </article>
            );
          })}
        </div>
        {update && selectedRows.length > 0 && <p className="small">보안 비교에서 변화가 확인된 점검 {changed}건</p>}
        {update && <p className="small">비교 판정 확보 {comparable}/{selectedRows.length}건</p>}
        <p className="small muted">{v2
          ? "PASS 충족(입증됨) · FAIL 위반 확인 또는 PASS 미입증(대표 사유 표시)"
          : "PASS 충족 · FAIL 미충족 · UNKNOWN 미확인"}</p>
      </section>

      <h2 className={ui.blockTitle}>주요 결과</h2>
      {v2 ? (
        report.focus.regressed.length + report.focus.fail.length + report.failures.unverified.length === 0 ? (
          <p className="notice">FAIL 항목 없음</p>
        ) : (
          <>
            <FindingGroup title="위험" note="(기준 충족 → 후보 위반 확인)" ids={report.focus.regressed} byId={byId} update={update} v2 onOpen={onSelect} pageParam="page_regressed" />
            <FindingGroup title="위반 확인" ids={report.focus.fail} byId={byId} update={update} v2 onOpen={onSelect} pageParam="page_failed" />
            {unverifiedByReason.map(([reason, ids]) => (
              <FindingGroup key={reason} title={`PASS 미입증 · ${entry(FAILURE_REASON, reason).label}`} note="(위반 확인 아님)" ids={ids}
                byId={byId} update={update} v2 onOpen={onSelect} pageParam={`page_unverified_${reason.toLowerCase()}`} />
            ))}
          </>
        )
      ) : report.focus.regressed.length + report.focus.fail.length + report.focus.unknown.length === 0 ? (
        <p className="notice">미충족·미확인 항목 없음</p>
      ) : (
        <>
          <FindingGroup title="위험" note="(기준 충족 → 후보 미충족)" ids={report.focus.regressed} byId={byId} update={update} onOpen={onSelect} pageParam="page_regressed" />
          <FindingGroup title="미충족" ids={report.focus.fail} byId={byId} update={update} onOpen={onSelect} pageParam="page_failed" />
          <FindingGroup title="미확인" ids={report.focus.unknown} byId={byId} update={update} onOpen={onSelect} pageParam="page_unknown" />
        </>
      )}

      <h2 className={ui.blockTitle}>판정과 근거 집계</h2>
      <div className={p.grid2}>
        <MetricCard title="영역별 보안 판정" value={report.by_area.length} caption="영역">
          <table className={ui.miniTable}>
            <thead>
              <tr>
                <th>영역</th>
                <th>보안</th>
                <th className={ui.num}>점검 목록 완결</th>
              </tr>
            </thead>
            <tbody>
              {report.by_area.map((a) => (
                <tr key={a.name}>
                  <td>
                    <span className="mono">{a.name}</span> <span className="muted small">{AREA[a.name] ?? ""}</span>
                  </td>
                  <td>
                    <VerdictBadge verdict={a.security} />
                  </td>
                  <td className={ui.num}>{a.inventory_complete ? "예" : "아니오"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </MetricCard>

        <MetricCard title={update ? "후보 환경 증거 출처" : "증거 출처"} value={sum("manual") + sum("automated")}
          caption={`수동 입력 ${sum("manual")} · 자동 실행 ${sum("automated")} · 완료 기록 없음 ${sum("not_run")}`}>
          <table className={ui.miniTable}>
            <thead>
              <tr>
                <th>영역</th>
                <th className={ui.num}>수동</th>
                <th className={ui.num}>자동</th>
                <th className={ui.num}>완료 기록 없음</th>
              </tr>
            </thead>
            <tbody>
              {evidence.length === 0 ? (
                <tr>
                  <td className="muted">집계 없음</td>
                  <td />
                  <td />
                  <td />
                </tr>
              ) : (
                evidence.map(([area, c]) => (
                  <tr key={area}>
                    <td className="mono">{area}</td>
                    <td className={ui.num}>{c.manual}</td>
                    <td className={ui.num}>{c.automated}</td>
                    <td className={ui.num}>{c.not_run}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </MetricCard>
      </div>

      <div className={ui.cardGrid}>
        <MetricCard title="수동 시험 필요" value={n.manual_required} caption="선정됐지만 자동 실행 불가" />
        <MetricCard title="미선정" value={n.not_selected} caption="범위 밖" />
        {update && <MetricCard title="위험" dot={n.regressed ? "bad" : "none"} value={n.regressed} caption={v2 ? "기준 충족 → 후보 위반 확인" : "기준 충족 → 후보 미충족"} />}
        <MetricCard title="승인" dot={report.approval ? "ok" : "none"}>
          {report.approval ? (
            <span>
              {(report.approval as { decision: string }).decision} · {(report.approval as { approved_by: string }).approved_by}
            </span>
          ) : (
            <span className="muted">승인 기록 없음 (자동 판정은 승인이 아니다)</span>
          )}
        </MetricCard>
      </div>

      <h2 className={ui.blockTitle}>보호 목적별</h2>
      <DataTable
        columns={[
          { id: "name", header: "보호 목적", cell: (r) => r.name, sort: (r) => r.name },
          { id: "security", header: "보안", cell: (r) => <VerdictBadge verdict={r.security} />, sort: (r) => r.security },
          { id: "complete", header: "점검 목록 완결", cell: (r) => (r.inventory_complete ? "예" : "아니오"), sort: (r) => r.inventory_complete },
        ]}
        rows={report.by_purpose}
        rowKey={(r) => r.name}
        pageParam="page_purpose"
      />

      {limitations.length > 0 && <article className="card card-pad stack">
        <h3>한계</h3>
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {limitations.map((x) => (
            <li key={x}>{x}</li>
          ))}
        </ul>
      </article>}

      <div className={p.grid2}>
        <details className="card card-pad">
          <summary>수동 시험 필요 ({report.manual_required.length}건)</summary>
          <p className="mono small" style={{ marginBottom: 0 }}>
            {report.manual_required.join(", ") || "없음"}
          </p>
        </details>
        <details className="card card-pad">
          <summary>미선정 ({report.not_selected.length}건)</summary>
          {notSelectedByReason.size === 0 ? (
            <p>없음</p>
          ) : (
            [...notSelectedByReason.entries()].map(([reason, ids]) => (
              <p key={reason} className="small">
                <strong>{label(NOT_SELECTED, reason)}</strong> ({ids.length}건)
                <br />
                <span className="mono">{ids.join(", ")}</span>
              </p>
            ))
          )}
        </details>
      </div>

      <details className="card card-pad">
        <summary>승인·추적 정보</summary>
        <div className="stack" style={{ marginTop: 12 }}>
          <KeyValue
            items={[
              ["보고서", <span className="mono">{`${report.report_id}@${report.revision}`}</span>],
              ["content_sha256", <Short value={report.content_sha256} n={16} />],
              ["작성", <Time iso={report.created_at} />],
              ["판정 기준 시각", report.as_of ? <Time iso={report.as_of} /> : "확인 기록 없음"],
              ["실행 시도", <Value v={report.execution_attempt_id} mono />],
              ["등록 정책 원본", report.byul_policy_ref
                ? <span className="mono">{report.byul_policy_ref.policy_id} · {report.byul_policy_ref.policy_version} · <Short value={report.byul_policy_ref.sha256} n={16} /></span>
                : "확인 기록 없음"],
              ["팩", <EnumBadge table={PACK_STATUS} value={report.pack_review_status} />],
              ["정책", <EnumBadge table={POLICY_STATUS} value={report.policy_status} />],
            ]}
          />
          <DataTable
            columns={[
              { id: "kind", header: "종류", cell: (r) => r.kind, sort: (r) => r.kind },
              { id: "id", header: "ID", cell: (r) => <span className="mono">{r.id}</span> },
              { id: "rev", header: "revision", cell: (r) => r.revision },
              { id: "sha", header: "sha256", cell: (r) => <Short value={r.sha256} n={16} /> },
            ]}
            rows={report.inputs_manifest}
            rowKey={(r) => `${r.kind}:${r.id}:${r.revision}:${r.sha256}`}
            pageParam="page_manifest"
          />
        </div>
      </details>

      {current && <CheckDrawer key={current.check_id} c={current} report={report} raw={rawChecks?.[current.check_id]} onClose={() => onSelect(null)} />}
    </>
  );
}
