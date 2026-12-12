import { Technical } from "./ui/RuntimeChrome";
import runtimeUi from "./ui/runtime-ui.module.css";
// 통제 적용. 삭제된 runtime 대시보드 renderCilium()·renderLabReport()를 옮겼다.
import { useParams as useRouteParams } from "react-router-dom";
import { hasLabReportSource, useLabReport, useRuntimeStatus } from "../../api/hooks";
import { Badge } from "../../components/Badges";
import { KeyValue } from "../../components/DetailPanel";
import { PageHead } from "../../components/Misc";
import { Pagination, usePagination } from "../../components/Pagination";
import { useRuntimeProblems } from "./problems";
import { StateBadge, Subtabs, TableCard, formatTime, rt } from "./parts";

export function RuntimeEnforcePage() {
  const { sub = "cilium" } = useRouteParams();
  const status = useRuntimeStatus().data?.item;
  const labQuery = useLabReport();
  const lab = labQuery.data?.item;
  const showLabMenu = hasLabReportSource(labQuery.data);
  const problems = useRuntimeProblems();
  const collector = status?.collectors.find((c) => c.source === "cilium_policy");
  const detail = collector?.detail?.kind === "cilium_policy" ? collector.detail : null;
  const policies = detail?.policies ?? [];
  const configured = collector?.state === "ok" && (detail?.object_count ?? 0) > 0;
  const l02 = lab?.report?.cases.find((c) => c.id === "L-02");
  const realDrops = status?.observations.real_hubble_dropped ?? 0;
  const blocked = l02?.status === "passed" || realDrops > 0;
  const report = lab?.report;
  const pagination = usePagination(sub === "lab" ? report?.cases.length ?? 0 : policies.length);
  return (
    <div className={runtimeUi.surface}>
      <PageHead title={sub === "lab" ? "검증 시험 (Lab)" : "네트워크 정책 (Cilium)"} />
      <Technical title="정책 확인 범위">정책 설정과 실제 차단 여부는 별도로 확인합니다. 실제 결과는 검증 시험 결과에서 확인합니다.</Technical>
      <Subtabs
        tabs={[
          { to: "/runtime/enforce/cilium", label: "네트워크 정책 (Cilium)", count: problems?.ciliumCount, badge: problems?.cilium, active: sub === "cilium" },
          { to: "/runtime/enforce/tetragon", label: "파일·프로세스 정책 (Tetragon)", active: false },
          ...(showLabMenu ? [{ to: "/runtime/enforce/lab", label: "검증 시험 (Lab)", count: problems?.labCount, badge: problems?.lab, active: sub === "lab" }] : []),
        ]}
      />
      {sub === "cilium" && (
        <TableCard
          title={
            <>
              네트워크 정책 (Cilium){" "}
              <span className="muted small">
                {collector
                  ? <StateBadge value={collector.state} />
                  : "미설정"}
              </span>
            </>
          }
          extra={
            <div className={rt.stateBadges}>
              <Badge tone={configured ? "accent" : "error"}>{configured ? `설정됨 (정책 객체 ${detail?.object_count}개)` : "정책 객체 확인 불가"}</Badge>
              <Badge tone={blocked ? "accent" : "error"}>
                {blocked
                  ? `저장된 실제 차단 근거 있음 (${l02?.status === "passed" ? "L-02 통과" : ""}${l02?.status === "passed" && realDrops ? " · " : ""}${realDrops ? `Hubble DROPPED ${realDrops}건` : ""})`
                  : "차단 근거 미확인"}
              </Badge>
            </div>
          }
        >
          <table className={rt.statusTable}>
            <thead>
              <tr><th>정책</th><th>객체 상태</th><th>조건</th></tr>
            </thead>
            <tbody>
              {policies.slice(pagination.start, pagination.end).map((pol) => (
                <tr key={pol.name}>
                  <td className="mono">{pol.name}</td>
                  <td title={pol.last_updated ?? ""}>
                    {pol.node_total > 0
                      ? `노드 ${pol.node_total} · 적용 ${pol.node_enforcing} · 오류 ${pol.node_errors}`
                      : pol.status_present
                        ? "객체 상태 확인됨 · 노드 상태 미수집"
                        : "객체만 확인"}
                  </td>
                  <td>
                    {pol.conditions.length > 0 && <Technical title={`조건 ${pol.conditions.length}개`}>{pol.conditions.map((c) => `${c.type ?? "조건"}=${c.status ?? "미수집"}${c.reason ? ` (${c.reason})` : ""}`).join(" · ")}</Technical>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination state={pagination} />
          {policies.length === 0 && (
            <p className={rt.empty}>
              {collector ? (collector.last_error ? "정책 조회 실패" : "CiliumNetworkPolicy 객체가 없습니다.") : "Cilium 정책 상태 수집원이 설정되지 않았습니다."}
            </p>
          )}
        </TableCard>
      )}
      {sub === "lab" && (
        <TableCard
          title={
            <>
              검증 시험 (Lab) 결과{" "}
              <span className="muted small"><StateBadge value={report?.overall ?? lab?.state} /></span>
            </>
          }
          extra={
            <KeyValue
              items={
                report
                  ? [
                      ["실행", <span className="mono">{report.run_id}</span>],
                      ["환경", `${report.context} · ${report.namespace}`],
                      ["시작", formatTime(report.started_at)],
                      ["완료", formatTime(report.finished_at)],
                      ["전체", <StateBadge value={report.overall} />],
                    ]
                  : [
                      ["상태", <StateBadge value={lab?.state} />],
                      ...(lab?.configured_path ? [["경로", <Technical><code>{lab.configured_path}</code></Technical>] as [string, React.ReactNode]] : []),
                    ]
              }
            />
          }
        >
          {report && <Technical title="시험 결과 범위">저장된 회차의 시험 결과입니다. 실행 시각·환경을 확인하세요. 현재 정책의 차단 상태를 보장하지 않습니다.</Technical>}
          <table className={rt.statusTable}>
            <thead>
              <tr><th>시험</th><th>상태</th><th>요약·증거</th></tr>
            </thead>
            <tbody>
              {(report?.cases ?? []).slice(pagination.start, pagination.end).map((c) => (
                <tr key={c.id}>
                  <td className="mono">{`${c.id} · ${c.title}`}</td>
                  <td><StateBadge value={c.status} /></td>
                  <td title={c.limitation ?? c.note ?? ""}>
                    {c.summary}
                    {c.evidence.length ? ` · 증거: ${c.evidence.join(" · ")}` : ""}
                    {(c.limitation || c.note) && <Technical title="시험 참고">{c.limitation} {c.note}</Technical>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination state={pagination} />
          {!report && (
            <p className={rt.empty}>
              {lab?.state === "not_configured"
                ? "lab 보고서가 설정되지 않았습니다. (runtime을 --lab-report 경로로 실행하면 표시됩니다)"
                : lab?.state === "missing"
                  ? "lab 보고서 파일을 찾지 못했습니다."
                  : `lab 보고서를 읽지 못했습니다: ${lab?.error ?? "알 수 없는 오류"}`}
            </p>
          )}
        </TableCard>
      )}
    </div>
  );
}
