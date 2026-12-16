import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../api/auth";
import { useDocRevisions, usePolicyRevision, useResults } from "../api/hooks";
import type { VerificationDetail, VerificationResult } from "../api/types";
import { BundleExport } from "./BundleExport";
import { BundleApplyRequest } from "./RuntimeOperations";

type Candidate = VerificationDetail["deployment_candidate"];

export function deploymentBlock(report: VerificationResult, required: string[], candidate?: Candidate) {
  const target = report.mode === "update" ? "candidate" : "single";
  if (report.report_ref.kind !== "RPT" || !report.official || report.data_origin !== "MEASURED" ||
      report.policy_status !== "CONFIRMED" || !report.byul_policy_ref) {
    return "승인된 정책으로 실행한 공식 실측 보고서가 필요합니다.";
  }
  if (report.checks.some(check => {
    const side = check.sides[target];
    return side && [side.security, side.performance, side.functional].includes("FAIL");
  }) || [...Object.values(report.summary.by_area), ...Object.values(report.summary.by_purpose)]
    .some(row => row.security === "FAIL")) return "실패한 점검을 확인하고 변경 대상에서 다시 검증하세요.";
  const missing = required.filter(id => {
    const rows = report.checks.filter(c => c.check_id === id);
    const side = rows[0]?.sides[target];
    return rows.length !== 1 || !rows[0].selected || !!rows[0].gaps.length || side?.security !== "PASS" ||
      !side.result_ref || !!side.security_reason_tags?.length || !!side.security_failure_tags?.length;
  });
  if (missing.length) return "필수 점검의 통과 근거가 부족합니다. " + missing.join(", ");
  if (report.mode === "update" && !candidate) return "후보 정책과 현재 배포 대상의 검증 근거를 확인할 수 없습니다.";
  return null;
}

export function ReportDeployment({ report, candidate }: { report: VerificationResult; candidate?: Candidate }) {
  const auth = useAuth();
  const list = useResults();
  if (auth.status !== "signed_in" || !["admin", "approver", "runtime_operator"].includes(auth.user.role)) return null;
  const required = list.data?.deployment_required_checks;
  if (list.isError || !required) return <p>배포 전 필수 점검 설정을 확인할 수 없습니다.</p>;
  if (!required.length) return <p><Link to="/policies">정책별 묶음 발급과 적용 요청</Link></p>;
  const blocked = deploymentBlock(report, required, candidate);
  return <section className="card card-pad stack" aria-label="검증 결과로 배포">
    <h3>배포 승인·적용 요청</h3>
    {blocked ? <p>{blocked} <Link to="/update/execute">검증 실행</Link></p> :
      <DeploymentInputs candidate={candidate} key={report.report_ref.sha256} report={report} actor={auth.user.id} operator={auth.user.role === "runtime_operator"} />}
  </section>;
}

function DeploymentInputs({ report, actor, operator, candidate }: { candidate?: Candidate; report: VerificationResult; actor: string; operator: boolean }) {
  const [params] = useSearchParams();
  const ref = report.byul_policy_ref!;
  const revisions = useDocRevisions("policies", ref.policy_id);
  const latest = revisions.data?.items.at(-1);
  const policy = usePolicyRevision(ref.policy_id, latest?.revision ?? null);
  const doc = policy.data?.document;
  const env = doc?.environment_ref;
  if (revisions.isError || policy.isError) return <p>승인된 정책과 환경 판본을 조회하지 못했습니다.</p>;
  if (revisions.isPending || (latest && policy.isPending)) return <p>승인 정책 확인 중</p>;
  if (!latest || latest.sha256 !== ref.sha256 || latest.status !== "CONFIRMED" ||
    doc?.policy_version !== ref.policy_version || !env) return <p>최신 승인 정책과 환경이 연결된 보고서가 필요합니다.</p>;
  if (report.mode === "update" && (!candidate || candidate.id !== env.id ||
    candidate.revision !== env.revision || candidate.sha256 !== env.sha256)) {
    return <p>서버가 확인한 후보와 승인된 정책의 환경 판본이 다릅니다.</p>;
  }
  const bundle = params.get("apply");
  return <>
    <p>정책 {ref.policy_id} · 판본 {latest.revision} / 환경 {env.id} · 판본 {env.revision}</p>
    <p className="small muted">서버에서 원본 보고서와 현재 대상을 다시 확인합니다. 운영 요청 등록 후 별도 승인을 거쳐 서버에 적용됩니다.</p>
    {operator ? <BundleApplyRequest key={bundle} policyId={ref.policy_id} revision={latest.revision} environmentId={env.id}
      environmentRevision={env.revision} confirmed profileKnown requireApprovalId approvedBundle={bundle ?? ""}
      report={report.report_ref} /> :
      doc.approval?.approved_by === actor ?
        <BundleExport policyId={ref.policy_id} revisions={[latest]} canIssue pinnedReport={report.report_ref} /> :
        <p>정책 승인자가 이 보고서로 묶음을 발급할 수 있습니다.</p>}
  </>;
}
