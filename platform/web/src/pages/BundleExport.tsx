import { reportSearch, type ReportRef } from "../lib/reportRef";
import { BundleApplyRequest } from "./RuntimeOperations";
import { useId, useState } from "react";
import { useDocList, useDocRevisions, useEnvironmentRevision, usePolicyRevision, useResults } from "../api/hooks";
import type { RevisionMeta } from "../api/types";
import { csrfHeaders } from "../api/auth";
import { DOC_STATUS } from "../lib/labels";
import { CopyId } from "./runtime/ui/Panels";

type Metadata = {
  bundle_id: string;
  bundle_sha256: string;
  policy_sha256: string;
  files: { role: string; sha256: string; bytes: number }[];
  server_values_source: "human_input" | "environment_revision";
  human_input_paths: string[];
};

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'"'"'`)}'`;
}

export function BundleExport({ policyId, revisions, canIssue, pinnedReport }: { pinnedReport?: ReportRef; policyId: string; revisions: RevisionMeta[]; canIssue: boolean }) {
  const [selectedPolicyRevision, setSelectedPolicyRevision] = useState<number | null>(null);
  const policyRevision = selectedPolicyRevision
    ?? revisions.findLast((revision) => revision.status === "CONFIRMED")?.revision
    ?? revisions.at(-1)?.revision
    ?? null;
  const policy = usePolicyRevision(policyId, policyRevision);
  const envs = useDocList("environments");
  // Resolve the environment and revision together. A list response may arrive in
  // the same render as a policy pointing to another environment's revision.
  const [override, setOverride] = useState<{ id: string; revision: number | null } | null>(null);
  const selection = override ?? policy.data?.document.environment_ref;
  const envId = selection?.id ?? (policy.data ? envs.data?.items[0]?.doc_id : undefined) ?? "";
  const envRevisions = useDocRevisions("environments", envId || null);
  const envRevision = selection?.revision ?? envRevisions.data?.items.at(-1)?.revision ?? null;
  const environment = useEnvironmentRevision(envId || null, envRevision);
  const [bundleId, setBundleId] = useState("");
  const bundleIdHelp = useId();
  const [pending, setPending] = useState(false);
  const [errors, setErrors] = useState<{ path: string; message: string }[]>([]);
  const [result, setResult] = useState<Metadata | null>(null);

  const confirmed = policy.data?.meta.status === "CONFIRMED";
  const results = useResults();
  const [reportKey, setReportKey] = useState(() => pinnedReport ?
    JSON.stringify([pinnedReport.id, pinnedReport.revision, pinnedReport.sha256]) : "");
  const required = results.data?.deployment_required_checks;
  const profileKnown = Array.isArray(required) && !results.isError;
  const candidates = (results.data?.items ?? []).filter((item) => {
    const ref = item.byul_policy_ref;
    const pinnedCandidate = item.mode === "update" && pinnedReport && item.report_ref?.id === pinnedReport.id
      && item.report_ref.revision === pinnedReport.revision && item.report_ref.sha256 === pinnedReport.sha256;
    return confirmed && (item.mode === "audit" || pinnedCandidate) && item.official && item.data_origin === "MEASURED" && item.policy_status === "CONFIRMED"
      && ref?.policy_id === policyId && ref.policy_version === policy.data?.document.policy_version
      && ref.sha256 === policy.data?.meta.sha256 && item.report_ref?.kind === "RPT";
  }).map((item) => item.report_ref);
  const keyOf = (ref: typeof candidates[number]) => JSON.stringify([ref.id, ref.revision, ref.sha256]);
  const selected = candidates.filter((ref) => keyOf(ref) === reportKey);
  const approvedReport = required?.length && selected.length === 1 ? selected[0] : undefined;
  const canExport = (!pinnedReport || !!approvedReport) && confirmed && !!envId && envRevision != null && profileKnown
    && (!required?.length || !!approvedReport) && !pending;
  const context = environment.data?.document.deployment?.kubernetes_context ?? "<ctx>";
  const namespace = environment.data?.document.deployment?.namespace ?? "<ns>";
  const command = result ? `sudo '<설치 환경의 Python 절대 경로>' -B -m serving_runtime bundle deploy \\\n  --bundle-dir '<받은-묶음-폴더>' --bundle-root '<설치한 묶음 루트>' --context ${shellQuote(context)} --namespace ${shellQuote(namespace)} \\\n  --kubeconfig '<전용 kubeconfig 경로>' --status-url '<Gateway 상태 조회 주소>' --token-env-file '<조회·추론 토큰 파일>' \\\n  --deployment-guard '<운영 승인·검증 근거 설정 파일>' --dry-run` : "";

  async function generate() {
    if (!canExport) return;
    setErrors([]);
    setResult(null);
    setPending(true);
    try {
      const response = await fetch(`/api/policies/${encodeURIComponent(policyId)}/revisions/${policyRevision}/bundle`, {
        method: "POST", headers: { "Content-Type": "application/json", ...csrfHeaders() },
        body: JSON.stringify({ environment_id: envId, environment_revision: envRevision,
          approved_update_report: approvedReport, bundle_id: bundleId.trim() || undefined }),
      });
      if (!response.ok) {
        const body = await response.json();
        setErrors(Array.isArray(body.errors) ? body.errors : [{ path: "/", message: typeof body.detail?.message === "string" ? body.detail.message : `생성 실패 (${response.status})` }]);
        return;
      }
      const raw = response.headers.get("X-Byul-Bundle-Metadata");
      if (!raw) throw Error("묶음 메타데이터가 없습니다");
      const metadata = JSON.parse(atob(raw.replace(/-/g, "+").replace(/_/g, "/"))) as Metadata;
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${metadata.bundle_id}.tar.gz`;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
      setResult(metadata);
    } catch (error) {
      setErrors([{ path: "/", message: error instanceof Error ? error.message : "묶음 요청 실패" }]);
    } finally {
      setPending(false);
    }
  }

  return <section className="card card-pad stack">
    <h2>{canIssue ? "정책 묶음 내보내기" : "정책 묶음"}</h2>
    {!pinnedReport && <BundleApplyRequest policyId={policyId} revision={policyRevision} environmentId={envId} environmentRevision={envRevision} confirmed={confirmed} profileKnown={profileKnown} requireApprovalId={!!required?.length} />}
    {canIssue && !pinnedReport && <span className="small muted">내보낼 승인 정책과 함께 사용할 환경 버전을 선택하세요.</span>}
    <div className="row wrap">
      <label className="small">정책 버전 <select className="select" aria-label="묶음 정책 버전" value={policyRevision ?? ""} disabled={pending || !!pinnedReport}
        onChange={(e) => {
          setSelectedPolicyRevision(Number(e.target.value));
          setOverride(null);
          setResult(null);
          setReportKey("");
          setErrors([]);
        }}>
        {revisions.map((r) => <option key={r.revision} value={r.revision}>{r.revision} · {DOC_STATUS[r.status]?.label ?? r.status}</option>)}
      </select></label>
      <label className="small">환경 <select className="select" aria-label="묶음 환경" value={envId} disabled={pending || !!pinnedReport}
        onChange={(e) => {
          setOverride({ id: e.target.value, revision: null });
          setResult(null);
          setReportKey("");
          setErrors([]);
        }}>
        {(envs.data?.items ?? []).map((r) => <option key={r.doc_id} value={r.doc_id}>{r.doc_id}</option>)}
      </select></label>
      <label className="small">환경 버전 <select className="select" aria-label="묶음 환경 버전" value={envRevision ?? ""} disabled={pending || !!pinnedReport}
        onChange={(e) => {
          setOverride({ id: envId, revision: Number(e.target.value) });
          setResult(null);
          setReportKey("");
          setErrors([]);
        }}>
        {(envRevisions.data?.items ?? []).map((r) => <option key={r.revision} value={r.revision}>{r.revision}</option>)}
      </select></label>
    </div>
    {canIssue && confirmed && !profileKnown && !results.isPending && <div role="alert">
      필수 점검 설정을 불러오지 못했습니다. <button type="button" onClick={() => results.refetch()}>다시 조회</button>
    </div>}
    {canIssue && confirmed && profileKnown && !!required?.length && <div className="stack">
      <span>배포 전 필수 점검 · {required.join(", ")}</span>
      <label>배포 승인 보고서 <select className="select" aria-label="배포 승인 보고서"
        value={approvedReport ? reportKey : ""} disabled={pending || !!pinnedReport}
        onChange={(event) => { setReportKey(event.target.value); setErrors([]); setResult(null); }}>
        <option value="">이 정책으로 실행한 보고서 선택</option>
        {candidates.map((ref, index) => <option key={index} value={keyOf(ref)}>
          {ref.id} · Rev. {ref.revision} · {ref.sha256.slice(0, 14)}
        </option>)}
      </select></label>
      {!candidates.length && <span>이 정책 버전으로 실행한 공식 실측 보고서가 없습니다.</span>}
      {approvedReport && <code>{approvedReport.sha256}</code>}
    </div>}
    {canIssue && <div className="row wrap">
      <div className="stack">
        <label className="small">묶음 ID (선택) <input className="input" aria-describedby={bundleIdHelp} value={bundleId} onChange={(e) => setBundleId(e.target.value)} /></label>
        <span className="small muted" id={bundleIdHelp}>비워 두면 묶음 ID를 자동으로 지정합니다.</span>
      </div>
      <button type="button" className="btn btn-primary" onClick={generate} disabled={!canExport}>{pending ? "생성 중" : pinnedReport ? "배포 승인 및 묶음 발급" : "정책 묶음 내보내기"}</button>
    </div>}
    {canIssue && !confirmed && <span className="small muted">정책 버전을 승인하면 묶음을 내보낼 수 있습니다.</span>}
    {canIssue && errors.length > 0 && <div role="alert" className="small">{errors.map((e, i) => <div key={i}>{e.path}: {e.message}</div>)}</div>}
    {canIssue && result && <div className="stack small" role="status">
      {approvedReport && <label>운영 요청자 인계 링크
        <input readOnly className="input" onFocus={e => e.target.select()}
          value={window.location.origin + "/update/results" + reportSearch(approvedReport) + "&apply=" + encodeURIComponent(result.bundle_id)} />
      </label>}
      <strong>묶음 다운로드 완료: {result.bundle_id}</strong>
      <div className="row wrap">묶음 목록 SHA-256 <CopyId label="묶음 목록 해시 복사" value={result.bundle_sha256} /></div>
      <div className="row wrap">정책 SHA-256 <CopyId label="정책 해시 복사" value={result.policy_sha256} /></div>
      <div>서버 값 출처: {result.server_values_source === "human_input" ? `사람 입력 (${result.human_input_paths.join(", ")})` : "환경 버전"}</div>
      {result.files.map((file) => <div key={file.role} className="row wrap">
        {file.role} SHA-256 <CopyId label={`${file.role} 파일 해시 복사`} value={file.sha256} /> · {file.bytes}바이트
      </div>)}
      <span>압축을 푼 뒤 운영 승인·검증 근거와 조회·추론 토큰을 준비하고 서버에서 아래 명령으로 검증하세요.</span>
      <pre style={{ whiteSpace: "pre-wrap" }}>{command}</pre>
      <div><button type="button" className="btn" onClick={() => navigator.clipboard.writeText(command)}>검증 명령 복사</button></div>
    </div>}
  </section>;
}
