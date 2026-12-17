import { BundleApplyRequest } from "./RuntimeOperations";
import { useId, useState } from "react";
import { useDocList, useDocRevisions, useEnvironmentRevision, usePolicyRevision } from "../api/hooks";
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

export function BundleExport({ policyId, revisions, canIssue }: { policyId: string; revisions: RevisionMeta[]; canIssue: boolean }) {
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
  const context = environment.data?.document.deployment?.kubernetes_context ?? "<ctx>";
  const namespace = environment.data?.document.deployment?.namespace ?? "<ns>";
  const command = result ? `sudo -E env KUBECONFIG="$HOME/.kube/config" PATH="$PATH" .venv/bin/python -B -m serving_runtime bundle deploy \\\n  --bundle-dir '<받은-묶음-폴더>' --bundle-root /srv/serving/bundles --context ${shellQuote(context)} --namespace ${shellQuote(namespace)} \\\n  --kubeconfig "$HOME/.kube/config" --status-url http://127.0.0.1:8080 --token-env-file '<조회·추론 토큰 파일>' \\\n  --deployment-guard '<운영 승인·검증 근거 설정 파일>' --dry-run` : "";

  async function generate() {
    setErrors([]);
    setResult(null);
    setPending(true);
    try {
      const response = await fetch(`/api/policies/${encodeURIComponent(policyId)}/revisions/${policyRevision}/bundle`, {
        method: "POST", headers: { "Content-Type": "application/json", ...csrfHeaders() },
        body: JSON.stringify({ environment_id: envId, environment_revision: envRevision,
          bundle_id: bundleId.trim() || undefined }),
      });
      if (!response.ok) {
        const body = await response.json();
        setErrors(Array.isArray(body.errors) ? body.errors : [{ path: "/", message: `생성 실패 (${response.status})` }]);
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
    <BundleApplyRequest policyId={policyId} revision={policyRevision} environmentId={envId} environmentRevision={envRevision} confirmed={confirmed} />
    {canIssue && <span className="small muted">내보낼 승인 정책과 함께 사용할 환경 버전을 선택하세요.</span>}
    <div className="row wrap">
      <label className="small">정책 버전 <select className="select" aria-label="묶음 정책 버전" value={policyRevision ?? ""} disabled={pending}
        onChange={(e) => {
          setSelectedPolicyRevision(Number(e.target.value));
          setOverride(null);
          setResult(null);
          setErrors([]);
        }}>
        {revisions.map((r) => <option key={r.revision} value={r.revision}>{r.revision} · {DOC_STATUS[r.status]?.label ?? r.status}</option>)}
      </select></label>
      <label className="small">환경 <select className="select" aria-label="묶음 환경" value={envId} disabled={pending}
        onChange={(e) => {
          setOverride({ id: e.target.value, revision: null });
          setResult(null);
          setErrors([]);
        }}>
        {(envs.data?.items ?? []).map((r) => <option key={r.doc_id} value={r.doc_id}>{r.doc_id}</option>)}
      </select></label>
      <label className="small">환경 버전 <select className="select" aria-label="묶음 환경 버전" value={envRevision ?? ""} disabled={pending}
        onChange={(e) => {
          setOverride({ id: envId, revision: Number(e.target.value) });
          setResult(null);
          setErrors([]);
        }}>
        {(envRevisions.data?.items ?? []).map((r) => <option key={r.revision} value={r.revision}>{r.revision}</option>)}
      </select></label>
    </div>
    {canIssue && <div className="row wrap">
      <div className="stack">
        <label className="small">묶음 ID (선택) <input className="input" aria-describedby={bundleIdHelp} value={bundleId} onChange={(e) => setBundleId(e.target.value)} /></label>
        <span className="small muted" id={bundleIdHelp}>비워 두면 묶음 ID를 자동으로 지정합니다.</span>
      </div>
      <button type="button" className="btn btn-primary" onClick={generate} disabled={!confirmed || !envId || envRevision == null || pending}>{pending ? "생성 중" : "정책 묶음 내보내기"}</button>
    </div>}
    {canIssue && !confirmed && <span className="small muted">정책 버전을 승인하면 묶음을 내보낼 수 있습니다.</span>}
    {canIssue && errors.length > 0 && <div role="alert" className="small">{errors.map((e, i) => <div key={i}>{e.path}: {e.message}</div>)}</div>}
    {canIssue && result && <div className="stack small" role="status">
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
