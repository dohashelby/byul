import { RiskReview } from "./RiskReview";
import { getIn } from "../components/Form";
import { validateId } from "../lib/inputUx";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useParams as useRouteParams } from "react-router-dom";
import { ApiError } from "../api/client";
import { useAuth } from "../api/auth";
import {
  useDocDiff,
  useDocList,
  useDocRevisions,
  useEnvironmentRevision,
  usePolicyRevision,
  useSaveEnvironment,
  useConfirmPolicy,
  useSavePolicy,
  type DocKind,
} from "../api/hooks";
import type { EnvironmentDoc, FieldIssue, PolicyDoc, PolicySaved, SaveRejected } from "../api/types";
import { EnumBadge } from "../components/Badges";
import { DataTable } from "../components/DataTable";
import { PageHead, Query, StateView } from "../components/Misc";
import { AnyValue, Short, Time, Value } from "../components/Value";
import { releaseName } from "../lib/releaseName";
import { DOC_STATUS } from "../lib/labels";
import { EnvironmentForm, PolicyForm, factWarnings, newEnvironment, newPolicy, nextPolicyVersion } from "./forms";
import p from "./pages.module.css";
import { BundleExport } from "./BundleExport";
import { EditorIntro, EditorSaveBar, InputIssueSummary, PreparationGroup, missingRequiredInputs, useEditorStatus } from "../components/InputEditor";

const TITLE: Record<DocKind, string> = { environments: "환경", policies: "정책" };

function useCanWriteDocuments() {
  const auth = useAuth();
  return auth.status === "disabled" ||
    (auth.status === "signed_in" && (auth.user.role === "admin" || auth.user.role === "approver"));
}

export function DocListPage({ kind }: { kind: DocKind }) {
  const q = useDocList(kind);
  const canWrite = useCanWriteDocuments();
  const navigate = useNavigate();
  return (
    <div className="page">
      <PageHead title={kind === "environments" ? "추론 환경" : "보안 정책"}>
        {canWrite && <Link className="btn btn-primary" to={`/${kind}/new`}>
          새 {TITLE[kind]}
        </Link>}
      </PageHead>
      <div className="row">
        <span className="grow notice">{kind === "environments" ? "검증할 엔진과 서비스 구성을 선택하세요." : "환경에 연결한 보안 정책과 승인 상태를 확인하세요."}</span>
      </div>
      <Query q={q}>
        {(data) => (
          <DataTable
            columns={[
              { id: "doc_id", header: kind === "environments" ? "환경 ID" : "정책 ID", cell: (r) => <strong>{r.doc_id}</strong>, sort: (r) => r.doc_id },
              { id: "revision", header: "최근 개정", cell: (r) => `Rev. ${r.revision}`, sort: (r) => r.revision },
              ...(kind === "policies" ? [{ id: "label", header: "정책 버전", cell: (r: typeof data.items[number]) => <Value v={r.label} mono /> }] : []),
              { id: "target", header: "대상 서비스", cell: (r) => <Value v={r.target_ref} mono />, sort: (r) => r.target_ref },
              { id: "status", header: "상태", cell: (r) => <EnumBadge table={DOC_STATUS} value={r.status} />, sort: (r) => r.status },
              { id: "saved_at", header: "수정 시각", cell: (r) => <Time iso={r.saved_at} />, sort: (r) => r.saved_at },
              { id: "sha", header: "SHA-256", cell: (r) => <Short value={r.sha256} /> },
            ]}
            rows={data.items}
            rowKey={(r) => r.doc_id}
            onRowClick={(r) => navigate(`/${kind}/${encodeURIComponent(r.doc_id)}`)}
            initialSort={{ id: "saved_at", dir: "desc" }}
            empty={<StateView kind="empty" detail={`저장된 ${TITLE[kind]}이 없습니다.`} />}
          />
        )}
      </Query>
    </div>
  );
}

function rejected(error: unknown): FieldIssue[] {
  if (error instanceof ApiError && error.body && typeof error.body === "object" && "errors" in error.body) {
    return (error.body as SaveRejected).errors;
  }
  if (error instanceof ApiError) return [{ path: "/", message: `${error.code}: ${error.message}` }];
  return [{ path: "/", message: String(error) }];
}

function unchangedIssues(issues: FieldIssue[], previous: unknown, next: unknown) {
  return issues.filter(({ path }) => path && path !== "/" &&
    JSON.stringify(getIn(previous, path)) === JSON.stringify(getIn(next, path)));
}

export function EnvironmentEditorPage() {
  const { id } = useRouteParams();
  const isNew = id === undefined;
  const canWrite = useCanWriteDocuments();
  const revs = useDocRevisions("environments", id ?? null);
  const latest = revs.data?.items.at(-1)?.revision ?? null;
  const current = useEnvironmentRevision(id ?? null, latest);
  const save = useSaveEnvironment();
  const navigate = useNavigate();
  const location = useLocation();
  const [doc, setDoc] = useState<EnvironmentDoc | null>(isNew ? newEnvironment() : null);
  const editor = useEditorStatus(doc, isNew);
  const fields = useRef<HTMLFieldSetElement>(null);
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  const [serverWarnings, setServerWarnings] = useState<FieldIssue[]>(() => location.state?.saveWarnings ?? []);
  const [savedRev, setSavedRev] = useState<number | null>(null);

  useEffect(() => {
    if (!isNew && current.data && !doc) {
      setDoc(current.data.document);
      setSavedRev(current.data.meta.revision);
    }
  }, [current.data, doc, isNew]);

  const onSave = () => {
    if (!canWrite || !doc || !fields.current || editor.localIssues.length) return;
    const invalid = [...validateId(doc.environment_id, "/environment_id"), ...validateId(doc.target.target_ref, "/target/target_ref")];
    if (!doc.target.engine.name) invalid.push({ path: "/target/engine/name", message: "사용할 엔진을 선택하세요." });
    const missing = [...invalid, ...missingRequiredInputs(fields.current).filter(issue => !invalid.some(i => i.path === issue.path))];
    if (missing.length) {
      setIssues(missing);
      return;
    }
    save.mutate(doc, {
      onSuccess: (res) => {
        setIssues([]);
        setServerWarnings(res.warnings);
        setSavedRev(res.saved.meta.revision);
        setDoc(res.saved.document);
        editor.markSaved(res.saved.document);
        if (isNew) navigate(`/environments/${encodeURIComponent(res.saved.meta.doc_id)}`, { replace: true, state: { saveWarnings: res.warnings } });
      },
      onError: (e) => setIssues(rejected(e)),
    });
  };

  if (isNew && !canWrite) return <StateView kind="forbidden" />;
  if (!isNew && (revs.isError || current.isError)) return <InputLoadError retry={() => { void revs.refetch(); void current.refetch(); }} />;
  if (!isNew && revs.isSuccess && latest === null) return <StateView kind="empty" detail="저장된 환경 버전이 없습니다." />;
  if (!doc) return <StateView kind="loading" />;
  const warnings = [...factWarnings(doc), ...serverWarnings.filter((w) => !factWarnings(doc).some((x) => x.path === w.path))];
  return (
    <div className={`page ${p.inputPage}`}>
      <EditorIntro kind="환경" isNew={isNew} context={[releaseName(doc.target.engine), doc.target.model.id || "모델 미입력"]} />
      {canWrite && <EditorSaveBar onSave={onSave} pending={save.isPending} failed={save.isError} dirty={editor.dirty} issues={[...issues, ...editor.localIssues]} localError={editor.localIssues.length > 0} savedRev={savedRev} />}
      <InputIssueSummary issues={[...issues, ...editor.localIssues]} />
      {canWrite && <PreparationGroup title="저장 후 확인할 내용" note="묶음 발급에 필요한 환경 값은 환경 버전에서 확인하세요." issues={serverWarnings} open />}
      <fieldset ref={fields} className={p.editorFields} disabled={!canWrite || save.isPending} aria-label="환경 입력">
        <EnvironmentForm doc={doc} setDoc={(d) => { setDoc(d); setIssues(old => unchangedIssues(old, doc, d)); }} issues={[...issues, ...editor.localIssues]} warnings={warnings} isNew={isNew} onLocalIssue={editor.reportIssue} />
      </fieldset>
      {!isNew && id && <History kind="environments" id={id} />}
    </div>
  );
}

export function PolicyEditorPage() {
  const { id } = useRouteParams();
  const isNew = id === undefined;
  const canWrite = useCanWriteDocuments();
  const revs = useDocRevisions("policies", id ?? null);
  const latest = revs.data?.items.at(-1)?.revision ?? null;
  const current = usePolicyRevision(id ?? null, latest);
  const save = useSavePolicy();
  const confirm = useConfirmPolicy(id ?? "");
  const navigate = useNavigate();
  const location = useLocation();
  const [doc, setDoc] = useState<PolicyDoc | null>(isNew ? newPolicy() : null);
  const editor = useEditorStatus(doc, isNew);
  const fields = useRef<HTMLFieldSetElement>(null);
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  const [savedRev, setSavedRev] = useState<number | null>(null);
  const [serverWarnings, setServerWarnings] = useState<FieldIssue[]>(() => location.state?.saveWarnings ?? []);
  const approve = async (revision: number, allowUnverified: boolean) => {
    const { saved, warnings }: PolicySaved = await confirm.mutateAsync({ revision, allow_unverified_update: allowUnverified });
    const draft: PolicyDoc = { ...saved.document, status: "DRAFT" };
    setDoc(draft);
    editor.markSaved(draft);
    setSavedRev(saved.meta.revision);
    setServerWarnings(warnings);
    setIssues([]);
  };

  useEffect(() => {
    if (!isNew && current.data && !doc) {
      // 확정·예시 버전을 고쳐도 새 버전은 DRAFT로 저장된다.
      setDoc({ ...current.data.document, status: "DRAFT" });
      setSavedRev(current.data.meta.revision);
    }
  }, [current.data, doc, isNew]);

  const onSave = () => {
    if (!canWrite || confirm.isPending || !doc || !fields.current || editor.localIssues.length) return;
    const invalid = validateId(doc.policy_id, "/policy_id");
    if (!doc.environment_ref) invalid.push(...validateId(doc.target_ref, "/target_ref"));
    const missing = [...invalid, ...missingRequiredInputs(fields.current).filter(issue => !invalid.some(i => i.path === issue.path))];
    if (missing.length) {
      setIssues(missing);
      return;
    }
    save.mutate(isNew ? doc : { ...doc, policy_version: nextPolicyVersion(doc.policy_version) }, {
      onSuccess: (res) => {
        setIssues([]);
        setServerWarnings(res.warnings);
        setSavedRev(res.saved.meta.revision);
        setDoc(res.saved.document);
        editor.markSaved(res.saved.document);
        if (isNew) navigate(`/policies/${encodeURIComponent(res.saved.meta.doc_id)}`, { replace: true, state: { saveWarnings: res.warnings } });
      },
      onError: (e) => setIssues(rejected(e)),
    });
  };

  if (isNew && !canWrite) return <StateView kind="forbidden" />;
  if (!isNew && (revs.isError || current.isError)) return <InputLoadError retry={() => { void revs.refetch(); void current.refetch(); }} />;
  if (!isNew && revs.isSuccess && latest === null) return <StateView kind="empty" detail="저장된 정책 버전이 없습니다." />;
  if (!doc) return <StateView kind="loading" />;
  return (
    <div className={`page ${p.inputPage}`}>
      <EditorIntro kind="정책" isNew={isNew} context={[doc.policy_id || "새 정책", doc.environment_ref ? `${doc.environment_ref.id} · Rev. ${doc.environment_ref.revision}` : "기준 환경 미선택"]} />
      {canWrite && <EditorSaveBar onSave={onSave} pending={save.isPending} failed={save.isError} dirty={editor.dirty} issues={[...issues, ...editor.localIssues]} localError={confirm.isPending || editor.localIssues.length > 0} savedRev={savedRev} />}
      <InputIssueSummary issues={[...issues, ...editor.localIssues]} />
      {canWrite && <PreparationGroup title="저장 후 확인할 내용" note="묶음 발급에 필요한 환경 값은 환경 버전에서 확인하세요." issues={serverWarnings} open />}
      {serverWarnings.length > 0 && <div className="notice">저장했지만 실행 준비는 완료되지 않았습니다. 입력 연결·준비 상태에서 부족한 값을 확인하세요.</div>}
      <fieldset ref={fields} className={p.editorFields} disabled={!canWrite || save.isPending || confirm.isPending} aria-label="정책 입력">
        <PolicyForm initialDoc={current.data?.document} canPreview={canWrite} doc={doc} setDoc={(d) => { setDoc(d); setIssues(old => unchangedIssues(old, doc, d)); }} issues={[...issues, ...editor.localIssues]} warnings={serverWarnings} isNew={isNew} onLocalIssue={editor.reportIssue} />
      </fieldset>
      {!isNew && id && latest !== null && current.data && (
        <ConfirmPolicy key={`${id}:${latest}`} revision={latest} canWrite={canWrite} stored={current.data.document} edited={doc} onConfirm={approve} pending={save.isPending || confirm.isPending} />
      )}
      {!isNew && id && <History kind="policies" id={id} />}
      {!isNew && id && <BundleExport canIssue={canWrite} policyId={id} revisions={revs.data?.items ?? []} />}
    </div>
  );
}

function InputLoadError({ retry }: { retry: () => void }) {
  return <div className={`page ${p.inputPage}`}><StateView kind="error" detail="저장된 입력을 불러오지 못했습니다. 연결 상태와 문서 접근 권한을 확인하세요." /><button type="button" className="btn" onClick={retry}>다시 불러오기</button></div>;
}

/** 저장된 최신 DRAFT 버전을 승인한다. 승인은 그 내용 그대로 새 CONFIRMED 버전을 만든다. */
function ConfirmPolicy({ revision, canWrite, stored, edited, onConfirm, pending }: {
  revision: number; canWrite: boolean; stored: PolicyDoc; edited: PolicyDoc;
  onConfirm: (revision: number, allowUnverified: boolean) => Promise<void>; pending: boolean;
}) {
  const auth = useAuth();
  const [denied, setDenied] = useState(false);
  const [allowUnverified, setAllowUnverified] = useState(false);
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  if (stored.status === "CONFIRMED") {
    return (
      <section className="card card-pad stack">
        <h2>정책 승인</h2>
        <span className="small">
          Rev. {revision} 승인됨 · {stored.approval?.approval_ref} · {stored.approval?.approved_by} · <Time iso={stored.approval?.approved_at ?? null} />
        </span>
      </section>
    );
  }
  if (!canWrite) return null;
  const dirty = JSON.stringify({ ...edited, status: "DRAFT" }) !== JSON.stringify(stored);
  const submit = async () => {
    setIssues([]);
    setDenied(false);
    try {
      await onConfirm(revision, allowUnverified);
    } catch (error) {
      if (stored.status === "DRAFT" && error instanceof ApiError && error.status === 409 && error.code === "UPDATE_VERIFICATION_FAIL") {
        setDenied(true);
        return;
      }
      setIssues(rejected(error));
    }
  };
  return (
    <section className="card card-pad stack">
      <h2>정책 승인</h2>
      <div className="small muted">{stored.policy_id} · 버전 {revision} · 초안</div>
      <div className="row wrap">
        <label className="small"><input type="checkbox" checked={allowUnverified} onChange={(e) => setAllowUnverified(e.target.checked)} /> 미검증 버전 승인 허용</label>
        <button type="button" className="btn btn-primary" disabled={dirty || pending} onClick={submit}>
          정책 승인하기
        </button>
        {auth.status === "signed_in" && stored.status === "DRAFT" && (
          <RiskReview policyId={stored.policy_id} revision={revision} disabled={dirty || pending} />
        )}
      </div>
      {dirty && <span className="small muted">바뀐 내용을 먼저 저장해야 승인할 수 있습니다.</span>}
      {denied && !dirty && <div role="alert" className="stack" style={{ padding: 18, borderRadius: 10, background: "var(--warn-soft)", gap: 6 }}>
        <strong style={{ fontSize: 19 }}>승인 거부 · 정책 초안 유지</strong>
        <span>{stored.environment_ref?.id} 환경에서 검증에 실패했습니다. 보고서에서 원인을 확인하세요.</span>
        <Link to="/update/results">검증 결과 목록 보기</Link>
        <details className="small muted">
          <summary>거부 기록 상세</summary>
          <p>HTTP 409 · UPDATE_VERIFICATION_FAIL</p>
        </details>
      </div>}
      {issues.map((i, k) => (
        <span key={k} className="small" style={{ color: "var(--error)" }}>
          {i.path}: {i.message}
        </span>
      ))}
    </section>
  );
}

function PolicyDiffValue({ value }: { value: unknown }) {
  if (value === null || typeof value !== "object") return <AnyValue v={value} />;
  const entries = Object.entries(value);
  if (!entries.length) return <code>{JSON.stringify(value)}</code>;
  return <details className={p.diffValue}>
    <summary>
      <span className={p.diffValuePreview}>
        {entries.map(([key, item]) => <span key={key}>
          <strong>{key}</strong>{": "}{item !== null && typeof item === "object"
            ? Array.isArray(item) ? `목록 ${item.length}개` : `항목 ${Object.keys(item).length}개`
            : <AnyValue v={item} />}
        </span>)}
      </span>
      <span>JSON 원문</span>
    </summary>
    <pre>{JSON.stringify(value, null, 2)}</pre>
  </details>;
}

function History({ kind, id }: { kind: DocKind; id: string }) {
  const revs = useDocRevisions(kind, id);
  const items = revs.data?.items ?? [];
  const [from, setFrom] = useState<number | null>(null);
  const [to, setTo] = useState<number | null>(null);
  useEffect(() => {
    if (items.length >= 2) {
      setFrom(items[items.length - 2].revision);
      setTo(items[items.length - 1].revision);
    }
  }, [items.length]); // eslint-disable-line react-hooks/exhaustive-deps
  const diff = useDocDiff(kind, id, from, to);
  const diffValue = (value: unknown) => kind === "policies" ? <PolicyDiffValue value={value} /> : <AnyValue v={value} />;
  return (
    <section className="card card-pad stack">
      <h2>변경 이력</h2>
      <DataTable
        columns={[
          { id: "revision", header: "개정 번호", cell: (r) => r.revision, sort: (r) => r.revision },
          { id: "status", header: "상태", cell: (r) => <EnumBadge table={DOC_STATUS} value={r.status} /> },
          { id: "label", header: "정책 버전", cell: (r) => <Value v={r.label} mono />, hidden: kind === "environments" },
          { id: "saved_at", header: "저장 시각", cell: (r) => <Time iso={r.saved_at} />, sort: (r) => r.saved_at },
          { id: "sha", header: "SHA-256", cell: (r) => <Short value={r.sha256} n={16} /> },
        ]}
        rows={items}
        rowKey={(r) => String(r.revision)}
        initialSort={{ id: "revision", dir: "desc" }}
      />
      {items.length < 2 ? (
        <span className="small muted">이전 버전이 없습니다.</span>
      ) : (
        <div className="stack">
          <div className="row small">
            차이 보기
            <select className="select" value={from ?? ""} onChange={(e) => setFrom(Number(e.target.value))} aria-label="이전 버전">
              {items.map((r) => (
                <option key={r.revision} value={r.revision}>
                  Rev. {r.revision}
                </option>
              ))}
            </select>
            →
            <select className="select" value={to ?? ""} onChange={(e) => setTo(Number(e.target.value))} aria-label="이후 버전">
              {items.map((r) => (
                <option key={r.revision} value={r.revision}>
                  Rev. {r.revision}
                </option>
              ))}
            </select>
          </div>
          {from === to ? (
            <span className="small muted">같은 버전입니다.</span>
          ) : (
            <Query q={diff}>
              {(d) => (
                <DataTable
                  columns={[
                    { id: "path", header: "필드", cell: (e) => <span className="mono">{e.path}</span>, sort: (e) => e.path },
                    {
                      id: "change",
                      header: "변경",
                      cell: (e) => (
                        <span className={e.change === "added" ? p.diffAdded : e.change === "removed" ? p.diffRemoved : undefined}>
                          {e.change === "added" ? "추가" : e.change === "removed" ? "삭제" : "변경"}
                        </span>
                      ),
                    },
                    { id: "before", header: `Rev. ${from}`, cell: (e) => (e.change === "added" ? <span className="muted">(없음)</span> : diffValue(e.before)) },
                    { id: "after", header: `Rev. ${to}`, cell: (e) => (e.change === "removed" ? <span className="muted">(없음)</span> : diffValue(e.after)) },
                  ]}
                  rows={d.entries}
                  rowKey={(e) => e.path}
                  pageParam="page_diff"
                  empty={<span className="muted">차이가 없습니다</span>}
                />
              )}
            </Query>
          )}
        </div>
      )}
    </section>
  );
}
