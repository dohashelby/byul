import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate, useParams as useRouteParams } from "react-router-dom";
import { ArrowRight, ChevronRight, Plus } from "lucide-react";
import { useQueries } from "@tanstack/react-query";
import { Ranking, Split, counts } from "../components/Insights";
import { ApiError, getJson } from "../api/client";
import {
  useInputCatalog,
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
import type { EnvironmentRevision, EnvironmentDoc, FieldIssue, PolicyDoc, SaveRejected } from "../api/types";
import { EnumBadge } from "../components/Badges";
import { getIn } from "../components/Form";
import { DataTable } from "../components/DataTable";
import { PageHead, Query, SearchField, StateView } from "../components/Misc";
import { AnyValue, Short, Time, Value } from "../components/Value";
import { explainInputIssue, validateId } from "../lib/inputUx";
import { DOC_STATUS, ENGINE_NAME } from "../lib/labels";
import { environmentProgress, EnvironmentForm, PolicyForm, factWarnings, newEnvironment, newPolicy, nextPolicyVersion } from "./forms";
import p from "./pages.module.css";
import { BundleExport } from "./BundleExport";
import { EditorIntro, EditorSaveBar, InputIssueSummary, useEditorStatus } from "../components/InputEditor";

const TITLE: Record<DocKind, string> = { environments: "환경", policies: "정책" };

export function DocListPage({ kind }: { kind: DocKind }) {
  const q = useDocList(kind);
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const keyword = search.trim().toLowerCase();
  const [status, setStatus] = useState("");
  const [engine, setEngine] = useState("");
  const catalog = useInputCatalog();
  const all = q.data?.items ?? [];
  const env = kind === "environments";
  // 목록 응답에는 판본 메타만 있다. 편집기와 같은 캐시를 사용하고 한 번에 6개씩 읽는다.
  const [limit, setLimit] = useState(6);
  const revisions = useQueries({ queries: (env ? all.slice(0, limit) : []).map(row => ({
    queryKey: [kind, "revision", row.doc_id, row.revision],
    queryFn: () => getJson<EnvironmentRevision>(`/api/environments/${encodeURIComponent(row.doc_id)}/revisions/${row.revision}`),
    staleTime: 60_000,
  })) });
  const waiting = revisions.some(r => r.isPending);
  useEffect(() => {
    if (env && !waiting && limit < all.length) setLimit(n => n + 6);
  }, [env, waiting, limit, all.length]);
  const details = new Map(all.map((item, index) => [item.doc_id, revisions[index]]));
  const nameOf = (id: string) => details.get(id)?.data?.document.target.engine.name;
  const engines = counts(all.flatMap(r => nameOf(r.doc_id) ?? []), key => key);
  const known = revisions.filter(r => !!r.data).length;
  const rows = all.filter(row => (!status || row.status === status) && (!engine || nameOf(row.doc_id) === engine) &&
    [row.doc_id, row.target_ref].some(value => value?.toLowerCase().includes(keyword)));
  const recent = [...all].sort((a, b) => Date.parse(b.saved_at) - Date.parse(a.saved_at)).slice(0, 3);
  const states = counts(all, r => r.status);
  return (
    <div className={`page ${p.documents}`}>
      <PageHead title={`${TITLE[kind]} 목록`}>
        <Link className="btn btn-primary" to={`/${kind}/new`}>
          <Plus size={17} aria-hidden /> 새 {TITLE[kind]}
        </Link>
      </PageHead>
      <p className="notice">{kind === "environments" ? "검증할 환경을 등록하거나 기존 환경을 선택해 판본을 관리하세요." : "기준 환경에 맞춰 정책을 작성하고 저장한 판본을 승인하세요."}</p>
      <Query q={q}>
        {(data) => (
          <>
          {!!all.length && <Split>
            <div className="card card-pad stack">
              <h3>{env ? "등록 환경" : "등록 정책"} {all.length}개</h3>
              <Ranking unit="개" data={states.map(([key, value]) => ({
                label: DOC_STATUS[key]?.label ?? key, value, active: status === key,
                tone: key === "CONFIRMED" ? "green" : key === "DRAFT" ? "blue" : "gray",
                select: () => setStatus(status === key ? "" : key),
              }))} />
              {env && <>
                <h3>엔진별 환경 <span className="small muted">{known}/{all.length}개 확인</span></h3>
                <Ranking unit="개" empty={waiting ? "판본 조회 중…" : "엔진 정보가 없습니다."} data={engines.map(([key, value]) => ({
                  label: ENGINE_NAME[key] ?? key, value, active: engine === key, select: () => setEngine(engine === key ? "" : key),
                }))} />
                {revisions.some(r => r.isError) && <span className="small muted">조회 실패한 판본은 엔진 집계에서 제외됩니다.</span>}
              </>}
            </div>
            <div className="card card-pad stack">
              <h3>최근 수정한 {TITLE[kind]}</h3>
              {recent.map(item => <Link key={item.doc_id} className={p.recentDoc} to={`/${kind}/${encodeURIComponent(item.doc_id)}`}>
                <span><strong>{item.doc_id}</strong><small>판본 {item.revision} · <Time iso={item.saved_at} /></small></span><ChevronRight size={17} />
              </Link>)}
            </div>
          </Split>}
          <DataTable
            toolbar={<>
              <SearchField label={`${TITLE[kind]} 검색`} placeholder={`${TITLE[kind]} ID 또는 대상 ID 검색`} value={search} onChange={setSearch} />
              <select className="select" aria-label="문서 상태" value={status} onChange={e => setStatus(e.target.value)}>
                <option value="">모든 상태</option>{states.map(([key]) => <option key={key} value={key}>{DOC_STATUS[key]?.label ?? key}</option>)}
              </select>
              {env && <select className="select" aria-label="엔진 필터" value={engine} onChange={e => setEngine(e.target.value)}>
                <option value="">모든 엔진</option>{engines.map(([key]) => <option key={key} value={key}>{ENGINE_NAME[key] ?? key}</option>)}
              </select>}
              <span className="muted small" role="status">{rows.length}개</span>
            </>}
            columns={[
              { id: "doc_id", header: `${TITLE[kind]} ID`, cell: (r) => <strong className={p.documentId}>{r.doc_id} <ChevronRight size={15} aria-hidden /></strong>, sort: (r) => r.doc_id },
              ...(env ? [{ id: "engine", header: "엔진", cell: (r: typeof data.items[number]) => {
                const key = nameOf(r.doc_id);
                return key ? ENGINE_NAME[key] ?? key : details.get(r.doc_id)?.isError ? "조회 실패" : details.get(r.doc_id)?.data ? "미입력" : "조회 중";
              } }, { id: "progress", header: "세부 입력", cell: (r: typeof data.items[number]) => {
                const revision = details.get(r.doc_id);
                if (!revision?.data) return revision?.isError ? "조회 실패" : "조회 중";
                const {done, total} = environmentProgress(revision.data.document, catalog.data);
                return <span className={p.listProgress}><progress value={done} max={total || 1} aria-label={r.doc_id + " 세부 입력"} /> {done}/{total}</span>;
              } }] : []),
              { id: "target", header: "대상 ID", cell: (r) => <Value v={r.target_ref} />, sort: (r) => r.target_ref },
              { id: "revision", header: "최신 판본", numeric: true, cell: (r) => `판본 ${r.revision}`, sort: (r) => r.revision },
              ...(kind === "policies" ? [{ id: "label", header: "정책 버전", cell: (r: typeof data.items[number]) => <Value v={r.label} mono /> }] : []),
              { id: "status", header: "상태", cell: (r) => <EnumBadge table={DOC_STATUS} value={r.status} />, sort: (r) => r.status },
              { id: "saved_at", header: "수정 시각", cell: (r) => <Time iso={r.saved_at} />, sort: (r) => r.saved_at },
              { id: "sha", header: "정규 해시", cell: (r) => <Short value={r.sha256} />, hidden: true },
            ]}
            rows={rows}
            rowKey={(r) => r.doc_id}
            onRowClick={(r) => navigate(`/${kind}/${encodeURIComponent(r.doc_id)}`)}
            initialSort={{ id: "saved_at", dir: "desc" }}
            empty={<div className="card-pad">{keyword || status || engine ? "검색 결과가 없습니다. 검색어와 필터를 확인하세요." : `저장된 ${TITLE[kind]}이 없습니다. 위에서 새 ${TITLE[kind]}을 등록하세요.`}</div>}
          />
          </>
        )}
      </Query>
    </div>
  );
}

function rejected(error: unknown): FieldIssue[] {
  if (error instanceof ApiError && error.body && typeof error.body === "object" && "errors" in error.body) {
    const errors = (error.body as SaveRejected).errors;
    if (Array.isArray(errors) && errors.length) return errors.map(explainInputIssue);
  }
  if (error instanceof ApiError) return [{ path: "/", message: `${error.code}: ${error.message}` }];
  return [{ path: "/", message: "서버에 연결하지 못했습니다. 연결을 확인한 뒤 다시 저장하세요." }];
}

// 한 필드를 고쳐도 다른 필드의 서버 오류는 유지한다.
function unchangedIssues(issues: FieldIssue[], previous: unknown, next: unknown) {
  return issues.filter(({ path }) => path && path !== "/" &&
    JSON.stringify(getIn(previous, path)) === JSON.stringify(getIn(next, path)));
}

export function EnvironmentEditorPage() {
  const { id } = useRouteParams();
  const isNew = id === undefined;
  const revs = useDocRevisions("environments", id ?? null);
  const latest = revs.data?.items.at(-1)?.revision ?? null;
  const current = useEnvironmentRevision(id ?? null, latest);
  const save = useSaveEnvironment();
  const navigate = useNavigate();
  const [doc, setDoc] = useState<EnvironmentDoc | null>(isNew ? newEnvironment() : null);
  const editor = useEditorStatus(doc, isNew);
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  const [serverWarnings, setServerWarnings] = useState<FieldIssue[]>([]);
  const [savedRev, setSavedRev] = useState<number | null>(null);

  useEffect(() => {
    if (!isNew && current.data && !doc) {
      setDoc(current.data.document);
      setSavedRev(current.data.meta.revision);
    }
  }, [current.data, doc, isNew]);

  const onSave = () => {
    if (!doc || editor.localIssues.length || save.isPending) return;
    const invalid = [...validateId(doc.environment_id, "/environment_id"), ...validateId(doc.target.target_ref, "/target/target_ref")];
    if (!doc.target.engine.name) invalid.push({ path: "/target/engine/name", message: "사용할 엔진을 선택하세요." });
    if (invalid.length) {
      setIssues(invalid);
      return;
    }
    save.mutate(doc, {
      onSuccess: (res) => {
        setIssues([]);
        setServerWarnings(res.warnings);
        setSavedRev(res.saved.meta.revision);
        setDoc(res.saved.document);
        editor.markSaved(res.saved.document);
        if (isNew) navigate(`/environments/${encodeURIComponent(res.saved.meta.doc_id)}`, { replace: true });
      },
      onError: (e) => setIssues(rejected(e)),
    });
  };

  if (!isNew && (revs.isError || current.isError)) return <InputLoadError retry={() => { void revs.refetch(); if (latest !== null) void current.refetch(); }} />;
  if (!isNew && revs.isSuccess && latest === null) return <StateView kind="empty" detail="저장된 환경 판본이 없습니다." />;
  if (!doc) return <StateView kind="loading" />;
  const saved = revs.data?.items.find((rev) => rev.revision === savedRev);
  const facts = factWarnings(doc);
  const warnings = [...facts, ...serverWarnings.filter((w) => !facts.some((x) => x.path === w.path))];
  return (
    <div className={`page ${p.inputPage}`}>
      <EditorIntro kind="환경" isNew={isNew} next={!editor.dirty && !save.isPending && saved && (
        <Link to="/policies/new" state={{ environmentRef: { id, revision: saved.revision, sha256: saved.sha256 } }}>
          정책 작성 <ArrowRight size={15} aria-hidden />
        </Link>
      )}>
        <EditorSaveBar onSave={onSave} pending={save.isPending} failed={save.isError} dirty={editor.dirty} issues={[...issues, ...editor.localIssues]}
          localError={editor.localIssues.length > 0} savedRev={savedRev} />
      </EditorIntro>
      <InputIssueSummary issues={[...issues, ...editor.localIssues]} />
      <fieldset className={p.editorFields} disabled={save.isPending} aria-label="환경 입력">
        <EnvironmentForm doc={doc} setDoc={(d) => { setDoc(d); setIssues((old) => unchangedIssues(old, doc, d)); }} issues={[...issues, ...editor.localIssues]} warnings={warnings} isNew={isNew} onLocalIssue={editor.reportIssue} />
      </fieldset>
      {!isNew && id && <History kind="environments" id={id} />}
    </div>
  );
}

export function PolicyEditorPage() {
  const { id } = useRouteParams();
  const { state } = useLocation();
  const isNew = id === undefined;
  const revs = useDocRevisions("policies", id ?? null);
  const latest = revs.data?.items.at(-1)?.revision ?? null;
  const current = usePolicyRevision(id ?? null, latest);
  const save = useSavePolicy();
  const navigate = useNavigate();
  const [doc, setDoc] = useState<PolicyDoc | null>(() => {
    if (!isNew) return null;
    const draft = newPolicy();
    if (state?.environmentRef) draft.environment_ref = state.environmentRef;
    return draft;
  });
  const editor = useEditorStatus(doc, isNew);
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  const [savedRev, setSavedRev] = useState<number | null>(null);
  const [serverWarnings, setServerWarnings] = useState<FieldIssue[]>([]);

  useEffect(() => {
    if (!isNew && current.data && !doc) {
      // 확정·예시 판본을 고쳐도 새 판본은 DRAFT로 저장된다.
      setDoc({ ...current.data.document, status: "DRAFT" });
      setSavedRev(current.data.meta.revision);
    }
  }, [current.data, doc, isNew]);

  const onSave = () => {
    if (!doc || editor.localIssues.length || save.isPending) return;
    const invalid = validateId(doc.policy_id, "/policy_id");
    if (!doc.environment_ref) invalid.push(...validateId(doc.target_ref, "/target_ref"));
    if (invalid.length) {
      setIssues(invalid);
      return;
    }
    save.mutate(isNew ? doc : { ...doc, policy_version: nextPolicyVersion(doc.policy_version) }, {
      onSuccess: (res) => {
        setIssues([]);
        setServerWarnings(res.warnings);
        setSavedRev(res.saved.meta.revision);
        setDoc(res.saved.document);
        editor.markSaved(res.saved.document);
        if (isNew) navigate(`/policies/${encodeURIComponent(res.saved.meta.doc_id)}`, { replace: true });
      },
      onError: (e) => setIssues(rejected(e)),
    });
  };

  if (!isNew && (revs.isError || current.isError)) return <InputLoadError retry={() => { void revs.refetch(); if (latest !== null) void current.refetch(); }} />;
  if (!isNew && revs.isSuccess && latest === null) return <StateView kind="empty" detail="저장된 정책 판본이 없습니다." />;
  if (!doc) return <StateView kind="loading" />;
  return (
    <div className={`page ${p.inputPage}`}>
      <EditorIntro kind="정책" isNew={isNew} next={!editor.dirty && !save.isPending && savedRev !== null && (
        <Link to="/update/execute" state={{ policy: { id, revision: savedRev } }}>
          검증 준비 <ArrowRight size={15} aria-hidden />
        </Link>
      )}>
        <EditorSaveBar onSave={onSave} pending={save.isPending} failed={save.isError} dirty={editor.dirty} issues={[...issues, ...editor.localIssues]}
          localError={editor.localIssues.length > 0} savedRev={savedRev} />
      </EditorIntro>
      <InputIssueSummary issues={[...issues, ...editor.localIssues]} />
      {serverWarnings.length > 0 && <div className="notice">저장했지만 실행 준비는 완료되지 않았습니다. 입력 연결·준비 상태에서 부족한 값을 확인하세요.</div>}
      <fieldset className={p.editorFields} disabled={save.isPending} aria-label="정책 입력">
        <PolicyForm initialDoc={current.data?.document} doc={doc} setDoc={(d) => { setDoc(d); setIssues((old) => unchangedIssues(old, doc, d)); }} issues={[...issues, ...editor.localIssues]} warnings={serverWarnings} isNew={isNew} onLocalIssue={editor.reportIssue} />
      </fieldset>
      {!isNew && id && latest !== null && current.data && (
        <ConfirmPolicy id={id} revision={latest} stored={current.data.document} edited={doc} onConfirmed={(d) => setDoc({ ...d, status: "DRAFT" })} />
      )}
      {!isNew && id && <History kind="policies" id={id} />}
      {!isNew && id && <BundleExport policyId={id} revisions={revs.data?.items ?? []} />}
    </div>
  );
}

function InputLoadError({ retry }: { retry: () => void }) {
  return <div className={`page ${p.inputPage}`}><StateView kind="error" detail="저장된 입력을 불러오지 못했습니다. 연결 상태와 문서 접근 권한을 확인하세요." /><button type="button" className="btn" onClick={retry}>다시 불러오기</button></div>;
}

/** 저장된 최신 DRAFT 판본을 승인한다. 승인은 그 내용 그대로 새 CONFIRMED 판본을 만든다. */
function ConfirmPolicy({ id, revision, stored, edited, onConfirmed }: { id: string; revision: number; stored: PolicyDoc; edited: PolicyDoc; onConfirmed: (d: PolicyDoc) => void }) {
  const confirm = useConfirmPolicy(id);
  const [approvedBy, setApprovedBy] = useState("");
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  if (stored.status === "CONFIRMED") {
    return (
      <section className="card card-pad stack">
        <h2>판본 승인</h2>
        <span className="small">
          판본 {revision} 승인됨 · {stored.approval?.approval_ref} · {stored.approval?.approved_by} · <Time iso={stored.approval?.approved_at ?? null} />
        </span>
      </section>
    );
  }
  const dirty = JSON.stringify({ ...edited, status: "DRAFT" }) !== JSON.stringify(stored);
  const onConfirm = () =>
    confirm.mutate(
      { revision, approved_by: approvedBy.trim() },
      {
        onSuccess: (res) => {
          setIssues([]);
          onConfirmed(res.saved.document);
        },
        onError: (e) => setIssues(rejected(e)),
      },
    );
  return (
    <section className="card card-pad stack">
      <h2>판본 승인</h2>
      <div className="small muted">저장된 판본 {revision}을 그대로 승인합니다. 승인 번호와 시각은 자동으로 기록합니다. 자기 신고 기록이며 서명이 아닙니다.</div>
      <div className="row wrap">
        <label className="small">
          <span className={p.req}>승인자</span>
          <input className="input" value={approvedBy} onChange={(e) => setApprovedBy(e.target.value)} />
        </label>
        <button type="button" className="btn" disabled={dirty || !approvedBy.trim() || confirm.isPending} onClick={onConfirm}>
          이 판본 승인
        </button>
      </div>
      {dirty && <span className="small muted">바뀐 내용을 먼저 저장해야 승인할 수 있습니다.</span>}
      {issues.map((i, k) => (
        <span key={k} className="small" style={{ color: "var(--error)" }}>
          {i.path}: {i.message}
        </span>
      ))}
    </section>
  );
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
  const latest = items.at(-1);
  return (
    <section className="card card-pad stack" id="history" tabIndex={-1}>
      <div className="row wrap">
        <h2 className="grow">판본 이력</h2>
        {latest && (kind === "environments"
          ? <Link className="btn" to="/policies/new" state={{ environmentRef: { id, revision: latest.revision, sha256: latest.sha256 } }}>최신 판본으로 정책 작성</Link>
          : <Link className="btn" to="/update/execute" state={{ policy: { id, revision: latest.revision } }}>검증 대상 선택</Link>)}
      </div>
      <DataTable
        columns={[
          { id: "revision", header: "판본", numeric: true, cell: (r) => r.revision, sort: (r) => r.revision },
          { id: "status", header: "상태", cell: (r) => <EnumBadge table={DOC_STATUS} value={r.status} /> },
          { id: "label", header: "정책 버전", cell: (r) => <Value v={r.label} mono />, hidden: kind === "environments" },
          { id: "saved_at", header: "저장 시각", cell: (r) => <Time iso={r.saved_at} />, sort: (r) => r.saved_at },
          { id: "sha", header: "정규 해시", cell: (r) => <Short value={r.sha256} n={16} /> },
        ]}
        rows={items}
        rowKey={(r) => String(r.revision)}
        initialSort={{ id: "revision", dir: "desc" }}
      />
      {items.length < 2 ? (
        <span className="small muted">판본이 하나뿐이라 비교할 것이 없습니다.</span>
      ) : (
        <div className="stack">
          <div className="row wrap small">
            차이 보기
            <select className="select" value={from ?? ""} onChange={(e) => setFrom(Number(e.target.value))} aria-label="이전 판본">
              {items.map((r) => (
                <option key={r.revision} value={r.revision}>
                  판본 {r.revision}
                </option>
              ))}
            </select>
            →
            <select className="select" value={to ?? ""} onChange={(e) => setTo(Number(e.target.value))} aria-label="이후 판본">
              {items.map((r) => (
                <option key={r.revision} value={r.revision}>
                  판본 {r.revision}
                </option>
              ))}
            </select>
          </div>
          {from === to ? (
            <span className="small muted">같은 판본입니다.</span>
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
                    { id: "before", header: `판본 ${from}`, cell: (e) => (e.change === "added" ? <span className="muted">(없음)</span> : <AnyValue v={e.before} />) },
                    { id: "after", header: `판본 ${to}`, cell: (e) => (e.change === "removed" ? <span className="muted">(없음)</span> : <AnyValue v={e.after} />) },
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
