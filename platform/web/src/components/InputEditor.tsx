import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ArrowLeft, History } from "lucide-react";
import type { FieldIssue, InputCatalog } from "../api/types";
import { focusInputIssue, inputIssueLabel, openInputSection } from "../lib/inputUx";
import s from "./inputEditor.module.css";

export function missingRequiredInputs(fields: HTMLFieldSetElement): FieldIssue[] {
  const issues = new Map<string, FieldIssue>();
  const required = fields.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(
    'input[aria-required="true"], select[aria-required="true"], textarea[aria-required="true"]',
  );
  for (const field of required) {
    if (field.matches(":disabled")) continue;
    const container = field.closest<HTMLElement>("[data-field-path]");
    const path = container?.dataset.fieldPath;
    if (!path || field.value.trim() && (field.dataset.listInput !== "true" || /[^,\s]/.test(field.value))) continue;
    issues.set(path, { path, message: "필수 값을 입력하세요." });
  }
  const requiredChoices = fields.querySelectorAll<HTMLElement>('[data-required-choice][data-field-path]');
  for (const group of requiredChoices) {
    if (group.querySelector('[role="radio"][aria-checked="true"]')) continue;
    const path = group.dataset.fieldPath!;
    issues.set(path, { path, message: "필수 항목을 선택하세요." });
  }
  return [...issues.values()];
}

export function useEditorStatus(doc: unknown, isNew: boolean) {
  const signature = (value: unknown) => {
    if (!value || typeof value !== "object") return JSON.stringify(value);
    const snapshot = { ...value } as Record<string, unknown>;
    delete snapshot.created_at;
    delete snapshot.revision;
    if (snapshot.verification && typeof snapshot.verification === "object") snapshot.verification = { ...snapshot.verification, pack: undefined };
    return JSON.stringify(snapshot);
  };
  const [baseline, setBaseline] = useState<string | null>(() => isNew ? signature(doc) : null);
  const [localIssues, setLocalIssues] = useState<Record<string, string>>({});
  const dirty = baseline !== null && (signature(doc) !== baseline || Object.keys(localIssues).length > 0);
  useEffect(() => {
    if (!doc || baseline !== null) return;
    setBaseline(signature(doc));
  }, [doc, baseline]);
  useEffect(() => {
    if (!dirty) return;
    const prevent = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ""; };
    window.addEventListener("beforeunload", prevent);
    return () => window.removeEventListener("beforeunload", prevent);
  }, [dirty]);
  const reportIssue = useCallback((path: string, message: string | null) => setLocalIssues((current) => {
    const next = { ...current };
    if (message) next[path] = message;
    else delete next[path];
    return next;
  }), []);
  const markSaved = (saved: unknown) => { setBaseline(signature(saved)); setLocalIssues({}); };
  return { dirty, markSaved, reportIssue, localIssues: Object.entries(localIssues).map(([path, message]) => ({ path, message })) };
}

export function EditorIntro({ kind, isNew, children, next, context }:  { kind: "환경" | "정책"; isNew: boolean; children?: ReactNode; context?: string[]; next?: ReactNode }) {
  return <header className={s.hero}>
    <div className={s.heading}>
      <Link to={kind === "환경" ? "/environments" : "/policies"} aria-label={`${kind} 목록으로`}><ArrowLeft size={22} /></Link>
      <h1>{kind} {isNew ? "등록" : "편집"}</h1>
      {!isNew && <a href="#history" className={s.history}><History size={16} aria-hidden /> 판본 이력</a>}
      {context?.length ? <span className={s.next}>{context.filter(Boolean).join(" · ")}</span> : null}
      {next && <span className={s.next}>{next}</span>}
    </div>
    {children}
  </header>;
}

export function EditorSaveBar({ onSave, pending, dirty, issues, localError, savedRev, failed = false }: {
  onSave: () => void; pending: boolean; dirty: boolean; issues: FieldIssue[]; localError: boolean; savedRev: number | null; failed?: boolean;
}) {
  const state = pending ? "저장 중" : failed && issues.length ? "저장 실패 · 입력 확인 필요" : issues.length ? "저장 전 확인 필요" : dirty ? "미저장 변경 있음" : savedRev !== null ? "저장됨" : "아직 저장하지 않음";
  return <div className={s.saveBar}>
    <div className={s.saveInfo} role="status" aria-live="polite"><span className={s.status} data-tone={issues.length ? "error" : dirty ? "warn" : savedRev != null ? "ok" : "neutral"}>{state}</span>
      {savedRev !== null && !dirty && !issues.length && <span className={s.saveHint}>저장된 판본 {savedRev}</span>}
    </div>
    <button className={`btn btn-primary ${s.saveButton}`} aria-label={pending ? "저장 중" : "새 판본으로 저장 (DRAFT)"} type="button" onClick={onSave} disabled={pending || localError}>
      {pending ? "저장 중…" : issues.length ? "확인 후 다시 저장" : "초안 저장"}
    </button>
  </div>;
}

export function InputIssueSummary({ issues, title = "입력 내용을 확인해 주세요", catalog }: { issues: FieldIssue[]; title?: string; catalog?: InputCatalog }) {
  const summary = useRef<HTMLElement>(null);
  const hasIssues = issues.length > 0;
  useEffect(() => {
    if (hasIssues) summary.current?.scrollIntoView?.({ block: "nearest" });
  }, [hasIssues]);
  if (!hasIssues) return null;
  const hasFields = issues.some((issue) => issue.path && issue.path !== "/");
  return <section ref={summary} className={s.errorSummary} aria-label={title} role="alert">
    <strong>{title} <span>{issues.length}건</span></strong><p>{hasFields && "항목을 선택하면 입력 위치로 이동합니다. "}작성한 값은 유지됩니다.</p>
    <ul>{issues.map((issue, i) => <li key={`${issue.path}-${i}`}>{!issue.path || issue.path === "/" ? issue.message : <button type="button" onClick={() => focusInputIssue(issue.path, catalog)}><span>{inputIssueLabel(issue.path)}</span><span>{issue.message}</span><span aria-hidden="true">→</span></button>}</li>)}</ul>
  </section>;
}

type NavigationItem = { id: string; title: string; progress?: [number, number]; state?: string };

export function InputNavigation({ label, items, done, total, onNavigate, summary, missing, issues = 0 }: {
  summary?: string;
  missing?: { label: string; path: string }[];
  issues?: number;
  label: string;
  items: NavigationItem[];
  done: number;
  total: number;
  onNavigate?: (id: string) => void;
}) {
  const [current, setCurrent] = useState(items[0]?.id);
  const sections = items.map(item => item.id).join(" ");
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const ids = new Set(sections.split(" "));
    const nodes = Array.from(document.querySelectorAll<HTMLElement>("[id]")).filter(node => ids.has(node.id));
    const observer = new IntersectionObserver(() => {
      const top = nodes.filter(node => node.getClientRects().length && node.getBoundingClientRect().top <= window.innerHeight * .36 + 1).at(-1);
      setCurrent((top ?? nodes[0])?.id);
    }, { rootMargin: `0px 0px -${Math.round(window.innerHeight * .64)}px 0px` });
    nodes.forEach(node => observer.observe(node));
    return () => observer.disconnect();
  }, [sections]);
  return <aside className={s.navigation}>
    <div className={s.navHeading}>
      <strong>{label}</strong>
      <span>입력 확정 {done}/{total}</span>
    </div>
    <progress aria-label="세부 항목 입력 진행률" max={total} value={done} />
    <div className={s.navMeta}>
      {summary && <strong>{summary}</strong>}
      <span>남은 항목 {total - done}개 · 오류 {issues}건</span>
      <span>저장 후 검증 실행 화면에서 준비 상태를 확인하세요.</span>
      {!!missing?.length && <details><summary>미입력·확인 필요 항목 보기</summary>
        <div>{missing.map(({ label, path }) => <button type="button" key={path} onClick={() => {
          onNavigate?.(path);
          requestAnimationFrame(() => path.startsWith("req-") ? openInputSection(path) : focusInputIssue(path));
        }}>{label} →</button>)}</div>
      </details>}
    </div>
    <nav aria-label={label}>
      {items.map((item) => (
        <a key={item.id} aria-current={item.id === current ? "location" : undefined} href={`#${item.id}`} onClick={(event) => {
          event.preventDefault();
          onNavigate?.(item.id);
          if (document.getElementById(item.id)) openInputSection(item.id);
          else requestAnimationFrame(() => openInputSection(item.id));
        }}>
          <span className={s.navItem}>{item.title}
            {item.progress && item.progress[1] > 0 && <i aria-hidden><b style={{ width: `${100 * item.progress[0] / item.progress[1]}%` }} /></i>}
          </span>
          {item.state && <small>{item.state}</small>}
        </a>
      ))}
    </nav>
  </aside>;
}

export function PreparationGroup({ title, note, issues, catalog, open = false }: { title: string; note: string; issues: FieldIssue[]; catalog?: InputCatalog; open?: boolean }) {
  if (!issues.length) return null;
  return <details className={s.issueGroup} open={open}>
    <summary><span>{title}</span><span className={s.count}>{issues.length}건</span></summary><p>{note}</p>
    <ul>{issues.map((issue, i) => <li key={`${issue.path}-${i}`}><button type="button" onClick={() => focusInputIssue(issue.path, catalog)}><strong>{inputIssueLabel(issue.path)}</strong><span>{issue.message}</span></button></li>)}</ul>
  </details>;
}

export function StateCard({ label, title, children }: { label: string; title: ReactNode; children?: ReactNode }) {
  return <article className={s.stateCard}><span className={s.eyebrow}>{label}</span><strong>{title}</strong>{children && <div>{children}</div>}</article>;
}
