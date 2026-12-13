// 계약 문서를 JSON 그대로 편집하는 폼 부품. 경로는 JSON Pointer(서버 검증 오류와 같은 형식)다.
import { Children, cloneElement, isValidElement, useEffect, useId, useState, type ReactNode, type ReactElement } from "react";
import type { FieldIssue } from "../api/types";
import p from "../pages/pages.module.css";
import { fieldMessageId } from "../lib/inputUx";

export type Doc = Record<string, unknown>;

export function getIn(doc: unknown, path: string): unknown {
  let cur: unknown = doc;
  for (const key of path.split("/").filter(Boolean)) {
    if (cur == null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

export function setIn<T>(doc: T, path: string, value: unknown): T {
  const keys = path.split("/").filter(Boolean);
  const walk = (node: unknown, i: number): unknown => {
    if (i === keys.length) return value;
    const base = node != null && typeof node === "object" ? (Array.isArray(node) ? [...node] : { ...(node as object) }) : {};
    (base as Record<string, unknown>)[keys[i]] = walk((base as Record<string, unknown>)[keys[i]], i + 1);
    return base;
  };
  return walk(doc, 0) as T;
}

export function deleteIn<T>(doc: T, path: string): T {
  const keys = path.split("/").filter(Boolean);
  const last = keys.pop()!;
  const parent = getIn(doc, keys.join("/"));
  if (parent == null || typeof parent !== "object") return doc;
  const copy = { ...(parent as Record<string, unknown>) };
  delete copy[last];
  return setIn(doc, keys.join("/"), copy);
}

export type FormCtx = {
  doc: Doc;
  set: (path: string, value: unknown) => void;
  issues: FieldIssue[];
  warnings: FieldIssue[];
  reportIssue?: (path: string, message: string | null) => void;
};

/** 이 경로(또는 그 아래)의 서버 검증 오류. */
export function issuesAt(issues: FieldIssue[], path: string): FieldIssue[] {
  return issues.filter((i) => i.path === path || i.path.startsWith(`${path}/`));
}

export function FieldMessages({ ctx, path, exact }: { ctx: FormCtx; path: string; exact?: boolean }) {
  const pick = (list: FieldIssue[]) => (exact ? list.filter((i) => i.path === path) : issuesAt(list, path));
  const errs = pick(ctx.issues);
  const warns = pick(ctx.warnings);
  if (!errs.length && !warns.length) return null;
  return (
    <span id={fieldMessageId(path)} className={p.fieldMessages}>
      {errs.map((e, i) => (
        <span key={`e${i}`} className={p.fieldError} role="alert">
          {e.path !== path ? `${e.path}: ` : ""}
          {e.message}
        </span>
      ))}
      {warns.map((e, i) => (
        <span key={`w${i}`} className={p.fieldWarn}>
          {e.message}
        </span>
      ))}
    </span>
  );
}

function Field({ label, ctx, path, children, hint, required }: { label: string; ctx: FormCtx; path: string; children: ReactNode; hint?: string; required?: boolean }) {
  const hasError = issuesAt(ctx.issues, path).length > 0;
  const descriptions = [hint && `${fieldMessageId(path)}-hint`, (hasError || issuesAt(ctx.warnings, path).length > 0) && fieldMessageId(path)].filter(Boolean).join(" ");
  return (
    <label className={p.field} data-field-path={path}>
      <span className={required ? p.req : undefined}>{label}</span>
      {Children.map(children, (child) => isValidElement(child) && typeof child.type === "string" && ["input", "select", "textarea"].includes(child.type)
        ? cloneElement(child as ReactElement<Record<string, unknown>>, { "aria-label": label, "aria-invalid": hasError || undefined, "aria-describedby": descriptions || undefined }) : child)}
      {hint && <span className="muted small" id={`${fieldMessageId(path)}-hint`}>{hint}</span>}
      <FieldMessages ctx={ctx} path={path} />
    </label>
  );
}

const bad = (ctx: FormCtx, path: string) => (ctx.issues.some((i) => i.path === path) ? p.invalidInput : "");

/** 문자열 칸. nullable이면 빈칸은 null(모름)로 저장한다. 빈 문자열을 만들지 않는다. suggestions는 고를 수 있는 값이고 직접 입력도 받는다. */
export function TextField({
  ctx,
  path,
  label,
  nullable,
  optional,
  placeholder,
  hint,
  suggestions,
  required,
}: {
  ctx: FormCtx;
  path: string;
  label: string;
  nullable?: boolean;
  optional?: boolean;
  placeholder?: string;
  hint?: string;
  suggestions?: string[];
  required?: boolean;
}) {
  const v = getIn(ctx.doc, path);
  const listId = useId();
  return (
    <Field label={label} ctx={ctx} path={path} hint={hint} required={required}>
      <input
        className={`input ${bad(ctx, path)}`}
        aria-required={required}
        list={suggestions?.length ? listId : undefined}
        value={typeof v === "string" ? v : ""}
        placeholder={nullable ? (placeholder ?? "미확인 시 비워 두세요") : placeholder}
        onChange={(e) => ctx.set(path, e.target.value === "" && nullable ? null : e.target.value === "" && optional ? undefined : e.target.value)}
      />
      {!!suggestions?.length && (
        <datalist id={listId}>
          {suggestions.map((s) => (
            <option key={s} value={s} />
          ))}
        </datalist>
      )}
    </Field>
  );
}

export function NumberField({ ctx, path, label, nullable, optional, required }: { ctx: FormCtx; path: string; label: string; nullable?: boolean; optional?: boolean; required?: boolean }) {
  const v = getIn(ctx.doc, path);
  return (
    <Field label={label} ctx={ctx} path={path} hint={required ? undefined : nullable ? "미확인 시 비움 (null)" : optional ? "공란 시 필드 생략" : undefined} required={required}>
      <input
        className={`input ${bad(ctx, path)}`}
        aria-required={required}
        type="number"
        value={typeof v === "number" ? v : ""}
        onChange={(e) => {
          const raw = e.target.value;
          if (raw === "") {
            if (nullable) ctx.set(path, null);
            else if (optional) ctx.set(path, undefined);
            else ctx.set(path, undefined);
            return;
          }
          ctx.set(path, Number(raw));
        }}
      />
    </Field>
  );
}

export function SelectField({
  ctx,
  path,
  label,
  options,
  nullable,
  required,
}: {
  ctx: FormCtx;
  path: string;
  label: string;
  options: { value: string; label: string }[];
  nullable?: boolean;
  required?: boolean;
}) {
  const v = getIn(ctx.doc, path);
  // 이전 판본에 목록 밖 값이 있으면 지우지 않고 그대로 보여준다.
  const outside = typeof v === "string" && v !== "" && !options.some((o) => o.value === v);
  return (
    <Field label={label} ctx={ctx} path={path} required={required}>
      <select className={`select ${bad(ctx, path)}`} aria-required={required} value={typeof v === "string" ? v : ""} onChange={(e) => ctx.set(path, e.target.value === "" ? (nullable ? null : undefined) : e.target.value)}>
        <option value="">{nullable ? "– (null)" : "선택"}</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
        {outside && <option value={v}>{v} (목록 밖)</option>}
      </select>
    </Field>
  );
}

/** 쉼표로 나눈 문자열 목록. */
export function ListField({ ctx, path, label, required }: { ctx: FormCtx; path: string; label: string; required?: boolean }) {
  const v = getIn(ctx.doc, path);
  const [text, setText] = useState(Array.isArray(v) ? v.join(", ") : "");
  useEffect(() => setText(Array.isArray(v) ? v.join(", ") : ""), [JSON.stringify(v)]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Field label={label} ctx={ctx} path={path} hint="여러 개는 쉼표로 구분하세요." required={required}>
      <input
        className={`input ${bad(ctx, path)}`}
        aria-required={required}
        data-list-input="true"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          ctx.set(
            path,
            e.target.value
              .split(",")
              .map((x) => x.trim())
              .filter(Boolean),
          );
        }}
      />
    </Field>
  );
}

export function DateTimeField({ ctx, path, label, required }: { ctx: FormCtx; path: string; label: string; required?: boolean }) {
  const v = getIn(ctx.doc, path);
  const local = typeof v === "string" ? toLocal(v) : "";
  return (
    <Field label={label} ctx={ctx} path={path} hint={typeof v === "string" ? `저장 시각(UTC) ${v}` : undefined} required={required}>
      <input
        className={`input ${bad(ctx, path)}`}
        aria-required={required}
        type="datetime-local"
        value={local}
        onChange={(e) => ctx.set(path, e.target.value ? new Date(e.target.value).toISOString().replace(/\.\d{3}Z$/, "Z") : null)}
      />
    </Field>
  );
}

function toLocal(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** JSON 편집기. 파싱에 실패하면 값을 바꾸지 않고 오류를 보여준다. */
export function JsonField({ ctx, path, label, rows = 8, hint }: { ctx: FormCtx; path: string; label: string; rows?: number; hint?: string }) {
  const v = getIn(ctx.doc, path);
  const [text, setText] = useState(() => JSON.stringify(v ?? null, null, 2));
  const [parseError, setParseError] = useState<string | null>(null);
  useEffect(() => () => ctx.reportIssue?.(path, null), [ctx.reportIssue, path]);
  useEffect(() => {
    try {
      if (JSON.stringify(JSON.parse(text)) === JSON.stringify(v ?? null)) return;
    } catch {
      return;
    }
    setText(JSON.stringify(v ?? null, null, 2));
  }, [JSON.stringify(v)]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <label className={p.field} data-field-path={path} style={{ gridColumn: "1 / -1" }}>
      {label}
      <textarea
        className={`input ${parseError || ctx.issues.some((i) => i.path === path) ? p.invalidInput : ""}`}
        rows={rows}
        spellCheck={false}
        aria-label={label}
        aria-invalid={Boolean(parseError || ctx.issues.some((i) => i.path.startsWith(path)))}
        aria-describedby={fieldMessageId(path)}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          try {
            ctx.set(path, JSON.parse(e.target.value));
            setParseError(null);
            ctx.reportIssue?.(path, null);
          } catch {
            const message = "JSON 형식을 확인하세요.";
            setParseError(message);
            ctx.reportIssue?.(path, message);
          }
        }}
      />
      {hint && <span className="muted">{hint}</span>}
      {parseError && !ctx.issues.some((i) => i.path === path) && <span className={p.fieldError}>{parseError}</span>}
      <FieldMessages ctx={ctx} path={path} />
    </label>
  );
}

export function Section({ title, children, note }: { title: string; children: ReactNode; note?: ReactNode }) {
  return (
    <section className="card card-pad stack">
      <h2>{title}</h2>
      {note && <div className="small muted">{note}</div>}
      <div className={p.formGrid}>{children}</div>
    </section>
  );
}
