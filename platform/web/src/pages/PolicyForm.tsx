import { modelInput, parseModels } from "../lib/modelNames";
import { useEffect, useMemo, useState } from "react";
import { useDocList, useDocRevisions, useEnvironmentRevision, usePolicyRevision, useInputCatalog, usePolicyInputPreview } from "../api/hooks";
import type { PolicyDoc, InputCatalog, PolicyInputPreview } from "../api/types";
import { InputFieldView, NumberEntry, Segmented, type PolicyNumber } from "../components/Choice";
import {
    DateTimeField,
    JsonField,
    ListField,
    NumberField,
    TextField, getIn,
    issuesAt,
    setIn, type FormCtx,
    FieldMessages
} from "../components/Form";
import {
    ALL_REQUIREMENTS,
    CATALOG_VERSION, FRAMEWORK_CHECKLIST_SHA256,
    SECURITY_FUNCTIONS,
    isRequired,
    visible, type Requirement
} from "../lib/frameworkCatalog";
import { packFields } from "../lib/inputPreparation";
import { GatewayFeatures } from "./GatewayFeatures";
import p from "./pages.module.css";
import { InputNavigation, PreparationGroup, StateCard } from "../components/InputEditor";
import { openInputSection, explainInputIssue, inputIssueGroup } from "../lib/inputUx";

import { type FormProps, useCtx, type Values, putKey, filled, Progress, CheckChips, Note, ReadOnly, profileOf, conditionValues } from "./formShared";

// --- 정책 -------------------------------------------------------------------

type ReqEntry = { decision: string | null; values: Values; numbers: Record<string, PolicyNumber>; basis: string | null; note: string | null };
type FrameworkValues = {
  catalog_version: string;
  framework_checklist_sha256: string | null;
  requirements: Record<string, ReqEntry>;
  approval_terms: { decision: string | null; scope: string | null; conditions: string | null };
};
const emptyValues = (): FrameworkValues => ({
  catalog_version: CATALOG_VERSION,
  framework_checklist_sha256: FRAMEWORK_CHECKLIST_SHA256,
  requirements: {},
  approval_terms: { decision: null, scope: null, conditions: null },
});
const emptyReq = (): ReqEntry => ({ decision: null, values: {}, numbers: {}, basis: null, note: null });

function valuesOf(doc: PolicyDoc): FrameworkValues | null {
  const v = (doc as unknown as Values).framework_values;
  return v && typeof v === "object" ? (v as FrameworkValues) : null;
}

function PolicyPreparation({ catalog, preview, failed, pending, onRetry }: { catalog?: InputCatalog; preview?: PolicyInputPreview; failed: boolean; pending: boolean; onRetry: () => void }) {
  const issues = [...(preview?.errors ?? []), ...(preview?.gaps ?? []), ...(preview?.warnings ?? [])];
  const customer = issues.filter((issue) => inputIssueGroup(issue) === "customer");
  const system = issues.filter((issue) => inputIssueGroup(issue) === "system");
  const connection = issues.filter((issue) => inputIssueGroup(issue) === "connection");
  return <section id="pol-preparation" className="card card-pad stack" aria-label="입력 연결·준비 상태" data-field-path="/verification/pack">
    <div className={p.preparationHeading}><h2>입력 연결·준비 상태</h2><span className={p.preparationStatus}>{failed ? "조회 실패" : catalog?.available ? "실행 준비는 별도 확인" : "Pack 준비 확인 필요"}</span></div>
    <div className="small muted" role="status">{!catalog?.available ? catalog?.reason ?? "Pack 준비 상태 미확인" : pending ? "현재 입력 확인 중" : "Pack 정의를 확인했습니다. 입력 완료와 실제 시험 준비·판정은 별도입니다."}</div>
    {failed && <div className="row wrap"><span className={p.fieldWarn}>입력 연결 정보를 불러오지 못했습니다. 작성한 값은 유지됩니다.</span><button type="button" className="btn btn-small" onClick={onRetry}>연결 정보 다시 확인</button></div>}
    <div className={p.stateGrid}>
      <StateCard label="01 · 정책 요구값" title={preview ? `${preview.connected.length}개 카드값 연결` : pending ? "입력값 확인 중" : "입력 대기"}>
        {preview ? <details className={p.inlineHelp}><summary>실행에 전달할 기준 보기</summary><pre>{JSON.stringify(preview.document.verification.values, null, 2)}</pre></details> : "입력 형식 확인 후 연결값을 표시합니다."}
      </StateCard>
      <StateCard label="02 · 현재 적용 설정" title="실제 설정 미확인">이 화면에서 실제 적용 설정을 확인하지 않았습니다.</StateCard>
      <StateCard label="03 · 시험 결과" title="연결된 결과 없음">이 입력에 연결된 시험 결과가 없습니다.</StateCard>
    </div>
    <PreparationGroup title="입력에서 확인할 내용" note="정책 기준이나 연결할 환경을 확인하세요. 저장 가능한 초안과 실행 준비 상태는 구분됩니다." issues={customer} catalog={catalog} />
    <PreparationGroup title="시스템 준비·수집에서 확보할 내용" note="해시·세션·prepared 등은 시험 준비 과정에서 확보합니다. 고객이 직접 만들어 입력할 항목이 아닙니다." issues={system} catalog={catalog} />
    <PreparationGroup title="지원 범위·미연결 답변" note="지원되지 않거나 아직 연결되지 않은 답변은 원본을 보존합니다. 비사용·통과로 바꾸지 않습니다." issues={connection} catalog={catalog} />
    {!!catalog?.limitations.length && <details className={p.inlineHelp}><summary>현재 준비 범위와 남은 의존성</summary>{catalog.limitations.map((message) => <p key={message} className="small muted">{message}</p>)}</details>}
  </section>;
}

/** 구체적인 질문은 '변경'을 고를 때 나타난다. 이미 저장된 값이 있으면 숨기지 않는다. */
function showDetail(entry: ReqEntry | undefined): boolean {
  return entry?.decision === "change" || Object.keys(entry?.values ?? {}).length > 0 || Object.keys(entry?.numbers ?? {}).length > 0;
}

/** 지금 답에서 보일 수치 칸. 이미 저장된 수치는 숨기지 않는다. */
function shownNumbers(req: Requirement, values: Values, numbers: Record<string, PolicyNumber>, others: Record<string, Values | undefined>) {
  return req.numbers.filter((d) => visible(d, values, others) || numbers[d.key]);
}

export function decisionComplete(entry: ReqEntry | undefined): boolean {
  if (entry?.decision === "change") return true;
  return entry?.decision === "keep" && (Object.values(entry.values).some((v) => v != null) || Object.values(entry.numbers).some((n) => n.status === "confirmed" && n.value != null));
}

function reqProgress(req: Requirement, entry: ReqEntry | undefined, others: Record<string, Values | undefined>, catalog?: InputCatalog, doc?: PolicyDoc): [number, number] {
  if (!showDetail(entry)) return [decisionComplete(entry) ? 1 : 0, 1];
  const [d, t] = filled([...req.fields, ...packFields(catalog, req.id, req.fields)], entry?.values ?? {}, others);
  const shown = shownNumbers(req, entry?.values ?? {}, entry?.numbers ?? {}, others);
  const nums = shown.filter((x) => entry?.numbers[x.key]?.status === "confirmed" && entry?.numbers[x.key]?.value != null).length;
  const gateway = doc && req.id === "1.2" ? [doc.runtime.gateway.allowed_models.length > 0] : doc && req.id === "3.1" ? [doc.runtime.gateway.output_max_tokens != null] : [];
  return [d + nums + (decisionComplete(entry) ? 1 : 0) + gateway.filter(Boolean).length, t + shown.length + 1 + gateway.length];
}

/** 저장할 때마다 정책 판본을 올린다. 끝의 숫자를 올리고, 숫자가 없으면 붙인다. */
export function nextPolicyVersion(version: string): string {
  const m = /^(.*?)(\d+)$/.exec(version);
  return m ? `${m[1]}${Number(m[2]) + 1}` : `${version}-2`;
}

/** 사람이 고친 문서는 직접 입력(DECLARED)이다. 예시 문서는 예시로 둔다. */
function normalizePolicy(d: PolicyDoc): PolicyDoc {
  return d.data_origin === "MEASURED" ? { ...d, data_origin: "DECLARED" } : d;
}

// runtime 정책 값은 해당 보호 요구 카드에서 받는다. 오류가 있으면 그 카드를 펼친다.
const GATEWAY_PATHS: Record<string, string[]> = {
  "1.2": ["allowed_models"],
  "3.1": ["output_default_tokens", "output_max_tokens", "max_body_bytes", "max_context_tokens", "max_n", "extra_fields", "profile", "field_opening"],
};

function AllowedModels({ ctx }: { ctx: FormCtx }) {
  const path = "/runtime/gateway/allowed_models";
  const current = modelInput(getIn(ctx.doc, path) as string[]);
  const [draft, setDraft] = useState<string>();
  const [error, setError] = useState("");
  useEffect(() => () => ctx.reportIssue?.(path, null), [ctx.reportIssue]);
  return <label className={p.field} data-field-path={path}>
    <span className={p.req}>허용 모델</span>
    <input aria-label="허용 모델" className="input" aria-required data-list-input="true"
      aria-invalid={!!error || issuesAt(ctx.issues, path).length > 0}
      value={draft ?? current} onBlur={() => { if (!error) setDraft(undefined); }}
      onChange={e => {
        const text = e.target.value;
        setDraft(text);
        try {
          const models = parseModels(text);
          if (models.some(model => !model) || new Set(models).size !== models.length) {
            throw new Error("각 모델 이름을 중복 없이 입력하세요.");
          }
          ctx.set(path, models);
          setError("");
          ctx.reportIssue?.(path, null);
        } catch (e) {
          const message = (e as Error).message;
          setError(message);
          ctx.reportIssue?.(path, message);
        }
      }} />
    <span className="small muted">여러 모델은 쉼표로 구분하세요. 이름에 쉼표가 있으면 ["model,a", "model-b"]처럼 입력하세요.</span>
    <FieldMessages ctx={ctx} path={path} />
  </label>;
}

function GatewayFields({ req, ctx }: { req: string; ctx: FormCtx }) {
  if (req === "1.2") return <a className="small" href="#pol-models">기본 정보에서 허용 모델 수정</a>;
  if (req !== "3.1") return null;
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className={p.formGrid}>
        <span className="small muted" style={{ gridColumn: "1 / -1" }}>기본값은 출력 토큰과 최대 출력 토큰 각각 128, 최대 본문 65,536바이트입니다.</span>
        <NumberField ctx={ctx} path="/runtime/gateway/output_default_tokens" label="기본 출력 토큰" />
        <NumberField ctx={ctx} path="/runtime/gateway/output_max_tokens" label="최대 출력 토큰" required />
        <NumberField ctx={ctx} path="/runtime/gateway/max_body_bytes" label="최대 본문 바이트" />
        <NumberField ctx={ctx} path="/runtime/gateway/max_context_tokens" label="최대 문맥 토큰 (입력+출력)" nullable />
        <div data-field-path="/runtime/gateway/max_n">
          <p>운영 정책의 최대 응답 수(n)는 1입니다.</p>
          {getIn(ctx.doc, "/runtime/gateway/max_n") != null && getIn(ctx.doc, "/runtime/gateway/max_n") !== 1 &&
            <button type="button" className="btn" onClick={() => ctx.set("/runtime/gateway/max_n", undefined)}>
              기존 max_n 값 {String(getIn(ctx.doc, "/runtime/gateway/max_n"))}을 제거하고 기본값 사용
            </button>}
          <FieldMessages ctx={ctx} path="/runtime/gateway/max_n" />
        </div>
      </div>
      <GatewayFeatures ctx={ctx} />
      <ExtraFieldsEditor ctx={ctx} />
      <FieldMessages ctx={ctx} path="/runtime/gateway" exact />
    </div>
  );
}

type ExtraRule = Record<string, unknown>;
const EXTRA_TYPES = [
  { value: "number", label: "실수" },
  { value: "integer", label: "정수" },
  { value: "boolean", label: "참·거짓" },
  { value: "string", label: "문자열" },
  { value: "array", label: "문자열 목록" },
];
// runtime이 항상 직접 검증하는 필드라 추가로 열 수 없다(RESERVED_REQUEST_FIELDS).
const RESERVED_FIELDS = ["model", "messages", "max_tokens", "stream", "n", "max_completion_tokens"];

/** 기본 profile에서 runtime이 요구하는 범위가 빠졌으면 그 이름을 돌려준다. */
function missingBounds(rule: ExtraRule): string | null {
  const unset = (...keys: string[]) => keys.filter((k) => typeof rule[k] !== "number");
  const items = rule.items as ExtraRule | undefined;
  const missing =
    rule.type === "number" || rule.type === "integer"
      ? unset("min", "max")
      : rule.type === "string"
        ? unset("max_length")
        : rule.type === "array"
          ? [...unset("max_items"), ...(typeof items?.max_length === "number" ? [] : ["항목 최대 길이"])]
          : [];
  return missing.length ? missing.join("·") : null;
}

function isEditableRule(rule: ExtraRule): boolean {
  if (rule.mode !== "validate") return false;
  if (rule.type === "array") return (rule.items as ExtraRule | undefined)?.type === "string";
  return EXTRA_TYPES.some((t) => t.value === rule.type);
}

function BoundInput({ label, value, onChange }: { label: string; value: unknown; onChange: (v: number | undefined) => void }) {
  return (
    <>
      <span className="small muted">{label}</span>
      <input className="input" type="number" aria-label={label} style={{ maxWidth: 120 }} value={typeof value === "number" ? value : ""} onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))} />
    </>
  );
}

/** chat 요청에서 엔진에 더 넘길 필드(runtime.gateway.extra_fields). 기본 profile은 범위가 있는 validate 규칙만 받는다. */
function ExtraFieldsEditor({ ctx }: { ctx: FormCtx }) {
  const path = "/runtime/gateway/extra_fields";
  const rules = (getIn(ctx.doc, path) ?? {}) as Record<string, ExtraRule>;
  const [name, setName] = useState("");
  const write = (next: Record<string, ExtraRule>) => ctx.set(path, Object.keys(next).length ? next : undefined);
  const put = (key: string, rule: ExtraRule | undefined) => write(putKey(rules, key, rule) as Record<string, ExtraRule>);
  const trimmed = name.trim();
  const reserved = RESERVED_FIELDS.includes(trimmed);
  return (
    <div className={`${p.qField} ${p.qWide}`}>
      <div className={p.qLabel}>추가 허용 필드</div>
      <span className="muted small">chat 요청에서 엔진에 더 넘길 필드입니다. 비워 두면 기본 필드만 넘깁니다. 객체 필드는 열 수 없습니다.</span>
      {Object.entries(rules).map(([key, rule]) => {
        const editable = isEditableRule(rule);
        const lacking = editable ? missingBounds(rule) : null;
        const set = (k: string, v: unknown) => put(key, putKey(rule, k, v));
        const items = (rule.items ?? {}) as ExtraRule;
        return (
          <div key={key} className={p.ruleRow}>
            <span className="mono">{key}</span>
            {editable ? (
              <>
                <select
                  className="select"
                  aria-label={`${key} 형식`}
                  style={{ maxWidth: 140 }}
                  value={String(rule.type)}
                  onChange={(e) => put(key, e.target.value === "array" ? { mode: "validate", type: "array", items: { type: "string" } } : { mode: "validate", type: e.target.value })}
                >
                  {EXTRA_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </select>
                {(rule.type === "number" || rule.type === "integer") && (
                  <>
                    <BoundInput label="최소" value={rule.min} onChange={(v) => set("min", v)} />
                    <BoundInput label="최대" value={rule.max} onChange={(v) => set("max", v)} />
                  </>
                )}
                {rule.type === "string" && <BoundInput label="최대 길이" value={rule.max_length} onChange={(v) => set("max_length", v)} />}
                {rule.type === "array" && (
                  <>
                    <BoundInput label="최대 개수" value={rule.max_items} onChange={(v) => set("max_items", v)} />
                    <BoundInput label="항목 최대 길이" value={items.max_length} onChange={(v) => set("items", putKey(items, "max_length", v))} />
                  </>
                )}
              </>
            ) : (
              <span className="muted small">{JSON.stringify(rule)} (시험용 규칙, 화면에서 고칠 수 없음)</span>
            )}
            <button type="button" className="btn btn-small btn-ghost" onClick={() => put(key, undefined)} aria-label={`${key} 지우기`}>
              삭제
            </button>
            {lacking && <span className={p.fieldWarn}>필요한 범위가 비어 있습니다: {lacking}</span>}
          </div>
        );
      })}
      <div className={p.ruleRow}>
        <input className="input" aria-label="추가할 필드 이름" value={name} placeholder="예: temperature" style={{ maxWidth: 240 }} onChange={(e) => setName(e.target.value)} />
        <button
          type="button"
          className="btn btn-small"
          disabled={!trimmed || reserved || trimmed in rules}
          onClick={() => {
            put(trimmed, { mode: "validate", type: "number" });
            setName("");
          }}
        >
          필드 추가
        </button>
        {reserved && <span className={p.fieldWarn}>Gateway가 직접 다루는 필드라 열 수 없습니다.</span>}
      </div>
      <FieldMessages ctx={ctx} path={path} />
    </div>
  );
}

export function PolicyForm(props: FormProps<PolicyDoc> & {canPreview?: boolean}) {
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const setDoc = (d: PolicyDoc) => props.setDoc(normalizePolicy(d));
  const ctx = useCtx({ ...props, setDoc });
  const { doc } = props;
  const envs = useDocList("environments");
  const envId = doc.environment_ref?.id ?? null;
  const envRevs = useDocRevisions("environments", envId);
  const baseEnv = useEnvironmentRevision(envId, doc.environment_ref?.revision ?? null).data?.document;
  const envAnswers = { ...conditionValues(baseEnv ? profileOf(baseEnv) : null), facts: Object.fromEntries(Object.entries(baseEnv?.facts ?? {}).map(([k, f]) => [k, f?.value])) };
  const catalogQuery = useInputCatalog();
  const catalog = catalogQuery.data;
  const previewReady = !props.isNew || Boolean(doc.policy_id.trim() && doc.target_ref.trim() && doc.validity.valid_from);
  const preview = usePolicyInputPreview(doc, (props.canPreview ?? true) && previewReady);
  // 새 초안의 빈 필드는 먼저 필수 표시로 안내한다. 저장 응답의 오류는 항상 표시한다.
  const previewErrors = (preview.data?.errors ?? []).filter(({ path }) => {
    if (!props.isNew) return true;
    if (path === "/policy_id") return !!doc.policy_id;
    if (path === "/target_ref") return !!doc.target_ref;
    if (path === "/runtime/gateway/allowed_models") return !!doc.runtime.gateway.allowed_models.length;
    return true;
  }).map(explainInputIssue);
  ctx.issues = [...ctx.issues, ...previewErrors.filter((e) => !ctx.issues.some((old) => old.path === e.path))];
  const policyRevs = useDocRevisions("policies", props.isNew ? null : doc.policy_id);
  const confirmedRev = policyRevs.data?.items.filter((r) => r.status === "CONFIRMED").at(-1)?.revision ?? null;
  const previous = usePolicyRevision(props.isNew ? null : doc.policy_id, confirmedRev).data?.document;
  const rawFv = valuesOf(doc);
  const priorFv = previous ? valuesOf(previous) : null;
  const fv = rawFv ? { ...rawFv, requirements: Object.fromEntries(Object.entries(rawFv.requirements).map(([id, e]) => {
    if (e.decision !== "keep") return [id, e];
    const direct = Object.fromEntries((catalog?.bindings ?? []).filter((b) => b.requirement === id && b.source === "values" && previous?.verification.values[b.check_id]?.[b.key] !== undefined).map((b) => [b.field, previous!.verification.values[b.check_id][b.key]]));
    const prior = priorFv?.requirements[id] ?? (Object.keys(direct).length ? { ...emptyReq(), values: direct } : undefined);
    return [id, prior ? { ...prior, decision: "keep" } : { ...emptyReq(), decision: "keep" }];
  })) } : null;
  const setFv = (fn: (v: FrameworkValues) => FrameworkValues) => setDoc({ ...doc, framework_values: fn(fv ?? emptyValues()) } as PolicyDoc);
  const [filter, setFilter] = useState<"all" | "undecided" | "measure" | "edited">("all");

  useEffect(() => {
    if (props.issues.length) setFilter("all");
  }, [props.issues.length]);

  // 캐시에서 환경과 Pack이 함께 로드될 때도 한 번에 적용한다.
  useEffect(() => {
    let next = doc;
    if (props.isNew && catalog && !doc.verification.pack.id) next = setIn(next, "/verification/pack", catalog.pack);
    if (baseEnv) {
      const model = baseEnv.target.model.id;
      if (doc.target_ref !== baseEnv.target.target_ref) next = { ...next, target_ref: baseEnv.target.target_ref };
      if (model && !doc.runtime.gateway.allowed_models.length) next = setIn(next, "/runtime/gateway/allowed_models", [model]);
    }
    if (next !== doc) setDoc(next);
  }, [baseEnv, catalog?.pack.id, props.isNew]); // eslint-disable-line react-hooks/exhaustive-deps

  const active = useMemo(() => ALL_REQUIREMENTS.filter((r) => !r.fixed), []);
  const totals = useMemo(
    () =>
      active.reduce(
        (acc, r) => {
          const e = fv?.requirements[r.id];
          const [done, total] = reqProgress(r, e, envAnswers, catalog, doc);
          return { decided: acc.decided + (done === total && decisionComplete(e) ? 1 : 0), measure: acc.measure + Object.values(e?.numbers ?? {}).filter((x) => x.status === "after_measurement").length };
        },
        { decided: 0, measure: 0 },
      ),
    [active, fv, catalog, doc, baseEnv],
  );
  const original = props.initialDoc ? valuesOf(props.initialDoc) : null;
  const editedIds = new Set<string>();
  const groups = SECURITY_FUNCTIONS.map(fn => {
    const items = fn.requirements.map(r => {
      const answer = fv?.requirements[r.id];
      const [done, total] = reqProgress(r, answer, envAnswers, catalog, doc);
      const complete = done === total && decisionComplete(answer);
      const measuredLater = Object.values(answer?.numbers ?? {}).some(n => n.status === "after_measurement");
      const state = r.fixed ? "기본 설정" : measuredLater ? "측정 후 결정" : !answer?.decision ? "미입력"
        : answer.decision === "needs_confirmation" ? "확인 필요" : DECISION_LABEL[answer.decision] ?? "미입력";
      const before = original?.requirements[r.id] ?? emptyReq();
      const after = rawFv?.requirements[r.id] ?? emptyReq();
      const fields = (["decision", "values", "numbers", "note"] as const).filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]));
      const edited = !r.fixed && fields.length > 0;
      if (edited) editedIds.add(r.id);
      const diff = fields.map(k => k === "decision" ? (DECISION_LABEL[before.decision ?? ""] ?? "미입력") + " → " + state
        : ({values: "설정값 수정", numbers: "수치 수정", note: "메모 수정"})[k]).join(" · ");
      return { r, state, complete, edited, diff };
    });
    const countable = items.filter(x => !x.r.fixed);
    const done = countable.filter(x => x.complete).length;
    return { fn, items, done, total: countable.length };
  });
  // 근거 칸은 문서에 하나다. 계약의 요구별 basis에 같은 값을 넣어 저장한다.
  const entries = Object.values(fv?.requirements ?? {});
  const basis = entries.find((e) => e.basis)?.basis ?? null;
  // 프레임워크는 변경한 값에 근거를 요구한다.
  const changed = entries.some((e) => e.decision === "change");

  return (
    <div className={`${p.inputForm} stack`}>
      <InputNavigation label="정책 구역 바로가기" done={totals.decided} total={active.length}
        missing={groups.flatMap(g => g.items.filter(x => !x.r.fixed && !x.complete).map(({r}) =>
          ({label: r.id + " " + r.title, path: "req-" + r.id})))}
        summary={[`${doc.policy_id || "새 정책"} · 버전 ${doc.policy_version}`, doc.environment_ref && `${envId} 판본 ${doc.environment_ref.revision}`].filter(Boolean).join(" / ")}
        issues={ctx.issues.length}
        onNavigate={(id) => { setFilter("all"); if (id === "pol-advanced") setAdvancedOpen(true); }}
        items={[
          { id: "pol-basic", title: "기본 정보·유효 기간" },
          { id: "pol-approval", title: "승인 조건" },
          { id: "pol-reqs", title: "보호 요구", state: `${totals.decided}/${active.length}` },
          ...groups.map(({ fn, done, total }) => ({ id: `pol-function-${fn.no}`, title: fn.title, state: `${done}/${total}`, progress: [done, total] as [number, number] })),
          { id: "pol-preparation", title: "입력 연결·준비 상태" },
          { id: "pol-advanced", title: "고급(JSON)" },
        ]} />
      <div className={p.inputContent}>
        <section id="pol-basic" className="card card-pad stack">
          <h2>기본 정보·유효 기간</h2>
          <div className="small muted">
            {props.isNew ? "처음 저장하면 판본 1이 생성됩니다." : `현재 판본 ${doc.policy_version} · 저장하면 다음 판본의 초안이 생성됩니다.`} <span className={p.requiredNote}>* 필수</span>
          </div>
          <div className={p.formGrid}>
            {props.isNew ? <TextField ctx={ctx} path="/policy_id" label="정책 ID" placeholder="예) service-policy" hint="저장 후에는 변경할 수 없어요." required /> : <ReadOnly label="정책 ID" value={doc.policy_id} />}
            <ReadOnly label="사용 Pack (백엔드 지정)" value={doc.verification.pack.id ? `${doc.verification.pack.id}@${doc.verification.pack.revision}` : catalog?.pack.id ? `${catalog.pack.id}@${catalog.pack.revision}` : catalogQuery.isPending ? "확인 중" : "미확인"} />
            <label className={p.field} data-field-path="/environment_ref">
              기준 환경
              <select
                className="select"
                value={envId ?? ""}
                onChange={(e) => {
                  const item = envs.data?.items.find((x) => x.doc_id === e.target.value);
                  ctx.set("/environment_ref", item ? { id: item.doc_id, revision: item.revision, sha256: item.sha256 } : null);
                }}
              >
                <option value="">환경 선택 또는 대상 직접 입력</option>
                {envs.data?.items.map((x) => (
                  <option key={x.doc_id} value={x.doc_id}>
                    {x.doc_id}
                  </option>
                ))}
              </select>
              <FieldMessages ctx={ctx} path="/environment_ref" />
            </label>
            {doc.environment_ref ? <ReadOnly label="대상 ID (기준 환경)" value={doc.target_ref} /> : <TextField ctx={ctx} path="/target_ref" label="대상 ID (target_ref)" required />}
            {doc.environment_ref && (envRevs.data?.items.length ?? 0) > 1 && (
              <label className={p.field}>
                환경 판본
                <select
                  className="select"
                  value={doc.environment_ref.revision}
                  onChange={(e) => {
                    const r = envRevs.data?.items.find((x) => x.revision === Number(e.target.value));
                    if (r) ctx.set("/environment_ref", { id: r.doc_id, revision: r.revision, sha256: r.sha256 });
                  }}
                >
                  {envRevs.data?.items.map((r) => (
                    <option key={r.revision} value={r.revision}>
                      판본 {r.revision}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <div id="pol-models">
              <AllowedModels ctx={ctx} />
            </div>
            <DateTimeField ctx={ctx} path="/validity/valid_from" label="유효 시작" />
            <DateTimeField ctx={ctx} path="/validity/valid_until" label="유효 끝" />
            <p className="notice" style={{ gridColumn: "1 / -1" }}>유효 기간은 초안에서 비워 둘 수 있습니다. 승인 전에 시작 시각을 확인하세요.</p>
          </div>
        </section>

        <section className="card card-pad stack" aria-label="보호 요구 입력 현황">
          <div className="row wrap"><h2 className="grow">보호 요구 입력 현황</h2><span className="small muted">입력 대상 {active.length}개 · 기본 설정 {ALL_REQUIREMENTS.length - active.length}개</span></div>
          <div className={p.progressSummary}>
            <div><strong>{totals.decided}</strong>입력 확정</div>
            <div><strong>{active.length - totals.decided}</strong>보완 필요</div>
            <div><strong>{totals.measure}</strong>측정 후 결정할 수치</div>
          </div>
          <div className="small muted">{props.isNew ? "직접 설정한 보호 요구" : "저장한 판본과 달라진 보호 요구"} {editedIds.size}개</div>
          <div className={p.policyMatrix}>
            {groups.map(({fn, items, done, total}) => <div key={fn.no}>
              <span>{fn.title} <small>{done}/{total}</small></span>
              <div>{items.map(({ r, state, complete, edited, diff }) => <button type="button" key={r.id}
                title={edited ? r.title + " · " + diff : r.title} aria-label={`${r.id} ${r.title} · ${state}${edited ? " · " + diff : ""}${!r.fixed && !complete ? " · 보완 필요" : ""}`}
                data-edited={edited} data-ready={complete} data-state={state}
                onClick={() => { setFilter("all"); requestAnimationFrame(() => openInputSection(`req-${r.id}`)); }}>
                {r.id} <small>{state}</small>{edited && <small>{props.isNew ? "직접 입력" : "수정됨"}</small>}
              </button>)}</div>
            </div>)}
          </div>
          <p className="small muted">번호를 누르면 해당 설정으로 이동합니다. 정책을 승인한 뒤에는 Runtime에서 적용 판본을 확인하세요.</p>
        </section>

        <section id="pol-approval" data-field-path="/framework_values/approval_terms" className="card card-pad stack">
          <h2>승인 조건</h2>
          <div className="small muted">승인할 범위와 조건을 입력하세요. 승인자는 저장 후 ‘판본 승인’에서 기록합니다.</div>
          <div className={p.qGrid}>
            <div className={p.qField}>
              <div className={p.qLabel}>
                <span className={p.req}>승인 결정</span>
              </div>
              <Segmented
                label="승인 결정"
                value={fv?.approval_terms.decision ?? undefined}
                onChange={(v) => setFv((x) => ({ ...x, approval_terms: { ...x.approval_terms, decision: (v ?? null) as string | null } }))}
                options={[
                  { value: "adopted", label: "채택" },
                  { value: "conditional", label: "조건부 채택" },
                  { value: "rejected", label: "거부" },
                ]}
              />
            </div>
            <label className={p.field} data-field-path="/framework_values/approval_terms/scope">
              <span className={p.req}>승인 범위</span>
              <textarea
                className="input"
                rows={3}
                aria-required
                value={fv?.approval_terms.scope ?? ""}
                placeholder="예: 운영 서비스 A의 현재 환경, 보호 요구 전체"
                onChange={(e) => setFv((x) => ({ ...x, approval_terms: { ...x.approval_terms, scope: e.target.value || null } }))}
              />
            </label>
            <label className={p.field}>
              <span className={changed ? p.req : undefined}>근거 문서</span>
              <input
                className="input"
                aria-required={changed}
                value={basis ?? ""}
                disabled={!entries.length}
                placeholder={entries.length ? "예: 보안정책 v3 §4" : "보호 요구를 하나 이상 결정하면 입력할 수 있습니다"}
                onChange={(e) => {
                  const value = e.target.value || null;
                  setFv((x) => ({ ...x, requirements: Object.fromEntries(Object.entries(x.requirements).map(([k, v]) => [k, v.decision === "change" ? { ...v, basis: value } : v])) }));
                }}
              />
            </label>
            {fv?.approval_terms.decision === "conditional" && (
              <label className={p.field} data-field-path="/framework_values/approval_terms/conditions" style={{ gridColumn: "1 / -1" }}>
                <span className={p.req}>승인 조건</span>
                <textarea
                  className="input"
                  aria-required
                  rows={2}
                  value={fv.approval_terms.conditions ?? ""}
                  placeholder="조건부 채택의 조건과 기한"
                  onChange={(e) => setFv((x) => ({ ...x, approval_terms: { ...x.approval_terms, conditions: e.target.value || null } }))}
                />
              </label>
            )}
          </div>
          <FieldMessages ctx={ctx} path="/framework_values/approval_terms" />
        </section>

        <section id="pol-reqs" className="card card-pad stack">
          <div className="row wrap" style={{ justifyContent: "space-between" }}>
            <h2>보호 요구별 승인 기준</h2>
            <div className={p.inputToolbar}>{[false, true].map((open) => <button key={String(open)} type="button" className="btn btn-small" onClick={(e) => e.currentTarget.closest("section")?.querySelectorAll<HTMLDetailsElement>("details[data-editor-card]").forEach((node) => { node.open = open; })}>{open ? "전체 펼치기" : "전체 접기"}</button>)}</div>
            <Segmented
              label="보기"
              value={filter}
              onChange={(v) => setFilter((v ?? "all") as typeof filter)}
              options={[
                { value: "all", label: "전체" },
                { value: "undecided", label: "보완 필요한 요구" },
                { value: "measure", label: "측정 후 결정 수치" },
                { value: "edited", label: props.isNew ? "직접 입력" : "수정한 요구" },
              ]}
            />
          </div>
          <div className="small muted">
            {props.isNew ? (
              <>
                요구마다 <b>새로 정함</b>·<b>확인 필요</b> 중에서 고릅니다. 구체적인 값은 새로 정함을 고르면 나타납니다.
              </>
            ) : (
              <>
                요구마다 기존 승인 정책을 <b>유지</b>·<b>변경</b>·<b>확인 필요</b> 중에서 고릅니다. 구체적인 값은 변경을 고르면 나타납니다.
              </>
            )} 수치는 확정·측정 후 결정·미정 상태로 남기고, 근거 없는 숫자를 채우지 않습니다. 입력 확정 {totals.decided}/{active.length} · 측정 후 결정 수치 {totals.measure}개
          </div>
          {filter === "edited" && !editedIds.size && <p className="muted">수정한 보호 요구가 없습니다. <button className="btn btn-small" type="button" onClick={() => setFilter("all")}>전체 요구 보기</button></p>}
          {SECURITY_FUNCTIONS.map((fn) => {
            const reqs = fn.requirements.filter((r) => {
              const e = fv?.requirements[r.id];
              if (filter === "undecided") { const [done, total] = reqProgress(r, e, envAnswers, catalog, doc); return !r.fixed && (!decisionComplete(e) || done !== total); }
              if (filter === "edited") return editedIds.has(r.id);
              if (filter === "measure") return Object.values(e?.numbers ?? {}).some((x) => x.status === "after_measurement");
              return true;
            });
            if (!reqs.length) return null;
            const countable = fn.requirements.filter((r) => !r.fixed);
            const decided = countable.filter((r) => { const [done, total] = reqProgress(r, fv?.requirements[r.id], envAnswers, catalog, doc); return decisionComplete(fv?.requirements[r.id]) && done === total; }).length;
            return (
              <div key={fn.no} id={`pol-function-${fn.no}`} className="stack" style={{ gap: 8 }}>
                <div className={p.fnHead}>
                  <span>
                    {fn.no}. {fn.title}
                  </span>
                  <Progress done={decided} total={countable.length} />
                </div>
                {reqs.map((r) => (
                  <RequirementCard
                    key={r.id}
                    diff={groups.find(g => g.fn.no === fn.no)?.items.find(item => item.r.id === r.id)?.diff}
                    req={r}
                    entry={fv?.requirements[r.id]}
                    ctx={ctx}
                    isNew={props.isNew}
                    emptyModels={!doc.runtime.gateway.allowed_models.length}
                    envAnswers={envAnswers}
                    catalog={catalog}
                    priorRef={previous && confirmedRev ? { id: previous.policy_id, revision: confirmedRev, sha256: policyRevs.data?.items.find((r) => r.revision === confirmedRev)?.sha256 ?? "" } : undefined}
                    onChange={(next) => setFv((x) => ({ ...x, requirements: putKey(x.requirements, r.id, next && next.basis === null ? { ...next, basis } : next) as FrameworkValues["requirements"] }))}
                  />
                ))}
              </div>
            );
          })}
        </section>

        {props.canPreview !== false && !previewReady && <p className="muted">정책 ID, 대상 ID, 유효 시작을 입력하면 정책 요구값 연결을 확인합니다.</p>}
        {props.canPreview !== false && <PolicyPreparation catalog={catalog} preview={preview.data && { ...preview.data, errors: previewErrors }} failed={catalogQuery.isError || preview.isError} pending={preview.isFetching} onRetry={() => { void catalogQuery.refetch(); if (previewReady) void preview.refetch(); }} />}

        <details id="pol-advanced" open={advancedOpen} onToggle={(event) => setAdvancedOpen(event.currentTarget.open)} className={`card card-pad ${p.fold}`}>
          <summary className={p.foldHead}>
            <span className={p.foldTitle}>고급 — 검증 팩·집행 의도·exec 예외 (JSON)</span>
          </summary>
          <div className={`${p.foldBody} stack`}>
            <div className="small muted">검증 정책 고유 필드와 집행 의도 원문입니다. 예외는 판정을 바꾸지 않고 '예외 승인됨'으로만 표시됩니다.</div>
            <div className={p.formGrid}>
              <FieldMessages ctx={ctx} path="/verification/pack" />
              <ListField ctx={ctx} path="/verification/scope/include" label="범위 포함" />
              <ListField ctx={ctx} path="/verification/scope/exclude" label="범위 제외" />
              <JsonField ctx={ctx} path="/verification/values" label="점검별 정책 값 (check_id → 값)" rows={6} />
              <JsonField ctx={ctx} path="/verification/exceptions" label="예외 목록" rows={4} />
              <JsonField ctx={ctx} path="/runtime/enforcement" label="집행 의도" rows={8} hint="집행 의도 원본 JSON을 입력합니다. 쓰지 않으면 null로 둡니다." />
              <JsonField ctx={ctx} path="/runtime/exec_exceptions" label="exec 예외" rows={4} />
            </div>
          </div>
        </details>
      </div>
    </div>
  );
}

function RequirementCard({ diff, req, entry, ctx, isNew, emptyModels, envAnswers, catalog, priorRef, onChange }: { diff?: string; req: Requirement; entry: ReqEntry | undefined; ctx: FormCtx; isNew: boolean; emptyModels: boolean; envAnswers: Record<string, Values | undefined>; catalog?: InputCatalog; priorRef?: { id: string; revision: number; sha256: string }; onChange: (e: ReqEntry | undefined) => void }) {
  const cur = entry ?? emptyReq();
  const connectedFields = packFields(catalog, req.id, req.fields);
  const update = (patch: Partial<ReqEntry>) => {
    const next = { ...cur, ...patch, ...(cur.decision === "keep" && (patch.values || patch.numbers) ? { decision: "change" } : {}) };
    const empty = next.decision === null && !Object.keys(next.values).length && !Object.keys(next.numbers).length && next.note === null;
    onChange(empty ? undefined : next);
  };
  const [done, total] = reqProgress(req, entry, envAnswers, catalog, ctx.doc as PolicyDoc);
  const numbers = shownNumbers(req, cur.values, cur.numbers, envAnswers);
  const path = `/framework_values/requirements/${req.id}`;
  const errs = issuesAt(ctx.issues, path);
  const hasError = errs.length > 0 || (GATEWAY_PATHS[req.id] ?? []).some((k) => issuesAt(ctx.issues, `/runtime/gateway/${k}`).length > 0);
  // 모델 목록이 비어 있으면 해당 보호 요구도 바로 확인할 수 있게 한다.
  const [open, setOpen] = useState(() => hasError || (req.id === "1.2" && emptyModels));
  useEffect(() => {
    if (hasError) setOpen(true);
  }, [hasError]);
  return (
    <details id={`req-${req.id}`} data-editor-card data-field-path={path} className={p.fold} open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className={p.foldHead}>
        <span className={p.foldNo}>{req.id}</span>
        <span className={p.foldTitle}>{req.title}<small className={p.foldSummary}>{req.fixed ? "기존 기준을 확인하세요" : cur.decision === "needs_confirmation" ? "확인 필요 · 입력 확정에 포함하지 않음" : Object.values(cur.numbers).some((n) => n.status === "after_measurement") ? "측정 후 결정할 수치가 있습니다" : done === total && decisionComplete(cur) ? "표시된 입력을 작성했습니다 · 승인·시험 결과는 별도" : "필요한 기준을 확인하고 작성하세요"}</small></span>
        {req.fixed ? <span className={p.decision}>기본 설정</span> : entry?.decision && <span className={p.decision}>{DECISION_LABEL[entry.decision]}</span>}
        {!req.fixed && <Progress done={done} total={total} />}
      </summary>
      <div className={p.foldBody}>
        {!isNew && diff && !req.fixed && <div className="small" style={{color:"var(--accent-ink)"}}>저장 판본과 비교 · {diff}</div>}
        {(req.fixed || req.see || req.gateway) && (
          <details className={p.inlineHelp}><summary>기준·적용 범위 안내</summary><Note>
            {req.fixed && <div>{req.fixed}</div>}
            {req.see && <div>{req.see}</div>}
            {req.gateway && <div>{req.gateway}</div>}
          </Note></details>
        )}
        <GatewayFields req={req.id} ctx={ctx} />
        {!req.fixed && (
          <div className={p.qField}>
            <div className={p.qLabel}>
              <span className={p.req}>기존 승인 정책 처리</span>
            </div>
            <Segmented
              label="기존 승인 정책 처리"
              value={cur.decision ?? undefined}
              onChange={(v) => update({ decision: (v ?? null) as string | null })}
              options={[
                ...(isNew ? [] : [{ value: "keep", label: "유지" }]),
                { value: "change", label: isNew ? "새로 정함" : "변경" },
                { value: "needs_confirmation", label: "확인 필요" },
              ]}
            />
          </div>
        )}
        {showDetail(entry) && req.fields.length > 0 && (
          <div className={p.qGrid}>
            {req.fields
              .filter((f) => visible(f, cur.values, envAnswers) || cur.values[f.key] !== undefined)
              .map((f) => (
                <InputFieldView
                  key={f.key}
                  field={f}
                  path={`${path}/values/${f.key}`}
                  value={cur.values[f.key]}
                  required={isRequired(f, cur.values, envAnswers)}
                  error={issuesAt(ctx.issues, `${path}/values/${f.key}`)[0]?.message}
                  onChange={(v) => update({ values: putKey(cur.values, f.key, v) })}
                />
              ))}
          </div>
        )}
        {cur.decision === "keep" && priorRef && <div className={p.priorReference}><strong>유지할 이전 값</strong><span>{priorRef.id} · 저장 판본 {priorRef.revision}</span><details><summary>출처 해시 확인</summary><code>{priorRef.sha256}</code></details></div>}
        {cur.decision === "keep" && !decisionComplete(cur) && <Note>유지할 이전 승인 정책값이 없습니다. 미정으로 남깁니다.</Note>}
        {showDetail(entry) && connectedFields.length > 0 && (
          <div className="stack">
            <div className={p.qLabel}>Pack 실행 기준</div>
            <div className={p.qGrid}>
              {connectedFields.map((field) => <InputFieldView key={field.key} field={field} path={`${path}/values/${field.key}`} error={issuesAt(ctx.issues, `${path}/values/${field.key}`)[0]?.message} value={cur.values[field.key]} onChange={(v) => update({ values: putKey(cur.values, field.key, v) })} />)}
            </div>
          </div>
        )}
        {showDetail(entry) && numbers.length > 0 && (
          <div className="stack" style={{ gap: 8 }}>
            <div className={p.qLabel}>수치·기한</div>
            {numbers.map((d) => (
              <NumberEntry
                key={d.key}
                def={d}
                path={`${path}/numbers/${d.key}`}
                error={issuesAt(ctx.issues, `${path}/numbers/${d.key}`)[0]?.message}
                value={cur.numbers[d.key]}
                onChange={(v) => update({ numbers: putKey(cur.numbers, d.key, v) as Record<string, PolicyNumber> })}
              />
            ))}
          </div>
        )}
        <div className="small muted">
          관련 점검: <CheckChips checks={req.checks} />
        </div>
        {errs
          .filter((e) => !e.path.startsWith(`${path}/values/`))
          .map((e, i) => (
            <span key={i} className={p.fieldError}>
              {e.path.replace(path, "") || req.title}: {e.message}
            </span>
          ))}
      </div>
    </details>
  );
}

const DECISION_LABEL: Record<string, string> = { keep: "유지", change: "변경", needs_confirmation: "확인 필요" };
