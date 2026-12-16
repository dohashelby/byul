import { type ReactNode } from "react";
import type { EnvironmentDoc, FieldIssue, PolicyDoc } from "../api/types";
import {
    deleteIn, setIn,
    type Doc,
    type FormCtx
} from "../components/Form";
import {
    visible, type InputField
} from "../lib/frameworkCatalog";
import { FACT_LABEL } from "../lib/labels";
import p from "./pages.module.css";
import { hasConfirmedAnswer } from "../lib/inputUx";

export const REGISTERED_FACTS = Object.keys(FACT_LABEL);

/** 사실 키별로 무엇을 묻는지 한 줄 설명. */
export const FACT_HINT: Record<string, string> = {
  gateway: "엔진 앞에 Gateway를 두는가",
  prefix_cache: "엔진의 prefix cache를 켰는가",
  prefix_cache_or_shared_cache: "prefix cache 또는 그 밖의 공유 cache를 하나라도 쓰는가 (묶음 전체)",
  shared_or_remote_weights: "공유 데몬(daemon)·원격 스트리밍으로 가중치를 받는가",
  dynamic_import: "설정·요청으로 Python 모듈을 동적으로 불러오는가",
  alternate_sources_or_formats_or_derived_cache: "대체 공급원·다른 형식·파생 캐시 중 하나라도 쓰는가 (묶음 전체)",
  remote_acquisition_or_retry: "모델을 원격에서 받거나 취득을 재시도하는가 (묶음 전체)",
  managed_or_external_fallback: "관리형 서비스나 외부 대체 추론을 쓰는가",
  r10_features: "미디어 입력·URL 가져오기·영속 작업 같은 기능을 하나라도 쓰는가 (묶음 전체)",
  request_code_revision_selection: "요청으로 코드 판본을 고를 수 있는가",
};

export function newEnvironment(): EnvironmentDoc {
  return {
    schema_version: "byul-environment/0.2",
    environment_id: "",
    revision: 1,
    created_at: new Date().toISOString(),
    data_origin: "DECLARED",
    target: {
      target_ref: "",
      engine: { name: "", version: null, image_digest: null, source_commit: null },
      model: { id: null, revision: null, inventory_sha256: null },
    },
    deployment: null,
    facts: Object.fromEntries(Object.entries(FIXED_FACTS).map(([k, f]) => [k, { value: f.value, origin: "DECLARED", source: f.source }])),
  } as EnvironmentDoc;
}

export function newPolicy(): PolicyDoc {
  return {
    schema_version: "byul-policy/0.1",
    policy_id: "",
    policy_version: "1",
    created_at: new Date().toISOString(),
    data_origin: "DECLARED",
    status: "DRAFT",
    target_ref: "",
    environment_ref: null,
    validity: { valid_from: null, valid_until: null },
    approval: null,
    verification: { pack: { id: "", revision: 0 }, values: {}, scope: { include: [], exclude: [] }, exceptions: [] },
    runtime: {
      gateway: { allowed_models: [], output_default_tokens: 128, output_max_tokens: 128, max_body_bytes: 65536, max_context_tokens: null },
      enforcement: null,
      exec_exceptions: [],
    },
  } as PolicyDoc;
}

/** facts 값을 false로 두면서 비사용 근거가 비어 있으면 경고(계약 원칙). 저장은 막지 않는다. */
export function factWarnings(doc: EnvironmentDoc): FieldIssue[] {
  const out: FieldIssue[] = [];
  for (const [name, fact] of Object.entries(doc.facts ?? {})) {
    if (fact && fact.value === false && !(fact.absence_evidence ?? "").trim()) {
      out.push({ path: `/facts/${name}/absence_evidence`, message: "'사용 안 함'으로 두려면 비사용 근거가 필요합니다(없으면 update가 인정하지 않음)" });
    }
  }
  return out;
}

export type FormProps<T> = { initialDoc?: T; doc: T; setDoc: (d: T) => void; issues: FieldIssue[]; warnings: FieldIssue[]; isNew: boolean; onLocalIssue?: (path: string, message: string | null) => void };

export function useCtx<T>({ doc, setDoc, issues, warnings, onLocalIssue }: FormProps<T>): FormCtx {
  return {
    doc: doc as unknown as Doc,
    set: (path, value) => setDoc((value === undefined ? deleteIn(doc, path) : setIn(doc, path, value)) as T),
    issues,
    warnings,
    reportIssue: onLocalIssue,
  };
}

export type Values = Record<string, unknown>;

/** 객체 하나에서 키를 넣거나(값) 지운다(undefined). */
export function putKey(obj: Values, key: string, value: unknown): Values {
  const next = { ...obj };
  if (value === undefined) delete next[key];
  else next[key] = value;
  return next;
}

export function filled(fields: InputField[], values: Values, others?: Record<string, Values | undefined>): [number, number] {
  const shown = fields.filter((f) => visible(f, values, others));
  return [shown.filter((f) => hasConfirmedAnswer(values[f.key])).length, shown.length];
}

export function Progress({ done, total }: { done: number; total: number }) {
  if (total === 0) return null;
  return (
    <span className={`${p.progress} ${done === total ? p.progressDone : ""}`} aria-label={`입력 ${done}/${total}`}>
      {done}/{total}
    </span>
  );
}

export function CheckChips({ checks }: { checks: string[] }) {
  if (!checks.length) return null;
  return (
    <span className={p.tagRow}>
      {checks.map((c) => (
        <span key={c} className={p.tag}>
          {c}
        </span>
      ))}
    </span>
  );
}

export function Note({ children }: { children: ReactNode }) {
  return <div className={p.noteBox}>{children}</div>;
}

export function ReadOnly({ label, value }: { label: string; value: string }) {
  return (
    <label className={`${p.field} ${p.readOnly}`}>
      <span className={p.readOnlyLabel}>{label}<small aria-hidden="true">읽기 전용</small></span>
      <input className="input" aria-label={label} value={value} readOnly />
    </label>
  );
}

// --- 환경 -------------------------------------------------------------------

export type Profile = {
  catalog_version: string;
  framework_checklist_sha256: string | null;
  role: string | null;
  profile_status: string | null;
  conditions: Record<string, { values: Values; origin: string | null; source: string | null }>;
  absence_claims: Record<string, Claim>;
};
export type Claim = {
  status: "draft" | "reviewed";
  reviewer: string | null;
  reviewed_at: string | null;
  disabled: boolean | null;
  nonexposed: boolean | null;
  references: string[];
  target: { engine: string | null; version: string | null; source_commit: string | null; image_digest: string | null; environment_snapshot_sha256: string | null };
};

export function profileOf(doc: EnvironmentDoc): Profile | null {
  const v = (doc as unknown as Values).framework_profile;
  return v && typeof v === "object" ? (v as Profile) : null;
}

/** 제품 전제로 정해진 사실. 묻지 않고 항상 이 값으로 저장한다. */
export const FIXED_FACTS: Record<string, { value: boolean; source: string; note: string }> = {
  gateway: { value: true, source: "byul runtime Gateway 전제", note: "byul Gateway를 사용합니다." },
};

/** 조건 카드별 답. 다른 카드의 답을 보고 나타나는 질문에 쓴다. */
export function conditionValues(profile: Profile | null): Record<string, Values | undefined> {
  return Object.fromEntries(Object.entries(profile?.conditions ?? {}).map(([k, v]) => [k, v.values]));
}
