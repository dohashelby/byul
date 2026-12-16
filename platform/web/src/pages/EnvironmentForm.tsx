import { useEffect, useState } from "react";
import { useInputCatalog } from "../api/hooks";
import type { EnvironmentDoc, FieldIssue, InputCatalog } from "../api/types";
import { InputFieldView, KvInput, Segmented } from "../components/Choice";
import {
    JsonField, NumberField,
    SelectField,
    TextField,
    deleteIn,
    getIn,
    issuesAt,
    setIn, type FormCtx,
    FieldMessages
} from "../components/Form";
import { environmentSnapshotSha256 } from "../lib/canonical";
import {
    CATALOG_VERSION,
    ENV_CONDITIONS,
    FRAMEWORK_CHECKLIST_SHA256, isRequired,
    visible,
    type EnvCondition
} from "../lib/frameworkCatalog";
import { DEPLOYMENT_KIND, ENGINE_NAME, FACT_LABEL } from "../lib/labels";
import { versionFieldVisible, versionProfile } from "../lib/inputPreparation";
import p from "./pages.module.css";
import { InputNavigation } from "../components/InputEditor";
import { formatAnswer, hasConfirmedAnswer } from "../lib/inputUx";

import { FACT_HINT, type FormProps, useCtx, type Values, putKey, filled, Progress, CheckChips, Note, ReadOnly, type Profile, type Claim, profileOf, FIXED_FACTS, conditionValues } from "./formShared";

const emptyProfile = (): Profile => ({
  catalog_version: CATALOG_VERSION,
  framework_checklist_sha256: FRAMEWORK_CHECKLIST_SHA256,
  role: null,
  profile_status: null,
  conditions: {},
  absence_claims: {},
});
const emptyClaim = (): Claim => ({
  status: "draft",
  reviewer: null,
  reviewed_at: null,
  disabled: null,
  nonexposed: null,
  references: [],
  target: { engine: null, version: null, source_commit: null, image_digest: null, environment_snapshot_sha256: null },
});

// 엔진·GPU 칸에서 고를 수 있는 값. 목록 밖 값도 직접 입력할 수 있다.
const GPU_MODELS = ["H200", "H100", "A100", "L40S", "L4", "A10G"];

/** 사실(facts)마다 묻는 조건 카드. 사실 하나는 한 카드에서만 묻는다. */
export const CONDITION_FACTS: Record<string, string[]> = {
  entry: ["gateway"],
  users: ["prefix_cache", "prefix_cache_or_shared_cache"],
  supply: ["dynamic_import", "alternate_sources_or_formats_or_derived_cache", "remote_acquisition_or_retry"],
  features: ["r10_features", "request_code_revision_selection"],
  weights: ["shared_or_remote_weights"],
  responsibility: ["managed_or_external_fallback"],
};

type DerivedFact = { cond: string; key: string; from: string; yes: string[]; no: string[] };
/** 조건 답 하나로 정해지는 사실. 따로 묻지 않고 그 답을 고칠 때 함께 바꾼다. 목록에 없는 답은 모름(null)이다. */
export const DERIVED_FACTS: Record<string, DerivedFact> = {};

/** 조건 답에서 사실 값. 답이 없으면 undefined(정하지 않음). */
export function deriveFact(rule: DerivedFact, answer: unknown): boolean | null | undefined {
  if (answer === undefined) return undefined;
  if (typeof answer === "string" && rule.yes.includes(answer)) return true;
  if (typeof answer === "string" && rule.no.includes(answer)) return false;
  return null;
}

/** 이 조건 카드에 그리는 계약 필드의 경로. 오류가 있으면 카드를 펼친다. */
const CONDITION_PATHS: Record<string, string[]> = {
  engine: ["/target/engine"],
  supply: ["/target/model"],
  placement: ["/target/runtime"],
  host: ["/deployment"],
};

type Fact = NonNullable<EnvironmentDoc["facts"]>[string];
type CondEntry = Profile["conditions"][string];

const FACT_VALUE_LABEL = (v: unknown) => (v === true ? "사용" : v === false ? "사용 안 함" : v === null ? "모름" : "미입력");

function withProfile(d: EnvironmentDoc, fn: (pr: Profile) => Profile): EnvironmentDoc {
  return { ...d, framework_profile: fn(profileOf(d) ?? emptyProfile()) } as EnvironmentDoc;
}

/**
 * 사실 하나를 넣거나(값) 지운다(undefined). 화면에서 고른 값이라 출처는 직접 입력(예시 문서면 예시)이다.
 * update는 source가 없는 사실을 모름으로 보므로 어디서 입력했는지 항상 남긴다. '사용 안 함'이 아니면 비사용 근거를 지운다.
 */
function withFact(d: EnvironmentDoc, name: string, value: unknown, source = `byul platform 환경 입력 (${FACT_LABEL[name]})`): EnvironmentDoc {
  const prev = d.facts?.[name];
  const facts = { ...(d.facts ?? {}) } as Record<string, Fact>;
  if (value === undefined) delete facts[name];
  else {
    const next = { value, origin: d.data_origin === "EXAMPLE" ? "EXAMPLE" : "DECLARED", source } as Fact;
    if (value === false && prev?.absence_evidence != null) next.absence_evidence = prev.absence_evidence;
    facts[name] = next;
  }
  let out = { ...d, facts } as EnvironmentDoc;
  if (value !== false && profileOf(out)?.absence_claims[name]) {
    out = withProfile(out, (pr) => ({ ...pr, absence_claims: putKey(pr.absence_claims, name, undefined) as Profile["absence_claims"] }));
  }
  return out;
}

/** 조건 카드 하나의 답을 고친다. 그 답으로 정해지는 사실도 함께 바꾼다. */
function withCondition(d: EnvironmentDoc, key: string, values: Values): EnvironmentDoc {
  const before = profileOf(d)?.conditions[key];
  // 이전 판본에 저장된 카드 출처는 지우지 않는다(화면에서는 더 묻지 않는다).
  const next = { origin: null, source: null, ...before, values };
  const empty = !Object.keys(values).length && next.origin === null && next.source === null;
  let out = withProfile(d, (pr) => ({ ...pr, conditions: putKey(pr.conditions, key, empty ? undefined : next) as Profile["conditions"] }));
  if (key === "placement") {
    for (const runtimeKey of ["tp_size", "pp_size"] as const) {
      if (Object.is(before?.values[runtimeKey], values[runtimeKey])) continue;
      if (values[runtimeKey] !== undefined && values[runtimeKey] !== null) out = setIn(out, `/target/runtime/${runtimeKey}`, values[runtimeKey]);
      else if (out.target.runtime) out = deleteIn(out, `/target/runtime/${runtimeKey}`) as EnvironmentDoc;
    }
  }
  for (const name of CONDITION_FACTS[key] ?? []) {
    const rule = DERIVED_FACTS[name];
    const changed = rule && !Object.is(before?.values[rule.key], next.values[rule.key]);
    if (changed) out = withFact(out, name, deriveFact(rule, next.values[rule.key]), `byul platform 환경 입력 (${rule.from} 답)`);
  }
  return out;
}

/** update에 넘길 비사용 근거 요약. 확인한 사실과 확인 자료가 없으면 근거로 보지 않는다(null). */
export function claimSummary(name: string, claim: Claim): string | null {
  const found = [claim.disabled && "기능 비활성", claim.nonexposed && "외부 비노출"].filter(Boolean);
  if (!found.length || !claim.references.length) return null;
  return [
    `${claim.status === "reviewed" ? "검토 완료" : "작성 중"} 근거 framework_profile.absence_claims.${name}`,
    `확인: ${found.join("·")}`,
    `자료: ${claim.references.join(", ")}`,
    `검토: ${claim.reviewer ?? "검토자 미기록"}, ${claim.reviewed_at ?? "시각 미기록"}`,
  ].join(" / ");
}

/** 구조화된 비사용 근거를 고치고, 사실의 근거 요약을 그 내용으로 다시 만든다. */
function withClaim(d: EnvironmentDoc, name: string, claim: Claim | undefined): EnvironmentDoc {
  const out = withProfile(d, (pr) => ({ ...pr, absence_claims: putKey(pr.absence_claims, name, claim) as Profile["absence_claims"] }));
  const fact = out.facts?.[name];
  if (!fact) return out;
  return { ...out, facts: { ...out.facts, [name]: { ...fact, absence_evidence: claim ? claimSummary(name, claim) : null } } } as EnvironmentDoc;
}

/**
 * 화면에서 고친 문서를 저장 형식에 맞춘다. 사람이 고친 값이므로 자동 수집(MEASURED) 문서도 직접 입력(DECLARED)이 된다.
 * 전제로 정해진 사실은 항상 그 값으로 둔다.
 */
function normalizeEnv(d: EnvironmentDoc): EnvironmentDoc {
  let out = d.data_origin === "MEASURED" ? { ...d, data_origin: "DECLARED" as const } : d;
  for (const [name, f] of Object.entries(FIXED_FACTS)) {
    const cur = out.facts?.[name];
    if (cur?.value !== f.value || cur.source !== f.source) out = withFact(out, name, f.value, f.source);
  }
  // 이전 화면에서 source 없이 저장한 사실은 update가 모름으로 보므로 출처를 채운다.
  for (const [name, fact] of Object.entries(out.facts ?? {})) {
    if (fact && !fact.source) out = { ...out, facts: { ...out.facts, [name]: { ...fact, source: `byul platform 환경 입력 (${FACT_LABEL[name] ?? name})` } } } as EnvironmentDoc;
  }
  return out;
}

/** 카드 진행도: 보이는 조건 항목 + 따로 묻는 사실. 조건 답이나 전제로 정해지는 사실은 세지 않는다. */
function cardProgress(cond: EnvCondition, doc: EnvironmentDoc, profile: Profile | null, hidden: string[] = []): [number, number] {
  const [d, t] = filled(cond.fields.filter((f) => f.key !== "echo_logprobs" && versionFieldVisible(hidden, cond.key, f.key)), profile?.conditions[cond.key]?.values ?? {}, conditionValues(profile));
  const asked = (CONDITION_FACTS[cond.key] ?? []).filter((n) => !DERIVED_FACTS[n] && !FIXED_FACTS[n]);
  const contract = cond.key === "engine" ? [doc.target.engine.name || null, doc.target.engine.version, doc.target.engine.image_digest]
    : cond.key === "supply" ? [doc.target.model.id, doc.target.model.revision]
    : cond.key === "placement" ? [doc.target.runtime?.gpu_count, doc.target.runtime?.gpu_model]
    : cond.key === "host" ? [doc.deployment?.kind] : [];
  return [d + asked.filter((n) => doc.facts?.[n]?.value != null).length + contract.filter((v) => v != null).length, t + asked.length + contract.length];
}

export function environmentProgress(doc: EnvironmentDoc, catalog?: InputCatalog) {
  const profile = profileOf(doc);
  const hidden = versionProfile(catalog, doc)?.hidden_fields ?? [];
  const remaining: { label: string; path: string }[] = [];
  const contract = [
    ["engine", "/target/engine/name", "엔진"], ["engine", "/target/engine/version", "버전"],
    ["engine", "/target/engine/image_digest", "이미지 digest"], ["supply", "/target/model/id", "API 모델명"],
    ["supply", "/target/model/revision", "모델 판본"], ["placement", "/target/runtime/gpu_count", "GPU 수"],
    ["placement", "/target/runtime/gpu_model", "GPU 모델"], ["host", "/deployment/kind", "배치 종류"],
  ];
  const others = conditionValues(profile);
  const groups = ENV_CONDITIONS.map(c => {
    const [done, total] = cardProgress(c, doc, profile, hidden);
    for (const [key, path, label] of contract) {
      if (key === c.key && !getIn(doc, path) && getIn(doc, path) !== 0) remaining.push({ label, path });
    }
    const values = profile?.conditions[c.key]?.values ?? {};
    for (const f of c.fields) {
      if (f.key !== "echo_logprobs" && versionFieldVisible(hidden, c.key, f.key) && visible(f, values, others) && !hasConfirmedAnswer(values[f.key]))
        remaining.push({ label: f.label, path: `/framework_profile/conditions/${c.key}/values/${f.key}` });
    }
    for (const name of CONDITION_FACTS[c.key] ?? []) {
      if (!DERIVED_FACTS[name] && !FIXED_FACTS[name] && doc.facts?.[name]?.value == null)
        remaining.push({ label: FACT_LABEL[name] ?? name, path: `/facts/${name}` });
    }
    return { id: `env-${c.key}`, title: c.title, state: `${done}/${total}`, progress: [done, total] as [number, number] };
  });
  return { groups, remaining, done: groups.reduce((n, g) => n + g.progress[0], 0), total: groups.reduce((n, g) => n + g.progress[1], 0) };
}

type EnvEdit = { ctx: FormCtx; doc: EnvironmentDoc; profile: Profile | null; apply: (fn: (d: EnvironmentDoc) => EnvironmentDoc) => void; snapshot: string | null; hiddenFields: string[]; catalog?: InputCatalog };

export function EnvironmentForm(props: FormProps<EnvironmentDoc>) {
  const setDoc = (d: EnvironmentDoc) => props.setDoc(normalizeEnv(d));
  const ctx = useCtx({ ...props, setDoc });
  const { doc } = props;
  const profile = profileOf(doc);
  const apply = (fn: (d: EnvironmentDoc) => EnvironmentDoc) => setDoc(fn(doc));
  const catalogQuery = useInputCatalog();
  const catalog = catalogQuery.data;
  const selectedProfile = versionProfile(catalog, doc);
  const [snapshot, setSnapshot] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    environmentSnapshotSha256(doc as unknown as Values).then((h) => live && setSnapshot(h), () => live && setSnapshot(null));
    return () => {
      live = false;
    };
  }, [doc]);

  const [onlyMissing, setOnlyMissing] = useState(false);
  useEffect(() => {
    if (props.issues.length) setOnlyMissing(false);
  }, [props.issues.length]);
  const progress = environmentProgress(doc, catalog);
  const edit: EnvEdit = { ctx, doc, profile, apply, snapshot, hiddenFields: selectedProfile?.hidden_fields ?? [], catalog };

  return (
    <div className={`${p.inputForm} stack`}>
      <InputNavigation label="환경 구역 바로가기" done={progress.done} total={progress.total}
        summary={[doc.environment_id, ENGINE_NAME[doc.target.engine.name] ?? doc.target.engine.name, doc.target.engine.version].filter(Boolean).join(" · ")}
        missing={progress.remaining} issues={ctx.issues.length}
        onNavigate={() => setOnlyMissing(false)}
        items={[{ id: "env-basic", title: "기본 정보" }, ...progress.groups]} />
      <div className={p.inputContent}>
        <section id="env-basic" className="card card-pad stack">
          <div className={p.editorSectionTitle}>
            <h2>기본 정보</h2>
            {props.isNew ? <span className="small muted">저장 시 판본 1 생성</span> : <span className={p.progress}>판본 {doc.revision}</span>}
          </div>
          <p className="notice">검증할 환경과 대상 엔진을 지정하세요. <span className={p.requiredNote}>* 필수</span></p>
          <div className={p.formGrid}>
            {props.isNew
              ? <TextField ctx={ctx} path="/environment_id" label="환경 ID" placeholder="예) production-seoul" hint="저장 후에는 변경할 수 없어요." required />
              : <ReadOnly label="환경 ID" value={doc.environment_id} />}
            <TextField ctx={ctx} path="/target/target_ref" label="대상 ID (target_ref)" placeholder="예) inference-01" hint="정책에 연결할 대상의 ID를 입력하세요." required />
            <SelectField ctx={ctx} path="/target/engine/name" label="엔진" options={Object.entries(ENGINE_NAME).map(([value, label]) => ({ value, label }))} required />
            <TextField ctx={ctx} path="/target/engine/version" label="버전" nullable suggestions={catalog?.versions.filter((v) => v.engine === doc.target.engine.name).map((v) => v.version)} placeholder="버전 선택 또는 직접 입력" hint="비워 두면 버전을 미확인으로 저장해요." />
          </div>
          {doc.target.engine.name && <div className="small muted" role="status">
            {selectedProfile ? `판본 지원 프로파일: ${selectedProfile.profiles.join(", ")}. 등록된 기능 범위만 확인됩니다.` : "판본별 지원 정보 미확인 — 공통 필드를 유지합니다."}
            {catalogQuery.isError && " 지원 정보를 불러오지 못했습니다."}
          </div>}
          <FieldMessages ctx={ctx} path="/framework_profile" exact />
        </section>
        <ConditionsSection edit={edit} onlyMissing={onlyMissing} setOnlyMissing={setOnlyMissing} />
      </div>
    </div>
  );
}

/** 조건 카드 안에 그리는 계약 필드(target·deployment). 다른 구역에서 다시 묻지 않는다. */
function ContractFields({ cond, ctx, doc }: { cond: string; ctx: FormCtx; doc: EnvironmentDoc }) {
  switch (cond) {
    case "engine": {
      return (
        <div className={p.formGrid}>
          <SelectField ctx={ctx} path="/target/engine/runtime_kind" label="실행 엔진 종류" options={["vllm", "sglang", "mock"].map((value) => ({ value, label: value }))} />
          <TextField ctx={ctx} path="/target/engine/image_digest" label="이미지 digest" nullable placeholder="sha256:…" hint="sha256: 뒤에 소문자 16진수 64자" />
          <TextField ctx={ctx} path="/target/engine/source_commit" label="소스 커밋" nullable hint="소문자 16진수 7~40자" />
        </div>
      );
    }
    case "supply":
      return (
        <div className={p.formGrid}>
          <TextField ctx={ctx} path="/target/model/id" label="API 모델명" hint="요청의 model 값과 일치하는 이름" nullable />
          <TextField ctx={ctx} path="/target/model/revision" label="모델 판본" nullable />
          {doc.target.model.inventory_sha256 && <ReadOnly label="snapshot 목록 해시" value={doc.target.model.inventory_sha256} />}
          <TextField ctx={ctx} path="/target/model/tokenizer_revision" label="토크나이저 판본" nullable />
        </div>
      );
    case "placement":
      return (
        <div className={p.formGrid}>
          <NumberField ctx={ctx} path="/target/runtime/nodes" label="노드 수" optional />
          <NumberField ctx={ctx} path="/target/runtime/tp_groups" label="TP 그룹 수" optional />
          <NumberField ctx={ctx} path="/target/runtime/gpu_count" label="GPU 수" nullable />
          <TextField ctx={ctx} path="/target/runtime/gpu_model" label="GPU 모델" nullable suggestions={GPU_MODELS} placeholder="목록에서 고르거나 입력 (모르면 비워 둠)" />
          <TextField ctx={ctx} path="/target/runtime/driver" label="드라이버" nullable />
        </div>
      );
    case "host": {
      const deployment = doc.deployment;
      return (
        <div className="stack" style={{ gap: 10 }}>
          <div className={p.qField} data-field-path="/deployment">
            <div className={p.qLabel}>
              <span className={p.req}>배치 종류</span>
            </div>
            <Segmented
              label="배치 종류"
              value={deployment ? deployment.kind : deployment === null ? null : undefined}
              onChange={(v) => ctx.set("/deployment", v ? { ...(deployment ?? {}), kind: v } : null)}
              options={[...Object.entries(DEPLOYMENT_KIND).map(([k, v]) => ({ value: k, label: v })), { value: null, label: "모름" }]}
            />
            <FieldMessages ctx={ctx} path="/deployment" exact />
          </div>
          {deployment && (
            <div className={p.formGrid}>
              {deployment.kind === "kubernetes" && <TextField ctx={ctx} path="/deployment/kubernetes_context" label="Kubernetes context" nullable />}
              {deployment.kind === "kubernetes" && <TextField ctx={ctx} path="/deployment/namespace" label="namespace" nullable />}
              {deployment.kind === "kubernetes" && <TextField ctx={ctx} path="/deployment/engine_container" label="엔진 컨테이너" nullable />}
              <SelectField ctx={ctx} path="/deployment/gateway_schema_version" label="Gateway 정책 스키마" options={[{ value: "runtime-mvp/1.1", label: "Gateway 1.1" }, { value: "runtime-mvp/1.2", label: "Gateway 1.2" }, { value: "runtime-mvp/1.3", label: "Gateway 1.3" }]} />
              <SelectField ctx={ctx} path="/deployment/gateway_cache_isolation" label="Gateway cache isolation (1.2·1.3)" options={["off", "per_principal"].map((value) => ({ value, label: value }))} />
              <NumberField ctx={ctx} path="/deployment/engine_port" label="엔진 포트" nullable />
              <NumberField ctx={ctx} path="/deployment/management_port" label="관리 포트" nullable />
              <LabelsField ctx={ctx} path="/deployment/gateway_labels" label="Gateway labels" />
              <LabelsField ctx={ctx} path="/deployment/engine_labels" label="엔진 labels" />
              <LaunchSettingsFields ctx={ctx} />
              <JsonField ctx={ctx} path="/deployment/enforcement_intent" label="환경 집행 intent (정책에 없을 때)" rows={8} hint="집행 의도 원본 JSON을 입력합니다. 모르면 비워 둡니다." />
            </div>
          )}
        </div>
      );
    }
    default:
      return null;
  }
}

/** 승인값의 생략·null·false를 구분해서 편집한다. */
function LaunchSettingsFields({ ctx }: { ctx: FormCtx }) {
  const keys = ["trust_remote_code", "trust_request_mm_kwargs", "code_revision", "revision", "tokenizer_revision", "enable_multimodal"];
  const bools = new Set(["trust_remote_code", "trust_request_mm_kwargs", "enable_multimodal"]);
  const set = (key: string, value: unknown) => {
    const settings = { ...((getIn(ctx.doc, "/deployment/launch_settings") ?? {}) as Values) };
    if (value === undefined) delete settings[key];
    else settings[key] = value;
    ctx.set("/", { ...setIn(ctx.doc, "/deployment/launch_settings", settings), schema_version: "byul-environment/0.2" });
  };
  return <fieldset>
    <legend>승인한 엔진 실행 설정</legend>
    <p className="notice">미입력은 승인값 미정, 모름은 null입니다. 선언된 Pod 설정과 다르면 재검증을 요청합니다.</p>
    {keys.map((key) => {
      const value = getIn(ctx.doc, `/deployment/launch_settings/${key}`);
      const mode = value === undefined ? "absent" : value === null ? "unknown" : "value";
      return <div key={key}>
        <label>{key}
          <select className="select" aria-label={`${key} 승인 상태`} value={bools.has(key) && mode === "value" ? String(value) : mode}
            onChange={(e) => set(key, e.target.value === "absent" ? undefined : e.target.value === "unknown" ? null : bools.has(key) ? e.target.value === "true" : "")}>
            <option value="absent">미입력 (비교 안 함)</option>
            <option value="unknown">모름 (null)</option>
            {bools.has(key) ? <><option value="false">꺼짐 (false)</option><option value="true">켜짐 (true)</option></> : <option value="value">승인 판본 입력</option>}
          </select>
        </label>
        {!bools.has(key) && mode === "value" && <input className="input" aria-label={`${key} 승인 판본`} maxLength={128} value={String(value)} onChange={(e) => set(key, e.target.value)} />}
        <FieldMessages ctx={ctx} path={`/deployment/launch_settings/${key}`} />
      </div>;
    })}
    <FieldMessages ctx={ctx} path="/deployment/launch_settings" exact />
  </fieldset>;
}

/** Kubernetes label 같은 문자열 표. 비우면 필드를 넣지 않는다. */
function LabelsField({ ctx, path, label }: { ctx: FormCtx; path: string; label: string }) {
  return (
    <div className={`${p.qField} ${p.qWide}`}>
      <div className={p.qLabel}>{label}</div>
      <KvInput value={getIn(ctx.doc, path)} onChange={(v) => ctx.set(path, v)} keyLabel="label" valueLabel="값" suggestions={["app", "app.kubernetes.io/name", "app.kubernetes.io/component"]} blank="" />
      <FieldMessages ctx={ctx} path={path} />
    </div>
  );
}

/** 조건 카드 안의 사실 하나. 조건 답에서 정해지면 값만 보여주고, 아니면 여기서 묻는다. */
function FactRow({ name, entry, edit }: { name: string; entry: CondEntry | undefined; edit: EnvEdit }) {
  const { ctx, doc, profile, apply, snapshot } = edit;
  const fact = doc.facts?.[name];
  const base = `/facts/${name}`;
  const rule = DERIVED_FACTS[name];
  const fixed = FIXED_FACTS[name];
  const claim = profile?.absence_claims[name];
  const answered = rule ? entry?.values[rule.key] !== undefined : false;
  return (
    <div className={p.factRow} data-field-path={base}>
      <div className={p.factHead}>
        <div>
          <strong>{FACT_LABEL[name]}</strong> <span className="mono muted small">{name}</span>
          <div className="muted small">
            {fixed ? fixed.note : rule ? (answered ? `위 '${rule.from}' 답으로 정해집니다.` : fact ? `이전에 입력한 값입니다. 위 '${rule.from}'을 고르면 그 답으로 바뀝니다.` : `위 '${rule.from}'을 고르면 정해집니다.`) : FACT_HINT[name]}
          </div>
        </div>
        {fixed || rule ? (
          <span className={p.factDerived}>{fixed ? "기본값 · " : ""}{FACT_VALUE_LABEL(fixed ? fixed.value : fact?.value)}</span>
        ) : (
          <Segmented
            label={FACT_LABEL[name]}
            value={fact ? fact.value : undefined}
            onChange={(v) => apply((d) => withFact(d, name, v))}
            options={[
              { value: true, label: "사용" },
              { value: false, label: "사용 안 함" },
              { value: null, label: "모름" },
            ]}
          />
        )}
      </div>
      {fact?.value === false && (
        <>
          {!claim && fact.absence_evidence && <div className="small">이전에 적은 근거: {fact.absence_evidence}</div>}
          {claim && (
            <div className="small muted">
              {fact.absence_evidence ? `update에 넘길 근거 요약: ${fact.absence_evidence}` : "확인한 사실(기능 비활성·외부 비노출)과 확인 자료를 하나 이상 채우면 근거 요약이 만들어집니다."}
            </div>
          )}
          <ClaimEditor
            name={name}
            claim={claim}
            doc={doc}
            snapshot={snapshot}
            issues={issuesAt(ctx.issues, `/framework_profile/absence_claims/${name}`)}
            onChange={(next) => apply((d) => withClaim(d, name, next))}
          />
        </>
      )}
      <FieldMessages ctx={ctx} path={base} />
    </div>
  );
}

function ClaimEditor({
  name,
  claim,
  doc,
  snapshot,
  issues,
  onChange,
}: {
  name: string;
  claim: Claim | undefined;
  doc: EnvironmentDoc;
  snapshot: string | null;
  issues: FieldIssue[];
  onChange: (c: Claim | undefined) => void;
}) {
  if (!claim) {
    return (
      <div className={p.claimBox}>
        <span className="small muted">구조화된 비사용 근거가 없습니다. 비적용 후보로 보려면 근거를 기록하세요.</span>
        <button type="button" className="btn btn-small" style={{ alignSelf: "flex-start" }} onClick={() => onChange(emptyClaim())}>
          비사용 근거 기록
        </button>
      </div>
    );
  }
  const set = (patch: Partial<Claim>) => onChange({ ...claim, ...patch });
  const reviewed = claim.status === "reviewed";
  const engine = doc.target.engine;
  const stale = claim.target.environment_snapshot_sha256 != null && snapshot != null && claim.target.environment_snapshot_sha256 !== snapshot;
  const targetDiff =
    claim.target.engine !== null &&
    (claim.target.engine !== engine.name || claim.target.version !== engine.version || claim.target.source_commit !== engine.source_commit || claim.target.image_digest !== engine.image_digest);
  const local = claim.reviewed_at ? toLocal(claim.reviewed_at) : "";
  return (
    <div className={p.claimBox}>
      <div className="row wrap" style={{ justifyContent: "space-between" }}>
        <strong className="small">비사용 근거</strong>
        <Segmented
          label="근거 상태"
          value={claim.status}
          onChange={(v) => v && set({ status: v as Claim["status"] })}
          options={[
            { value: "draft", label: "작성 중" },
            { value: "reviewed", label: "검토 완료" },
          ]}
        />
      </div>
      <div className={p.qGrid}>
        <label className={p.field}>
          <span className={reviewed ? p.req : undefined}>검토자</span>
          <input className="input" value={claim.reviewer ?? ""} onChange={(e) => set({ reviewer: e.target.value || null })} />
        </label>
        <label className={p.field}>
          <span className={reviewed ? p.req : undefined}>검토 시각</span>
          <input
            className="input"
            type="datetime-local"
            value={local}
            onChange={(e) => set({ reviewed_at: e.target.value ? new Date(e.target.value).toISOString().replace(/\.\d{3}Z$/, "Z") : null })}
          />
        </label>
        <div className={p.qField}>
          <div className={p.qLabel}>
            <span className={reviewed ? p.req : undefined}>확인한 사실</span>
          </div>
          <div className={p.checks}>
            <label className={`${p.check} ${claim.disabled ? p.checkOn : ""}`}>
              <input type="checkbox" checked={claim.disabled === true} onChange={(e) => set({ disabled: e.target.checked ? true : null })} />
              기능 비활성
            </label>
            <label className={`${p.check} ${claim.nonexposed ? p.checkOn : ""}`}>
              <input type="checkbox" checked={claim.nonexposed === true} onChange={(e) => set({ nonexposed: e.target.checked ? true : null })} />
              외부 비노출
            </label>
          </div>
        </div>
      </div>
      <InputFieldView
        field={{ key: "references", label: "확인 자료 (유효 설정·등록 경로·소비 경로)", kind: "list", placeholder: "예: deploy/values.yaml#L40" }}
        required={reviewed}
        value={claim.references.length ? claim.references : undefined}
        onChange={(v) => set({ references: Array.isArray(v) ? (v as string[]) : [] })}
      />
      <div className={p.claimTarget}>
        <div className="small">
          <span className={`muted ${reviewed ? p.req : ""}`}>대상</span>{" "}
          <span className="mono">
            {[claim.target.engine, claim.target.version, claim.target.source_commit?.slice(0, 12), claim.target.image_digest?.slice(0, 19)].filter(Boolean).join(" · ") || "미기록"}
          </span>
          <br />
          <span className="muted">환경 snapshot </span>
          <span className="mono">{claim.target.environment_snapshot_sha256 ? `${claim.target.environment_snapshot_sha256.slice(0, 16)}…` : "미기록"}</span>
          {stale && <span className={p.fieldWarn}> · 이 근거를 기록한 뒤 환경 입력이 바뀌었습니다. 다시 검토하세요.</span>}
          {targetDiff && <span className={p.fieldWarn}> · 조건 1의 엔진 값과 다릅니다.</span>}
        </div>
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className="btn btn-small"
            disabled={!snapshot}
            onClick={() =>
              set({
                target: {
                  engine: engine.name || null,
                  version: engine.version ?? null,
                  source_commit: engine.source_commit ?? null,
                  image_digest: engine.image_digest ?? null,
                  environment_snapshot_sha256: snapshot,
                },
              })
            }
          >
            현재 환경으로 대상 고정
          </button>
          <button type="button" className="btn btn-small btn-ghost" onClick={() => onChange(undefined)}>
            근거 삭제
          </button>
        </div>
      </div>
      {issues.map((i, k) => (
        <span key={k} className={p.fieldError}>
          {i.path.replace(`/framework_profile/absence_claims/${name}`, "") || "근거"}: {i.message}
        </span>
      ))}
    </div>
  );
}

function toLocal(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function ConditionsSection({ edit, onlyMissing, setOnlyMissing }: {
  edit: EnvEdit; onlyMissing: boolean; setOnlyMissing: (value: boolean) => void;
}) {
  return (
    <section id="env-conditions" className="card card-pad stack">
      <div className="row wrap" style={{ justifyContent: "space-between" }}>
        <h2>12개 환경 조건</h2>
        <div className={p.inputToolbar}>{[false, true].map((open) => <button key={String(open)} type="button" className="btn btn-small" onClick={(e) => e.currentTarget.closest("section")?.querySelectorAll<HTMLDetailsElement>("details[data-editor-card]").forEach((node) => { node.open = open; })}>{open ? "전체 펼치기" : "전체 접기"}</button>)}</div>
        <label className="row small" style={{ gap: 6 }}>
          <input type="checkbox" checked={onlyMissing} onChange={(e) => setOnlyMissing(e.target.checked)} />
          미입력이 남은 조건만
        </label>
      </div>
      <p className="notice small">확인하지 못한 값은 ‘모름’으로 두세요. ‘사용 안 함’을 선택하면 비적용 근거가 필요합니다.</p>
      {ENV_CONDITIONS.map((cond) => {
        const [done, total] = cardProgress(cond, edit.doc, edit.profile, edit.hiddenFields);
        if (onlyMissing && done === total) return null;
        return <ConditionCard key={cond.key} cond={cond} done={done} total={total} edit={edit} />;
      })}
    </section>
  );
}

function ConditionCard({ cond, done, total, edit }: { cond: EnvCondition; done: number; total: number; edit: EnvEdit }) {
  const { ctx, doc, profile, apply } = edit;
  const entry = profile?.conditions[cond.key];
  const values = entry?.values ?? {};
  const others = conditionValues(profile);
  const update = (next: Values) => apply((d) => withCondition(d, cond.key, next));
  const path = `/framework_profile/conditions/${cond.key}`;
  const facts = CONDITION_FACTS[cond.key] ?? [];
  const own = issuesAt(ctx.issues, path);
  const related = [...(CONDITION_PATHS[cond.key] ?? []), ...facts.flatMap((n) => [`/facts/${n}`, `/framework_profile/absence_claims/${n}`])];
  const hasError = own.length > 0 || related.some((r) => issuesAt(ctx.issues, r).length > 0);
  const [open, setOpen] = useState(hasError);
  useEffect(() => {
    if (hasError) setOpen(true);
  }, [hasError]);
  return (
    <details id={`env-${cond.key}`} data-editor-card data-field-path={path} className={p.fold} open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className={p.foldHead}>
        <span className={p.foldNo}>{cond.no}</span>
        <span className={p.foldTitle}>{cond.title}<small className={p.foldSummary}>{cond.key === "engine" ? `${doc.target.engine.name || "엔진 미선택"} · ${doc.target.engine.version || "판본 미확인"}` : cond.key === "supply" ? doc.target.model.id || "모델 미입력" : cond.fields.filter((f) => values[f.key] !== undefined && f.key !== "echo_logprobs").slice(0, 2).map((f) => `${f.label}: ${formatAnswer(values[f.key])}`).join(" · ") || "미입력"}</small></span>
        <Progress done={done} total={total} />
      </summary>
      <div className={p.foldBody}>
        {cond.elsewhere && (
          <details className={p.inlineHelp}><summary>기존 설정·확인 자료 안내</summary><Note>
            {cond.elsewhere && <div>{cond.elsewhere}</div>}
          </Note></details>
        )}
        <ContractFields cond={cond.key} ctx={ctx} doc={doc} />
        {cond.key === "features" && values.echo_logprobs !== undefined && <Note>이전 입력 반환·logprobs 통합 답변: {FACT_VALUE_LABEL(values.echo_logprobs)}. 원본만 보존하며 세 기능의 개별 답변으로 추정하지 않습니다.</Note>}
        <div className={p.qGrid}>
          {cond.fields
            .filter((f) => f.key !== "echo_logprobs" && visible(f, values, others) && (versionFieldVisible(edit.hiddenFields, cond.key, f.key) || issuesAt(ctx.issues, `${path}/values/${f.key}`).length > 0))
            .map((f) => (
              <InputFieldView
                key={f.key}
                field={f}
                path={`${path}/values/${f.key}`}
                value={values[f.key]}
                required={isRequired(f, values, others)}
                error={issuesAt(ctx.issues, `${path}/values/${f.key}`)[0]?.message}
                onChange={(v) => update(putKey(values, f.key, v))}
              />
            ))}
        </div>
        {facts.length > 0 && (
          <div className={p.factList}>
            {facts.map((name) => (
              <FactRow key={name} name={name} entry={entry} edit={edit} />
            ))}
          </div>
        )}
        <div className="small muted">
          관련 기본 확인 점검: <CheckChips checks={cond.baseChecks} /> {cond.baseChecks.length ? " · " : ""}
          {cond.otherChecks}
        </div>
        {own
          .filter((e) => !cond.fields.some((f) => e.path.startsWith(`${path}/values/${f.key}`)))
          .map((e, i) => (
            <span key={i} className={p.fieldError}>
              {e.path.replace(path, "") || cond.title}: {e.message}
            </span>
          ))}
      </div>
    </details>
  );
}
