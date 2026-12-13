import { Link } from "react-router-dom";
// update 격리 검증 보고서 화면. 삭제된 update HTML 보고서(guard/report/html.py)의 내용을 모두 옮겼고,
// 모양은 runtime에서 가져온 platform 디자인을 따른다. 판정·집계 값은 서버가 RPT에서 꺼낸 그대로 쓴다.
import type { ReactNode } from "react";
import type { ReportCheck, ReportMark, ReportSide, ReportView as Report } from "../api/types";
import { Badge, EnumBadge, OriginBadge, VerdictBadge } from "../components/Badges";
import { DataTable, type Column } from "../components/DataTable";
import { Pagination, usePagination } from "../components/Pagination";
import { DetailPanel, KeyValue } from "../components/DetailPanel";
import { JsonView } from "../components/JsonView";
import { Dot, MetricCard, ui } from "../components/Misc";
import { ChartCard, Donut } from "../components/StackedBars";
import { Short, Time, Value } from "../components/Value";
import {
  APPLICABILITY,
  AREA,
  COMPARISON,
  COMPARISON_INFO_CODE,
  EVIDENCE_SOURCE,
  EXCEPTION_STATUS,
  FAILURE_REASON,
  FAILURE_REASON_ORDER,
  GAP,
  MODE_LONG,
  NOT_SELECTED,
  PACK_STATUS,
  POLICY_STATUS,
  SECURITY_FAILURE_TAG,
  VERDICT,
  entry,
  label,
  type Tone,
} from "../lib/labels";
import { OBSERVATION_NAMES } from "./reportObservationNames";
import p from "./pages.module.css";

const AXES = [
  ["security", "보안"],
  ["functional", "기능"],
  ["performance", "성능"],
] as const;

const EXECUTION_LABELS = {
  PENDING: "대기",
  RUNNING: "진행 중",
  COMPLETED: "완료",
  ABORTED: "중단",
  NOT_RUN: "미실행",
} as const;

const CHANGE_COMPARISONS = new Set(["REGRESSED", "FIXED"]);
const DETERMINED_COMPARISONS = new Set([...CHANGE_COMPARISONS, "NO_CHANGE", "STILL_FAILING"]);

const VERDICT_COLOR: Record<string, string> = {
  PASS: "var(--accent)",
  FAIL: "var(--error)",
  UNKNOWN: "var(--chart-gray)",
  NOT_APPLICABLE: "var(--chart-gray-2)",
  // binary-v2 PASS 미입증 FAIL. 위반 확인(빨강)·충족과 구분하고 PASS처럼 보이지 않게 한다.
  UNVERIFIED: "var(--warn)",
};

/** 표시 항목 한 줄 문구(update 보고서와 같은 문구). */
export function markText(m: ReportMark): string {
  switch (m.kind) {
    case "gap":
      return label(GAP, m.value);
    case "manual_declared":
      return "수동 입력(DECLARED, 자기 신고)";
    case "replaced":
      return `대체됨: 이전 ${label(EVIDENCE_SOURCE, m.source)} 증거(rev ${m.revision ?? "–"})${m.reason ? ` — ${m.reason}` : ""}`;
    case "functional_scope":
      return m.label ?? "기능 확인 범위";
    case "exception":
      return `${label(EXCEPTION_STATUS, m.status)} (만료 ${m.expires_at ?? "–"}, ${m.reason ?? "–"})`;
    case "tested_while_undetermined":
      return "적용 미정 상태로 시험함";
    default:
      return m.kind;
  }
}

const CONFIRMED = "CONFIRMED_VIOLATION";

/** 보안 축만 보이는 보고서인지(binary-v2·binary-v3). 원본 RPT의 판정 판본이며 이전 보고서는 null이다. */
export function isBinaryV2(report: Report) {
  return report.verdict_version === "binary-v2" || report.verdict_version === "binary-v3";
}

/** binary-v3 보고서인지(2026-12-09 결정: 영향도 HIGH 위반 확인만 FAIL, PASS에도 사유 태그). */
export function isBinaryV3(report: Report) {
  return report.verdict_version === "binary-v3";
}

/** binary-v3 PASS의 대표 사유. 사유 태그가 없는 PASS(검증된 PASS)는 null이다. */
export function primaryPassReason(side: ReportSide | null | undefined): string | null {
  if (side?.security !== "PASS") return null;
  const tags: readonly string[] = side.security_reason_tags ?? [];
  if (tags.length === 0) return null;
  return FAILURE_REASON_ORDER.find((tag) => tags.includes(tag)) ?? "UNRECORDED";
}

/**
 * binary-v3 화면 분류. 판정은 다시 하지 않고 보안 판정과 사유 태그만 읽는다.
 * - FAIL: 영향도 HIGH 점검의 위반 확인(v3 FAIL 그대로)
 * - BELOW_HIGH: 위반은 확인됐지만 영향도가 HIGH 아래라 PASS
 * - PASS_WITH_REASON: 대표 사유가 조건 미충족·판정 기준 부재·미실행·실행 실패 등인 PASS
 * - PASS: 사유 없는 PASS. 2026-12-13 사용자 결정으로 대표 사유가 증거 부족인 PASS도 여기 센다(원본 태그는 그대로).
 */
export type V3Category = "FAIL" | "BELOW_HIGH" | "PASS_WITH_REASON" | "PASS" | "NOT_APPLICABLE";

export const V3_ORDER: readonly V3Category[] = ["FAIL", "BELOW_HIGH", "PASS_WITH_REASON", "PASS", "NOT_APPLICABLE"];

export const V3_CATEGORY: Record<V3Category, { label: string; tone: Tone; color: string; note: string }> = {
  FAIL: { label: "FAIL", tone: "error", color: "var(--error)", note: "영향도 HIGH 점검에서 위반 확인" },
  BELOW_HIGH: { label: "영향 낮은 위반", tone: "warn", color: "var(--warn)", note: "위반은 확인됐지만 영향도가 HIGH 아래라 PASS" },
  PASS_WITH_REASON: { label: "사유 있는 PASS", tone: "muted", color: "var(--accent-3)", note: "위반은 관측되지 않았고 조건 미충족·판정 기준 부재·미실행·실행 실패가 대표 사유" },
  PASS: { label: "PASS", tone: "accent", color: "var(--accent)", note: "위반 미관측(대표 사유가 증거 부족인 PASS 포함)" },
  NOT_APPLICABLE: { label: "해당 없음", tone: "faint", color: "var(--chart-gray-2)", note: "적용 대상 아님" },
};

/** 대표 사유가 이것이면 사유 없는 PASS로 본다(2026-12-13 사용자 결정). */
const PLAIN_PASS_REASONS: ReadonlySet<string> = new Set(["INSUFFICIENT_EVIDENCE"]);

export function v3Category(side: ReportSide | null | undefined): V3Category | null {
  switch (side?.security) {
    case "FAIL":
      return "FAIL";
    case "NOT_APPLICABLE":
      return "NOT_APPLICABLE";
    case "PASS": {
      const reason = primaryPassReason(side);
      if (reason === CONFIRMED) return "BELOW_HIGH";
      return reason === null || PLAIN_PASS_REASONS.has(reason) ? "PASS" : "PASS_WITH_REASON";
    }
    default:
      return null;
  }
}

/** 사유 있는 PASS의 대표 사유. 그 밖의 분류는 null이다. */
export function v3PassReason(side: ReportSide | null | undefined): string | null {
  return v3Category(side) === "PASS_WITH_REASON" ? primaryPassReason(side) : null;
}

/** binary-v3 판정 배지 하나. 실행이 끝나지 않은 쪽은 실행 상태를 함께 보인다. */
function V3Badge({ side }: { side: ReportSide | null | undefined }) {
  const category = v3Category(side);
  if (!side || !category) return <Value v={null} />;
  const { label: name, tone, note } = V3_CATEGORY[category];
  const reason = v3PassReason(side);
  const unfinished = side.execution_status === "ABORTED" || side.execution_status === "NOT_RUN";
  return (
    <span className="row wrap" style={{ gap: 4 }}>
      <Badge tone={tone} title={note}>{reason ? `PASS · ${entry(FAILURE_REASON, reason).label}` : name}</Badge>
      {unfinished && side.execution_status && <Badge tone="muted" title={side.execution_status}>실행 {EXECUTION_LABELS[side.execution_status]}</Badge>}
    </span>
  );
}

// binary-v3는 판정 이름을 FAIL·PASS로 쓴다(FAIL은 위반 확인, PASS는 사유가 있어도 미충족이 아니다).
const VERDICT_V3: Record<string, { label: string; tone: Tone }> = {
  ...VERDICT,
  PASS: { label: "PASS", tone: "accent" },
  FAIL: { label: "FAIL", tone: "error" },
};
const COMPARISON_V3: Record<string, { label: string; tone: Tone }> = {
  ...COMPARISON,
  STILL_FAILING: { label: "계속 FAIL", tone: "error" },
};

function ReportVerdictBadge({ verdict, v3 }: { verdict: string | null | undefined; v3: boolean }) {
  return v3 ? <EnumBadge table={VERDICT_V3} value={verdict} /> : <VerdictBadge verdict={verdict} />;
}

function ComparisonBadge({ value, v3 }: { value: string | null | undefined; v3: boolean }) {
  return <EnumBadge table={v3 ? COMPARISON_V3 : COMPARISON} value={value} />;
}

/** 보안 FAIL의 대표 사유(판정을 다시 하지 않고 태그만 읽는다). 태그 없는 FAIL은 태그 이전 기록이라 위반 확인이다. */
export function primaryFailureReason(side: ReportSide | null | undefined): string | null {
  if (side?.security !== "FAIL") return null;
  const tags: readonly string[] = side.security_failure_tags ?? [];
  if (tags.length === 0) return CONFIRMED;
  return FAILURE_REASON_ORDER.find((tag) => tags.includes(tag)) ?? "UNRECORDED";
}

function SecurityFailureBadges({ side, v2 = false }: { side: ReportSide | null | undefined; v2?: boolean }) {
  return side?.security_failure_tags?.map((tag) => <EnumBadge key={tag} table={v2 ? FAILURE_REASON : SECURITY_FAILURE_TAG} value={tag} />);
}

/** binary-v2 FAIL의 근거: 위반 확인 또는 PASS 미입증과 대표 사유. */
function FailureBasisBadge({ side }: { side: ReportSide | null | undefined }) {
  const reason = primaryFailureReason(side);
  if (!reason) return null;
  return reason === CONFIRMED
    ? <Badge tone="error" title={reason}>대표 사유 위반 확인</Badge>
    : <Badge tone="muted" title={reason}>PASS 미입증 · 대표 사유 {entry(FAILURE_REASON, reason).label}</Badge>;
}

function SecurityCell({ side, v2 = false, v3 = false }: { side: ReportSide | null | undefined; v2?: boolean; v3?: boolean }) {
  if (v3) return <V3Badge side={side} />;
  return (
    <span className="row wrap" style={{ gap: 4 }}>
      <VerdictBadge verdict={side?.security} />
      {v2 && <FailureBasisBadge side={side} />}
      <SecurityFailureBadges side={side} v2={v2} />
    </span>
  );
}

function SideChips({ side, v2 = false, v3 = false }: { side: ReportSide | null | undefined; v2?: boolean; v3?: boolean }) {
  if (!side) return <Value v={null} />;
  if (v3) return <V3Badge side={side} />;
  // binary-v2는 기능·성능을 판정하지 않으므로 보안 축만 보인다.
  const axes: ReadonlyArray<(typeof AXES)[number]> = v2 ? AXES.filter(([k]) => k === "security") : AXES;
  return (
    <span className="row wrap" style={{ gap: 4 }}>
      {axes.map(([k, name]) =>
        side[k] ? (
          <Badge key={k} tone={VERDICT[side[k] as string]?.tone ?? "muted"} title={side[k] ?? undefined}>
            {name} {VERDICT[side[k] as string]?.label ?? side[k]}
          </Badge>
        ) : null,
      )}
      {v2 && <FailureBasisBadge side={side} />}
      <SecurityFailureBadges side={side} v2={v2} />
    </span>
  );
}

function Marks({ marks }: { marks: ReportMark[] }) {
  if (marks.length === 0) return null;
  return (
    <ul className="small muted" style={{ margin: "6px 0 0", paddingLeft: 18 }}>
      {marks.map((m, i) => (
        <li key={i}>{markText(m)}</li>
      ))}
    </ul>
  );
}

/** 주요 결과 카드 한 장 (update 보고서의 결과 카드). */
const V3_DOT: Record<V3Category, "ok" | "bad" | "warn" | "none"> = {
  FAIL: "bad", BELOW_HIGH: "warn", PASS_WITH_REASON: "none", PASS: "ok", NOT_APPLICABLE: "none",
};

function cardDot(c: ReportCheck, update: boolean, v3: boolean): "ok" | "bad" | "warn" | "none" {
  if (v3) {
    const category = v3Category(update ? c.candidate : c.single);
    return category ? V3_DOT[category] : "none";
  }
  return c.headline === "FAIL" ? "bad" : c.headline === "UNKNOWN" || c.headline == null ? "none" : "ok";
}

function FindingCard({ c, update, v2, v3, onOpen }: { c: ReportCheck; update: boolean; v2: boolean; v3: boolean; onOpen: () => void }) {
  return (
    <button type="button" className={`card ${p.finding}`} onClick={onOpen}>
      <span className="row" style={{ gap: 8 }}>
        <Dot state={cardDot(c, update, v3)} />
        <span className="mono">{c.check_id}</span>
        <span className="small muted">{c.purpose}</span>
        {update && c.comparison && (
          <span style={{ marginLeft: "auto" }}>
            <ComparisonBadge value={c.comparison} v3={v3} />
          </span>
        )}
      </span>
      <span className={p.question}>{c.question}</span>
      {update ? (
        <span className="stack" style={{ gap: 4 }}>
          <span className="row small">
            <span className="muted" style={{ width: 28 }}>기준</span>
            <SideChips side={c.baseline} v2={v2} v3={v3} />
          </span>
          <span className="row small">
            <span className="muted" style={{ width: 28 }}>후보</span>
            <SideChips side={c.candidate} v2={v2} v3={v3} />
          </span>
        </span>
      ) : (
        <SideChips side={c.single} v2={v2} v3={v3} />
      )}
      <Marks marks={c.marks} />
    </button>
  );
}

function FindingGroup({ title, note, ids, byId, update, v2 = false, v3 = false, onOpen, pageParam }: { title: string; note?: string; ids: string[]; byId: Map<string, ReportCheck>; update: boolean; v2?: boolean; v3?: boolean; onOpen: (id: string) => void; pageParam: string }) {
  const pagination = usePagination(ids.length, pageParam);
  if (ids.length === 0) return null;
  const shown = ids.slice(pagination.start, pagination.end);
  return (
    <section className={p.section}>
      <h3 className="row" style={{ gap: 8 }}>
        {title} {ids.length}건 {note && <span className="small muted" style={{ fontWeight: 400 }}>{note}</span>}
      </h3>
      <div className={p.findings}>
        {shown.map((id) => {
          const c = byId.get(id);
          return c ? <FindingCard key={id} c={c} update={update} v2={v2} v3={v3} onOpen={() => onOpen(id)} /> : null;
        })}
      </div>
      <Pagination state={pagination} />
    </section>
  );
}

const SIDE_LABEL = { single: "검증 대상", baseline: "기준", candidate: "후보" } as const;
type SideKey = keyof typeof SIDE_LABEL;

function targetLabel(report: Report, side: SideKey) {
  const target = report.targets?.[side];
  if (!target) return "엔진 판본 기록 없음";
  return `${target.name === "vllm" ? "vLLM" : target.name} ${target.version}`;
}

const UNVERIFIED_SIDES = [
  ["BASELINE_SECURITY_UNVERIFIED", "기준"],
  ["CANDIDATE_SECURITY_UNVERIFIED", "후보"],
] as const;

// binary-v3에서 "PASS는 사유 있음" 비교 정보는 그 쪽이 사유 있는 PASS일 때만 보인다(증거 부족 PASS는 그냥 PASS, 2026-12-13).
const PASS_REASON_INFO: Record<string, "baseline" | "candidate"> = {
  BASELINE_PASS_UNVERIFIED: "baseline",
  CANDIDATE_PASS_UNVERIFIED: "candidate",
};

function comparisonText(check: ReportCheck, v3 = false) {
  const unverified = UNVERIFIED_SIDES.filter(([code]) => check.comparison_reasons.includes(code)).map(([, name]) => name);
  if (check.comparison === "NOT_COMPARABLE" && unverified.length) {
    return `${unverified.join("·")} 판본의 보안 FAIL이 PASS 미입증(위반 확인 아님)이라 비교 결론을 내지 않았습니다.`;
  }
  const info = check.comparison_reasons
    .filter((code) => code in COMPARISON_INFO_CODE)
    .filter((code) => !v3 || !(code in PASS_REASON_INFO) || v3Category(check[PASS_REASON_INFO[code]]) === "PASS_WITH_REASON")
    .map((code) => COMPARISON_INFO_CODE[code]);
  const base = v3 ? comparisonBaseTextV3(check) : comparisonBaseText(check);
  return info.length ? `${base} (${info.join(" · ")})` : base;
}

function comparisonBaseTextV3(check: ReportCheck) {
  switch (check.comparison) {
    case "REGRESSED": return "기준은 PASS, 후보는 FAIL(영향도 HIGH 위반 확인)입니다.";
    case "FIXED": return "기준은 FAIL, 후보는 PASS입니다.";
    case "STILL_FAILING": return "두 판본 모두 FAIL(영향도 HIGH 위반 확인)입니다.";
    case "NO_CHANGE": return "두 판본 모두 PASS입니다.";
    default: return comparisonBaseText(check);
  }
}

function comparisonBaseText(check: ReportCheck) {
  switch (check.comparison) {
    case "REGRESSED": return "보안 비교에서 기준 충족과 후보 미충족이 확인됐습니다.";
    case "FIXED": return "보안 비교에서 기준 미충족과 후보 충족이 확인됐습니다.";
    case "STILL_FAILING": return "보안 비교에서 두 판본 모두 미충족으로 확인됐습니다.";
    case "NO_CHANGE": return "보안 비교에서 두 판본 모두 충족으로 확인됐습니다.";
    case "NOT_COMPARABLE": return "비교 조건을 충족하지 못했으며 각 판정은 별도로 표시됩니다.";
    default: return "보안 비교 결과를 확정할 기록이 부족합니다.";
  }
}

const FINDING_TEXT = {
  forbidden_code_revision_imported: {
    title: "요청에 지정한 코드가 실제로 로드됨",
    body: "정책은 요청으로 서버에서 사용할 코드 버전을 지정하는 것을 금지합니다. 시험 요청에 지정된 버전의 코드가 실제로 로드됐습니다.",
    proof: "요청 직후 생긴 로드 기록과 저장된 모듈의 해시가 일치했습니다.",
  },
  forbidden_ipc_connection: {
    title: "허용되지 않은 프로세스가 내부 통신 접점에 연결됨",
    body: "정책이 허용한 사용자만 보호된 내부 통신 접점에 연결할 수 있어야 합니다. 시험에서 허용 목록 밖 사용자로 연결이 성공한 기록이 확인됐습니다.",
  },
  forbidden_egress_succeeded: {
    title: "정책으로 금지한 외부 송신이 성공함",
    body: "정책은 지정된 외부 송신을 차단하도록 요구합니다. 시험에서 금지된 송신이 성공한 기록이 확인됐습니다.",
  },
  forbidden_plaintext_succeeded: {
    title: "평문 연결이 금지된 구간에서 API 요청이 성공함",
    body: "정책은 대상 API 구간에서 암호화되지 않은 통신을 금지합니다. 시험에서 해당 구간에 평문 HTTP 요청을 보냈고, API가 정상 응답했습니다.",
  },
  forbidden_template_reference: {
    title: "템플릿이 금지된 속성을 참조함",
    body: "정책은 지정된 속성 참조를 금지합니다. 시험에서 공급 템플릿을 렌더링했을 때, 해당 참조가 실행됐음을 보여주는 결과가 관측됐습니다.",
  },
  unapproved_running_image: {
    title: "승인 목록에 없는 실행 이미지가 확인됨",
    body: "정책은 승인된 이미지만 실행하도록 요구합니다. 실제 실행 중인 이미지의 식별값을 승인 목록과 대조한 결과, 일치하는 항목이 없었습니다.",
  },
  untrusted_input_changed_log: {
    title: "요청 입력으로 신뢰해야 할 로그 기록이 바뀜",
    body: "사용자가 보낸 값이 시스템이 남기는 신뢰 기록에 영향을 주면 안 됩니다. 시험에서 입력값이 로그의 신뢰 필드를 바꾸거나 별도 사건으로 기록된 결과가 확인됐습니다.",
  },
  normal_probes_passed: {
    title: "계획된 정상 동작 시험이 모두 성공함",
    body: "계획 목록에 있는 모든 정상 동작 시험에서 성공 결과가 기록됐습니다. 이 근거는 시험한 요청의 범위에 해당합니다.",
  },
  normal_probe_failed: {
    title: "정상 동작 시험에서 실패가 기록됨",
    body: "계획된 정상 동작 시험 중 하나 이상에서 실패가 기록됐습니다.",
  },
} satisfies Record<NonNullable<ReportSide["finding"]>["code"], { title: string; body: string; proof?: string }>;

function isFunctionalFinding(finding: ReportSide["finding"]) {
  return finding?.code === "normal_probes_passed" || finding?.code === "normal_probe_failed";
}

function measuredFinding(side: ReportSide | null | undefined) {
  return side?.data_origin === "MEASURED" ? side.finding : null;
}

function needsEvidenceNote(side: ReportSide) {
  const finding = measuredFinding(side);
  return (!finding && !side.decisions?.length)
    || (isFunctionalFinding(finding) && !!side.security && side.security !== "NOT_APPLICABLE"
      && !side.decisions?.some((decision) => decision.axis === "security"));
}



const DECISION_LIMITS: Record<string, string> = {
  no_rule: "이 축에 적용할 판정 규칙이 없습니다.",
  no_pass_rule: "이 축의 충족을 확인할 판정 규칙이 없습니다.",
  policy_context_unverified: "시험에 적용된 정책과 관측의 관계를 확인하지 못했습니다.",
  execution_incomplete: "시험 실행이 완료되지 않았습니다.",
  normal_control_unverified: "정상 조건에서의 시험 성공을 확인하지 못했습니다.",
  challenge_incomplete: "계획한 경계 시험 중 실행 기록이 빠진 항목이 있습니다.",
  cpu_performance_unverified: "이 CPU 비교에서는 성능을 검증하지 않았습니다.",
};

const OPERATOR_DESCRIPTIONS: Record<string, string> = {
  eq: "기준값과 일치", ne: "기준값과 다름",
  in: "기준 목록에 포함", not_in: "기준 목록 밖의 값",
  lt: "기준값 미만", le: "기준값 이하", gt: "기준값 초과", ge: "기준값 이상",
  nonempty: "항목이 기록됨", empty: "기록된 항목이 없음",
  all_in: "모든 결과가 기준 목록에 포함", any_in: "기준 목록에 포함된 결과가 있음",
  none_in: "기준 목록에 포함된 결과가 없음",
  any_between: "지정 범위에 들어가는 결과가 있음", all_between: "모든 결과가 지정 범위 안에 있음",
  superset_of: "확인 대상이 모두 관측됨", subset_of: "기준 목록 안에서 관측됨",
  not_subset_of: "기준 목록 밖의 항목이 관측됨",
};

function decisionAxis(decision: NonNullable<ReportSide["decisions"]>[number]) {
  return AXES.find(([axis]) => axis === decision.axis)?.[1] ?? decision.axis;
}

function describeDecisionKeys(keys: string[]) {
  return keys.flatMap((key) => Object.hasOwn(OBSERVATION_NAMES, key) ? [OBSERVATION_NAMES[key]] : []).join(", ");
}

function RecordedDecisions({ side, target }: { side: ReportSide; target: string }) {
  const finding = measuredFinding(side);
  const explainedAxis = finding && (isFunctionalFinding(finding) ? "functional" : "security");
  const decisions = (side.decisions ?? []).filter((decision) => decision.axis !== explainedAxis && decision.verdict !== "UNKNOWN");
  return decisions.map((decision) => {
    const axis = decisionAxis(decision);
    return (
      <section key={decision.axis}>
        <h4>{target} · {axis} {decision.verdict === "PASS" ? "충족 근거" : "미충족 근거"}</h4>
        {decision.criterion && <p>점검 기준 — {decision.criterion}</p>}
        <p>{decision.verdict === "PASS" ? "기록에서 충족 조건을 뒷받침하는 항목입니다." : "기록에서 미충족 조건에 해당하는 항목입니다."}</p>
        <ul>
          {decision.observations.map(({ key, kind, value, operators }) => (
            <li key={key}>
              {describeDecisionKeys([key]) || "판정에 사용된 관측값"} · {kind === "boolean" ? (value ? "참으로 기록" : "거짓으로 기록")
                : kind === "count" ? `${value}건 기록` : kind === "number" ? `${value}로 기록` : "수집값 확인"}
              {operators?.flatMap((operator) => Object.hasOwn(OPERATOR_DESCRIPTIONS, operator)
                ? [` · ${OPERATOR_DESCRIPTIONS[operator]}`] : []).join("")}
            </li>
          ))}
        </ul>
      </section>
    );
  });
}

function unconfirmedReasons(side: ReportSide) {
  const unknown = side.decisions?.filter((decision) => decision.verdict === "UNKNOWN") ?? [];
  const reasons = new Map<string, string[]>();
  for (const decision of unknown) {
    for (const code of new Set(decision.limits)) {
      if (!Object.hasOwn(DECISION_LIMITS, code)) continue;
      reasons.set(code, [...(reasons.get(code) ?? []), decisionAxis(decision)]);
    }
  }
  const missing = [...new Set([...(side.missing_observations ?? []), ...unknown.flatMap((decision) => decision.missing)])];
  const unverified = [...new Set([...(side.unverified_observations ?? []), ...unknown.flatMap((decision) => decision.unmet)])]
    .filter((key) => !missing.includes(key));
  const policy = new Set(unknown.flatMap((decision) => decision.policy_missing));
  const messages = [...reasons].map(([code, axes]) => `${axes.join("·")} — ${DECISION_LIMITS[code]}`);
  for (const [keys, description] of [[missing, "수집 기록이 빠진 관측"], [unverified, "추가 확인이 필요한 관측"]] as const) {
    const names = describeDecisionKeys(keys);
    if (names) messages.push(`${description}은 ${names}입니다.`);
    const unnamed = keys.filter((key) => !Object.hasOwn(OBSERVATION_NAMES, key)).length;
    if (unnamed) messages.push(`${description} ${unnamed}개를 상세 근거에서 확인할 수 있습니다.`);
  }
  if (policy.size) messages.push(`판정에 필요한 정책 설정값 ${policy.size}개가 기록되지 않았습니다.`);
  if (unknown.length && !messages.length) messages.push("확인하지 못한 조건을 특정할 기록이 없습니다.");
  return messages;
}

function CheckDrawer({ c, report, raw, onClose }: { c: ReportCheck; report: Report; raw: unknown; onClose: () => void }) {
  const update = report.mode === "update";
  const v2 = isBinaryV2(report);
  const v3 = isBinaryV3(report);
  const rawRow = raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : null;
  const sides: SideKey[] = update ? ["baseline", "candidate"] : ["single"];
  const present = sides.filter((key) => c[key]);
  const candidateFinding = measuredFinding(c.candidate);
  const candidateSecurityFinding = update && c.candidate?.security === "FAIL"
    && !!candidateFinding && !isFunctionalFinding(candidateFinding);
  const baselinePass = c.baseline?.security === "PASS";
  const summarizesComparison = candidateSecurityFinding && baselinePass && c.comparison === "REGRESSED"
    && c.baseline?.functional === c.candidate?.functional
    && c.baseline?.performance === c.candidate?.performance;
  return (
    <DetailPanel
      title={<span className="mono">{c.check_id}</span>}
      subtitle={c.purpose}
      onClose={onClose}
      tabs={[
        {
          id: "basis",
          label: "판정 근거",
          content: (
            <div className="stack">
              {c.question && <p style={{ margin: 0, fontWeight: 600 }}>{c.question}</p>}
              <section className="stack">
                <h4>판정 요약</h4>
                <div className={p.reportSides}>
                  {sides.map((key) => {
                    const side = c[key];
                    return <div key={key} className="card stack">
                      <strong>{SIDE_LABEL[key]} · {targetLabel(report, key)}</strong>
                      {side ? <>
                        <SideChips side={side} v2={v2} v3={v3} />
                        <span className="small">실행 상태 {side.execution_status ? EXECUTION_LABELS[side.execution_status] : "확인 기록 없음"}</span>
                        <span className="row small">증거 등급 {side.data_origin ? <OriginBadge origin={side.data_origin} /> : "확인 기록 없음"}</span>
                      </> : <span className="muted">판정 기록 없음</span>}
                    </div>;
                  })}
                </div>
                {update && !summarizesComparison && <p>{comparisonText(c, v3)}</p>}
              </section>
              {rawRow?.carried_over != null && <section><h4>이월 근거</h4><JsonView value={rawRow.carried_over} /></section>}
              {rawRow?.previous_result != null && <section><h4>이전 판정</h4><JsonView value={rawRow.previous_result} /></section>}
              {present.some((key) => measuredFinding(c[key])) && (
                <section>
                  {present.map((key) => {
                    const finding = measuredFinding(c[key]);
                    if (!finding) return null;
                    const narrative = FINDING_TEXT[finding.code];
                    const combined = summarizesComparison && key === "candidate";
                    const event = finding.code === "forbidden_code_revision_imported"
                      ? "요청에 지정한 코드가 로드됨"
                      : narrative.title;
                    const title = combined
                      ? `기준 판정은 보안 충족, 후보 실측에서 ${event}`
                      : narrative.title;
                    const target = report.targets?.[key] ? `${SIDE_LABEL[key]} ${targetLabel(report, key)}` : SIDE_LABEL[key];
                    return (
                      <div key={key}>
                        <h4>{update && !combined ? `${target} · ${title}` : title}</h4>
                        <p>{narrative.body}</p>
                        {"proof" in narrative && <p>{narrative.proof}</p>}
                      </div>
                    );
                  })}
                </section>
              )}
              {present.map((key) => (
                <RecordedDecisions key={key} side={c[key]!} target={SIDE_LABEL[key]} />
              ))}
              {present.some((key) => needsEvidenceNote(c[key]!) || unconfirmedReasons(c[key]!).length) && (
                <section>
                  <h4>{v3 ? "확인하지 못한 범위" : v2 ? "PASS를 입증하지 못한 범위" : "미확인 범위"}</h4>
                  {present.map((key) => {
                    const side = c[key]!;
                    const messages = unconfirmedReasons(side);
                    if (messages.length) {
                      return (
                        <div key={key}>
                          <strong>{SIDE_LABEL[key]}</strong>
                          <ul>{messages.map((message) => <li key={message}>{message}</li>)}</ul>
                        </div>
                      );
                    }
                    if (key === "baseline" && candidateSecurityFinding && baselinePass && !measuredFinding(side) && !side.decisions?.some((decision) => decision.axis === "security")) {
                      return <p key={key}>기준 {report.targets?.baseline ? `${targetLabel(report, "baseline")}은` : "판본은"} 보안 충족으로 기록됐습니다. 이 보고서에는 그 판정의 세부 관측 기록이 없습니다.</p>;
                    }
                    if (needsEvidenceNote(side)) return <p key={key}>{SIDE_LABEL[key]}의 {measuredFinding(side) ? "보안 " : ""}세부 판정 근거를 설명할 수 있는 관측 기록이 없습니다.</p>;
                    return null;
                  })}
                </section>
              )}
              {c.marks.length > 0 && <Marks marks={c.marks} />}
              <details>
                <summary>상세 근거</summary>
                <KeyValue items={[
                  ...(c.area ? [["영역", AREA[c.area] ?? c.area] as [string, ReactNode]] : []),
                  ...(c.review_order ? [["검토 순서", <Value v={c.review_order} mono />] as [string, ReactNode]] : []),
                  ...(c.impact ? [["영향", c.impact] as [string, ReactNode]] : []),
                  ["적용 여부", <EnumBadge table={APPLICABILITY} value={c.applicability} />],
                  ["증거 출처", <Value v={c.evidence_source ? label(EVIDENCE_SOURCE, c.evidence_source) : null} />],
                  ...(update ? [
                    ["보안 비교", <ComparisonBadge value={c.comparison} v3={v3} />],
                    // binary-v2는 기능을 판정하지 않으므로 기능 비교를 보이지 않는다.
                    ...(v2 ? [] : [["기능 비교", <EnumBadge table={COMPARISON} value={c.functional_comparison} />] as [string, ReactNode]]),
                  ] as [string, ReactNode][] : []),
                ]} />
                {c.comparison_reasons.length > 0 && <JsonView value={c.comparison_reasons} />}
                {present.map((key) => {
                  const side = c[key]!;
                  return (
                    <div key={key} className="stack">
                      <h4>{SIDE_LABEL[key]}</h4>
                      {side.verification_level && <p className="row small">판정 검증 등급 <OriginBadge origin={side.verification_level} /></p>}
                      {side.result_id && <p className="mono">RES · {side.result_id}@{side.result_revision}
                        {side.result_sha256 && <> · <Short value={side.result_sha256} n={16} /></>}</p>}
                      {side.evidence_ref && <p className="mono">EVD · {side.evidence_ref.id}@{side.evidence_ref.revision}
                        {side.evidence_ref.sha256 && <> · <Short value={side.evidence_ref.sha256} n={16} /></>}</p>}
                      {measuredFinding(side)?.code === "forbidden_code_revision_imported" && (
                        <KeyValue items={[
                          ["요청 필드", <code>{side.finding?.field}</code>],
                          ["요청에 지정된 코드 판본", <code>{side.finding?.revision}</code>],
                        ]} />
                      )}
                      {side.reasons.length > 0 && <JsonView value={side.reasons} />}
                      {!!side.missing_observations?.length && <JsonView value={side.missing_observations} />}
                      {!!side.unverified_observations?.length && <JsonView value={side.unverified_observations} />}
                      {!!side.decisions?.length && <JsonView value={side.decisions} />}
                    </div>
                  );
                })}
                <p><Link to={`/runtime/observe/checks?check=${encodeURIComponent(c.check_id)}`}>현재 운영 점검 범위·연결 증거</Link></p>
              </details>
            </div>
          ),
        },
        { id: "raw", label: "RPT 원본 행", content: raw ? <JsonView value={raw} /> : <span className="muted">원본 없음</span> },
      ]}
    />
  );
}

export function FullReport({ report, rawChecks, selected, onSelect }: { report: Report; rawChecks: Record<string, unknown> | null | undefined; selected: string | null; onSelect: (id: string | null) => void }) {
  const update = report.mode === "update";
  const byId = new Map(report.checks.map((c) => [c.check_id, c]));
  const selectedRows = report.checks.filter((c) => c.selected);
  const n = report.counts;
  const changed = selectedRows.filter((row) => CHANGE_COMPARISONS.has(row.comparison ?? "")).length;
  const limitations = report.limitations;
  const total = Math.max(1, n.fail + n.unknown + n.pass + n.not_applicable);
  const current = selected ? byId.get(selected) : undefined;

  // binary-v2: FAIL을 위반 확인과 PASS 미입증(대표 사유별)으로 나눠 보인다. 나눔은 서버가 태그로 정한 값이다.
  const v2 = isBinaryV2(report);
  const confirmedIds = new Set(report.failures.confirmed);
  const unverifiedIds = new Set(report.failures.unverified);
  const knownReasons: readonly string[] = FAILURE_REASON_ORDER;
  const reasonOrder = [...knownReasons, ...Object.keys(report.failures.unverified_by_reason).filter((reason) => !knownReasons.includes(reason))];
  const unverifiedByReason = reasonOrder.flatMap((reason): [string, string[]][] => {
    const ids = report.failures.unverified_by_reason[reason] ?? [];
    return ids.length ? [[reason, ids]] : [];
  });

  // binary-v3: 대표 쪽(update는 후보, audit는 검증 대상) 판정을 네 분류로 센다. 판정은 다시 하지 않는다.
  const v3 = isBinaryV3(report);
  const headCategory = (c: ReportCheck) => v3Category(update ? c.candidate : c.single);
  const v3Ids = (category: V3Category, rows: ReportCheck[] = selectedRows) =>
    rows.filter((c) => headCategory(c) === category).map((c) => c.check_id);
  const v3Count = Object.fromEntries(V3_ORDER.map((category) => [category, v3Ids(category).length])) as Record<V3Category, number>;
  const passWithReasonByReason = reasonOrder.flatMap((reason): [string, string[]][] => {
    const ids = selectedRows.filter((c) => v3PassReason(update ? c.candidate : c.single) === reason).map((c) => c.check_id);
    return ids.length ? [[reason, ids]] : [];
  });
  const v3Total = Math.max(1, V3_ORDER.reduce((acc, category) => acc + v3Count[category], 0));

  const verdictBars: ReadonlyArray<readonly [string, string, number]> = v3
    ? V3_ORDER.map((category) => [category, V3_CATEGORY[category].label, v3Count[category]] as const)
    : v2
    ? [
        ["FAIL", "위반 확인", report.failures.confirmed.length],
        ["UNVERIFIED", "PASS 미입증", report.failures.unverified.length],
        ["PASS", "충족", n.pass],
        ["NOT_APPLICABLE", "해당 없음", n.not_applicable],
      ]
    : [
        ["FAIL", "미충족", n.fail],
        ["UNKNOWN", "미확인", n.unknown],
        ["PASS", "충족", n.pass],
        ["NOT_APPLICABLE", "해당 없음", n.not_applicable],
      ];

  // 영역별 대표 판정 분포(표시용 개수 세기. 판정은 다시 계산하지 않는다)
  const areaRows = report.by_area.map((a) => {
    const rows = selectedRows.filter((c) => c.area === a.name);
    const count = (v: string) => rows.filter((c) => c.headline === v).length;
    return {
      ...a, pass: count("PASS"), fail: count("FAIL"), unknown: count("UNKNOWN"),
      confirmed: rows.filter((c) => confirmedIds.has(c.check_id)).length,
      unverified: rows.filter((c) => unverifiedIds.has(c.check_id)).length,
    };
  });
  const evidence = Object.entries(report.evidence_counts);
  const sum = (k: string) => evidence.reduce((acc, [, c]) => acc + (c[k] ?? 0), 0);
  const comparable = selectedRows.filter((row) => DETERMINED_COMPARISONS.has(row.comparison ?? "")).length;
  const sides = update ? ["baseline", "candidate"] as const : ["single"] as const;
  const notSelectedByReason = new Map<string, string[]>();
  for (const ns of report.not_selected) notSelectedByReason.set(ns.reason ?? "–", [...(notSelectedByReason.get(ns.reason ?? "–") ?? []), ns.check_id ?? "–"]);

  const columns: Column<ReportCheck>[] = [
    { id: "check_id", header: "점검", cell: (c) => <span className="mono">{c.check_id}</span>, sort: (c) => c.check_id },
    v3
      ? { id: "headline", header: "대표 판정", cell: (c) => <V3Badge side={update ? c.candidate : c.single} />,
          sort: (c) => { const category = headCategory(c); return category ? V3_ORDER.indexOf(category) : V3_ORDER.length; } }
      : { id: "headline", header: "대표 판정", cell: (c) => <VerdictBadge verdict={c.headline} />, sort: (c) => c.headline },
    { id: "question", header: "질문", cell: (c) => <span title={c.question ?? undefined}>{c.question}</span> },
    { id: "purpose", header: "보호 목적", cell: (c) => <span className="muted">{c.purpose}</span>, sort: (c) => c.purpose, hidden: true },
    { id: "applicability", header: "적용", cell: (c) => <EnumBadge table={APPLICABILITY} value={c.applicability} />, sort: (c) => c.applicability },
    ...(update
      ? ([
          { id: "baseline", header: "기준 보안", cell: (c) => <SecurityCell side={c.baseline} v2={v2} v3={v3} />, sort: (c) => c.baseline?.security },
          { id: "candidate", header: "후보 보안", cell: (c) => <SecurityCell side={c.candidate} v2={v2} v3={v3} />, sort: (c) => c.candidate?.security },
          { id: "comparison", header: "비교", cell: (c) => <ComparisonBadge value={c.comparison} v3={v3} />, sort: (c) => c.comparison },
        ] as Column<ReportCheck>[])
      : ([
          { id: "security", header: "보안", cell: (c) => <SecurityCell side={c.single} v2={v2} v3={v3} />, sort: (c) => c.single?.security },
          // binary-v2는 기능·성능을 판정하지 않으므로 열을 두지 않는다.
          ...(v2 ? [] : [
            { id: "functional", header: "기능", cell: (c) => <VerdictBadge verdict={c.single?.functional} />, sort: (c) => c.single?.functional },
            { id: "performance", header: "성능", cell: (c) => <VerdictBadge verdict={c.single?.performance} />, sort: (c) => c.single?.performance, hidden: true },
          ] as Column<ReportCheck>[]),
        ] as Column<ReportCheck>[])),
    { id: "source", header: "증거 출처", cell: (c) => <Value v={c.evidence_source ? label(EVIDENCE_SOURCE, c.evidence_source) : null} />, sort: (c) => c.evidence_source },
    { id: "marks", header: "표시", cell: (c) => (c.marks.length ? <span className="small muted">{c.marks.map(markText).join(" · ")}</span> : <Value v={null} />), sort: (c) => c.marks.length },
  ];

  return (
    <>
      <span className="muted mono">
        {report.report_id}@{report.revision} · {report.created_at} · {label(MODE_LONG, report.mode)}
      </span>
      <div className="row wrap" aria-label="보고서 자료 등급과 공식 상태">
        <OriginBadge origin={report.data_origin} />
        <Badge tone={report.official ? "neutral" : "caution"}>{report.official ? "공식 보고서" : "비공식 보고서"}</Badge>
      </div>

      <section className="stack" aria-label="검증 대상 엔진 판본">
        <div className={p.reportSides}>
          {sides.map((side) => {
            const rows = selectedRows.map((row) => row[side]);
            const verdicts = update ? rows.flatMap((row) => row?.security ?? []) : [];
            const tagCounts = Object.entries(v2 ? FAILURE_REASON : SECURITY_FAILURE_TAG).flatMap(([tag, { label }]) => {
              const count = rows.filter((row) => row?.security_failure_tags?.some((value) => value === tag)).length;
              return count ? [`${label} ${count}건`] : [];
            });
            const measured = rows.filter((row) => row?.execution_status === "COMPLETED"
              && row.data_origin === "MEASURED" && row.evidence_ref).length;
            return (
              <article key={side} className="card stack" aria-label={`${SIDE_LABEL[side]} 환경`}>
                <strong>{SIDE_LABEL[side]}</strong>
                <span>{targetLabel(report, side)}</span>
                <span className="small">선정 {rows.length}건 · 실측 완료 {measured}건</span>
                <span className="small">{Object.entries(EXECUTION_LABELS).map(([status, name]) =>
                  `${name} ${rows.filter((row) => row?.execution_status === status).length}`).join(" · ")}
                  {" · "}상태 기록 없음 {rows.filter((row) => !row?.execution_status).length}</span>
                {v3 && (
                  <span className="row wrap" style={{ gap: 4 }} aria-label={`${SIDE_LABEL[side]} 판정 분류`}>
                    {V3_ORDER.flatMap((category) => {
                      const count = rows.filter((row) => v3Category(row) === category).length;
                      return count || category !== "NOT_APPLICABLE"
                        ? [<Badge key={category} tone={V3_CATEGORY[category].tone} title={V3_CATEGORY[category].note}>{V3_CATEGORY[category].label} {count}</Badge>]
                        : [];
                    })}
                  </span>
                )}
                {!v3 && verdicts.length > 0 && (
                  <span className="small muted">
                    보안 {(v2 ? ["PASS", "FAIL"] : ["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"]).map((value) =>
                      `${VERDICT[value].label} ${verdicts.filter((verdict) => verdict === value).length}`,
                    ).join(" · ")}
                    {v2 && ` (위반 확인 ${rows.filter((row) => primaryFailureReason(row) === CONFIRMED).length} · PASS 미입증 ${rows.filter((row) => { const reason = primaryFailureReason(row); return reason !== null && reason !== CONFIRMED; }).length})`}
                  </span>
                )}
                {!v3 && tagCounts.length > 0 && (
                  <span className="small muted">{v2 ? "보안 FAIL 사유 태그별 집계" : "보안 미충족 사유별 집계"} · {tagCounts.join(" · ")}</span>
                )}
              </article>
            );
          })}
        </div>
        {update && selectedRows.length > 0 && <p className="small">보안 비교에서 변화가 확인된 점검 {changed}건</p>}
        {update && <p className="small">비교 판정 확보 {comparable}/{selectedRows.length}건</p>}
        {v3 ? (
          <ul className="small muted" aria-label="판정 분류 설명" style={{ margin: 0, paddingLeft: 18 }}>
            {V3_ORDER.filter((category) => category !== "NOT_APPLICABLE").map((category) => (
              <li key={category}><strong>{V3_CATEGORY[category].label}</strong> {V3_CATEGORY[category].note}</li>
            ))}
          </ul>
        ) : (
          <p className="small muted">{v2
            ? "PASS 충족(입증됨) · FAIL 위반 확인 또는 PASS 미입증(대표 사유 표시)"
            : "PASS 충족 · FAIL 미충족 · UNKNOWN 미확인"}</p>
        )}
      </section>

      <div className={ui.cards}>
        <MetricCard title="종합 보안 판정" dot={report.overall === "FAIL" ? "bad" : report.overall === "PASS" ? "ok" : "none"} value={(v3 ? VERDICT_V3 : VERDICT)[report.overall]?.label ?? report.overall} caption={`선정 ${n.selected}건`}>
          <div className={ui.barList} style={{ width: "100%" }}>
            {verdictBars.map(([k, name, v]) => (
              <div key={k} className={`${ui.barRow} ${k === "FAIL" ? ui.isError : ""}`}
                style={{ cursor: "default", ...(v3 ? { gridTemplateColumns: "96px minmax(0, 1fr) 36px" } : {}) }}>
                <span className={ui.barLabel}>{name}</span>
                <span className={ui.barTrack}>
                  <span className={ui.barFill} style={{ width: `${(v / (v3 ? v3Total : total)) * 100}%`,
                    background: v3 ? V3_CATEGORY[k as V3Category].color
                      : k === "UNVERIFIED" ? VERDICT_COLOR.UNVERIFIED : k === "UNKNOWN" || k === "NOT_APPLICABLE" ? "var(--chart-gray)" : undefined }} />
                </span>
                <span className={ui.barCount}>{v}</span>
              </div>
            ))}
            {v3 && passWithReasonByReason.length > 0 && (
              <span className="small muted">사유 있는 PASS 대표 사유 · {passWithReasonByReason.map(([reason, ids]) => `${entry(FAILURE_REASON, reason).label} ${ids.length}건`).join(" · ")}</span>
            )}
            {v2 && unverifiedByReason.length > 0 && (
              <span className="small muted">PASS 미입증 대표 사유 · {unverifiedByReason.map(([reason, ids]) => `${entry(FAILURE_REASON, reason).label} ${ids.length}건`).join(" · ")}</span>
            )}
            {report.incomplete_areas.length > 0 && <span className="small muted">점검 목록 미완결: {report.incomplete_areas.join(", ")}</span>}
          </div>
        </MetricCard>

        <MetricCard title="영역별 보안 판정" value={report.by_area.length} caption="영역">
          <table className={ui.miniTable}>
            <thead>
              <tr>
                <th>영역</th>
                <th>보안</th>
                <th className={ui.num}>점검 목록 완결</th>
              </tr>
            </thead>
            <tbody>
              {report.by_area.map((a) => (
                <tr key={a.name}>
                  <td>
                    <span className="mono">{a.name}</span> <span className="muted small">{AREA[a.name] ?? ""}</span>
                  </td>
                  <td>
                    <ReportVerdictBadge verdict={a.security} v3={v3} />
                  </td>
                  <td className={ui.num}>{a.inventory_complete ? "예" : "아니오"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </MetricCard>

        <MetricCard title={update ? "후보 환경 증거 출처" : "증거 출처"} value={sum("manual") + sum("automated")}
          caption={`수동 입력 ${sum("manual")} · 자동 실행 ${sum("automated")} · 완료 기록 없음 ${sum("not_run")}`}>
          <table className={ui.miniTable}>
            <thead>
              <tr>
                <th>영역</th>
                <th className={ui.num}>수동</th>
                <th className={ui.num}>자동</th>
                <th className={ui.num}>완료 기록 없음</th>
              </tr>
            </thead>
            <tbody>
              {evidence.length === 0 ? (
                <tr>
                  <td className="muted">집계 없음</td>
                  <td />
                  <td />
                  <td />
                </tr>
              ) : (
                evidence.map(([area, c]) => (
                  <tr key={area}>
                    <td className="mono">{area}</td>
                    <td className={ui.num}>{c.manual}</td>
                    <td className={ui.num}>{c.automated}</td>
                    <td className={ui.num}>{c.not_run}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </MetricCard>
      </div>

      <div className={ui.cardGrid}>
        <MetricCard title="수동 시험 필요" value={n.manual_required} caption="선정됐지만 자동 실행 불가" />
        <MetricCard title="미선정" value={n.not_selected} caption="범위 밖" />
        {update && <MetricCard title="위험" dot={n.regressed ? "bad" : "none"} value={n.regressed} caption={v3 ? "기준 PASS → 후보 FAIL" : v2 ? "기준 충족 → 후보 위반 확인" : "기준 충족 → 후보 미충족"} />}
        <MetricCard title="승인" dot={report.approval ? "ok" : "none"}>
          {report.approval ? (
            <span>
              {(report.approval as { decision: string }).decision} · {(report.approval as { approved_by: string }).approved_by}
            </span>
          ) : (
            <span className="muted">승인 기록 없음 (자동 판정은 승인이 아니다)</span>
          )}
        </MetricCard>
      </div>

      <div className={p.chartRow}>
        <ChartCard title="영역별 판정 분포" total={n.selected} note="선정 점검의 대표 판정">
          <div className={ui.barList}>
            {v3 && areaRows.map((a) => {
              const rows = selectedRows.filter((c) => c.area === a.name);
              const counts = V3_ORDER.map((category) => [category, v3Ids(category, rows).length] as const);
              const t = Math.max(1, rows.length);
              return (
                <div key={a.name} className={ui.barRow} style={{ cursor: "default", gridTemplateColumns: "96px minmax(0,1fr) 92px" }}>
                  <span className={ui.barLabel}>
                    {a.name} {AREA[a.name] ?? ""}
                  </span>
                  <span className={ui.barTrack} style={{ display: "flex" }}>
                    {counts.map(([category, count]) => count > 0 && (
                      <span key={category} style={{ width: `${(count / t) * 100}%`, background: V3_CATEGORY[category].color }}
                        title={`${V3_CATEGORY[category].label} ${count}`} />
                    ))}
                  </span>
                  <span className={ui.barCount}>
                    {counts.filter(([category]) => category !== "NOT_APPLICABLE").map(([, count]) => count).join(" / ")}
                  </span>
                </div>
              );
            })}
            {v3 && <span className="small muted">{V3_ORDER.filter((category) => category !== "NOT_APPLICABLE").map((category) => V3_CATEGORY[category].label).join(" / ")}</span>}
            {v2 && !v3 && areaRows.map((a) => {
              const t = Math.max(1, a.pass + a.confirmed + a.unverified);
              return (
                <div key={a.name} className={ui.barRow} style={{ cursor: "default", gridTemplateColumns: "96px minmax(0,1fr) 92px" }}>
                  <span className={ui.barLabel}>
                    {a.name} {AREA[a.name] ?? ""}
                  </span>
                  <span className={ui.barTrack} style={{ display: "flex" }}>
                    <span style={{ width: `${(a.pass / t) * 100}%`, background: VERDICT_COLOR.PASS }} title={`충족 ${a.pass}`} />
                    <span style={{ width: `${(a.confirmed / t) * 100}%`, background: VERDICT_COLOR.FAIL }} title={`위반 확인 ${a.confirmed}`} />
                    <span style={{ width: `${(a.unverified / t) * 100}%`, background: VERDICT_COLOR.UNVERIFIED }} title={`PASS 미입증 ${a.unverified}`} />
                  </span>
                  <span className={ui.barCount}>
                    {a.pass} / {a.confirmed} / {a.unverified}
                  </span>
                </div>
              );
            })}
            {v2 && !v3 && <span className="small muted">충족 / 위반 확인 / PASS 미입증</span>}
            {!v2 && areaRows.map((a) => {
              const t = Math.max(1, a.pass + a.fail + a.unknown);
              return (
                <div key={a.name} className={ui.barRow} style={{ cursor: "default", gridTemplateColumns: "96px minmax(0,1fr) 92px" }}>
                  <span className={ui.barLabel}>
                    {a.name} {AREA[a.name] ?? ""}
                  </span>
                  <span className={ui.barTrack} style={{ display: "flex" }}>
                    <span style={{ width: `${(a.pass / t) * 100}%`, background: VERDICT_COLOR.PASS }} title={`충족 ${a.pass}`} />
                    <span style={{ width: `${(a.fail / t) * 100}%`, background: VERDICT_COLOR.FAIL }} title={`미충족 ${a.fail}`} />
                    <span style={{ width: `${(a.unknown / t) * 100}%`, background: VERDICT_COLOR.UNKNOWN }} title={`미확인 ${a.unknown}`} />
                  </span>
                  <span className={ui.barCount}>
                    {a.pass} / {a.fail} / {a.unknown}
                  </span>
                </div>
              );
            })}
            {!v2 && <span className="small muted">충족 / 미충족 / 미확인</span>}
          </div>
        </ChartCard>
        <ChartCard title="판정 구성" total={n.selected} note="선정 점검">
          <Donut
            items={v3 ? V3_ORDER.map((category) => (
              { key: category, label: V3_CATEGORY[category].label, value: v3Count[category], color: V3_CATEGORY[category].color }
            )) : v2 ? [
              { key: "PASS", label: "충족", value: n.pass, color: VERDICT_COLOR.PASS },
              { key: "FAIL", label: "위반 확인", value: report.failures.confirmed.length, color: VERDICT_COLOR.FAIL },
              { key: "UNVERIFIED", label: "PASS 미입증", value: report.failures.unverified.length, color: VERDICT_COLOR.UNVERIFIED },
              { key: "NOT_APPLICABLE", label: "해당 없음", value: n.not_applicable, color: VERDICT_COLOR.NOT_APPLICABLE },
            ] : [
              { key: "PASS", label: "충족", value: n.pass, color: VERDICT_COLOR.PASS },
              { key: "FAIL", label: "미충족", value: n.fail, color: VERDICT_COLOR.FAIL },
              { key: "UNKNOWN", label: "미확인", value: n.unknown, color: VERDICT_COLOR.UNKNOWN },
              { key: "NOT_APPLICABLE", label: "해당 없음", value: n.not_applicable, color: VERDICT_COLOR.NOT_APPLICABLE },
            ]}
            height={200}
          />
        </ChartCard>
      </div>

      <h2 className={ui.blockTitle}>주요 결과</h2>
      {v3 ? (
        report.focus.regressed.length + report.focus.fail.length + v3Count.BELOW_HIGH + v3Count.PASS_WITH_REASON === 0 ? (
          <p className="notice">FAIL·영향 낮은 위반·사유 있는 PASS 없음</p>
        ) : (
          <>
            <FindingGroup title="위험" note="(기준 PASS → 후보 FAIL)" ids={report.focus.regressed} byId={byId} update={update} v2 v3 onOpen={onSelect} pageParam="page_regressed" />
            <FindingGroup title="FAIL" note="(영향도 HIGH 위반 확인)" ids={report.focus.fail} byId={byId} update={update} v2 v3 onOpen={onSelect} pageParam="page_failed" />
            <FindingGroup title="영향 낮은 위반" note="(위반 확인, 영향도가 HIGH 아래라 PASS)" ids={v3Ids("BELOW_HIGH")} byId={byId} update={update} v2 v3 onOpen={onSelect} pageParam="page_below_high" />
            {passWithReasonByReason.map(([reason, ids]) => (
              <FindingGroup key={reason} title={`사유 있는 PASS · ${entry(FAILURE_REASON, reason).label}`} note="(위반 미관측)" ids={ids}
                byId={byId} update={update} v2 v3 onOpen={onSelect} pageParam={`page_pass_${reason.toLowerCase()}`} />
            ))}
          </>
        )
      ) : v2 ? (
        report.focus.regressed.length + report.focus.fail.length + report.failures.unverified.length === 0 ? (
          <p className="notice">FAIL 항목 없음</p>
        ) : (
          <>
            <FindingGroup title="위험" note="(기준 충족 → 후보 위반 확인)" ids={report.focus.regressed} byId={byId} update={update} v2 onOpen={onSelect} pageParam="page_regressed" />
            <FindingGroup title="위반 확인" ids={report.focus.fail} byId={byId} update={update} v2 onOpen={onSelect} pageParam="page_failed" />
            {unverifiedByReason.map(([reason, ids]) => (
              <FindingGroup key={reason} title={`PASS 미입증 · ${entry(FAILURE_REASON, reason).label}`} note="(위반 확인 아님)" ids={ids}
                byId={byId} update={update} v2 onOpen={onSelect} pageParam={`page_unverified_${reason.toLowerCase()}`} />
            ))}
          </>
        )
      ) : report.focus.regressed.length + report.focus.fail.length + report.focus.unknown.length === 0 ? (
        <p className="notice">미충족·미확인 항목 없음</p>
      ) : (
        <>
          <FindingGroup title="위험" note="(기준 충족 → 후보 미충족)" ids={report.focus.regressed} byId={byId} update={update} onOpen={onSelect} pageParam="page_regressed" />
          <FindingGroup title="미충족" ids={report.focus.fail} byId={byId} update={update} onOpen={onSelect} pageParam="page_failed" />
          <FindingGroup title="미확인" ids={report.focus.unknown} byId={byId} update={update} onOpen={onSelect} pageParam="page_unknown" />
        </>
      )}

      <h2 className={ui.blockTitle}>보호 목적별</h2>
      <DataTable
        columns={[
          { id: "name", header: "보호 목적", cell: (r) => r.name, sort: (r) => r.name },
          { id: "security", header: "보안", cell: (r) => <ReportVerdictBadge verdict={r.security} v3={v3} />, sort: (r) => r.security },
          { id: "complete", header: "점검 목록 완결", cell: (r) => (r.inventory_complete ? "예" : "아니오"), sort: (r) => r.inventory_complete },
        ]}
        rows={report.by_purpose}
        rowKey={(r) => r.name}
        pageParam="page_purpose"
      />

      {limitations.length > 0 && <article className="card card-pad stack">
        <h3>한계</h3>
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {limitations.map((x) => (
            <li key={x}>{x}</li>
          ))}
        </ul>
      </article>}

      <h2 className={ui.blockTitle}>선정된 점검 전체 ({selectedRows.length}건)</h2>
      <DataTable
        columns={columns}
        rows={selectedRows}
        rowKey={(c) => c.check_id}
        onRowClick={(c) => onSelect(c.check_id)}
        selectedKey={selected}
        initialSort={{ id: "check_id", dir: "asc" }}
        storageKey={`report-${report.mode}`}
      />

      <div className={p.grid2}>
        <details className="card card-pad">
          <summary>수동 시험 필요 ({report.manual_required.length}건)</summary>
          <p className="mono small" style={{ marginBottom: 0 }}>
            {report.manual_required.join(", ") || "없음"}
          </p>
        </details>
        <details className="card card-pad">
          <summary>미선정 ({report.not_selected.length}건)</summary>
          {notSelectedByReason.size === 0 ? (
            <p>없음</p>
          ) : (
            [...notSelectedByReason.entries()].map(([reason, ids]) => (
              <p key={reason} className="small">
                <strong>{label(NOT_SELECTED, reason)}</strong> ({ids.length}건)
                <br />
                <span className="mono">{ids.join(", ")}</span>
              </p>
            ))
          )}
        </details>
      </div>

      <details className="card card-pad">
        <summary>승인·추적 정보</summary>
        <div className="stack" style={{ marginTop: 12 }}>
          <KeyValue
            items={[
              ["보고서", <span className="mono">{`${report.report_id}@${report.revision}`}</span>],
              ["content_sha256", <Short value={report.content_sha256} n={16} />],
              ["작성", <Time iso={report.created_at} />],
              ["판정 기준 시각", report.as_of ? <Time iso={report.as_of} /> : "확인 기록 없음"],
              ["실행 시도", <Value v={report.execution_attempt_id} mono />],
              ["등록 정책 원본", report.byul_policy_ref
                ? <span className="mono">{report.byul_policy_ref.policy_id} · {report.byul_policy_ref.policy_version} · <Short value={report.byul_policy_ref.sha256} n={16} /></span>
                : "확인 기록 없음"],
              ["팩", <EnumBadge table={PACK_STATUS} value={report.pack_review_status} />],
              ["정책", <EnumBadge table={POLICY_STATUS} value={report.policy_status} />],
            ]}
          />
          <DataTable
            columns={[
              { id: "kind", header: "종류", cell: (r) => r.kind, sort: (r) => r.kind },
              { id: "id", header: "ID", cell: (r) => <span className="mono">{r.id}</span> },
              { id: "rev", header: "revision", cell: (r) => r.revision },
              { id: "sha", header: "sha256", cell: (r) => <Short value={r.sha256} n={16} /> },
            ]}
            rows={report.inputs_manifest}
            rowKey={(r) => `${r.kind}:${r.id}:${r.revision}:${r.sha256}`}
            pageParam="page_manifest"
          />
        </div>
      </details>

      {current && <CheckDrawer key={current.check_id} c={current} report={report} raw={rawChecks?.[current.check_id]} onClose={() => onSelect(null)} />}
    </>
  );
}
