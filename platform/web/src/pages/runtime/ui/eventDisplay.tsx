import type { RuntimeEvent } from "../../../api/types";
import { CATEGORY, GATEWAY_REASON, SOURCE } from "../../../lib/labels";
import { eventRequestAttribution } from "../../../lib/tetragonAttribution";
import { isPolicyDenied } from "../presentation";
import { EvidenceBadge, type BadgeVariant } from "./Panels";

export const RESULT_SERIES = [
  { key: "allowed", label: "허용", color: "#7b8da7", variant: "allowed" },
  { key: "denied", label: "정책 거부", color: "#1766b9", variant: "policy" },
  { key: "engine_rejected", label: "엔진 거부", color: "#367ec3", variant: "engine" },
  { key: "invalid", label: "입력 오류", color: "#80afd9", variant: "input" },
  { key: "network", label: "네트워크 정책 차단", color: "#22508b", variant: "policy" },
  { key: "detected", label: "탐지", color: "#d37d31", variant: "detected" },
  { key: "enforce_attempted", label: "통제 적용 시도", color: "var(--viz-enforce)", variant: "attention" },
  { key: "error", label: "오류", color: "#c04442", variant: "error" },
  { key: "unknown", label: "미기록", color: "#9da7b5", variant: "unknown" },
  { key: "observed", label: "기타 관측", color: "#52647f", variant: "allowed" },
] as const satisfies readonly {key: string; label: string; color: string; variant: BadgeVariant}[];
export type ResultKey = (typeof RESULT_SERIES)[number]["key"];

export function resultKey(outcome: string): ResultKey {
  return RESULT_SERIES.find((item) => item.key === outcome)?.key ?? "unknown";
}

export function eventResult(event: RuntimeEvent): ResultKey {
  return isPolicyDenied(event) ? "network" : resultKey(event.outcome);
}

export const categoryText = (key: string) => CATEGORY[key] ?? "기타";
export const outcomeText = (key: string) =>
  RESULT_SERIES.find((item) => item.key === resultKey(key))?.label ?? "미기록";
export const sourceText = (key: string) =>
  ({ gateway: "Gateway", hubble: "Cilium", tetragon: "Tetragon" } as Record<string, string>)[key] ?? SOURCE[key] ?? "기타";

export function eventTitle(event: RuntimeEvent) {
  const subject = ({
    process_exec: "프로세스 실행", process_exit: "프로세스 종료", file_access: "파일 접근",
    network: "네트워크 연결",
  } as Record<string, string>)[event.observation?.kind ?? ""] ?? categoryText(event.category);
  const result = isPolicyDenied(event) ? "정책 차단" : outcomeText(event.outcome);
  const rule = event.rule_ref ?? event.observation?.rule_id;
  const description = rule ? ruleText(rule) : null;
  return [`${subject} ${result}`, description].filter(Boolean).join(" · ");
}

export function ResultBadge({ outcome }: { outcome: string }) {
  const style = RESULT_SERIES.find((item) => item.key === resultKey(outcome));
  return <EvidenceBadge variant={style?.variant ?? "unknown"}>{outcomeText(outcome)}</EvidenceBadge>;
}

export function outcomeBadge(event: RuntimeEvent) {
  return <ResultBadge outcome={isPolicyDenied(event) ? "network" : event.outcome} />;
}

const rules: Record<string, string> = {
  "field_opening.tools.required_role": "도구 사용·직무 권한",
  output_max_tokens: "출력 토큰 상한", max_body_bytes: "본문 크기 상한",
  max_context_tokens: "문맥 토큰 상한", principal_max_concurrent: "주체별 동시 요청 상한",
  code_revision: "코드 버전", trust_remote_code: "원격 코드 신뢰",
};
export function ruleText(rule: string) {
  return rules[rule] ?? rules[rule.split(".").at(-1) ?? ""] ?? GATEWAY_REASON[rule]?.replace(/ \(엔진 미전달\)$/, "")
    ?? (/^[A-Z0-9]+(?:-[A-Z0-9]+)+$/.test(rule) ? rule : "규칙 적용");
}

export function attributionFor(event: RuntimeEvent, exporter = false) {
  return event.source === "tetragon" ? eventRequestAttribution(event.native?.record, exporter) : undefined;
}

export function AttributionBadge({ state }: { state: "sole" | "candidate" | "unknown" }) {
  return <EvidenceBadge variant={state}><strong>{{ sole: "단독", candidate: "후보", unknown: "모름" }[state]}</strong></EvidenceBadge>;
}

export function isExample(event: RuntimeEvent) {
  return event.data_origin === "EXAMPLE" || ["synthetic", "mock"].includes(event.origin_detail ?? "");
}

export function isImportant(event: RuntimeEvent) {
  return isPolicyDenied(event) || event.source === "gateway" && event.outcome === "denied"
    || event.source === "tetragon" && (event.outcome === "detected" || event.outcome === "denied");
}
