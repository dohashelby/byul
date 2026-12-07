import type { RuntimeEvent } from "../../../api/types";
import { CATEGORY, GATEWAY_REASON, OUTCOME, SOURCE } from "../../../lib/labels";
import { eventRequestAttribution } from "../../../lib/tetragonAttribution";
import { isPolicyDenied } from "../presentation";
import { EvidenceBadge, type BadgeVariant } from "./Panels";

const outcomes: Record<string, [string, BadgeVariant]> = {
  allowed: ["허용", "allowed"], denied: ["정책 거부", "policy"], engine_rejected: ["엔진 거부", "engine"],
  invalid: ["입력 오류", "input"], detected: ["탐지", "detected"], enforce_attempted: ["통제 적용 시도", "detected"],
  error: ["오류", "error"], observed: ["관측", "allowed"], unknown: ["미기록", "unknown"],
};

export const categoryText = (key: string) => CATEGORY[key] ?? "기타";
export const outcomeText = (key: string) => outcomes[key]?.[0] ?? OUTCOME[key]?.label ?? "미기록";
export const sourceText = (key: string) =>
  ({ gateway: "Gateway", hubble: "Cilium", tetragon: "Tetragon" } as Record<string, string>)[key] ?? SOURCE[key] ?? "기타";

export function eventTitle(event: RuntimeEvent) {
  const subject = ({
    process_exec: "프로세스 실행", process_exit: "프로세스 종료", file_access: "파일 접근",
    network: "네트워크 연결",
  } as Record<string, string>)[event.observation?.kind ?? ""] ?? categoryText(event.category);
  const result = isPolicyDenied(event) ? "정책 차단" : outcomeText(event.outcome);
  const rule = event.rule_ref ?? event.observation?.rule_id;
  const description = event.source === "gateway" && rule ? GATEWAY_REASON[rule]?.replace(/ \(엔진 미전달\)$/, "")
    : rule && /^[A-Z0-9]+(?:-[A-Z0-9]+)+$/.test(rule) ? rule : null;
  return [`${subject} ${result}`, description].filter(Boolean).join(" · ");
}

export function outcomeBadge(event: RuntimeEvent) {
  const [text, variant] = isPolicyDenied(event) ? ["정책 차단", "policy"] as const : outcomes[event.outcome] ?? ["미기록", "unknown"] as const;
  return <EvidenceBadge variant={variant}>{text}</EvidenceBadge>;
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
