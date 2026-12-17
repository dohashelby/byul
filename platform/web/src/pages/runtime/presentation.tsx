import type { RuntimeEvent } from "../../api/types";
import { EVENT_SERIES, REQUEST_SERIES, eventKey, type EventKey } from "../../components/StackedBars";
import { OUTCOME, REQUEST_RESULT, TRIGGER, label } from "../../lib/labels";
import { RuntimeIndicator, type IndicatorTone } from "./ui/RuntimeIndicator";

const colors = {
  neutral: "#667085", blocked: "#245dba", detected: "#a64b10", error: "#b42318", unknown: "#768197",
};

type Tone = keyof typeof colors;

function outcomeTone(outcome: string): Tone {
  if (["denied", "invalid", "engine_rejected", "blocked"].includes(outcome)) return "blocked";
  if (outcome === "detected" || outcome === "enforce_attempted") return "detected";
  if (outcome === "error") return "error";
  return outcome === "unknown" ? "unknown" : "neutral";
}

export function RuntimeBadge({ text, tone = "neutral", title }: { text: string; tone?: Tone; title?: string }) {
  const display: Record<Tone, IndicatorTone> = { neutral: "plain", blocked: "blocked", detected: "detected", error: "error", unknown: "muted" };
  return <RuntimeIndicator title={title} tone={display[tone]}>{text}</RuntimeIndicator>;
}

export function RuntimeOutcomeBadge({ outcome, request = false }: { outcome: string; request?: boolean }) {
  return <RuntimeBadge text={(request ? REQUEST_RESULT : OUTCOME)[outcome]?.label ?? "판정 미기록"} tone={outcomeTone(outcome)} />;
}

export const RUNTIME_REQUEST_SERIES = REQUEST_SERIES.map((series) => ({
  ...series, color: colors[outcomeTone(series.key)], pattern: series.key === "unknown",
}));
export type RuntimeEventKey = EventKey | "error" | "unknown";
export const RUNTIME_EVENT_SERIES = [
  ...EVENT_SERIES.map((series) => ({ ...series, color: colors[outcomeTone(series.key)] })),
  { key: "error", label: "오류", color: colors.error },
  { key: "unknown", label: "판정 미기록", color: colors.unknown, pattern: true },
] as const;

export function runtimeEventKey(event: RuntimeEvent): RuntimeEventKey {
  if (isPolicyDenied(event)) return "denied";
  if (event.outcome === "error" || event.outcome === "unknown") return event.outcome;
  return eventKey(event.outcome);
}

const states: Record<string, [string, Tone]> = {
  ok: ["정상", "neutral"], stale: ["오래됨", "detected"], match: ["일치", "neutral"],
  mismatch: ["불일치", "error"], drift: ["변경됨", "detected"], unknown: ["모름", "unknown"],
  not_declared: ["미선언", "unknown"], not_collected: ["미수집", "unknown"],
  error: ["오류", "error"], degraded: ["주의", "detected"], partial: ["일부 수집", "detected"],
  disconnected: ["연결 안 됨", "unknown"], missing: ["누락", "error"],
};

export function runtimeStateBadge(value: string | null | undefined) {
  return value ? states[value] ?? [value, "neutral"] as const : states.not_collected;
}

export function isNetworkDrop(event: RuntimeEvent) {
  return event.source === "hubble" && event.observation?.verdict?.toLowerCase() === "dropped";
}

export function isPolicyDenied(event: RuntimeEvent) {
  return isNetworkDrop(event) && event.observation?.reason?.toUpperCase() === "POLICY_DENIED";
}

export function networkDropCounts(drops: RuntimeEvent[]) {
  const policy = drops.filter(isPolicyDenied).length;
  return { policy, other: drops.length - policy };
}

export function revalidationTriggerText(value: string) {
  return value === "config_drift" ? "승인 구성 불일치" : label(TRIGGER, value);
}
