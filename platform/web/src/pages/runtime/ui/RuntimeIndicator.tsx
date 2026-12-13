import type { ReactNode } from "react";
import { DATA_ORIGIN, VERDICT, entry, type Tone } from "../../../lib/labels";
import s from "./runtime-indicator.module.css";

export type IndicatorTone = "plain" | "muted" | "strong" | "info" | "blocked" | "detected" | "attention" | "error";

const symbols: Partial<Record<IndicatorTone, string>> = {
  info: "M6 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z",
  muted: "M3 6h6",
  blocked: "M9 9 3 3 M6 1.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z",
  detected: "M6 1.5 10.5 6 6 10.5 1.5 6Z",
  attention: "M6 1.5 11 10H1Z M6 4.5v2 M6 8v.1",
  error: "M6 1.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z M6 3.8v2.7 M6 8v.1",
};

export function RuntimeIndicator({ tone = "plain", title, state, variant, children }: {
  tone?: IndicatorTone; title?: string; state?: string; variant?: string; children: ReactNode;
}) {
  const symbol = symbols[tone];
  return <span className={s.indicator} title={title} data-indicator={tone} data-runtime-status={state} data-variant={variant}>
    {symbol && <svg viewBox="0 0 12 12" aria-hidden="true" focusable="false"><path d={symbol} /></svg>}
    {children}
  </span>;
}

export function RuntimeSourceLabel({ children, title, variant }: { children: ReactNode; title?: string; variant?: string }) {
  return <span className={s.source} title={title} data-runtime-source="" data-variant={variant}>{children}</span>;
}

const tones: Record<Tone, IndicatorTone> = {
  neutral: "plain", accent: "info", warn: "attention", caution: "attention", error: "error", muted: "muted", faint: "muted",
};

export function Badge({ children, title, tone }: { children: ReactNode; title?: string; tone: Tone }) {
  return <RuntimeIndicator tone={tones[tone]} title={title}>{children}</RuntimeIndicator>;
}

export function EnumBadge({ table, value }: {
  table: Record<string, { label: string; tone: Tone }>;
  value: string | null | undefined;
}) {
  if (value == null) return <span className="muted">–</span>;
  const { label, tone } = entry(table, value);
  return <Badge tone={tone} title={value}>{label}</Badge>;
}

export function VerdictBadge({ verdict }: { verdict: string | null | undefined }) {
  return <EnumBadge table={VERDICT} value={verdict} />;
}

export function OriginBadge({ origin }: { origin: string | null | undefined }) {
  if (origin == null) return <span className="muted">–</span>;
  return <RuntimeSourceLabel>{entry(DATA_ORIGIN, origin).label}</RuntimeSourceLabel>;
}

export function RuntimeWarning({ children }: { children: ReactNode }) {
  return <p className={s.warning} role="alert"><RuntimeIndicator tone="attention"><span>{children}</span></RuntimeIndicator></p>;
}
