import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { RuntimeIndicator, RuntimeSourceLabel, type IndicatorTone } from "./RuntimeIndicator";
import s from "./runtime-ui.module.css";

export type BadgeVariant = "allowed" | "policy" | "engine" | "input" | "detected" | "error" | "unknown" | "sole" | "candidate" | "example" | "healthy" | "attention";

const variants: Record<Exclude<BadgeVariant, "example">, IndicatorTone> = {
  allowed: "plain", healthy: "plain", policy: "blocked", engine: "blocked", input: "attention",
  detected: "detected", error: "error", unknown: "muted", sole: "strong", candidate: "muted", attention: "attention",
};

export function EvidenceBadge({ variant, children, title }: { variant: BadgeVariant; children: ReactNode; title?: string }) {
  if (variant === "example") return <RuntimeSourceLabel title={title} variant={variant}>{children}</RuntimeSourceLabel>;
  return <RuntimeIndicator tone={variants[variant]} variant={variant} title={title}>{children}</RuntimeIndicator>;
}

export function Panel({ title, info, to, children, action, span = 24 }: {
  title: string; info: string; to?: string; children: ReactNode; action?: ReactNode; span?: number;
}) {
  return <article className={s.panel} style={{ gridColumn: `span ${span}` }} data-runtime-panel>
    <header className={s.panelHead}>
      <h2>{title}</h2><button type="button" className={s.info} aria-label={info} title={info}>ⓘ</button>
      {to && <Link to={to} aria-label={`${title} 목록 보기`}>목록 →</Link>}{action}
    </header>
    <div className={s.panelBody} data-panel-body>{children}</div>
  </article>;
}

export function Sparkline({ samples, backdrop }: { samples: number[]; backdrop?: string }) {
  const max = Math.max(1, ...samples);
  const path = samples.map((value, index) => `${index ? "L" : "M"}${index * 100 / (samples.length - 1)} ${15 - value * 14 / max}`).join(" ");
  return samples.length > 1 ? <svg className={backdrop ?? s.spark} viewBox="0 0 100 16" preserveAspectRatio="none" aria-hidden="true">{backdrop && <path d={`${path} L100 16 L0 16 Z`} /> }<path d={path} /></svg> : null;
}

export function Stat({ title, info = title, value, valueLabel, detail, basis, samples = [], to, label, tone, secondary, span = 5 }: {
  title: string; info?: string; value: number | null; valueLabel?: string; detail?: ReactNode; basis?: string; samples?: number[]; to: string; label?: string; tone?: BadgeVariant; secondary?: ReactNode; span?: number;
}) {
  return <Panel title={title} info={info} span={span} action={secondary}>
    <Link className={s.statLink} to={to} aria-label={label ?? `${title} 목록 보기`}>
      <span className={s.statValue} data-variant={tone}>{valueLabel && <small>{valueLabel} </small>}{value ?? "미수집"}</span>
      {detail != null && <span className={s.statDetail}>{detail}</span>}
      {basis && <span className={s.statDetail}>{basis}</span>}
      <Sparkline samples={samples} />
    </Link>
  </Panel>;
}

export function Fold({ title, summary, children }: { title: string; summary: ReactNode; children: ReactNode }) {
  return <details className={s.fold}>
    <summary><strong>{title}</strong><span className={s.foldSummary}>{summary}</span></summary>
    <div>{children}</div>
  </details>;
}

export function Measured({ value, suffix = "" }: { value: number | null | undefined; suffix?: string }) {
  return value == null || !Number.isFinite(value) ? <span className={s.muted}>미수집</span> : <>{value.toLocaleString("ko-KR")}{suffix}</>;
}

export function RuntimeState({ state, retry }: { state: "loading" | "empty" | "error" | "forbidden"; retry?: () => void }) {
  const [icon, text] = {
    loading: ["◷", "기록을 불러오는 중입니다."],
    empty: ["○", "선택한 범위에 표시할 기록이 없습니다."],
    error: ["!", "기록을 불러오지 못했습니다."],
    forbidden: ["!", "권한 없음"],
  }[state];
  return <div className={s.state} role={state === "forbidden" || state === "error" ? "alert" : "status"}><span aria-hidden="true">{icon}</span>{text}
    {state !== "loading" && state !== "forbidden" && retry && <button type="button" onClick={retry}>다시 시도</button>}
  </div>;
}

export function CopyId({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return <span data-identifier className={s.identifier}><code>{value.length > 18 ? value.slice(0, 14) + "…" : value}</code>{" "}
    <button type="button" className={label ? "btn btn-small" : undefined} aria-label={label ?? "식별자 복사"} onClick={() => {
      void navigator.clipboard?.writeText(value).then(() => setCopied(true), () => setCopied(false));
    }}>{copied ? "복사됨" : "복사"}</button>
  </span>;
}
