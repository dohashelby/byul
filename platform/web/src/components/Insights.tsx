import type { ReactNode } from "react";
import { ArrowUpRight, Check, CircleAlert, Clock3, LoaderCircle } from "lucide-react";
import { Link } from "react-router-dom";
import s from "./insights.module.css";

export type Tone = "blue" | "green" | "red" | "amber" | "gray" | "violet" | "teal";
export const chartColors: Record<Tone, string> = {
  blue: "var(--accent)", green: "var(--success)", red: "var(--error)", amber: "var(--chart-amber)",
  gray: "var(--chart-gray)", violet: "var(--accent-3)", teal: "var(--accent-2)",
};

export function counts<T>(items: T[], key: (item: T) => string) {
  const result = new Map<string, number>();
  for (const item of items) {
    const id = key(item);
    result.set(id, (result.get(id) ?? 0) + 1);
  }
  return [...result].sort((a, b) => b[1] - a[1]);
}

export type Datum = { label: string; value: number; tone?: Tone; select?: () => void; active?: boolean; key?: string; total?: number };

export function Ranking({ data, unit = "건", empty = "표시할 기록이 없습니다." }: { data: Datum[]; unit?: string; empty?: string }) {
  const max = Math.max(1, ...data.map(d => d.value));
  if (!data.length) return <div className={s.empty}>{empty}</div>;
  return <div className={s.ranking}>{data.map(item => {
    const key = item.key ?? item.label;
    const amount = item.value.toLocaleString("ko-KR") + (item.total != null ? ` / ${item.total}` : "") + unit;
    const line = <>
      <span>{item.label}</span>
      <strong>{amount}</strong>
      <span aria-hidden className={s.track}><i style={{ width: `${item.value / (item.total || max) * 100}%`, background: chartColors[item.tone ?? "blue"] }} /></span>
    </>;
    return item.select
      ? <button key={key} type="button" aria-label={item.label + " " + amount} aria-pressed={item.active} onClick={item.select}>{line}</button>
      : <div key={key}>{line}</div>;
  })}</div>;
}

export function Stats({ items }: { items: { label: string; value: ReactNode; tone?: Tone; detail?: ReactNode; to?: string; select?: () => void }[] }) {
  return <div className={s.stats}>{items.map(item => {
    const body = <><span><i style={{ background: chartColors[item.tone ?? "blue"] }} aria-hidden />{item.label}
      {(item.select || item.to) && <ArrowUpRight size={15} aria-hidden />}</span>
      <strong>{item.value}</strong>{item.detail && <small>{item.detail}</small>}</>;
    if (item.to) return <Link key={item.label} to={item.to}>{body}</Link>;
    return item.select ? <button key={item.label} type="button" onClick={item.select}>{body}</button> : <div key={item.label}>{body}</div>;
  })}</div>;
}

export type Step = { title: string; detail: string; state: "done" | "current" | "idle" | "issue" | "running"; to?: string };
export function Steps({ items, label }: { items: Step[]; label: string }) {
  return <ol aria-label={label} className={s.steps}>{items.map((item, i) => {
    const Icon = { done: Check, issue: CircleAlert, running: LoaderCircle, idle: Clock3, current: null }[item.state];
    const body = <><span className={s.number}>{Icon ? <Icon size={18} aria-hidden /> : i + 1}</span>
      <span><strong>{item.title}</strong><small>{item.detail}</small></span></>;
    return <li key={item.title} data-state={item.state} aria-current={item.state === "current" || item.state === "running" ? "step" : undefined}>
      {item.to ? <Link to={item.to}>{body}</Link> : <div>{body}</div>}
    </li>;
  })}</ol>;
}

export function Split({ children, wide = false }: { children: ReactNode; wide?: boolean }) {
  return <div className={s.split} data-wide={wide}>{children}</div>;
}
