import type { Bucket } from "../../../lib/time";
import { RESULT_SERIES, type ResultKey } from "./eventDisplay";
import { SeriesPlot } from "./SeriesPanel";
import s from "./runtime-ui.module.css";

const groups = [
  { key: "allowed", label: "허용", color: "var(--meaning-allowed)" },
  { key: "denied", label: "차단", color: "var(--meaning-denied)" },
  { key: "error", label: "오류", color: "var(--meaning-invalid)" },
  { key: "detected", label: "탐지", color: "var(--meaning-detected)" },
] as const;
const outside = new Set<ResultKey>(["observed", "enforce_attempted", "unknown"]);

export function ResultTrend({ buckets, size, height, onSelect }: {
  buckets: Bucket<ResultKey>[]; size: number; height: number;
  onSelect: (start: number, end: number) => void;
}) {
  const points = buckets.map(b => ({
    start: b.start, label: b.label, allowed: b.allowed,
    denied: b.denied + b.engine_rejected + b.network,
    error: b.error + b.invalid, detected: b.detected,
  }));
  const totals = RESULT_SERIES.map(({ key, label }) => ({
    key, label, count: buckets.reduce((sum, b) => sum + b[key], 0),
  })).filter(item => item.count > 0);
  const unplotted = totals.filter(item => outside.has(item.key));
  return <>
    {unplotted.length === totals.length
      ? <p className={s.muted}>이 구간에는 허용·차단·오류·탐지 기록이 없습니다.</p>
      : <SeriesPlot buckets={points} series={groups} size={size} height={height} onSelect={onSelect} />}
    <div className={s.breakdown}>
      {unplotted.length > 0 && <span>그래프 외 기록　{unplotted.map(item => item.label + " " + item.count).join(" · ")}</span>}
      <details>
        <summary>세부 분류별 건수</summary>
        <p>차단은 정책 거부·엔진 거부·네트워크 정책 차단을, 오류는 입력 오류와 처리 오류를 합산합니다.</p>
        <ul aria-label="세부 분류별 건수">{totals.map(item =>
          <li key={item.key}><span>{item.label}</span> <strong>{item.count}</strong></li>)}</ul>
      </details>
    </div>
  </>;
}
