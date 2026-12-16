import { useEffect, useState } from "react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { RuntimeStatus } from "../../api/types";
import { formatTime } from "./parts";

export type KvReading = { time: number | null; value: number | null; gapAfterMs: number; notice?: string };
type Point = Pick<KvReading, "value"> & { time: number };

export function readKvCacheUsage(status?: RuntimeStatus | null): KvReading {
  const collector = status?.collectors.find(item => item.source === "metrics");
  const detail = collector?.detail?.kind === "metrics" ? collector.detail : null;
  const ok = collector?.state === "ok";
  const measured = detail?.kv_cache_usage_percent;
  const value = ok && typeof measured === "number" && Number.isFinite(measured) && measured >= 0 && measured <= 100
    ? measured : null;
  const date = Date.parse((ok ? collector?.last_success_at : collector?.last_attempt_at) ?? "");
  const time = Number.isFinite(date) ? date : null;
  const gapAfterMs = 1000 * Math.max(10, collector?.stale_after_s || 60, 2 * (collector?.interval_s ?? 0));
  const notice = detail?.kv_cache_usage_unavailable === "type_not_declared" ? "지표 TYPE 미선언"
    : detail?.kv_cache_usage_unavailable === "multiple_samples" ? "gauge 표본 여러 개"
      : value !== null && time === null ? "수집 시각 미확인" : undefined;
  return { value, time, gapAfterMs, notice };
}

function withGaps(samples: Point[], gapAfterMs: number): Point[] {
  const points: Point[] = [];
  for (const sample of samples) {
    const last = points.at(-1);
    if (last && last.value !== null && sample.value !== null && sample.time - last.time > gapAfterMs) {
      points.push({ time: last.time + 1, value: null });
    }
    points.push(sample);
  }
  return points;
}

export function KvTrend({ reading, openedAt, from, to }: {
  reading: KvReading | null; openedAt: number; from: number; to: number;
}) {
  const [history, setHistory] = useState<{ points: Point[]; interrupted: boolean }>({ points: [], interrupted: false });
  const { time = null, value = null, gapAfterMs = 60_000 } = reading ?? {};

  useEffect(() => {
    const now = Date.now();
    setHistory(previous => {
      const last = previous.points.at(-1);
      if (time === null || time < openedAt || time > now || (last && last.time >= time)) {
        return value === null && !previous.interrupted ? { ...previous, interrupted: true } : previous;
      }
      const points = previous.points.filter(point => point.time >= time - 3_600_000).slice(-3600);
      // A gap without a scrape timestamp breaks the line but never counts as a sample.
      if (previous.interrupted && last && last.value !== null && value !== null) {
        points.push({ time: (last.time + time) / 2, value: null });
      }
      return { points: [...points, { time, value }], interrupted: value === null };
    });
  }, [time, value, openedAt]);

  const points = withGaps(history.points.filter(point => point.time >= from && point.time <= to), gapAfterMs);
  const samples = points.filter(point => point.value !== null);
  const recent = samples.at(-1);

  return <section aria-label="KV 캐시 사용률 추이">
    <h4>KV 캐시 사용률 추이</h4>
    <p className="small muted">
      표본 {samples.length}개
      {recent && <> · 마지막 표본 <time dateTime={new Date(recent.time).toISOString()}>{formatTime(new Date(recent.time).toISOString())}</time></>}
      {points.some(point => point.value === null) && " · 수집 공백"}
    </p>
    {(value === null || time === null) && <p role="status" className="small muted">
      현재 KV 표본 미수집{reading?.notice && ` · ${reading.notice}`}
    </p>}
    {samples.length === 0 ? <p className="small muted">선택 기간에 수집한 KV 표본이 없습니다.</p> :
      <ResponsiveContainer width="100%" height={130}>
        <AreaChart data={points}>
          <XAxis dataKey="time" type="number" domain={[from, to]} allowDataOverflow minTickGap={40}
            tickFormatter={millis => new Date(millis).toLocaleTimeString("ko-KR", { hour12: false })}
            tick={{ fontSize: 12, fill: "var(--muted)" }} />
          <YAxis domain={[0, 100]} width={36} tick={{ fontSize: 12, fill: "var(--muted)" }} />
          <Tooltip labelFormatter={millis => new Date(Number(millis)).toLocaleString("ko-KR")}
            contentStyle={{ background: "var(--surface)" }} />
          <Area name="KV 캐시 사용률" dataKey="value" unit="%" stroke="var(--accent)" fill="var(--accent-soft)"
            dot={samples.length < 25 ? { r: 2 } : false} connectNulls={false} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>}
  </section>;
}
