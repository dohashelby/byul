import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceArea,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { requestBreakdown } from "../requestStats";
import type { RuntimeEvent } from "../../../api/types";
import { REQUEST_RESULT } from "../../../lib/labels";
import { bucketize, sliceRange, type Bucket, type Range } from "../../../lib/time";
import { observationLabels, observationMatches, type ObservationGroup } from "./EventFilters";
import { Sparkline } from "./Panels";
import { RuntimeSection } from "./MantineRuntime";
import s from "../../DashboardPage.module.css";

type LinkTo = (path: string, params?: Record<string, string>) => string;
type Chart = { buckets: Bucket<"total">[]; size: number; untimed: number };
type Period = { from: string; to: string; period: string };

const stamp = new Intl.DateTimeFormat("ko-KR", {
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const zone = stamp.resolvedOptions().timeZone;
const time = (ms: number) => stamp.format(ms);
const describe = (r: Period) => time(Date.parse(r.from)) + " – " + time(Date.parse(r.to));
const count = (n: number) => n.toLocaleString("ko-KR") + "건";

export function RequestTrend({
  chart,
  range,
  partial,
  href,
  select,
}: {
  chart: Chart;
  range: Range;
  partial: boolean;
  href: LinkTo;
  select: (start: number, end: number) => void;
}) {
  const { buckets, size, untimed } = chart;
  const [drag, setDrag] = useState<{ start: number; end: number }>();
  const [chosen, setChosen] = useState<number>();
  const data = buckets.map((b) => ({
    ...b,
    quantity: partial && !b.total ? null : b.total,
    interval: sliceRange(range, b.start, b.start + size),
  }));
  const available = data.filter((b) => b.quantity !== null);
  const active =
    available.find((b) => b.start === chosen) ??
    available.reduce<(typeof available)[number] | undefined>(
      (peak, b) => (!peak || b.total > peak.total ? b : peak),
      undefined,
    );
  const unit =
    size >= 86400000 ? size / 86400000 + "일" : size >= 3600000 ? size / 3600000 + "시간" : size / 60000 + "분";
  if (!active || !buckets.some((b) => b.total))
    return (
      <p className={s.note}>
        {untimed
          ? "기록 시각이 없어 추이를 계산할 수 없습니다."
          : partial
            ? "조회 범위 내 기록을 확인할 수 없습니다."
            : "선택한 기간에 요청이 없습니다."}
      </p>
    );
  function finish(index: number) {
    const point = data[index];
    if (point && drag) {
      if (drag.start !== point.start)
        select(Math.min(drag.start, point.start), Math.max(drag.start, point.start) + size);
      else if (point.quantity !== null) setChosen(point.start);
    }
    setDrag(undefined);
  }
  return (
    <>
      <div className={s.subtitle}>
        {unit} 단위 · {zone} · {partial ? "일부 조회 · 빈 구간 미확인" : "요청 기록 기준"}
        {untimed > 0 && " · 시각 미기록 " + count(untimed)}
      </div>
      <div className={s.plot} onMouseLeave={() => setDrag(undefined)}>
        <ResponsiveContainer width="100%" height={159}>
          <AreaChart
            data={data}
            margin={{ top: 8, right: 12, bottom: 0, left: 0 }}
            onMouseDown={(e) => {
              const b = data[Number(e.activeTooltipIndex)];
              if (b) setDrag({ start: b.start, end: b.start });
            }}
            onMouseMove={(e) => {
              const b = data[Number(e.activeTooltipIndex)];
              if (drag && b) setDrag({ ...drag, end: b.start });
            }}
            onMouseUp={(e) => finish(Number(e.activeTooltipIndex))}
            onClick={(e) => {
              const b = data[Number(e.activeTooltipIndex)];
              if (b?.quantity != null) setChosen(b.start);
            }}
          >
            <CartesianGrid vertical={false} stroke="var(--rt-line)" />
            <XAxis
              dataKey="start"
              tickFormatter={(v) => time(Number(v))}
              minTickGap={22}
              tickLine={false}
              axisLine={false}
              tick={{ fill: "var(--rt-muted)", fontSize: 11 }}
            />
            <YAxis
              width={38}
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
              tick={{ fill: "var(--rt-muted)", fontSize: 11 }}
            />
            <Tooltip
              filterNull={false}
              isAnimationActive={false}
              content={({ active, payload }) => {
                const b = payload?.[0]?.payload as (typeof data)[number] | undefined;
                return active && b ? (
                  <div className={s.chartTip}>
                    {describe(b.interval)} · {zone}
                    <br />
                    요청 {b.quantity === null ? "미확인" : count(b.total)}
                    {partial && " · 일부 조회"}
                  </div>
                ) : null;
              }}
            />
            <Area
              type="linear"
              dataKey="quantity"
              name="요청"
              stroke="var(--accent)"
              strokeWidth={2.2}
              fill="var(--accent)"
              fillOpacity={0.09}
              dot={partial || data.length === 1 ? { r: 2 } : false}
              connectNulls={false}
              isAnimationActive={false}
            />
            {drag && drag.start !== drag.end && (
              <ReferenceArea x1={drag.start} x2={drag.end} fill="var(--accent)" fillOpacity={0.12} />
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className={s.actions}>
        <label>
          {active.start === chosen ? "선택 구간" : "최다 요청"}
          <select
            aria-label="요청 시간 구간"
            value={active.start}
            onChange={(e) => setChosen(Number(e.target.value))}
          >
            {available.map((b) => (
              <option key={b.start} value={b.start}>
                {describe(b.interval)} · {count(b.total)}
              </option>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => select(active.start, active.start + size)}>
          구간 확대
        </button>
        <Link to={href("/runtime/requests", active.interval)}>요청 {count(active.total)} 보기 →</Link>
      </div>
    </>
  );
}

const labels = ["allowed", "denied", "invalid", "engine_rejected", "error", "unknown"] as const;
export function RequestDistribution({
  stats,
  partial,
  href,
}: {
  stats: ReturnType<typeof requestBreakdown>;
  partial: boolean;
  href: LinkTo;
}) {
  const max = Math.max(...labels.map(stats.total), 1);
  return (
    <>
      <div className={s.subtitle}>
        {partial ? "일부 조회 · 확인된 최소 건수" : "요청 기록 기준"} · 사건 필터 제외
      </div>
      <ul className={s.distribution}>
        {labels.map((key) => (
          <li key={key}>
            <Link to={href("/runtime/requests", { outcome: key })}>
              <span>{REQUEST_RESULT[key].label}</span>
              <span className={s.track}>
                <span
                  style={{ width: (stats.total(key) / max) * 100 + "%", background: "var(--meaning-" + key + ")" }}
                />
              </span>
              <strong>{count(stats.total(key))}</strong>
            </Link>
          </li>
        ))}
      </ul>
      <Link
        className={s.stop}
        aria-label="차단 내역의 엔진 미전달 요청 보기"
        to={href("/runtime/blocked", { section: "requests" })}
      >
        엔진 미전달 <span>처리 결과와 중복</span>
        <strong>{count(stats.stopped)} →</strong>
      </Link>
    </>
  );
}

export function Observations({
  rows,
  href,
  partial,
  range,
}: {
  rows: RuntimeEvent[];
  href: LinkTo;
  partial: boolean;
  range: Range;
}) {
  const entries = [
    ["Hubble", "hubble", "network", "drop"],
    ["Tetragon", "tetragon", "process", "file"],
    ["Tetragon", "tetragon", "detected", "enforce_attempted"],
  ] as const;

  function metric(key: ObservationGroup, primary: boolean) {
    const events = rows.filter((e) => observationMatches(e, key));
    const chart =
      primary && !partial && events.length > 1
        ? bucketize(
            events,
            (e) => e.recorded_at,
            () => "total" as const,
            ["total"],
            range,
          )
        : null;
    const text = observationLabels[key] + " " + (partial && !events.length ? "미확인" : count(events.length));
    return (
      <Link to={href("/runtime/events", { observation: key })}>
        {primary ? <strong>{text}</strong> : text}
        {chart && !chart.untimed && <Sparkline samples={chart.buckets.map((b) => b.total)} />}
      </Link>
    );
  }

  return (
    <RuntimeSection title="관측 기록" to={href("/runtime/events")}>
      <div className={s.subtitle}>
        사건 필터 적용 · {partial ? "일부 조회 · 확인된 최소 건수" : "기록 시각 기준"} · 집행 시도는 차단 확인과
        구분
      </div>
      <div className={s.sensors}>
        {entries.map(([source, id, key, detail]) => (
          <div key={key}>
            <span>{source}</span>
            {rows.some((e) => e.source === id) ? (
              <>
                {metric(key, true)}
                {metric(detail, false)}
              </>
            ) : (
              <strong>
                {observationLabels[key]} {partial ? "미확인" : "기록 없음"}
              </strong>
            )}
          </div>
        ))}
      </div>
    </RuntimeSection>
  );
}
