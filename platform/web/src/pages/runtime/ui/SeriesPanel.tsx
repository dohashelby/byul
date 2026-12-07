import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Bucket } from "../../../lib/time";
import s from "./runtime-ui.module.css";

export type Series<K extends string> = { key: K; label: string; color: string };

export function SeriesPlot<K extends string>({ buckets, size, series, onSelect, height = 110 }: {
  buckets: Bucket<K>[]; size: number; series: readonly Series<K>[]; height?: number;
  onSelect: (start: number, end: number) => void;
}) {
  const [drag, setDrag] = useState<{ from: number; to: number }>();
  const totals = series.map((item) => buckets.reduce((total, bucket) => total + bucket[item.key], 0));
  if (!totals.some(Boolean)) return null;
  const midpoint = Math.ceil(series.length / 2);
  return <div className={s.chart}>
    <div className={s.plot} onMouseLeave={() => setDrag(undefined)}>
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={buckets} margin={{ left: -28, right: 6, top: 4, bottom: 0 }}
        onMouseDown={(data) => {
          const index = data.activeTooltipIndex;
          if (index != null) setDrag({ from: Number(index), to: Number(index) });
        }}
        onMouseMove={(data) => {
          const index = data.activeTooltipIndex;
          if (drag && index != null) setDrag({ ...drag, to: Number(index) });
        }}
        onMouseUp={() => {
          if (drag) {
            const from = buckets[Math.min(drag.from, drag.to)];
            const to = buckets[Math.max(drag.from, drag.to)];
            if (from && to) onSelect(from.start, to.start + size);
          }
          setDrag(undefined);
        }}>
        <CartesianGrid vertical={false} stroke="var(--rt-line)" />
        <XAxis dataKey="label" tick={{ fill: "var(--rt-muted)", fontSize: 12 }} tickLine={false} minTickGap={20} axisLine={false} />
        <YAxis allowDecimals={false} tick={{ fill: "var(--rt-muted)", fontSize: 12 }} tickLine={false} axisLine={false} />
        <Tooltip cursor={{ fill: "var(--rt-hover)" }} isAnimationActive={false} content={({ active, payload }) => {
          const bucket = payload?.[0]?.payload as Bucket<K> | undefined;
          if (!active || !bucket) return null;
          return <div className={s.tooltip}><strong>{bucket.label}</strong><dl>{series.map((item) =>
            <div key={item.key} style={{ display: "contents" }}><dt>{item.label}</dt><dd>{bucket[item.key]}</dd></div>)}</dl></div>;
        }} />
        {series.map((item) => <Bar key={item.key} dataKey={item.key} stackId="total" fill={item.color} isAnimationActive={false} />)}
        {drag && drag.from !== drag.to && <ReferenceArea x1={buckets[drag.from]?.label} x2={buckets[drag.to]?.label} fill="var(--rt-hover)" fillOpacity={0.5} />}
      </BarChart>
    </ResponsiveContainer>
    </div>
    <table className={s.legend} aria-label="추이 범례"><thead><tr><th>항목</th><th>합계</th><th>항목</th><th>합계</th></tr></thead>
      <tbody>{series.slice(0, midpoint).map((first, index) => {
        const second = series[midpoint + index];
        return <tr key={first.key}><td><span className={s.swatch} style={{ background: first.color }} />{first.label}</td><td>{totals[index]}</td>
          <td>{second && <><span className={s.swatch} style={{ background: second.color }} />{second.label}</>}</td><td>{second && totals[midpoint + index]}</td></tr>;
      })}</tbody></table>
  </div>;
}
