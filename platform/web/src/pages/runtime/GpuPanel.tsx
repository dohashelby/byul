// 현황 화면의 GPU 지표. 수집 중단(stale)·오류는 0이 아니라 관측 불가로 보인다.
import { useEffect, useRef, useState } from "react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { GpuSnapshot } from "../../api/types";
import { useGpuStatus } from "../../api/hooks";
import { Link } from "react-router-dom";
import { Dot } from "../../components/Misc";
import { fmt, gpuChipState } from "../../lib/gpu";
import p from "../pages.module.css";
import { formatTime } from "./parts";
import { KvTrend, type KvReading } from "./KvTrend";

type Sample = { time: number; value: number | null; memory: number | null };

function trendPoints(samples: Sample[]) {
  const points: Sample[] = [];
  for (const sample of samples) {
    const prior = points.at(-1);
    if (prior && sample.time - prior.time > 60_000) {
      points.push({ time: prior.time + 1, value: null, memory: null });
    }
    points.push(sample);
  }
  return points;
}

export function GpuTrend({ gpu, gpuEpoch, kv, kvSource, openedAt }: {
  gpu?: GpuSnapshot; gpuEpoch?: number; kv?: KvReading | null; kvSource?: string | null; openedAt?: number;
}) {
  const [mountedAt] = useState(() => Date.now());
  const firstObservation = openedAt ?? mountedAt;
  const [history, setHistory] = useState<Record<string, Sample[]>>({});
  const [epoch, setEpoch] = useState(gpuEpoch);
  if (gpuEpoch !== epoch) {
    setEpoch(gpuEpoch);
    setHistory({});
  }
  const [minutes, setMinutes] = useState(60);
  const interrupted = useRef(false);
  const fresh = gpu?.state === "ok" && gpu.fresh;
  useEffect(() => {
    const time = Date.parse(gpu?.collected_at ?? "");
    if (!fresh || !gpu || !Number.isFinite(time) || (openedAt !== undefined && time < openedAt)) {
      interrupted.current = true;
      return;
    }
    const gap = interrupted.current;
    interrupted.current = false;
    setHistory(previous => {
      const next: Record<string, Sample[]> = { ...previous };
      const observed = new Set<string>();
      for (const row of gpu.gpus ?? []) {
        const id = row.index + " · " + row.name;
        observed.add(id);
        const memory = row.memory_used_mib != null && row.memory_total_mib && row.memory_total_mib > 0
          && row.memory_used_mib <= row.memory_total_mib
          ? Math.round(row.memory_used_mib / row.memory_total_mib * 1000) / 10 : null;
        const list = previous[id] ?? [];
        const prior = list.at(-1);
        if (prior && prior.time >= time) continue;
        const points = list.filter(point => time - point.time <= 3_600_000).slice(-3600);
        if (prior && gap) points.push({ time: (prior.time + time) / 2, value: null, memory: null });
        next[id] = [...points, { time, value: row.utilization_percent ?? null, memory }];
      }
      for (const [id, list] of Object.entries(previous)) {
        if (observed.has(id) || (list.at(-1)?.time ?? 0) >= time) continue;
        next[id] = [...list.filter(point => time - point.time <= 3_600_000).slice(-3600),
          { time, value: null, memory: null }];
      }
      return next;
    });
  }, [gpu, gpuEpoch, fresh, openedAt]);

  const end = Date.now();
  const start = end - minutes * 60_000;
  return <div aria-label={kv === undefined ? "장치별 GPU와 메모리 추이" : "GPU·메모리·KV 추이"}>
    <div className="row wrap" style={{ justifyContent: "space-between" }}>
      <span className="small muted">화면을 연 뒤 수집한 표본{kv !== undefined ? " · GPU는 장치별, KV는 엔진 지표" : " · 장치 전체"}</span>
      <label>{kv === undefined ? "GPU 표시 기간" : "표시 기간"}{" "}<select value={minutes} onChange={e => setMinutes(Number(e.target.value))}>
        <option value={30}>최근 30분</option><option value={60}>최근 60분</option>
      </select></label>
    </div>
    {!fresh && <p className="small muted" role="status">현재 GPU 표본을 확인할 수 없습니다.</p>}
    {Object.keys(history).length === 0 && fresh && <p className="small muted">추이 표본을 수집 중입니다.</p>}
    {Object.entries(history).map(([id, all]) => {
      const samples = all.filter(sample => sample.time >= start);
      const measured = samples.filter(point => point.value != null || point.memory != null);
      if (measured.length < 2) return <p key={id} className="small muted">GPU {id} · 추이 표본 {measured.length}개</p>;
      const points = trendPoints(samples);
      return <div key={id}>
        <div className="small muted">GPU {id} · 실선 사용률 · 점선 메모리 (%) · 표본 {measured.length}개
          {points.some(point => point.value == null && point.memory == null) && " · 수집 공백"}
          {points.some(point => (point.value == null) !== (point.memory == null)) && " · 일부 지표 미수집"}</div>
        <ResponsiveContainer width="100%" height={130}>
          <AreaChart data={points}>
            <XAxis dataKey="time" type="number" domain={[start, end]} minTickGap={40}
              tickFormatter={time => new Date(time).toLocaleTimeString("ko-KR", { hour12: false })} tick={{fontSize:12,fill:"var(--muted)"}} />
            <YAxis domain={[0,100]} width={36} tick={{fontSize:12,fill:"var(--muted)"}} />
            <Tooltip labelFormatter={time => new Date(Number(time)).toLocaleString("ko-KR")} contentStyle={{background:"var(--surface)"}} />
            <Area dataKey="value" name="사용률" unit="%" stroke="var(--accent)" fill="var(--accent-soft)" isAnimationActive={false} />
            <Area dataKey="memory" name="메모리 사용률" unit="%" stroke="var(--text)" strokeDasharray="5 3" fill="none" isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div>;
    })}
    {kv !== undefined && <KvTrend key={kvSource} reading={kv} openedAt={firstObservation} from={start} to={end} />}
  </div>;
}

export function GpuPanel() {
  const q = useGpuStatus();
  const gpu = q.data?.item;
  const [stateText, origin] = q.isError ? ["관측 불가 · GPU 상태 조회 실패", "off" as const] : gpuChipState(gpu);
  const dot = origin === "real" ? "ok" : !gpu || gpu.state === "not_configured" ? "none" : "bad";
  return (
    <section className="card card-pad stack" style={{ gap: 10 }} aria-label="GPU 상태">
      <div className="row" style={{ gap: 8, justifyContent: "space-between" }}>
        <h2 className="row" style={{ gap: 8, margin: 0, fontSize: 15 }}>
          <Dot state={dot} />
          GPU
        </h2>
        <span className="small muted">
          {stateText}
          {gpu?.collected_at ? ` · 수집 ${formatTime(gpu.collected_at)}` : ""}
        </span>
      </div>
      <span className="small muted">운영 전체 · 장치별 마지막 수집값</span>
      {q.data?.source.mode === "live" && <GpuTrend gpu={q.isError ? undefined : gpu} />}
      {gpu?.state === "stale" && (
        <p className="small" style={{ color: "var(--error)", margin: 0 }}>수집기가 멈춰 마지막 값이 오래됐습니다(현재 값 아님)</p>
      )}
      {gpu?.gpus && gpu.gpus.length > 0 ? (
        <div style={{overflowX:"auto"}}><table className={p.blockedTable}>
          <thead>
            <tr><th>#</th><th>모델</th><th>사용률</th><th>메모리</th><th>온도</th><th>전력</th></tr>
          </thead>
          <tbody>
            {gpu.gpus.map((g) => (
              <tr key={g.index} style={gpu.state === "stale" ? { opacity: 0.55 } : undefined}>
                <td>{g.index}</td>
                <td>{g.name}</td>
                <td>{fmt(g.utilization_percent, "%")}
                  {g.utilization_percent != null && gpu.fresh && gpu.state === "ok" && <progress
                    style={{display:"block", width:80, height:6, accentColor:"var(--accent)"}}
                    value={g.utilization_percent} max={100} aria-label={`GPU ${g.index} 사용률`} />}</td>
                <td>{`${fmt(g.memory_used_mib, "")} / ${fmt(g.memory_total_mib, " MiB")}`}</td>
                <td>{fmt(g.temperature_c, "°C")}</td>
                <td>{fmt(g.power_w, " W", 1)}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
      ) : (
        <p className="small muted" style={{ margin: 0 }}>
          {q.isError ? <>GPU 상태를 불러오지 못했습니다. <Link to="/runtime/observe/collectors">수집 상태 보기</Link></>
            : q.isPending ? "GPU 상태를 불러오는 중입니다."
            : !gpu || gpu.state === "not_configured" ? <>GPU 수집이 설정되지 않았습니다. <Link to="/runtime/observe/collectors">수집 상태 보기</Link></>
            : "표시할 GPU 값이 없습니다."}
        </p>
      )}
    </section>
  );
}
