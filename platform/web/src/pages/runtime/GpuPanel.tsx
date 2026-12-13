// 현황 화면의 GPU 지표. 수집 중단(stale)·오류는 0이 아니라 관측 불가로 보인다.
import { useEffect, useState } from "react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { GpuSnapshot } from "../../api/types";
import { useGpuStatus } from "../../api/hooks";
import { Link } from "react-router-dom";
import { Dot } from "../../components/Misc";
import { fmt, gpuChipState } from "../../lib/gpu";
import p from "../pages.module.css";
import { formatTime } from "./parts";

type Sample = { time: number; value: number };
function GpuTrend({gpu}: {gpu: GpuSnapshot}) {
  const [history, setHistory] = useState<Record<string, Sample[]>>({});
  useEffect(() => {
    const time = Date.parse(gpu.collected_at ?? "");
    if (!Number.isFinite(time)) return;
    setHistory(previous => {
      const next: Record<string, Sample[]> = {};
      for (const row of gpu.gpus ?? []) {
        const id = row.index + " · " + row.name;
        if (row.utilization_percent == null) continue;
        const list = previous[id] ?? [];
        const prior = list.at(-1);
        next[id] = prior && prior.time >= time ? list : [...list.slice(-59), {time,value:row.utilization_percent}];
      }
      return next;
    });
  }, [gpu]);
  return <>{Object.entries(history).map(([id, samples]) => samples.length >= 2 &&
    <div key={id}>
      <div className="small muted">GPU {id} · 사용률(%) · 화면을 연 뒤 수집된 최근 {samples.length}회</div>
      <ResponsiveContainer width="100%" height={130}>
        <AreaChart data={samples}>
          <XAxis dataKey="time" type="number" domain={["dataMin","dataMax"]} minTickGap={40}
            tickFormatter={time => new Date(time).toLocaleTimeString("ko-KR",{hour12:false})} tick={{fontSize:12,fill:"var(--muted)"}} />
          <YAxis domain={[0,100]} width={36} tick={{fontSize:12,fill:"var(--muted)"}} />
          <Tooltip labelFormatter={time => new Date(Number(time)).toLocaleString("ko-KR")} contentStyle={{background:"var(--surface)"}} />
          <Area dataKey="value" name="사용률" unit="%" stroke="var(--accent)" fill="var(--accent-soft)" isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>)}</>;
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
      {!q.isError && q.data?.source.mode === "live" && gpu?.state === "ok" && gpu.fresh && <GpuTrend gpu={gpu} />}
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
