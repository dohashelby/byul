import { useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ApiError, getJson } from "../../api/client";
import { useAuth } from "../../api/auth";
import type { components } from "../../api/schema";
import p from "../pages.module.css";

type Activity = components["schemas"]["AccountActivity"];
type Bucket = Activity["buckets"][number];
type Minutes = 30 | 60;

const labelFor = (id: string | null) => id ?? "인증 계정 미확인";
const minuteLabel = (value: number) => new Date(value).toLocaleTimeString("ko-KR", {
  hour: "2-digit", minute: "2-digit", hour12: false,
});

function rollup(buckets: Bucket[]) {
  const totals = new Map<string | null, Bucket>();
  for (const b of buckets) {
    const previous = totals.get(b.principal_id);
    totals.set(b.principal_id, previous ? {
      ...previous, requests: previous.requests + b.requests, allowed: previous.allowed + b.allowed,
      denied: previous.denied + b.denied, token_samples: previous.token_samples + b.token_samples,
      prompt_tokens: previous.prompt_tokens + b.prompt_tokens, completion_tokens: previous.completion_tokens + b.completion_tokens,
    } : b);
  }
  return [...totals.values()].sort((a, b) => b.requests - a.requests || labelFor(a.principal_id).localeCompare(labelFor(b.principal_id)));
}

function ActivityTrend({ activity, principal, metric }: {
  activity: Activity; principal: string | null | undefined; metric: "requests" | "tokens";
}) {
  const byMinute = new Map<number, { requests: number; samples: number; input: number; output: number }>();
  for (const b of activity.buckets) {
    if (principal !== undefined && b.principal_id !== principal) continue;
    const time = Date.parse(b.minute);
    const point = byMinute.get(time) ?? { requests: 0, samples: 0, input: 0, output: 0 };
    point.requests += b.requests;
    point.samples += b.token_samples;
    point.input += b.prompt_tokens;
    point.output += b.completion_tokens;
    byMinute.set(time, point);
  }
  const start = Math.floor(Date.parse(activity.start_at) / 60_000) * 60_000;
  const end = Date.parse(activity.end_at);
  const points = [];
  for (let time = start; time <= end && points.length < 61; time += 60_000) {
    const point = byMinute.get(time);
    points.push({
      time, requests: point?.requests ?? (activity.truncated ? null : 0),
      input: point?.samples ? point.input : null, output: point?.samples ? point.output : null,
    });
  }
  if (metric === "tokens" && !points.some(point => point.input !== null)) {
    return <p role="status">선택한 계정의 토큰 사용량 표본이 없습니다.</p>;
  }
  return <ResponsiveContainer width="100%" height={145}>
    <AreaChart data={points}>
      <XAxis dataKey="time" tickFormatter={minuteLabel} minTickGap={32} />
      <YAxis allowDecimals={false} width={42} />
      <Tooltip labelFormatter={value => minuteLabel(Number(value))} />
      {metric === "requests"
        ? <Area name="기록된 요청" dataKey="requests" stroke="var(--accent)" fill="var(--accent-soft)" isAnimationActive={false} />
        : <>
          <Area name="입력 토큰" dataKey="input" stroke="var(--accent)" fill="var(--accent-soft)" isAnimationActive={false} />
          <Area name="출력 토큰" dataKey="output" stroke="var(--text)" strokeDasharray="5 3" fill="none" isAnimationActive={false} />
        </>}
    </AreaChart>
  </ResponsiveContainer>;
}

function GroupDownload({ group, minutes }: { group: string; minutes: Minutes }) {
  const button = useRef<HTMLButtonElement>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  async function download() {
    setPending(true);
    setError("");
    try {
      // Recheck the export role on the server instead of reusing a cached result.
      const data = await getJson<Activity>(`/api/runtime/account-activity?minutes=${minutes}`);
      if (!button.current) return;
      const buckets = data.buckets.filter(row => row.group_id === group && row.principal_id)
        .map(({ minute, principal_id, requests, allowed, denied, token_samples, prompt_tokens, completion_tokens }) => ({
          minute, principal_id, requests, allowed, denied, token_samples,
          prompt_tokens: token_samples ? prompt_tokens : null,
          completion_tokens: token_samples ? completion_tokens : null,
          missing_token_samples: allowed - token_samples,
        }));
      if (!buckets.length) {
        setError("다시 조회한 기간에 선택 그룹의 기록이 없습니다.");
        return;
      }
      const record = {
        scope: "current_gateway_session", group_id: group, start_at: data.start_at, end_at: data.end_at,
        truncated: data.truncated, buckets,
      };
      const url = URL.createObjectURL(new Blob([JSON.stringify(record)], { type: "application/json" }));
      try {
        const link = document.createElement("a");
        link.href = url;
        link.download = data.truncated ? "group-activity-partial.json" : "group-activity.json";
        link.click();
      } finally {
        setTimeout(URL.revokeObjectURL.bind(URL, url), 1000);
      }
    } catch {
      setError("그룹 기록을 내려받을 수 없습니다. 권한과 연결 상태를 확인하세요.");
    } finally {
      setPending(false);
    }
  }
  return <>
    <button type="button" className="btn" ref={button} disabled={pending} onClick={download}>그룹 집계 내려받기</button>
    <span className="small muted">선택한 그룹의 전체 계정을 다시 조회합니다. JSON에 계정 ID와 분 단위 사용량을 담고 일부 조회는 partial 파일명으로 표시합니다.</span>
    {error && <p role="alert">{error}</p>}
  </>;
}

function ExporterActivity({ viewer }: { viewer: string }) {
  const [minutes, setMinutes] = useState<Minutes>(60);
  const [metric, setMetric] = useState<"requests" | "tokens">("requests");
  const [selection, setSelection] = useState<string | null | undefined>(undefined);
  const q = useQuery({
    queryKey: ["runtime", "account-activity", viewer, minutes],
    queryFn: () => getJson<Activity>(`/api/runtime/account-activity?minutes=${minutes}`),
    refetchInterval: 15_000, gcTime: 0, retry: false,
  });
  const [group, setGroup] = useState("*");
  const data = !q.isError ? q.data : undefined;
  const groups = [...new Set(data?.buckets.map(b => b.group_id ?? ""))].sort();
  const filtered = data && group !== "*"
    ? { ...data, buckets: data.buckets.filter(b => (b.group_id ?? "") === group) }
    : data;
  const totals = filtered ? rollup(filtered.buckets) : [];
  const activeSelection = totals.some(row => row.principal_id === selection) ? selection : undefined;
  return <section className="card card-pad stack" aria-label="계정별 요청 사용량">
    <div className="row wrap" style={{ justifyContent: "space-between" }}>
      <h3>계정별 요청 사용량</h3>
      <label>조회 기간{" "}<select value={minutes} onChange={(e) => setMinutes(e.target.value === "30" ? 30 : 60)}>
        <option value={30}>최근 30분</option><option value={60}>최근 60분</option>
      </select></label>
    </div>
    <span className="small muted">현재 Gateway 세션의 요청 기록 · 토큰은 엔진이 수량을 보고한 응답의 합계</span>
    {q.isError ? <p role="status">{q.error instanceof ApiError && q.error.status === 404
      ? "연결된 Gateway에서 계정별 조회를 제공하지 않습니다." : "계정별 요청 기록을 조회할 수 없습니다."}</p>
      : !filtered ? <p role="status">계정별 요청 기록을 불러오는 중입니다.</p> : <>
        <label>요청 당시 그룹{" "}<select value={group} onChange={e => { setGroup(e.target.value); setSelection(undefined); }}>
          <option value="*">전체 그룹</option>
          {group !== "*" && !groups.includes(group) && <option value={group}>{group || "그룹 미확인"}</option>}
          {groups.map(id => <option key={id} value={id}>{id || "그룹 미확인"}</option>)}
        </select></label>
        {filtered.truncated && <p role="status">일부 기록만 조회했습니다. 표시 건수는 확인된 최소값입니다.</p>}
        {totals.length === 0 ? <p>{filtered.truncated ? "조회 범위에서 확인한 계정 기록이 없습니다." : "선택 기간의 기록이 없습니다."}</p> : <>
          {group && group !== "*" && <GroupDownload key={`${group}/${minutes}`} group={group} minutes={minutes} />}
          <div style={{ overflowX: "auto" }}><table className={p.blockedTable}>
            <thead><tr><th>요청 인증 계정</th><th>전체</th><th>허용</th><th>거부</th><th>입력 토큰</th><th>출력 토큰</th><th>토큰 미확인</th></tr></thead>
            <tbody>{totals.map(row => <tr key={row.principal_id ?? ""}>
              <th scope="row">{labelFor(row.principal_id)}</th>
              <td>{row.requests.toLocaleString()}</td><td>{row.allowed.toLocaleString()}</td><td>{row.denied.toLocaleString()}</td>
              <td>{row.token_samples ? row.prompt_tokens.toLocaleString() : "–"}</td>
              <td>{row.token_samples ? row.completion_tokens.toLocaleString() : "–"}</td>
              <td>{(row.allowed - row.token_samples).toLocaleString()}건</td>
            </tr>)}</tbody>
          </table></div>
          <label>요청 추이{" "}<select value={activeSelection === undefined ? "*" : activeSelection ?? ""}
            onChange={e => setSelection(e.target.value === "*" ? undefined : e.target.value || null)}>
            <option value="*">전체 계정</option>
            {totals.map(row => <option key={row.principal_id ?? ""} value={row.principal_id ?? ""}>{labelFor(row.principal_id)}</option>)}
          </select></label>
          <label>추이 지표{" "}<select value={metric} onChange={e => setMetric(e.target.value === "tokens" ? "tokens" : "requests")}>
            <option value="requests">요청 수</option><option value="tokens">입력·출력 토큰</option>
          </select></label>
          <ActivityTrend activity={filtered} principal={activeSelection} metric={metric} />
        </>}
      </>}
  </section>;
}

export function AccountActivityPanel() {
  const auth = useAuth();
  return auth.status === "signed_in" && auth.user.role === "evidence_exporter"
    ? <ExporterActivity key={auth.user.id} viewer={auth.user.id} /> : null;
}
