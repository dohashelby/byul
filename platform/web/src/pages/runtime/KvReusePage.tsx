import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../../api/auth";
import { getJson } from "../../api/client";
import { Pagination, usePagination } from "../../components/Pagination";
import { useParams } from "../../lib/url";
import { RequestDrawer } from "./RequestDrawer";
import { summarize, type WindowData } from "./kvWindow";
import { RuntimeQuery, RuntimeStateView } from "./ui/RuntimeChrome";
import ui from "./ui/runtime-ui.module.css";
import s from "./KvReusePage.module.css";

type Summary = ReturnType<typeof summarize>;
const clock = (time: string | number) => new Date(time).toLocaleTimeString("en-GB", { hourCycle: "h23" });
const format = (value: number, unit: string, uncertain = false) =>
  uncertain && !value ? "미확인" : value.toLocaleString("ko-KR") + unit + (uncertain ? " 이상" : "");

function Trend({ data, metric, title, unit }: {
  data: Summary; metric: "blocks" | "shared"; title: string; unit: string;
}) {
  const peak = Math.max(...data.points.map(point => point[metric] ?? 0));
  const peakIndex = data.points.findIndex(p => p[metric] === peak);
  const step = Math.max(1, Math.ceil(peak / 4));
  return <article>
    <header><h2>{title}</h2><strong>{format(data[metric], unit, data.uncertain)}</strong></header>
    <div className={s.plot} role="group" aria-label={title}>
      {Array.from({ length: 5 }, (_, i) => <span key={i} className={s.line} style={{ bottom: i * 25 + "%" }}>
        <span>{(step * i).toLocaleString("ko-KR")}</span>
      </span>)}
      {data.points.map((point, index) => {
        const value = point[metric];
        const time = clock(point.start);
        const text = time + " · " + (value == null ? "자료 없음" : format(value, unit, data.uncertain));
        return <span key={point.start} className={s.column} title={text} aria-label={text} role="img">
          {value == null ? <span className={s.none}>–</span> :
            <span className={s[metric]} style={{ height: value / (4 * step) * 100 + "%" }}>
              {peak > 0 && value === peak && index === peakIndex && <b>{peak}</b>}
            </span>}
          {index % Math.ceil(data.points.length / 5) === 0 && <small>{time.slice(0, 5)}</small>}
        </span>;
      })}
    </div>
    <footer>{metric === "shared" ? "다른 계정의 캐시를 재사용한 요청 수" : "요청별로 재사용한 블록의 합계"} · 1분 단위</footer>
  </article>;
}

function Results({ data }: { data: WindowData }) {
  const summary = useMemo(() => summarize(data), [data]);
  const { history, partial, uncertain, isolated, isolationUnknown, isolatedCross } = summary;
  const pagination = usePagination(history.length, "page", 10);
  const [params, patch] = useParams();
  const selected = params.get("sel");
  const active = history.find(row => row.request_id === selected);
  return <>
    <div className={s.scope}>인증된 vLLM 허용 요청 · {new Date(data.since).toLocaleDateString("ko-KR")} {clock(data.since)} – {clock(data.until)}</div>
    {partial && <p role="status">{data.truncated ? "조회 한도를 초과했습니다." : "수집 기록이 불완전합니다."} 확인된 요청만 표시합니다.</p>}
    {!partial && !summary.unknown && isolationUnknown && <p role="status">일부 요청에서 캐시 계측값, 출처 또는 격리 여부를 확인할 수 없습니다.</p>}
    {summary.unknown > 0 && <p role="status">출처 미확인 {format(summary.unknown, "블록", partial)} · 확인된 교차 재사용만 집계했습니다.</p>}
    {!summary.requests ? <RuntimeStateView kind="empty" /> : <>
      <article className={s.summary}>
        <div>허용 요청<strong>{format(summary.requests, "건", partial)}</strong></div>
        <div>캐시 재사용 요청<strong>{format(summary.reused, "건", uncertain)}</strong></div>
        <div>교차 재사용 계정<strong>{format(summary.accounts, "개", uncertain)}</strong></div>
        <div>격리 적용 요청 중 교차 재사용<strong>{isolated ? format(isolatedCross, "건", isolationUnknown) : "미확인"}</strong>
          <small>{isolated ? "격리 확인 " + format(isolated, "건", isolationUnknown) : "격리 적용 표본 없음"}</small></div>
      </article>
      <div className={s.charts}>
        <Trend data={summary} metric="blocks" title="KV 캐시 재사용량" unit="블록" />
        <Trend data={summary} metric="shared" title="교차 재사용 요청" unit="건" />
      </div>
      <article>
        <header><h2>부서별 격리 현황</h2><small>요청을 보낸 계정 기준</small></header>
        <div className={s.scroll}><table><thead><tr>
          <th>부서</th><th>허용 요청</th><th>재사용 블록</th><th>교차 재사용 요청</th><th>최근 확인</th><th>격리 적용 요청 중 교차 재사용</th>
        </tr></thead><tbody>
          {summary.departments.map(d => <tr key={JSON.stringify(d.name)}>
            <td>{d.name ?? "부서 미확인"}</td><td>{format(d.requests, "건", partial)}</td>
            <td>{format(d.blocks, "블록", d.uncertain)}</td><td>{format(d.shared, "건", d.uncertain)}</td>
            <td>{d.last ? clock(d.last) : "–"}</td><td>{d.isolated ? format(d.isolatedCross, "건", d.isolationUnknown) : "미확인"}</td>
          </tr>)}
        </tbody></table></div>
      </article>
      <article>
        <header><h2>교차 재사용 이력</h2><small>최근 발생순</small></header>
        {!history.length ? <footer>{uncertain ? "교차 재사용 여부 미확인" : "교차 재사용 기록 없음"}</footer> :
          <div className={s.scroll}><table><thead><tr>
            <th>발생 시각</th><th>요청 ID</th><th>사용자 ID</th><th>요청 부서</th><th>캐시 출처</th><th>교차 재사용 블록</th>
          </tr></thead><tbody>
            {history.slice(pagination.start, pagination.end).map(row => <tr key={row.request_id}>
              <td>{clock(row.recorded_at)}</td>
              <td><button className="btn btn-small mono" title={row.request_id} onClick={() => patch({ sel: row.request_id })}>
                {row.request_id.slice(0, 8)}…{row.request_id.slice(-4)} 보기</button></td>
              <td>{row.principal_id}</td><td>{row.department ?? "부서 미확인"}</td>
              <td>{row.producers.map(p => (p.department ?? "부서 미확인") + " " + p.blocks + "블록").join(", ") || "미확인"}</td>
              <td>{format(row.cross_principal_blocks!, "블록", !!row.source_unknown_blocks)}</td>
            </tr>)}
          </tbody></table></div>}
        <Pagination state={pagination}/>
      </article>
      {active && <RequestDrawer key={active.request_id} id={active.request_id} onClose={() => patch({ sel: null })}/>}
    </>}
  </>;
}

function WindowView({ user }: { user: string }) {
  const [params, patch] = useParams();
  const minutes = params.get("minutes") === "60" ? 60 : 30;
  const [department, selectDepartment] = useState<string | null>();
  const query = useQuery({
    queryKey: ["runtime", "kv-reuse", user, minutes],
    queryFn: () => getJson<WindowData>("/api/runtime/kv-reuse?minutes=" + minutes),
    gcTime: 0, retry: false,
  });
  // undefined selects all departments, null selects only unassigned requests.
  const options = useMemo(() => {
    const names = new Set(query.data?.items.map(row => row.department));
    if (department !== undefined) names.add(department);
    return Array.from(names).sort((a, b) => (a ?? "").localeCompare(b ?? "", "ko"));
  }, [query.data, department]);
  const filtered = useMemo(() => {
    const data = query.data;
    if (!data || department === undefined) return data;
    return { ...data, items: data.items.filter(row => row.department === department) };
  }, [query.data, department]);
  return <div className={s.body}>
    <div className={s.controls}><h2>시간별 사용 현황</h2>
      <select aria-label="요청 부서" className="select" value={department === undefined ? "" : JSON.stringify(department)}
        onChange={e => {
          const index = e.target.selectedIndex;
          selectDepartment(index > 0 ? options[index - 1] : undefined);
          patch({ sel: null, page: null });
        }}>
        <option value="">전체 부서</option>
        {options.map(name => <option key={JSON.stringify(name)} value={JSON.stringify(name)}>{name ?? "부서 미확인"}</option>)}
      </select>
      <select aria-label="KV 조회 기간" className="select" value={minutes}
        onChange={e => patch({ minutes: e.target.value, sel: null, page: null })}>
        <option value="30">최근 30분</option><option value="60">최근 1시간</option>
      </select>
    </div>
    <RuntimeQuery q={query}>{data => <Results data={filtered ?? data} />}</RuntimeQuery>
  </div>;
}

export default function KvReusePage() {
  const auth = useAuth();
  return <div className={ui.surface}>
    {auth.status === "signed_in" && auth.user.role === "evidence_exporter"
      ? <WindowView key={auth.user.id} user={auth.user.id} /> : <RuntimeStateView kind="forbidden" />}
  </div>;
}
