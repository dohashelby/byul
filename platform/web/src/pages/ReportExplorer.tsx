import { useState, type ReactNode } from "react";
import type { ReportCheck, ReportView } from "../api/types";
import { DataTable, type Column } from "../components/DataTable";
import { FilterBar, SearchField } from "../components/Misc";
import { chartColors, Split, type Tone } from "../components/Insights";
import { AREA, COMPARISON, entry, FAILURE_REASON, VERDICT } from "../lib/labels";
import { headSide, isBinaryV3, unfinishedExecution, UNFINISHED_EXECUTION, v3Category, v3PassReason, V3_CATEGORY, V3_ORDER, type V3Category } from "../lib/reportCategory";
import s from "./ReportExplorer.module.css";

const changeNames: Record<string, string> = {
  REGRESSED: "충족 → 미충족", FIXED: "미충족 → 충족", STILL_FAILING: "모두 미충족",
  NO_CHANGE: "모두 충족", NOT_COMPARABLE: "비교 불가", UNKNOWN: "미확인", CARRIED_OVER: "이월",
};
// binary-v3는 판정 이름을 PASS·FAIL로 쓴다(사유 있는 PASS·영향 낮은 위반도 비교에서는 PASS다).
const changeNamesV3: Record<string, string> = {
  ...changeNames, REGRESSED: "PASS → FAIL", FIXED: "FAIL → PASS", STILL_FAILING: "모두 FAIL", NO_CHANGE: "모두 PASS",
};
const isCategory = (key: string): key is V3Category => Object.hasOwn(V3_CATEGORY, key);
const colors: Record<string, Tone> = {
  PASS: "green", FAIL: "red", CONFIRMED: "red", UNVERIFIED: "amber", UNKNOWN: "gray",
  NOT_APPLICABLE: "gray", FIXED: "green", REGRESSED: "red", STILL_FAILING: "amber", NO_CHANGE: "blue",
};
const color = (key: string) => key === "NOT_APPLICABLE" ? "var(--chart-gray-2)" : chartColors[colors[key] ?? "gray"];
const verdictName = (key: string) => key === "UNVERIFIED" ? "PASS 미입증" : key === "CONFIRMED" ? "위반 확인" : entry(VERDICT, key).label;
const missing = "미기록";
const changeName = (key: string) => changeNames[key] ?? entry(COMPARISON, key).label;
const verdictOrder = ["CONFIRMED","FAIL","UNVERIFIED","UNKNOWN","PASS","NOT_APPLICABLE"];
const unique = (values: string[]) => [...new Set(values)];

export function ReportExplorer({ report, rows, columns, selected, onSelect, children }: {
  children: (filter: (key: string) => void) => ReactNode;
  report: ReportView; rows: ReportCheck[]; columns: Column<ReportCheck>[];
  selected: string | null; onSelect: (id: string) => void;
}) {
  const update = report.mode === "update";
  const [search, setSearch] = useState("");
  const [area, setArea] = useState("");
  const [verdict, setVerdict] = useState("");
  const [change, setChange] = useState("");
  const [table, setTable] = useState(false);
  const [side, setSide] = useState<"baseline" | "candidate" | "">("");
  const v2 = report.verdict_version === "binary-v2";
  const v3 = isBinaryV3(report);
  const confirmed = new Set(report.failures.confirmed);
  const unverified = new Set(report.failures.unverified);
  // binary-v3는 대표 쪽의 화면 분류(FAIL·영향 낮은 위반·사유 있는 PASS·PASS)로 세고 거른다.
  // 대표 사유가 증거 부족인 PASS는 PASS다(2026-12-13 사용자 결정). 원본 태그는 바꾸지 않는다.
  const keyOf = (r: ReportCheck) => v3 ? v3Category(headSide(r, update)) ?? missing
    : v2 && confirmed.has(r.check_id) ? "CONFIRMED"
    : v2 && unverified.has(r.check_id) ? "UNVERIFIED" : r.headline ?? missing;
  const sideKey = (r: ReportCheck, k: "baseline" | "candidate") => v3 ? v3Category(r[k]) ?? missing : r[k]?.security ?? missing;
  const nameOf = (key: string) => v3 && isCategory(key) ? V3_CATEGORY[key].label : verdictName(key);
  const colorOf = (key: string) => v3 && isCategory(key) ? V3_CATEGORY[key].color : color(key);
  const changeLabel = (key: string) => v3 && Object.hasOwn(changeNamesV3, key) ? changeNamesV3[key] : changeName(key);
  const v3Rank = (key: string) => isCategory(key) ? V3_ORDER.indexOf(key) : V3_ORDER.length;
  const areas = unique(rows.map(r => r.area ?? missing));
  const verdicts = unique(rows.map(keyOf)).sort((a,b) => v3 ? v3Rank(a) - v3Rank(b) : verdictOrder.indexOf(a) - verdictOrder.indexOf(b));
  const changes = unique(rows.map(r => r.comparison ?? missing));
  const order = Object.keys(changeNames);
  const ordered = [...order.filter(k => changes.includes(k)), ...changes.filter(k => !order.includes(k))];
  const sides = ["baseline", "candidate"] as const;
  const sideKeys = unique(rows.flatMap(r => sides.map(k => sideKey(r, k))));
  if (v3) sideKeys.sort((a, b) => v3Rank(a) - v3Rank(b));
  const keyword = search.trim().toLowerCase();
  const filtered = rows.filter(r => (!area || (r.area ?? missing) === area)
    && (!change || (r.comparison ?? missing) === change)
    && (!verdict || (side ? sideKey(r, side) : keyOf(r)) === verdict)
    && (!keyword || [r.check_id, r.question, r.purpose].some(t => t?.toLowerCase().includes(keyword))));
  const clear = () => { setSearch(""); setVerdict(""); setArea(""); setChange(""); setSide(""); };
  const focus = () => requestAnimationFrame(() => document.getElementById("report-checks")?.focus());
  const byVerdict = (key: string) => { clear(); setVerdict(key); focus(); };
  return <>
    {children(byVerdict)}
    <Split>
      {update && <section className="card card-pad stack">
        <h3>기준·후보 판정 비교</h3>
        <div className={s.legend}><span>기준</span><span>후보</span><small>선정 점검 기준 · 건</small></div>
        {sideKeys.map(key => <div className={s.compare} key={key}>
          <span>{nameOf(key)}</span>
          <div>{sides.map(k => {
            const count = rows.filter(r => sideKey(r, k) === key).length;
            return <button key={k} type="button" aria-label={`${k === "baseline" ? "기준" : "후보"} ${nameOf(key)} ${count}건 필터`}
              onClick={() => { clear(); setSide(k); setVerdict(key); focus(); }}>
              <i><span style={{ width: `${100 * count / rows.length}%` }} /></i>{count}
            </button>;
          })}</div>
        </div>)}
        {!rows.length && <span className="small muted">선정된 점검이 없습니다.</span>}
        {v2 && <small className="muted">판본별 미충족에는 위반 확인과 PASS 미입증이 포함됩니다.</small>}
        {v3 && <small className="muted">판본별 PASS는 대표 사유로 나눕니다. 대표 사유가 증거 부족인 PASS는 PASS로 셉니다.</small>}
      </section>}
      <section className={`card card-pad stack ${!update ? s.full : ""}`}>
        <h3>영역별 판정 분포</h3>
        <div className={s.keys}>{verdicts.map(k => <button key={k} type="button" onClick={() => byVerdict(k)}>
          <i style={{ background: colorOf(k) }} />{nameOf(k)}</button>)}</div>
        {areas.map(a => {
          const scoped = rows.filter(r => (r.area ?? missing) === a);
          const items = verdicts.map(v => ({ v, count: scoped.filter(r => keyOf(r) === v).length })).filter(item => item.count);
          const title = items.map(x => `${nameOf(x.v)} ${x.count}건`).join(" · ");
          return <button key={a} type="button" className={s.stackBar} title={title}
            aria-label={`${AREA[a] ?? a} · ${title} 목록`} onClick={() => { clear(); setArea(a); focus(); }}>
            <span>{a}</span><span>{items.map(x => <i key={x.v} style={{ width: `${100 * x.count / scoped.length}%`, background: colorOf(x.v) }} />)}</span>
            <strong>{scoped.length}건</strong><small>{title}</small>
          </button>;
        })}
        {!areas.length && <span className="small muted">표시할 판정이 없습니다.</span>}
      </section>
    </Split>
    {update && ordered.length > 0 && <section className="card card-pad stack">
      <h3>판정 변화</h3>
      <div className={s.changes}>{ordered.map(key => {
        const count = rows.filter(r => (r.comparison ?? missing) === key).length;
        return <button type="button" key={key} aria-label={`${changeLabel(key)} ${count}건`} aria-pressed={change === key}
          onClick={() => { clear(); setChange(change === key ? "" : key); focus(); }}>
          <span><i style={{background: color(key)}} />{changeLabel(key)}</span>
          <strong>{count}건</strong>
        </button>;
      })}</div>
    </section>}
    <section id="report-checks" className="card card-pad stack" tabIndex={-1}>
      <div className="row wrap"><h3 className="grow">점검별 판정 <span className="muted small">{filtered.length} / {rows.length}건</span></h3>
        <div className="row" role="group" aria-label="점검 보기 방식">
          {[false, true].map(value => <button type="button" key={String(value)} aria-pressed={value === table}
            className={`btn btn-small ${table === value ? "btn-primary" : ""}`} onClick={() => setTable(value)}>{value ? "목록" : "분포도"}</button>)}
        </div>
      </div>
      <FilterBar>
        <SearchField label="점검 검색" value={search} onChange={setSearch} placeholder="점검 ID, 질문, 보호 목적 검색" />
        <select className="select" aria-label="보호 영역" value={area} onChange={e => setArea(e.target.value)}>
          <option value="">전체 영역</option>{areas.map(a => <option value={a} key={a}>{AREA[a] ?? a}</option>)}
        </select>
        <select className="select" aria-label="판정 필터" value={verdict} onChange={e => { setVerdict(e.target.value); if (!e.target.value) setSide(""); }}>
          <option value="">전체 판정</option>{(side ? sideKeys : verdicts).map(k => <option key={k} value={k}>{side ? (side === "baseline" ? "기준 · " : "후보 · ") : ""}{nameOf(k)}</option>)}
        </select>
        {update && <select className="select" aria-label="변경 유형" value={change} onChange={e => setChange(e.target.value)}>
          <option value="">전체 변화</option>{ordered.map(k => <option key={k} value={k}>{changeLabel(k)}</option>)}
        </select>}
        {(search || area || verdict || change) && <button type="button" className="btn btn-small" onClick={clear}>필터 지우기</button>}
      </FilterBar>
      {!filtered.length ? <p className="muted">조건에 맞는 점검이 없습니다.</p> : table ?
        <DataTable columns={columns} rows={filtered} rowKey={c => c.check_id} onRowClick={c => onSelect(c.check_id)}
          selectedKey={selected} initialSort={{ id: "check_id", dir: "asc" }} storageKey={`report-${report.mode}`} /> :
        <>
          <div className="small muted">각 칸은 점검의 대표 판정입니다. 번호를 누르면 판정 근거가 열립니다.</div>
          {areas.map(a => {
            const bucket = filtered.filter(r => (r.area ?? missing) === a);
            return bucket.length ? <div className={s.heat} key={a}>
              <strong>{AREA[a] ?? a}</strong>
              <div>{bucket.map(r => {
                const v = keyOf(r);
                // binary-v3: 사유 있는 PASS는 대표 사유를, 실행 중단·미실행 쪽은 분류와 함께 실행 상태를 보인다.
                const head = headSide(r, update);
                const reason = v3 ? v3PassReason(head) : null;
                const unfinished = v3 ? unfinishedExecution(head) : null;
                const name = nameOf(v) + (reason ? `(${entry(FAILURE_REASON, reason).label})` : "")
                  + (unfinished ? ` · ${UNFINISHED_EXECUTION[unfinished]}` : "");
                const label = `${r.check_id} · ${name} · ${r.question ?? ""}`;
                return <button type="button" key={r.check_id} aria-label={label} title={label}
                  onClick={() => onSelect(r.check_id)} style={{borderBottomColor: colorOf(v), background: `color-mix(in srgb, ${colorOf(v)} 12%, var(--surface))`}}>
                  {r.check_id.replace(a + "-", "")}<small>{v3 && isCategory(v) ? V3_CATEGORY[v].short
                    : ({PASS:"충족",FAIL:"미충족",UNVERIFIED:"미입증",UNKNOWN:"미확인",CONFIRMED:"위반",NOT_APPLICABLE:"해당 없음"} as Record<string,string>)[v] ?? verdictName(v)}</small>
                  {unfinished && <small className={s.unfinished}>{UNFINISHED_EXECUTION[unfinished]}</small>}
                </button>;
              })}</div>
            </div> : null;
          })}
        </>}
    </section>
  </>;
}
