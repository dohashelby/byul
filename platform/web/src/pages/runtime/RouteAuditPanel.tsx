import { useAuth } from "../../api/auth";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { RuntimeQuery as Query } from "./ui/RuntimeChrome";
import { useQuery } from "@tanstack/react-query";
import { getJson } from "../../api/client";
import { RUNTIME_REFRESH_MS } from "../../api/hooks";

import { formatTime, rt } from "./parts";
import styles from "./ui/runtime-ui.module.css";

type Audit = {
  state: "ok" | "not_configured" | "unsupported" | "invalid";
  item: null | {
    generated_at: string;
    status: { state: string; attempted_count: number; recorded_count: number; overflow_count: number; write_failure_count: number; last_write_error_class: string | null; last_write_failure_at: string | null };
    window: { returned: number; truncated: boolean; corrupt_lines: number; read_error_class: string | null; scanned_bytes: number; max_bytes: number };
    items: { event_id?: string; request_id: string; recorded_at: string; method: string; path: string; response_code: number; reason: string; scope: Record<string, string | null>; actor: { state: "unattributed" } }[];
  };
};

export function RouteAuditPanel() {
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const [params, setParams] = useSearchParams();
  const selected = exporter ? params.get("audit_event") : null;
  const panel = useRef<HTMLElement>(null);
  const [limit, setLimit] = useState("");
  const query = useQuery({ queryKey: ["runtime", "route-audit", exporter, limit],
    queryFn: () => getJson<Audit>("/api/runtime/route-audit" + (limit ? "?limit=" + limit : "")),
    refetchInterval: RUNTIME_REFRESH_MS });
  useEffect(() => {
    if (selected !== null && query.isSuccess) panel.current?.scrollIntoView?.({ block: "center" });
  }, [selected, query.isSuccess]);
  const title = "지원하지 않는 경로의 접근 감사";
  return <Query q={query}>{(result) => {
    const audit = result.item;
    if (!audit) {
      const message = {
        not_configured: "서버 감사 연결이 설정되지 않았습니다.",
        unsupported: "연결된 서버에서 감사 조회를 지원하지 않습니다.",
        invalid: "감사 자료 형식을 확인하지 못했습니다.",
        ok: "감사 기록이 없습니다.",
      }[result.state] ?? "감사 자료 형식을 확인하지 못했습니다.";
      return <p className={styles.inlineNotice}>{title} · {message}</p>;
    }
    const stats = <>
      {exporter && <label className="small">경로 감사 조회 건수 <select className="select" value={limit} onChange={e => setLimit(e.target.value)}>
        <option value="">서버 기본값</option>
        {[25, 50, 100, 200].map(n => <option value={n} key={n}>{n}건</option>)}
      </select></label>}
      <p className="small muted">
      현재 프로세스: 시도 {audit.status.attempted_count} · 저장 {audit.status.recorded_count}
      {" · "}기록 한도 초과 {audit.status.overflow_count} · 저장 실패 {audit.status.write_failure_count}<br />
      {exporter ? "최근 읽은 기록 " + audit.window.returned + "건" : "경로별 기록은 증거 내보내기 권한 필요"} · 전체 건수 미집계
      {audit.window.truncated ? " · 조회 범위 잘림" : ""} · 읽지 못한 기록 {audit.window.corrupt_lines}
      {" · "}읽은 범위 {audit.window.scanned_bytes}/{audit.window.max_bytes}바이트
      {audit.status.last_write_error_class && <><br />최근 저장 오류 {audit.status.last_write_error_class} · {formatTime(audit.status.last_write_failure_at)}</>}
      {audit.window.read_error_class && <><br />조회 오류 {audit.window.read_error_class}</>}
    </p></>;
    if (!exporter) return <details className={styles.inlineNotice}>
      <summary>{title} · 집계만 조회할 수 있습니다.</summary>
      {stats}
    </details>;
    const rows = selected === null ? audit.items : audit.items.filter(item => item.event_id === selected);
    if (!audit.items.length && selected === null) {
      return <details className={styles.inlineNotice}>
        <summary>{title} · 최근 읽은 범위에 기록이 없습니다.</summary>
        {stats}
      </details>;
    }
    return <section ref={panel} className={styles.tableSection} aria-labelledby="route-audit-heading">
      <h3 id="route-audit-heading">{title}</h3>
      {selected !== null && <button className="btn btn-small" type="button" onClick={() => {
        const next = new URLSearchParams(params);
        next.delete("audit_event");
        setParams(next, { replace: true });
      }}>전체 기록</button>}
      {stats}
      {selected !== null && rows.length !== 1 ? <p role="status">조회 범위에서 일치하는 단일 기록을 찾지 못했습니다.</p> :
      <div className={styles.tableBorder}>
        <table className={rt.statusTable}>
          <thead><tr><th>시각·실행</th><th>경로</th><th>결과</th><th>대상·주체</th></tr></thead>
          <tbody>{rows.map((entry) => <tr key={entry.event_id ?? `${entry.request_id}:${entry.recorded_at}`}>
            <td>{formatTime(entry.recorded_at)}<br />{entry.scope.environment ?? "환경 미귀속"} · {entry.scope.run_id ?? "실행 미귀속"}</td>
            <td className="mono">{entry.method} {entry.path}</td><td>{entry.response_code} · {entry.reason}</td>
            <td>{entry.scope.target_id ?? "대상 미귀속"}<br />주체 미귀속<br /><span className="mono">{entry.event_id ?? entry.request_id}</span></td>
          </tr>)}</tbody>
        </table>
      </div>}
    </section>;
  }}</Query>;
}
