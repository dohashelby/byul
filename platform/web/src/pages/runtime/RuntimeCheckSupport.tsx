import { Link } from "react-router-dom";
import { Time } from "../../components/Value";
import { Technical } from "./ui/RuntimeChrome";
const kinds: Record<string,string> = { route_rejection: "경로 거부 기록", collector_status: "수집 상태", availability: "조회 가용성" };
const states: Record<string,string> = { denied: "경로 거부", error: "수집 오류", disconnected: "연결 단절", never: "수집 이력 없음", stale: "갱신 지연", gap_open: "수집 공백", loss_reported: "누락·손실 보고", partial: "일부 수집", restricted: "조회 권한 제한", unsupported: "조회 경로 미지원", unavailable: "조회 불가" };
const sources: Record<string,string> = { route_audit: "Gateway 경로 감사", collectors: "수집기 상태", observation_feed_hubble: "Hubble", observation_feed_tetragon: "Tetragon", observation_feed_management_listener: "관리 접근", engine_audit_health: "감사 작성기", native_receipt_observer: "엔진 수신증" };
const metrics: Record<string,string> = { lost_events_total: "손실 사건", redaction_dropped_lines_total: "정제 중 폐기", storage_errors_total: "저장 오류", dropped_spans: "누락 감사 구간", historical_pending_dropped: "이전 대기 자료 폐기", writer_write_failure_count: "기록 쓰기 실패" };
const object = (v:unknown): Record<string,unknown> | null => typeof v === "object" && v !== null && !Array.isArray(v) ? v as Record<string,unknown> : null;
export function supportFor(value:unknown, checkId:string) {
  return Array.isArray(value) ? value.map(object).filter((v):v is Record<string,unknown> => !!v && v.check_id === checkId && typeof v.kind === "string" && Object.hasOwn(kinds,v.kind)) : [];
}
export function RuntimeCheckSupport({value,checkId}:{value:unknown;checkId:string}) {
  const rows=supportFor(value,checkId);
  if(!rows.length)return null;
  return <section aria-label={`${checkId} 운영 보조 근거`}>
    <span>보조 근거 {rows.length}건</span>
    <Technical title="보조 근거 상세"><ul>{rows.map((r,index)=><li key={index}>
      <strong>{kinds[String(r.kind)]}</strong> · {sources[String(r.source)] ?? "관측원 확인 필요"} · {states[String(r.state)] ?? "상태 확인 필요"}
      {Object.entries(object(r.metrics) ?? {}).filter(([key,n]) => key in metrics && Number.isSafeInteger(n) && Number(n)>0).map(([key,n]) => <div key={key}>{metrics[key]} {String(n)}건</div>)}
      {r.kind === "route_rejection" && typeof r.reference === "string" && /^[0-9a-f]{32}$/.test(r.reference) &&
        <div><Link to={`/runtime/observe/collectors?period=all&feature_check=REQ-02&audit_event=${r.reference}`}>경로 감사 기록</Link></div>}
      {typeof r.observed_at === "string" && <div><Time iso={r.observed_at}/></div>}
      {r.historical === true && <div>과거 자료 포함</div>}
      {r.truncated === true && <div>일부 기록만 조회</div>}
    </li>)}</ul></Technical>
    <Link to="/runtime/observe/collectors?period=all">수집 상태</Link>
  </section>;
}
