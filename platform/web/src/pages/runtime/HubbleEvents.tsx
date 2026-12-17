import { RuntimeOrigin as OriginBadge } from "./ui/RuntimeChrome";
import { ResultBadge } from "./ui/eventDisplay";
import { Technical } from "./ui/RuntimeChrome";
import { RuntimeQuery as Query } from "./ui/RuntimeChrome";
import { isPolicyDenied, RuntimeBadge } from "./presentation";
import { useAuth } from "../../api/auth";
import { UnknownTargetNotice, unknownTargetCount } from "../../components/UnknownTargetNotice";
import { useRuntimeEvents } from "../../api/hooks";
import { DetailPanel, KeyValue } from "../../components/DetailPanel";
import { JsonView } from "../../components/JsonView";
import { FilterBar, FilterSelect } from "../../components/Misc";
import { Pagination, usePagination } from "../../components/Pagination";
import { inRange } from "../../lib/time";
import { matchesTarget, useEnvTarget } from "../../lib/filters";
import { useGlobalFilters, useParams } from "../../lib/url";
import { ObservationOriginBadge, ScopeBadges, TableCard, formatTime, rt } from "./parts";

const pod = (namespace: string | null, name: string | null, ip?: string | null) =>
  name ? (namespace ? `${namespace}/${name}` : name) : ip ?? "확인 안 됨";
const DROPPED_LABEL = "흐름 드롭 관측";
const FORWARDED_LABEL = "흐름 전달 관측";
function verdictKey(value: string | null) {
  const key = value?.toLowerCase();
  return key === "allowed" ? "forwarded" : key;
}

const verdictLabel = (value: string | null) => verdictKey(value) === "dropped"
  ? DROPPED_LABEL : verdictKey(value) === "forwarded" ? FORWARDED_LABEL : value ?? "확인 안 됨";

function hubbleReason(reason: string | null | undefined, verdict: string | null) {
  if (verdictKey(verdict) !== "dropped") return reason ? "판정과 사유 확인 필요" : "–";
  if (reason?.toUpperCase() === "POLICY_DENIED") return "네트워크 정책 차단";
  return reason ? "기타 드롭" : "사유 미기록";
}

export function HubbleEvents() {
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const [params, patch] = useParams();
  const { range, period } = useGlobalFilters();
  const { env, targetRef } = useEnvTarget();
  const search = params.get("q") ?? "";
  const verdict = verdictKey(params.get("verdict")) ?? null;
  const custom = period === "custom";
  const serverVerdict = verdict && ["policy_denied", "dropped", "forwarded"].includes(verdict) ? verdict : null;
  const events = useRuntimeEvents(true, custom || serverVerdict ? {
    source: "hubble", verdict: serverVerdict, from: custom && range.from != null ? new Date(range.from).toISOString() : null,
    to: custom && range.to != null ? new Date(range.to).toISOString() : null,
  } : undefined);
  const truncated = events.data?.source_windows?.hubble?.truncated ?? events.data?.truncated;
  const terms = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const all = (events.data?.items ?? []).filter((event) => event.source === "hubble" && event.observation
    && inRange(event.occurred_at ?? event.recorded_at, range) && matchesTarget(event.target_ref, env, targetRef));
  const rows = all.filter((event) => {
    const o = event.observation!;
    const text = [event.event_id, event.scope.environment, event.scope.run_id, o.src_namespace, o.src_pod,
      o.dst_namespace, o.dst_pod, o.dst_ip, o.dst_port, o.protocol, o.reason, o.verdict,
      verdictLabel(o.verdict), isPolicyDenied(event) ? "네트워크 정책 차단" : ""].join(" ").toLowerCase();
    const matchesVerdict = verdict === "policy_denied" ? isPolicyDenied(event) : !verdict || verdictKey(o.verdict) === verdict;
    return matchesVerdict && terms.every((term) => text.includes(term));
  }).sort((a, b) => Number(b.observation!.verdict?.toLowerCase() === "dropped") - Number(a.observation!.verdict?.toLowerCase() === "dropped")
    || (Date.parse(b.occurred_at ?? b.recorded_at) || 0) - (Date.parse(a.occurred_at ?? a.recorded_at) || 0));
  const paginatedSources = rows.some((event) => event.observation?.src_pod);
  const paginatedDestinations = rows.some((event) => {
    const observation = event.observation;
    return observation && (observation.dst_pod || observation.dst_ip || observation.dst_port != null || observation.protocol);
  });
  const pagination = usePagination(rows.length);
  const unknown = unknownTargetCount(events.data?.items.filter((event) => event.source === "hubble"), range);
  const selected = all.find((event) => event.event_id === params.get("sel"));
  return <>
    <FilterBar>
      <input className="input" style={{ width: "min(440px, 100%)", height: 32 }} aria-label="네트워크 검색"
        placeholder="Pod·포트·사유 또는 이벤트 ID 검색" value={search}
        onChange={(event) => patch({ q: event.target.value || null, sel: null })} />
      <FilterSelect label="결과" value={verdict} onChange={(value) => patch({ verdict: value, sel: null })}
        options={[{ value: "policy_denied", label: "정책 차단만" }, { value: "dropped", label: DROPPED_LABEL }, { value: "forwarded", label: FORWARDED_LABEL }]} />
      {(search || verdict) && <button className="btn btn-small btn-ghost" onClick={() => patch({ q: null, verdict: null, sel: null })}>필터 지우기</button>}
    </FilterBar>
    <Query q={events}>{() => <TableCard>
      <UnknownTargetNotice environment={env} count={unknown} />
      {truncated && <p role="status">네트워크 기록 일부만 표시됩니다. 기간을 직접 지정하거나 결과를 좁혀 다시 조회하세요.</p>}
      <table className={`${rt.statusTable} ${rt.events}`} aria-label="네트워크 이벤트 (Hubble)">
        <thead><tr><th>시각</th><th>환경</th>{paginatedSources && <th>출발</th>}{paginatedDestinations && <th>도착</th>}<th>결과</th><th>사유</th><th>기록</th></tr></thead>
        <tbody>{rows.slice(pagination.start, pagination.end).map((event) => {
          const o = event.observation!;
          const dropped = o.verdict?.toLowerCase() === "dropped";
          const policyDenied = isPolicyDenied(event);
          return <tr key={event.event_id} className={policyDenied ? rt.policyDeniedRow : undefined}>
            <td>{formatTime(event.occurred_at ?? event.recorded_at)}</td>
            <td>{event.scope.environment ?? "확인 안 됨"}</td>
            {paginatedSources && <td>{o.src_pod && pod(o.src_namespace, o.src_pod)}</td>}
            {paginatedDestinations && <td>{(o.dst_pod || o.dst_ip) && pod(o.dst_namespace, o.dst_pod, o.dst_ip)}
              {(o.dst_port != null || o.protocol) && <div className="small">{[o.dst_port, o.protocol].filter((field) => field != null).join(" / ")}</div>}</td>}
            <td><RuntimeBadge text={verdictLabel(o.verdict)} tone={policyDenied ? "blocked" : dropped ? "unknown" : "neutral"} title={o.verdict ?? undefined} /></td>
            <td>{dropped && policyDenied ? <ResultBadge outcome="network" /> : <RuntimeBadge text={hubbleReason(o.reason, o.verdict)} tone="unknown" />}</td>
            <td><button className="btn btn-small" onClick={() => patch({ sel: event.event_id })}>기록 보기</button>
              {event.data_origin !== "MEASURED" && <OriginBadge origin={event.data_origin} detail={event.origin_detail} />}</td>
          </tr>;
        })}</tbody>
      </table>
      <Pagination state={pagination} />
      {rows.length === 0 && !truncated && <p className={rt.empty}>선택한 기간·환경과 검색 조건에 맞는 네트워크 기록이 없습니다.</p>}
    </TableCard>}</Query>
    {selected?.observation && <DetailPanel title="네트워크 기록" subtitle={<span className="mono">{selected.event_id}</span>}
      onClose={() => patch({ sel: null })} tabs={[
        { id: "detail", label: "기록", content: <div className="stack">
          <KeyValue items={[
            ["시각", formatTime(selected.occurred_at ?? selected.recorded_at)],
            ["결과", `${verdictLabel(selected.observation.verdict)} · ${selected.observation.verdict ?? "–"}`],
            ["사유", hubbleReason(selected.observation.reason, selected.observation.verdict)],
            ["출발", pod(selected.observation.src_namespace, selected.observation.src_pod)],
            ["도착", pod(selected.observation.dst_namespace, selected.observation.dst_pod, selected.observation.dst_ip)],
            ["포트", `${selected.observation.dst_port ?? "–"}/${selected.observation.protocol ?? "–"}`],
          ]} />
          <ScopeBadges environment={selected.scope.environment} runId={selected.scope.run_id} />
          <ObservationOriginBadge origin={selected.origin_detail} />
        </div> },
        ...(exporter ? [{ id: "raw", label: "원본 기록", content: <Technical title="원본 기록 보기"><JsonView value={selected} /></Technical> }] : []),
      ]} />}
  </>;
}
