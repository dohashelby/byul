import { useAuth } from "../../api/auth";
import { NotificationSettings } from "./NotificationSettings";
import { Technical, RuntimeOrigin } from "./ui/RuntimeChrome";
import { EvidenceBadge } from "./ui/Panels";
import { outcomeBadge } from "./ui/eventDisplay";
import runtimeUi from "./ui/runtime-ui.module.css";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
import { Link } from "react-router-dom";
import { useRuntimeEvents } from "../../api/hooks";
import { PageHead } from "../../components/Misc";
import { Pagination, usePagination } from "../../components/Pagination";
import { groupAlerts } from "../../lib/alerts";
import { isTetragonBlockAttempt, isTetragonSigkill } from "../../lib/tetragon";
import { EventWindowNote } from "./EventWindowNote";
import { formatTime } from "./parts";



export function AlertsPage() {
  const auth = useAuth();
  const events = useRuntimeEvents();
  const groups = groupAlerts(events.data?.items ?? []);
  const pagination = usePagination(groups.length);
  return <div className={runtimeUi.surface}>
    <PageHead title="탐지 알림" />
    {auth.status === "signed_in" && auth.user.role === "admin" &&
      <NotificationSettings key={auth.user.id} admin={auth.user.id} />}
    <Query q={events}>{(data) => <>
        <Technical title="알림 집계 범위"><EventWindowNote data={data} />동일 대상·실행 회차·판정·실행 파일 또는 규칙·엔진 실행 단계별 집계입니다. 대상 미확인 사건은 개별 표시합니다.</Technical>
        {groups.length ? groups.slice(pagination.start, pagination.end).map((g) => <details key={g.key} className={runtimeUi.fold}>
          <summary><EvidenceBadge variant={g.severity === "정보" ? "allowed" : g.severity === "미분류" ? "unknown" : "attention"}>{g.severity === "정보" ? "참고" : g.severity}</EvidenceBadge> · {isTetragonBlockAttempt(g.items[0]) && <><EvidenceBadge variant="attention">차단 시도</EvidenceBadge> · </>}{g.title} · {g.items.length}건 <span className="small muted">{formatTime(g.first)}{g.first !== g.last && ` ~ ${formatTime(g.last)}`}</span></summary>
          <ul>{g.items.map((e) => <li key={e.event_id}>
            {formatTime(e.occurred_at)} · {isTetragonBlockAttempt(e) ? <><EvidenceBadge variant="attention">차단 시도</EvidenceBadge>{isTetragonSigkill(e) && " · 프로세스 종료 규칙"}</> : outcomeBadge(e)} · <RuntimeOrigin origin={e.data_origin} detail={e.origin_detail} /> · <Link to={`/runtime/events?sel=${encodeURIComponent(e.event_id)}`}>자세히</Link>
          </li>)}</ul>
        </details>) : <StateView kind="empty" detail="관측 이벤트 미수집 상태입니다. 수집 상태를 확인하세요." />}
        <Pagination state={pagination} />
      </>}</Query>
  </div>;
}
