import { revalidationTriggerText } from "./runtime/presentation";
import { Panel } from "./runtime/ui/Panels";
import { Technical, RuntimeOrigin } from "./runtime/ui/RuntimeChrome";
import runtimeUi from "./runtime/ui/runtime-ui.module.css";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./runtime/ui/RuntimeChrome";
import { useRevalidation } from "../api/hooks";
import { EnumBadge } from "./runtime/ui/RuntimeIndicator";
import { DataTable } from "../components/DataTable";
import { InvalidRows, PageHead } from "../components/Misc";
import { AnyValue, Short, Time, Value } from "../components/Value";
import { REVAL_EVENT, REVAL_STATUS, label } from "../lib/labels";
import { matchesTarget, useEnvTarget } from "../lib/filters";

/** 재검증 요청 목록. 재검증 시작 버튼은 이번 단계에서 만들지 않는다. */
export function RevalidationPage() {
  const q = useRevalidation();
  const { env, targetRef } = useEnvTarget();
  const rows = q.data?.items.filter((r) => matchesTarget(r.target_ref, env, targetRef));
  return (
    <div className={runtimeUi.surface}>
      <PageHead title="재검증 요청" />
      {rows && <p className="muted">재검증 대기 <strong>{rows.filter((r) => r.status === "open").length}건</strong></p>}
      <Query q={q}>
        {(data) => (
          <>
            <Panel title="재검증 기록" info="관측된 변경과 요청 상태를 확인합니다."><DataTable
              columns={[
                { id: "created_at", header: "시각", cell: (r) => <Time iso={r.created_at} />, sort: (r) => r.created_at },
                { id: "status", header: "상태", cell: (r) => <EnumBadge table={{ ...REVAL_STATUS, open: { ...REVAL_STATUS.open, label: "처리 대기" } }} value={r.status} />, sort: (r) => r.status },
                { id: "event", header: "마지막 사건", cell: (r) => r.event === "opened" ? "처리 대기" : label(REVAL_EVENT, r.event), sort: (r) => r.event },
                { id: "trigger", header: "발생 계기", cell: (r) => revalidationTriggerText(r.trigger), sort: (r) => r.trigger },
                { id: "target", header: "대상", cell: (r) => <Value v={r.target_ref} mono />, sort: (r) => r.target_ref, hidden: true },
                {
                  id: "policy",
                  header: "정책 버전",
                  cell: (r) => (r.policy_ref ? <span className="mono">{`${r.policy_ref.policy_id} v${r.policy_ref.policy_version}`}</span> : null),
                },
                {
                  id: "changed",
                  header: "바뀐 필드 (기대값 → 관측값)",
                  cell: (r) =>
                    r.changed_fields.length === 0 ? (
                      null
                    ) : (
                      <Technical title={`변경 ${r.changed_fields.length}개`}>
                        {r.changed_fields.map((f) => (
                          <span key={f.field} className="mono">
                            {f.field}: <AnyValue v={f.expected} /> → <AnyValue v={f.observed} />
                          </span>
                        ))}
                      </Technical>
                    ),
                },
                { id: "superseded_by", header: "대체", cell: (r) => <Value v={r.superseded_by} mono />, hidden: true },
                { id: "id", header: "ID", cell: (r) => <span className="mono">{r.revalidation_id}</span>, sort: (r) => r.revalidation_id, hidden: true },
                { id: "fingerprint", header: "근거 지문", cell: (r) => <Short value={r.fingerprint} />, hidden: true },
                { id: "origin", header: "자료 등급", cell: (r) => <RuntimeOrigin origin={r.data_origin} detail={r.origin_detail} /> },
              ]}
              rows={rows ?? []}
              rowKey={(r) => r.revalidation_id}
              initialSort={{ id: "created_at", dir: "desc" }}
              storageKey="revalidation"
              empty={<StateView kind="empty" detail="재검증 요청 없음. 새 변경 사항은 수집 상태에서 확인하세요." />}
            /></Panel>
            <InvalidRows items={data.invalid} what="재검증 요청" />
            <Technical title="재검증 안내">재검증은 자동으로 시작하지 않습니다.</Technical>
          </>
        )}
      </Query>
    </div>
  );
}
