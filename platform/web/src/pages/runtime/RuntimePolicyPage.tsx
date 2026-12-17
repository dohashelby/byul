import { RuntimeCheckLinks } from "./RuntimeCheckLinks";
import { KeyValue } from "../../components/DetailPanel";
import { CopyId, EvidenceBadge } from "./ui/Panels";
import runtimeUi from "./ui/runtime-ui.module.css";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
// 정책·기준 상태. 삭제된 runtime 대시보드 renderPolicyState()를 옮겼다.
import { useRuntimeStatus } from "../../api/hooks";
import { PageHead } from "../../components/Misc";
import { Pagination, usePagination } from "../../components/Pagination";
import { VALIDITY_ITEM, VALIDITY_RESULT, label } from "../../lib/labels";
import { TableCard, formatTime, rt } from "./parts";

const EXTERNAL_ENFORCEMENT: Record<string, string> = {
  not_connected: "미연결",
  error: "상태 읽기 오류",
  unknown: "현재 상태 미확인",
  enforce: "집행 모드 (차단 실측과 별도)",
  monitor: "감시 모드",
  monitor_only: "감시 전용 모드",
  mixed: "혼합 모드 (정책별 확인)",
};

export function RuntimePolicyPage() {
  const q = useRuntimeStatus();
  const validityPagination = usePagination(q.data?.item?.policy.validity_items.length ?? 0, "page_validity");
  const historyPagination = usePagination(q.data?.item?.policy.history.length ?? 0);
  return (
    <div className={runtimeUi.surface}>
      <PageHead title="적용 정책" />
      <RuntimeCheckLinks />
      <p className={rt.context}>추론 요청은 Gateway가 통제합니다. Cilium·Tetragon 정책은 ‘통제 적용’에서 확인하세요.</p>
      <Query q={q}>
        {(res) => {
          if (!res.item) return <StateView kind="invalid" detail={res.invalid?.errors.join(" / ")} />;
          const pol = res.item.policy;
          const badges: [string, boolean, string][] = [
            ["정책 읽기", pol.loaded, pol.loaded ? "성공" : "실패"],
            ["Gateway", pol.gateway_active, pol.gateway_active ? "활성" : "비활성"],
            ["외부 집행 (Tetragon)", ["enforce", "monitor", "monitor_only", "mixed"].includes(pol.external_enforcement),
              EXTERNAL_ENFORCEMENT[pol.external_enforcement] ?? "현재 상태 미확인"],
          ];
          const store = pol.history_store;
          const flags = pol.feature_switches;
          const feature = (enabled?: boolean) => enabled == null ? "미확인" : enabled ? "허용" : "금지";
          return (
            <>
              <div className={rt.policyStates}>
                {badges.map(([k, ok, v]) => (
                  <EvidenceBadge key={k} variant={ok ? "healthy" : "error"}>{`${k}: ${v}`}</EvidenceBadge>
                ))}
              </div>
              <article className="card card-pad stack">
                <h3>Gateway 정책 설정</h3>
                <KeyValue items={[
                  ["정책", pol.policy_ref?.policy_id ?? "미확인"],
                  ["판본", pol.policy_ref?.policy_version ?? "미확인"],
                  ["정책 묶음", pol.bundle_id ?? "미확인"],
                  ["규격", pol.schema ?? "미확인"],
                  ["프로필", pol.test_only ? "시험 전용 · 운영 배포 금지" : pol.profile ?? "미확인"],
                  ["도구 호출", feature(flags?.tools)],
                  ["구조화 출력", feature(flags?.structured_output)],
                  ["멀티모달", feature(flags?.multimodal)],
                  ["기능 조합", !flags || pol.tested_combination == null ? "미확인" :
                    pol.tested_combination ? "사전 시험 대상에 포함" : "사전 시험 대상 밖"],
                  ["사용자별 캐시 분리", pol.cache_isolation?.mode === "off" ? "꺼짐" :
                    pol.cache_isolation?.mode === "per_principal" ? pol.cache_isolation.ready ? "준비됨" : "준비 안 됨" : "미확인"],
                  ["최대 응답 수 (n)", pol.max_n ?? "미확인"],
                ]} />
                <p className="small muted">{!pol.gateway_active && "현재 Gateway 정책이 비활성 상태입니다. "}
                  기능 조합은 시험 대상 여부만 표시합니다. 배포별 결과는 업데이트 검증에서 확인하세요. 요청에는 사용자 권한과 모델별 제한도 적용됩니다.</p>
              </article>
              <TableCard title="유효성 항목">
                <table className={rt.statusTable}>
                  <thead>
                    <tr>
                      <th>항목</th>
                      <th>상태</th>
                      <th>결과</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pol.validity_items.slice(validityPagination.start, validityPagination.end).map((v) => (
                      <tr key={v.item}>
                        <td>{label(VALIDITY_ITEM, v.item)}</td>
                        <td>{v.state && <EvidenceBadge title={v.state} variant={v.state === "ok" ? "healthy" : v.state === "load_failed" ? "error" : "attention"}>
                          {v.state === "ok" ? "정상" : v.state === "load_failed" ? "읽기 실패" : "상태 확인"}
                        </EvidenceBadge>}</td>
                        <td>{label(VALIDITY_RESULT, v.result)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Pagination state={validityPagination} />
              </TableCard>
              <TableCard title={<>정책 이력 <span className="muted small">{!store ? "저장 상태 미제공" : store.state === "ok" ? "저장 정상" : "저장 상태 확인 필요"}</span></>}>
                <table className={rt.statusTable}>
                  <thead>
                    <tr>
                      <th>시각</th>
                      <th>이벤트</th>
                      <th>정책</th>
                      <th>버전</th>
                      <th>SHA-256</th>
                      <th>이전</th>
                      <th>표시</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pol.history.slice(historyPagination.start, historyPagination.end).map((h, i) => (
                      <tr key={i} className={h.same_version_content_changed ? rt.rowChanged : undefined}>
                        <td>{formatTime(h.at)}</td>
                        <td><span title={h.event}>{h.event === "loaded" ? "읽기 완료" : h.event === "load_failed" ? "읽기 실패" : <code>{h.event}</code>}</span></td>
                        <td>{h.policy_id}</td>
                        <td className={rt.version}>{h.policy_version ?? "—"}</td>
                        <td className="mono" title={h.sha256 ?? undefined}>
                          {h.sha256 ? <CopyId value={h.sha256} /> : "—"}
                        </td>
                        <td className={rt.version}>{h.previous_version ?? "—"}</td>
                        <td>{h.same_version_content_changed && "같은 버전 내용 변경"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Pagination state={historyPagination} />
                {pol.history.length === 0 && <p className={rt.empty}>정책 이력이 없습니다.</p>}
              </TableCard>
            </>
          );
        }}
      </Query>
    </div>
  );
}
