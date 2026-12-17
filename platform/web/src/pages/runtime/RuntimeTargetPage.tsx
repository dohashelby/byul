import { RuntimeCheckLinks } from "./RuntimeCheckLinks";
import { RuntimeWarning } from "./ui/RuntimeIndicator";
import { Technical, RuntimeOrigin } from "./ui/RuntimeChrome";
import { CopyId } from "./ui/Panels";
import runtimeUi from "./ui/runtime-ui.module.css";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
// 대상·구성. 삭제된 runtime 대시보드 renderTarget()·renderBaseline()·renderRevalidation()을 옮겼다.
import { useRevalidation, useRuntimeStatus } from "../../api/hooks";
import type { CompareTable } from "../../api/types";
import { Badge } from "./ui/RuntimeIndicator";
import { PageHead } from "../../components/Misc";
import { Pagination, usePagination, type PaginationState } from "../../components/Pagination";
import { AnyValue } from "../../components/Value";
import { revalidationTriggerText } from "./presentation";
import { StateBadge, TableCard, formatTime, rt } from "./parts";

const fieldNames: Record<string, string> = {
  "target_id": "대상 식별자", "engine.kind": "엔진 종류", "engine.version": "엔진 버전",
  "engine.image_digest": "엔진 이미지 해시", "model.id": "모델", "model.revision": "모델 버전",
  "option.max_model_len": "최대 모델 길이", "byul_engine_dependency_sha256": "엔진 의존성 해시",
};
const sourceNames: Record<string, string> = {
  engine_api: "엔진 API", kubernetes_api: "쿠버네티스", kubernetes_spec: "Pod 선언", local_file: "저장 파일",
};

function FieldName({ field }: { field: string }) {
  if (fieldNames[field]) return <>{fieldNames[field]}</>;
  return <code data-identifier>{field}</code>;
}

function ComparisonValue({ value }: { value: unknown }) {
  if (value == null || value === "") return <span className="muted">—</span>;
  if (typeof value === "string" && /^(?:sha256:)?[a-f0-9]{64}$/i.test(value)) return <CopyId value={value} />;
  if (typeof value === "object") return <Technical><AnyValue v={value} /></Technical>;
  if (typeof value === "string") return <span data-identifier className={rt.version}>{value}</span>;
  return <AnyValue v={value} />;
}

function CompareRows({ table, withTime, pagination }: { table: CompareTable; withTime: boolean; pagination: PaginationState }) {
  return (
    <tbody>
      {table.rows.slice(pagination.start, pagination.end).map((row) => (
        <tr key={row.field}>
          <td><FieldName field={row.field} /></td>
          <td><ComparisonValue value={row.expected} /></td>
          <td title={row.note ?? ""}>
            <ComparisonValue value={row.observed} />
            {!!row.dependency_changes?.length && (
              <details>
                <summary>의존성 변경 {row.dependency_changes.length}건</summary>
                <ul>{row.dependency_changes.map((change) => <li key={change}>{change}</li>)}</ul>
              </details>
            )}
          </td>
          <td>{row.source ? sourceNames[row.source] ?? "관측 자료" : null}</td>
          {withTime && <td>{formatTime(row.observed_at)}</td>}
          <td>{row.state === "unapproved" && row.field.startsWith("launch_settings.")
            ? <Badge tone="warn">묶음 설정에 없음</Badge>
            : <StateBadge value={row.state} />}</td>
        </tr>
      ))}
    </tbody>
  );
}

export function RuntimeTargetPage() {
  const q = useRuntimeStatus();
  const reval = useRevalidation();
  const targetPagination = usePagination(q.data?.item?.comparisons.target.rows.length ?? 0, "page_target");
  const baselinePagination = usePagination(q.data?.item?.comparisons.baseline.rows.length ?? 0, "page_baseline");
  const revalidationPagination = usePagination(reval.data?.items.length ?? 0);
  return (
    <div className={runtimeUi.surface}>
      <PageHead title="대상 엔진" />
      <RuntimeCheckLinks />
      <Query q={q}>
        {(res) => {
          if (!res.item) return <StateView kind="invalid" detail={res.invalid?.errors.join(" / ")} />;
          const s = res.item;
          const t = s.target;
          const regLabel: Record<string, string> = {
            not_configured: "미등록 — 대상 확인 없이 동작",
            ok: `등록됨 · ${t.target_id ?? "–"}${t.target_ref && t.target_ref !== t.target_id ? ` · ${t.target_ref}` : ""}`,
            registered: `등록됨 · ${t.target_id ?? "–"}${t.target_ref && t.target_ref !== t.target_id ? ` · ${t.target_ref}` : ""}`,
            error: "등록 파일 오류 · 추론 요청 보류",
          };
          const rv = s.revalidation;
          const items = reval.data?.items ?? [];
          const unapprovedLaunchCount = s.comparisons.baseline.rows.filter(
            (row) => row.field.startsWith("launch_settings.") && row.state === "unapproved",
          ).length;
          return (
            <>
              {s.comparisons.baseline.notes.length > 0 && <Technical title="비교 범위">{s.comparisons.baseline.notes.map((n) => <p key={n}>{n}</p>)}</Technical>}
              <TableCard title={<>대상 등록 <span className="muted small">{regLabel[t.registration] ?? "등록 확인 안 됨"}</span></>}>
                {t.snapshot_timing && <p style={{ paddingInline: 16 }}>
                  Gateway 적용값 · 대상 수집 주기 {t.snapshot_timing.configured_interval_s}초 · 조회 제한 {t.snapshot_timing.query_timeout_s}초
                  {" · "}파일 확인 주기 {t.snapshot_timing.poll_interval_s}초 · 수집 지연 기준 {t.snapshot_timing.stale_after_s}초
                </p>}
                {t.gateway_hold && (
                  <div style={{ padding: "0 16px 8px" }}>
                    <RuntimeWarning>신규 추론 요청 보류(503)</RuntimeWarning><Technical><p>{t.gateway_hold.reason_code} · {t.gateway_hold.message}</p></Technical>
                  </div>
                )}
                {t.verification.state === "unavailable" && !t.gateway_hold && (
                  <div style={{ padding: "0 16px 8px" }}>
                    <RuntimeWarning>대상 미확인, 요청은 처리 중 · 마지막 확인 시각 {formatTime(t.verification.last_confirmed_at)}</RuntimeWarning>
                  </div>
                )}
                <table className={`${rt.statusTable} ${rt.comparison}`}>
                  <thead>
                    <tr><th>필드</th><th>등록값</th><th>현재</th><th>출처</th><th>상태</th></tr>
                  </thead>
                  <CompareRows table={s.comparisons.target} withTime={false} pagination={targetPagination} />
                </table>
                <Pagination state={targetPagination} />
                {s.comparisons.target.rows.length === 0 && <p className={rt.empty}>비교할 대상 정보가 없습니다.</p>}
                <Technical title="인스턴스 정보">
                  {t.instance_state === "not_configured" ? "Pod 조회 미설정 — 관측 인스턴스를 구분하지 않음"
                    : t.instance_id ? <dl className={rt.instance}>
                      <dt>인스턴스</dt><dd data-identifier>{t.instance_id}</dd>
                      <dt>Pod</dt><dd data-identifier>{t.instance_pod ?? "—"}</dd>
                      <dt>재시작</dt><dd>{t.instance_restart_count == null ? "미확인" : t.instance_restart_count + "회"}</dd>
                      <dt>마지막 조회</dt><dd>{formatTime(t.instance_observed_at)}</dd>
                    </dl> : "인스턴스 확인 안 됨"}
                  {t.last_history && <p>최근 이력 {t.last_history.event} {t.last_history.reason} · {formatTime(t.last_history.recorded_at)}</p>}
                </Technical>
              </TableCard>
              <TableCard title="기준·엔진 실행 설정 비교">
                {unapprovedLaunchCount > 0 && (
                  <RuntimeWarning>
                    Pod 실행 설정 {unapprovedLaunchCount}개가 승인 묶음의 launch_settings에 없습니다. 묶음 ID·해시 일치와 별개인 설정 범위 경고입니다. 승인 범위를 확인하세요.
                  </RuntimeWarning>
                )}
                {s.comparisons.baseline.rows.some((row) => row.source === "kubernetes_spec") && (
                  <Technical title="설정 비교 기준">엔진 실행 설정은 Pod 선언값입니다. 관측할 수 없거나 차이가 나면 대조 상태를 확인합니다.</Technical>
                )}
                <table className={`${rt.statusTable} ${rt.comparison}`}>
                  <thead>
                    <tr><th>필드</th><th>기준</th><th>현재</th><th>출처</th><th>관측 시각</th><th>상태</th></tr>
                  </thead>
                  <CompareRows table={s.comparisons.baseline} withTime pagination={baselinePagination} />
                </table>
                <Pagination state={baselinePagination} />
                {s.comparisons.baseline.rows.length === 0 && (
                  <p className={rt.empty}>{s.comparisons.baseline.state === "not_configured" ? "비교 기준이 없습니다." : "비교할 실행 정보가 없습니다."}</p>
                )}
              </TableCard>
              <div className="row wrap" style={{ justifyContent: "space-between" }}>
                <h3>재검증 요청</h3>
                <span className="muted small">
                  처리 대기 {rv.open_count} · 근거 남음 {rv.current_condition_count} · 읽지 못한 기록 {rv.corrupt_lines} · 판정 오류 {rv.evaluation_errors}
                </span>
              </div>
              <TableCard>
                <table className={rt.statusTable}>
                  <thead>
                    <tr><th>발생 계기</th><th>근거 요약</th><th>접수 시각</th><th>근거 남음</th><th>출처</th></tr>
                  </thead>
                  <tbody>
                    {items.slice(revalidationPagination.start, revalidationPagination.end).map((x) => {
                      const cond = x.event === "superseded" ? "다른 근거로 대체됨, 해소 아님" : x.event === "condition_cleared" ? "해소됨" : "있음";
                      const tone = x.event === "superseded" ? "muted" : x.current_evidence_present ? "error" : "accent";
                      return (
                        <tr key={x.revalidation_id}>
                          <td>{revalidationTriggerText(x.trigger)}</td>
                          <td>{x.changed_fields.length > 0 && <Technical title={`변경 ${x.changed_fields.length}개`}>{x.changed_fields.map((f, index) => <p key={index}>{f.field} · {String(f.expected ?? "미수집")} → {String(f.observed ?? "미수집")}</p>)}</Technical>}</td>
                          <td>{formatTime(x.opened_at ?? x.created_at)}</td>
                          <td><Badge tone={tone}>{cond}</Badge></td>
                          <td><RuntimeOrigin origin={x.data_origin} detail={x.origin_detail} /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                <Pagination state={revalidationPagination} />
                {items.length === 0 && <p className={rt.empty}>재검증 요청 없음. 변경 사항과 수집 상태를 확인하세요.</p>}
              </TableCard>
            </>
          );
        }}
      </Query>
    </div>
  );
}
