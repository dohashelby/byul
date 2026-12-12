import { EvidenceBadge } from "./ui/Panels";
import runtimeUi from "./ui/runtime-ui.module.css";
// runtime 화면 공용 부품. 삭제된 runtime 대시보드(static/app.js)의 같은 이름 함수들을 옮겼다.
import { Link, useSearchParams } from "react-router-dom";
import type { ReactNode } from "react";
import type { Collector } from "../../api/types";
import { Badge } from "../../components/Badges";
import { COLLECTOR_STATE } from "../../lib/labels";
import { formatLocal } from "../../lib/time";
import { carry } from "../../lib/url";
import { runtimeStateBadge } from "./presentation";
import r from "./runtime.module.css";

export function StateBadge({ value }: { value: string | null | undefined }) {
  const [text, tone] = runtimeStateBadge(value);
  const known: Record<string, string> = { passed: "통과", failed: "실패", not_run: "실행 안 됨", not_configured: "설정 안 됨", never: "미수집", running: "수집 중", skipped: "생략" };
  return <EvidenceBadge title={value ?? undefined} variant={value === "ok" || value === "passed" ? "healthy"
    : tone === "error" || value === "failed" ? "error" : tone === "detected" ? "attention" : tone === "unknown" ? "unknown" : "allowed"}>
    {value && known[value] || (text === value && /[a-z]+_[a-z_]+/i.test(text) ? "상태 확인" : text)}
  </EvidenceBadge>;
}

/** runtime scopeBadges: 환경·실행 배지. 과거 기록에 없으면 미기록. */
export function ScopeBadges({ environment, runId }: { environment: string | null | undefined; runId: string | null | undefined }) {
  return (
    <span className={r.scopeBadges}>
      <Badge tone={environment ? "neutral" : "muted"} title={environment ?? undefined}>
        {environment ? `환경 ${environment}` : "환경 미기록"}
      </Badge>
      <Badge tone={runId ? "neutral" : "muted"} title={runId ?? undefined}>
        {runId ? `실행 ${runId.length > 18 ? `${runId.slice(0, 18)}…` : runId}` : "실행 미기록"}
      </Badge>
    </span>
  );
}

/** runtime observationBadge: 합성·실제·미확인. */
export function ObservationOriginBadge({ origin }: { origin: string | null | undefined }) {
  if (origin === "synthetic" || origin === "mock") return <EvidenceBadge variant="example">예시</EvidenceBadge>;
  if (origin === "real") return <EvidenceBadge variant="allowed">실측</EvidenceBadge>;
  return origin ? <EvidenceBadge variant="unknown">출처 확인 안 됨</EvidenceBadge> : null;
}

export function formatTime(iso: string | null | undefined): string {
  return iso ? formatLocal(iso) : "–";
}

export function Subtabs({ tabs }: { tabs: { to: string; label: string; count?: number | null; badge?: number; title?: string; active: boolean }[] }) {
  const [params] = useSearchParams();
  return (
    <div className={r.subtabs} role="tablist">
      {tabs.map((t) => (
        <Link key={t.to} to={`${t.to}${carry(params)}`} role="tab" aria-selected={t.active} className={`${r.subtab} ${t.active ? r.subtabActive : ""}`} title={t.title}>
          {t.label}
          {t.count != null && <span className={r.subtabCount}>{t.count}</span>}
          {t.badge ? <span className={r.subtabBadge}>{t.badge}</span> : null}
        </Link>
      ))}
    </div>
  );
}

export function TableCard({ title, extra, children, empty }: { title?: ReactNode; extra?: ReactNode; children: ReactNode; empty?: ReactNode }) {
  return (
    <article className={`${runtimeUi.panel} ${runtimeUi.legacyPanel} ${r.tableCard}`}>
      {title && <header className={runtimeUi.panelHead}><h3>{title}</h3></header>}
      {extra && <div className={r.pad}>{extra}</div>}
      {children}
      {empty}
    </article>
  );
}

/** runtime observationState: 관측 연결 칩의 문구와 모양. */
export function observationState(origins: Record<string, number> | undefined, collector: Collector | undefined): [string, "off" | "synthetic" | "real"] {
  const detail = collector?.detail && collector.detail.kind === "observation_feed" ? collector.detail : null;
  const writer = detail?.writer;
  if (collector && collector.state !== "ok") {
    if (writer && writer.configured === false) return [`관측 불가 · 수집기 생존 신호 미설정 · ${COLLECTOR_STATE[collector.state]?.label ?? "상태 미확인"}`, "off"];
    if ((collector.last_error ?? "").includes("heartbeat") || (collector.last_error ?? "").includes("writer")) return ["관측 불가 · 수집기 생존 신호 오류", "off"];
    return [`관측 불가 · ${COLLECTOR_STATE[collector.state]?.label ?? "상태 미확인"}`, "off"];
  }
  if (detail) {
    if (detail.loss_detected === true) return ["실시간 수집 · Hubble 손실 감지", "synthetic"];
    if (detail.rejected > 0 && detail.out_of_window === detail.rejected && writer?.configured) return ["수집 정상 · 실행 전 이벤트 제외", "real"];
    if (detail.rejected > 0 && detail.accepted === 0) return ["관측 불가 · 손상 기록", "off"];
    if (detail.rejected > 0) return ["실시간 수집 · 일부 제외", "synthetic"];
    if (collector?.state === "ok" && writer?.configured && detail.idle) return ["수집 정상 · 신규 이벤트 없음", "real"];
    if (collector?.state === "ok" && writer?.configured) return ["실시간 수집", "real"];
  }
  if (collector?.state === "ok") return ["실시간 수집 · 수집기 생존 신호 미확인", "off"];
  if ((origins?.real ?? 0) > 0) return ["실제 기록 · 실시간 수집 단절", "off"];
  if ((origins?.synthetic ?? 0) > 0) return ["합성 데이터", "synthetic"];
  return ["수집원 미연결", "off"];
}

export function ObservationChip({ label, state }: { label: string; state: [string, "off" | "synthetic" | "real"] }) {
  const cls = state[1] === "off" ? r.chipOff : state[1] === "synthetic" ? r.chipSynthetic : r.chipReal;
  return <span className={`${r.chip} ${cls}`}>{`${label} 관측 · ${state[0]}`}</span>;
}

export function ControlModeBadges({ hasTetragonOverride = false }: { hasTetragonOverride?: boolean }) {
  return (
    <div className="row wrap" style={{ gap: 8 }} aria-label="구성요소 통제 방식">
      <Badge tone="accent" title="엔진 전달 전 요청 정책 평가">요청 통제 (Gateway) · 차단</Badge>
      <Badge tone="accent" title="엔진의 네트워크 통신에 적용하는 정책">네트워크 정책 (Cilium) · 차단</Badge>
      <Badge tone="warn" title="프로세스 실행·파일 접근 감지">런타임 탐지 (Tetragon) · 탐지</Badge>
      {hasTetragonOverride && <Badge tone="caution" title="선택 기간의 Override 차단 시도 기록">탐지 · 일부 규칙 차단</Badge>}
      <Badge tone="neutral" title="네트워크 이벤트 관측">네트워크 관측 (Hubble) · 관측</Badge>
    </div>
  );
}

export { r as rt };
