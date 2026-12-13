import { useState, type ReactNode } from "react";
import { ArrowRight, Check, ChevronRight, CircleAlert, X } from "lucide-react";
import type { EnvironmentRevision, ReportCheck, ReportView } from "../../api/types";
import { AREA, COMPARISON, FAILURE_REASON, VERDICT, entry } from "../../lib/labels";
import { primaryFailureReason } from "../../pages/ReportView";
import type { Step } from "../Insights";
import type { Part, Rack, Signal } from "./model";
import { Console, Stage } from "./Stage";

const changes = (rows: ReportCheck[], code: string) => rows.filter((c) => c.comparison === code).length;
const reasons: Record<string, string> = {
  NO_CHANGE: "모두 충족",
  REGRESSED: "충족 → 미충족",
  FIXED: "미충족 → 충족",
  STILL_FAILING: "모두 미충족",
};
const engineName = (target?: { name?: string | null; version?: string | null } | null) =>
  target
    ? (target.name === "vllm" ? "vLLM" : target.name || "엔진 미확인") + " · " + (target.version || "판본 미확인")
    : "엔진·판본 미기록";

export function reportRacks(report: ReportView) {
  const update = report.mode === "update";
  const rows = report.checks.filter((c) => c.selected);
  const areas = [...new Set(rows.map((c) => c.area ?? "미기록"))];
  const sides = update ? (["baseline", "candidate"] as const) : (["single"] as const);
  return sides.map((side): Rack => {
    const title = side === "single" ? "검증 대상" : side === "baseline" ? "기준" : "후보";
    return {
      id: side,
      title,
      value: engineName(report.targets?.[side]),
      tone: "blue",
      note: report.as_of ?? "기준 시각 미기록",
      slot: side === "single" ? "core" : side === "baseline" ? "left" : "right",
      blades: areas
        .map((area): Part => {
          const items = rows.filter((c) => (c.area ?? "미기록") === area);
          const regressed = changes(items, "REGRESSED"),
            fixed = changes(items, "FIXED");
          const changed = regressed + fixed;
          const tone: Signal =
            !update || !changed ? "off" : side === "baseline" ? "blue" : fixed && regressed ? "warn" : regressed ? "bad" : "ok";
          const recorded = (key: "baseline" | "candidate" | "single") => items.filter((c) => c[key]?.security != null).length;
          const summary = update
            ? "기준 " + recorded("baseline") + "건 · 후보 " + recorded("candidate") + "건"
            : "단일 환경 " + recorded("single") + "건";
          return {
            id: area,
            title: AREA[area] ?? area,
            tone,
            value: "보안 판정 기록 · " + summary,
            note: update ? "충족 → 미충족 " + regressed + "건 · 개선 " + fixed + "건" : "선정 점검 " + items.length + "건",
          };
        })
        .reverse(),
    };
  });
}

function Pair({
  racks,
  active,
  select,
  title,
  busy,
  children,
}: {
  racks: Rack[];
  active: string;
  select: (id: string) => void;
  title: string;
  busy?: boolean;
  children?: ReactNode;
}) {
  return (
    <Stage title={title} layout={{ racks }} active={active} select={select} busy={busy}>
      {racks.map((r) => (
        <button
          type="button"
          key={r.id}
          title={r.title + " " + r.value}
          className={"sp-tag sp-side sp-" + r.slot}
          onClick={() => select(r.id)}
        >
          <b>{r.title}</b>
          <span>{r.value}</span>
        </button>
      ))}
      {racks.length === 2 && (
        <div className="sp-middle">
          <ArrowRight size={24} />
          {children}
        </div>
      )}
    </Stage>
  );
}

function finding(row: ReportCheck, report: ReportView) {
  const update = report.mode === "update";
  const reason = report.verdict_version === "binary-v2" ? primaryFailureReason(update ? row.candidate : row.single) : null;
  const text = reason
    ? (report.failures.unverified.includes(row.check_id) ? "PASS 미입증 · " : "") + entry(FAILURE_REASON, reason).label
    : row.comparison_reasons?.join(" · ");
  const status = (k?: string | null) => (k ? (VERDICT[k]?.label ?? k) : "미기록");
  if (!update) return [status(row.single?.security), text].filter(Boolean).join(" · ");
  const result = status(row.baseline?.security) + " → " + status(row.candidate?.security);
  const comparison = row.comparison;
  const summary = comparison ? (reasons[comparison] ?? COMPARISON[comparison]?.label ?? comparison) : "비교 미기록";
  return [result, summary === result ? null : summary, text].filter(Boolean).join(" · ");
}

export function ReportConsole({
  report,
  onSelect,
  area,
  setArea,
}: {
  report: ReportView;
  onSelect: (id: string) => void;
  area: string;
  setArea: (s: string) => void;
}) {
  const racks = reportRacks(report);
  const rows = report.checks.filter((c) => c.selected);
  const filtered = rows.filter((c) => (c.area ?? "미기록") === area);
  const side = racks.find((r) => r.id === area);
  const focus = racks[0].blades.find((b) => b.id === area);
  const update = report.mode === "update";
  const changed = changes(rows, "REGRESSED") + changes(rows, "FIXED");
  const binary = report.verdict_version === "binary-v2";
  const attention = [
    ...(update ? report.focus?.regressed ?? [] : []),
    ...(binary ? [...report.failures.confirmed, ...report.failures.unverified] : [...(report.focus?.fail ?? []), ...(report.focus?.unknown ?? [])]),
    ...(report.manual_required ?? []),
  ];
  const byId = new Map(rows.map(row => [row.check_id, row]));
  const first = attention.map(id => byId.get(id)).find(Boolean);
  const close = () => setArea("");
  async function inspect(id: string) {
    if (document.fullscreenElement) await document.exitFullscreen();
    onSelect(id);
  }
  return (
    <Console close={close} className="sp-report">
      <header className="sp-caption">
        <b>{update ? "판본 비교" : "단일 환경 검증"}</b>
        <span data-tone={report.overall === "FAIL" ? "bad" : report.overall === "PASS" ? "ok" : "off"}>
          종합 {VERDICT[report.overall]?.label ?? report.overall}
        </span>
        <small>
          선정 {rows.length}건{update && `　·　비교 불가 ${changes(rows, "NOT_COMPARABLE")}건　·　비교 미확인 ${changes(rows, "UNKNOWN")}건`}
        </small>
        <small>{binary ? `위반 확인 ${report.failures.confirmed.length}건　·　PASS 미입증 ${report.failures.unverified.length}건`
          : `판정 미확인 ${report.focus?.unknown ? report.focus.unknown.length + "건" : "미기록"}`}　·　수동 시험 {report.manual_required ? report.manual_required.length + "건" : "미기록"}</small>
      </header>
      {!area && first && <button className="sp-priority" type="button" onClick={() => void inspect(first.check_id)}>
        <b>우선 확인</b><span>{first.check_id}　{finding(first, report)}
          {(first.question || first.purpose) && <small>{first.question || first.purpose}</small>}
        </span>
        <strong>점검 근거 <ChevronRight size={15} aria-hidden/></strong>
      </button>}
      <div className="sp-pair">
        <Pair title="점검 영역별 서버 구성도" racks={racks} active={area} select={setArea}>
          <b>변경 {changed}건</b>
        </Pair>
        <aside className="sp-rail" aria-label="영역별 점검 상세">
          {area && (
            <button className="sp-close" type="button" aria-label="영역 닫기" onClick={close}>
              <X size={16} />
            </button>
          )}
          {focus ? (
            <>
              <h3>{focus.title}</h3>
              <small>보안 판정 · {update ? "기준 → 후보" : "단일 환경"}</small>
              {filtered.map((row) => (
                <button type="button" key={row.check_id} className="sp-check" onClick={() => void inspect(row.check_id)}>
                  <b>
                    {row.check_id} · {finding(row, report)}
                  </b>
                  <span>
                    {row.question ?? row.purpose ?? "근거 보기"} <ChevronRight size={13} />
                  </span>
                </button>
              ))}
            </>
          ) : (
            <>
              <h3>{side ? side.title + " · " + side.value : update ? "영역별 변화" : "점검 영역"}</h3>
              {update && !side && (
                <div className="sp-counts">
                  <span data-tone="bad">
                    충족 → 미충족 <b>{changes(rows, "REGRESSED")}</b>
                  </span>
                  <span data-tone="ok">
                    개선 <b>{changes(rows, "FIXED")}</b>
                  </span>
                </div>
              )}
              {!rows.length && <p className="muted">선정된 점검이 없습니다.</p>}
              {[...(side ?? racks.at(-1)!).blades].reverse().map((blade) => {
                const items = rows.filter((r) => (r.area ?? "미기록") === blade.id);
                const n = changes(items, "REGRESSED") + changes(items, "FIXED");
                return (
                  <button
                    className="sp-row"
                    type="button"
                    data-tone={blade.tone}
                    key={blade.id}
                    onClick={() => setArea(blade.id)}
                  >
                    <i className="sp-flag" />
                    <span>{blade.title}</span>
                    <strong>
                      {side
                        ? items.filter((c) => c[side.id as "baseline" | "candidate" | "single"]?.security).length + "건 기록"
                        : update
                          ? "변경 " + n + "건"
                          : items.length + "건"}
                    </strong>
                    <ChevronRight size={14} />
                  </button>
                );
              })}
              <small>위층부터 같은 순서입니다. 영역을 선택하면 점검별 판정과 근거를 확인할 수 있습니다.</small>
            </>
          )}
        </aside>
      </div>
    </Console>
  );
}

export function RunConsole({
  baseline,
  candidate,
  compare,
  steps,
  children,
}: {
  baseline?: EnvironmentRevision;
  candidate?: EnvironmentRevision;
  compare: boolean;
  steps: Step[];
  children?: ReactNode;
}) {
  const [focus, setFocus] = useState("");
  const tones: Record<Step["state"], Signal> = { done: "ok", current: "blue", idle: "off", running: "blue", issue: "bad" };
  const parts = steps.map((s, i): Part => ({ id: "step" + i, title: s.title, value: s.detail, tone: tones[s.state] }));
  const now = steps.findIndex((s) => s.state === "issue" || s.state === "running" || s.state === "current");
  const current = parts[now < 0 ? parts.length - 1 : now];
  const racks = (compare ? [baseline, candidate] : [baseline]).map(
    (doc, i): Rack => ({
      id: i ? "right" : "left",
      title: compare ? (i ? "후보" : "기준") : "검증 대상",
      value: doc ? engineName(doc.document.target.engine) + " · 환경 " + doc.meta.revision + "판" : "환경 선택 대기",
      tone: doc ? current.tone : "off",
      blades: [...parts].reverse(),
      slot: compare ? (i ? "right" : "left") : "core",
    })
  );
  const busy = steps.some((s) => s.state === "running");
  return (
    <Console className="sp-run" close={() => setFocus("")}>
      <div className="sp-pair">
        <Pair
          title="검증 처리 단계 구성도"
          racks={racks}
          active={focus || (busy ? current.id : "")}
          select={setFocus}
          busy={busy}
        />
        <aside className="sp-rail">
          <h3>검증 진행 단계</h3>
          {racks
            .filter((r) => r.id === focus)
            .map((r) => (
              <small key={r.id}>
                {r.title} · {r.value}
              </small>
            ))}
          {parts.map((p, i) => {
            const Icon = steps[i].state === "done" ? Check : steps[i].state === "issue" ? CircleAlert : null;
            return (
              <button
                type="button"
                key={p.id}
                className="sp-row"
                data-tone={p.tone}
                aria-pressed={focus ? focus === p.id : current.id === p.id}
                onClick={() => setFocus(p.id === focus ? "" : p.id)}
              >
                {Icon ? <Icon size={15} /> : <i className="sp-flag" />}
                <span>
                  {i + 1}. {p.title}
                </span>
                <strong>{p.value}</strong>
              </button>
            );
          })}
          {compare && baseline && candidate && <small>
            엔진 버전　{baseline.document.target.engine.version || "미기록"} → {candidate.document.target.engine.version || "미기록"}
          </small>}
          <small>실행 단계별 표시 · 보안 판정은 보고서에서 확인</small>
          {children}
        </aside>
      </div>
    </Console>
  );
}
