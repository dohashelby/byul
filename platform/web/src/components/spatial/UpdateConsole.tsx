import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Check, ChevronRight, CircleAlert, X } from "lucide-react";
import type { EnvironmentRevision, ReportCheck, ReportView } from "../../api/types";
import { AREA, COMPARISON, FAILURE_REASON, VERDICT, entry } from "../../lib/labels";
import { primaryFailureReason, isBinaryV2 } from "../../pages/ReportView";
import { isBinaryV3, v3Category, v3ComparisonInfo, v3PassReason } from "../../lib/reportCategory";
import type { Step } from "../Insights";
import { compareInputs } from "./comparison";
import { engineLabel, verification } from "./protection";
import type { Overview } from "../../api/types";
import type { ReportRef } from "../../lib/reportRef";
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
  target ? (engineLabel(target.name) || "엔진 미확인") + " · " + (target.version || "판본 미확인") : "엔진·판본 미기록";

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
          const tone: Signal = !update
            ? items.some((row) => row.single?.security === "FAIL")
              ? "bad"
              : items.every((row) => row.single?.security === "PASS")
                ? "ok"
                : "off"
            : !changed
              ? "off"
              : side === "baseline"
                ? "blue"
                : fixed && regressed
                  ? "warn"
                  : regressed
                    ? "bad"
                    : "ok";
          const recorded = (key: "baseline" | "candidate" | "single") =>
            items.filter((c) => c[key]?.security != null).length;
          const summary = update
            ? "기준 " + recorded("baseline") + "건 · 후보 " + recorded("candidate") + "건"
            : "단일 환경 " + recorded("single") + "건";
          return {
            id: area,
            title: AREA[area] ?? area,
            tone,
            value: "보안 판정 기록 · " + summary,
            note: update
              ? "충족 → 미충족 " + regressed + "건 · 개선 " + fixed + "건"
              : "선정 점검 " + items.length + "건",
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
  tone = "blue",
  domains,
}: {
  tone?: Signal;
  domains?: ReportCheck[];
  racks: Rack[];
  active: string;
  select: (id: string) => void;
  title: string;
  busy?: boolean;
  children?: ReactNode;
}) {
  const validator: Rack = {
    id: "validation",
    slot: "validation",
    title: "BYUL 검증",
    value: busy ? "진행 중" : "점검 범위와 결과",
    tone,
    blades: [],
  };
  return (
    <Stage
      title={title}
      layout={{ racks: racks.length === 2 ? [...racks, validator] : racks }}
      active={active}
      select={select}
      busy={busy}
    >
      {racks.map((r) => (
        <button
          type="button"
          key={r.id}
          title={r.title + " " + r.value}
          data-tone={r.tone}
          className={"sp-tag sp-side sp-" + r.slot}
          onClick={() => select(r.id)}
        >
          <b>{r.title}</b>
          <span>{r.value}</span>
        </button>
      ))}
      {racks.length === 2 && (
        <button
          type="button"
          className="sp-middle"
          aria-pressed={active === "validation"}
          onClick={() => select("validation")}
        >
          <span>BYUL 검증</span>
          {children}
        </button>
      )}
      {domains && racks[0].blades.length > 0 && (
        <div className="sp-domains" role="group" aria-label="보호 영역 선택">
          {[...racks.at(-1)!.blades].reverse().map((part) => {
            const items = domains.filter((row) => (row.area ?? "미기록") === part.id);
            const regressed = changes(items, "REGRESSED"),
              fixed = changes(items, "FIXED");
            const summary =
              racks.length === 2
                ? "충족 → 미충족 " + regressed + "건 · 개선 " + fixed + "건"
                : "선정 " + items.length + "건";
            return (
              <button
                key={part.id}
                type="button"
                title={part.title + " · " + summary}
                aria-label={part.id + " 영역 선택 · " + summary}
                aria-pressed={active === part.id}
                onClick={() => select(active === part.id ? "" : part.id)}
              >
                <b>{part.id}</b>
                {racks.length === 2 ? (
                  <span>
                    <i data-tone="bad">↓ {regressed}</i>
                    <i data-tone="ok">↑ {fixed}</i>
                  </span>
                ) : (
                  <span>{items.length}건</span>
                )}
              </button>
            );
          })}
        </div>
      )}
    </Stage>
  );
}

function finding(row: ReportCheck, report: ReportView) {
  const update = report.mode === "update";
  const selected = update ? row.candidate : row.single;
  const reason = isBinaryV2(report) ? primaryFailureReason(selected) : null;
  // binary-v3: 영향 낮은 위반·사유 있는 PASS만 사유를 붙인다. 대표 사유가 증거 부족인 PASS는 그냥 PASS다(2026-12-13 결정).
  const v3 = isBinaryV3(report);
  const pass = v3 ? v3PassReason(selected) : null;
  const text = reason
    ? (report.failures.unverified.includes(row.check_id) ? "PASS 미입증 · " : "") + entry(FAILURE_REASON, reason).label
    : v3 && v3Category(selected) === "BELOW_HIGH"
      ? "영향 낮은 위반"
      : pass
        ? "사유 있는 PASS · " + entry(FAILURE_REASON, pass).label
        : v3
          ? v3ComparisonInfo(row).join(" · ")
          : row.comparison_reasons?.join(" · ");
  const manual = report.manual_required?.includes(row.check_id) ? "수동 시험 필요" : null;
  const status = (k?: string | null) => (k ? (VERDICT[k]?.label ?? k) : "미기록");
  if (!update) return [status(row.single?.security), text, manual].filter(Boolean).join(" · ");
  const result = status(row.baseline?.security) + " → " + status(row.candidate?.security);
  const comparison = row.comparison;
  const summary = comparison ? (reasons[comparison] ?? COMPARISON[comparison]?.label ?? comparison) : "비교 미기록";
  return [result, summary === result ? null : summary, text, manual].filter(Boolean).join(" · ");
}

export function ReportConsole({
  report,
  onSelect,
  area,
  setArea,
  overview,
  reference,
  overviewError,
}: {
  overview?: Overview;
  reference?: ReportRef;
  overviewError?: boolean;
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
  const binary = isBinaryV2(report);
  const comparable = rows.filter((r) => Object.hasOwn(reasons, r.comparison ?? "")).length;
  const status = overview?.status?.item;
  const connection = verification(status, reference);
  const reportEngine = report.targets?.[update ? "candidate" : "single"];
  const conflict =
    !!reportEngine &&
    !!connection.linked &&
    (reportEngine.name !== connection.engine?.name || reportEngine.version !== connection.engine?.version);
  const connected = !!reference && !!connection.linked && !overviewError && !overview?.status_error && !conflict;
  const registered = report.byul_policy_ref;
  const live = status?.policy.policy_ref;
  const baseline = report.targets?.baseline,
    candidate = report.targets?.candidate;
  const different =
    !!baseline && !!candidate && (baseline.name !== candidate.name || baseline.version !== candidate.version);
  const outcome = area.startsWith("comparison:") ? area.slice(11) : "";
  const sceneRacks = racks.map((r) =>
    r.slot === "right" && different ? { ...r, tone: "warn" as const, value: r.value + " · 변경" } : r,
  );
  const selectedRows = outcome ? rows.filter((r) => r.comparison === outcome) : filtered;
  const attention = [
    ...(update ? (report.focus?.regressed ?? []) : []),
    ...(binary
      ? [...report.failures.confirmed, ...report.failures.unverified]
      : [...(report.focus?.fail ?? []), ...(report.focus?.unknown ?? [])]),
    ...(report.manual_required ?? []),
  ];
  const byId = new Map(rows.map((row) => [row.check_id, row]));
  const first = attention.map((id) => byId.get(id)).find(Boolean);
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
          선정 {rows.length}건
          {update &&
            `　·　비교 가능 ${comparable}건　·　비교 불가 ${changes(rows, "NOT_COMPARABLE")}건　·　비교 미확인 ${changes(rows, "UNKNOWN")}건`}
        </small>
        <small>
          {binary
            ? `위반 확인 ${report.failures.confirmed.length}건　·　PASS 미입증 ${report.failures.unverified.length}건`
            : `판정 미확인 ${report.focus?.unknown ? report.focus.unknown.length + "건" : "미기록"}`}
          　·　수동 시험 {report.manual_required ? report.manual_required.length + "건" : "미기록"}
        </small>
        <small>정책 {registered ? registered.policy_id + " · " + registered.policy_version : "판본 미기록"}</small>
      </header>
      {first && (
        <button className="sp-priority" type="button" onClick={() => void inspect(first.check_id)}>
          <b>우선 확인</b>
          <span>
            {first.check_id}　{finding(first, report)}
            {(first.question || first.purpose) && <small>{first.question || first.purpose}</small>}
          </span>
          <strong>
            점검 근거 <ChevronRight size={15} aria-hidden />
          </strong>
        </button>
      )}
      <div className="sp-pair">
        <Pair
          domains={rows}
          title="BYUL 검증 · 추론 엔진과 보호 영역"
          racks={sceneRacks}
          active={area}
          select={setArea}
          tone={report.overall === "FAIL" ? "bad" : report.overall === "PASS" ? "ok" : "off"}
        >
          <b>변경 {changed}건</b>
        </Pair>
        <aside className="sp-rail" aria-label="영역별 점검 상세" key={area}>
          {area && (
            <button className="sp-close" type="button" aria-label="영역 닫기" onClick={close}>
              <X size={16} />
            </button>
          )}
          {focus || outcome ? (
            <>
              <h3>{focus?.title ?? reasons[outcome] ?? COMPARISON[outcome]?.label}</h3>
              <small>보안 판정 · {update ? "기준 → 후보" : "단일 환경"}</small>
              {selectedRows.map((row) => (
                <button
                  type="button"
                  key={row.check_id}
                  className="sp-check"
                  onClick={() => void inspect(row.check_id)}
                >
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
              {update && (side || area === "validation") && (
                <div className="sp-version">
                  <span>기준　{engineName(baseline)}</span>
                  <span>후보　{engineName(candidate)}</span>
                  <b>{!baseline || !candidate ? "판본 비교 정보 부족" : different ? "엔진 변경" : "엔진·판본 동일"}</b>
                </div>
              )}
              {update && !side && (
                <div className="sp-counts">
                  {["REGRESSED", "FIXED", "STILL_FAILING", "NO_CHANGE", "NOT_COMPARABLE", "UNKNOWN"].map((code) => (
                    <button
                      type="button"
                      key={code}
                      disabled={!changes(rows, code)}
                      onClick={() => setArea("comparison:" + code)}
                      data-tone={code === "REGRESSED" ? "bad" : code === "FIXED" ? "ok" : "off"}
                    >
                      {reasons[code] ?? COMPARISON[code].label} <b>{changes(rows, code)}</b>
                    </button>
                  ))}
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
                    <span>
                      <b className="sp-code">{blade.id}</b> {blade.title}
                    </span>
                    <strong>
                      {side
                        ? items.filter((c) => c[side.id as "baseline" | "candidate" | "single"]?.security).length +
                          "건 기록"
                        : update
                          ? "변경 " + n + "건"
                          : items.length + "건"}
                    </strong>
                    <ChevronRight size={14} />
                  </button>
                );
              })}
              <small>각 층은 보호 영역입니다. 위층부터 순서대로 선택하세요.</small>
            </>
          )}
        </aside>
      </div>
      <div className="sp-legend sp-bridge">
        <span>운영 연결</span>
        {connected ? (
          <>
            <Link to={"/runtime/overview?target=" + encodeURIComponent(status!.target.target_ref!)}>
              운영 엔진 · {engineLabel(connection.engine?.name)} {connection.engine?.version} →
            </Link>
            {registered && live && status?.policy.loaded && status.policy.gateway_active && (
              <span>
                정책 {live.policy_id} · {live.policy_version}　
                {registered.sha256 === live.sha256 &&
                registered.policy_id === live.policy_id &&
                registered.policy_version === live.policy_version
                  ? "일치"
                  : "검증 당시와 다름"}
              </span>
            )}
            <Link to="/runtime/revalidation">재검증 요청 보기 →</Link>
          </>
        ) : (
          <span>
            {overviewError || overview?.status_error
              ? "운영 상태 조회 실패"
              : conflict
                ? "검증 대상 불일치"
                : connection.label}
          </span>
        )}
        <span>선정 영역 {racks[0].blades.length}개 · 보고서 기준</span>
      </div>
    </Console>
  );
}

export function RunConsole({
  baseline,
  candidate,
  compare,
  steps,
  policy,
  children,
}: {
  baseline?: EnvironmentRevision;
  candidate?: EnvironmentRevision;
  compare: boolean;
  steps: Step[];
  policy?: string;
  children?: ReactNode;
}) {
  const [focus, setFocus] = useState("");
  const tones: Record<Step["state"], Signal> = {
    done: "ok",
    current: "blue",
    idle: "off",
    running: "blue",
    issue: "bad",
  };
  const parts = steps.map((s, i): Part => ({ id: "step" + i, title: s.title, value: s.detail, tone: tones[s.state] }));
  const now = steps.findIndex((s) => s.state === "issue" || s.state === "running" || s.state === "current");
  const current = parts[now < 0 ? parts.length - 1 : now];
  const config = compareInputs(baseline, compare ? candidate : undefined);
  const layer = config.find((c) => focus === c.before.id);
  const racks = (compare ? [baseline, candidate] : [baseline]).map(
    (doc, i): Rack => ({
      id: i ? "right" : "left",
      title: compare ? (i ? "후보" : "기준") : "검증 대상",
      value: doc ? engineName(doc.document.target.engine) + " · 환경 " + doc.meta.revision + "판" : "환경 선택 대기",
      tone: doc ? current.tone : "off",
      blades: config.map((c) => (i ? c.after : c.before)),
      slot: compare ? (i ? "right" : "left") : "core",
    }),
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
          tone={current.tone}
        >
          <b>{current.title}</b>
        </Pair>
        <aside className="sp-rail">
          <h3>검증 진행 단계</h3>
          {focus === "validation" && (
            <div className="sp-version">
              <b>{current.title}</b>
              {current.value}
            </div>
          )}
          {policy && <small>검증 정책 · {policy}</small>}
          {racks
            .filter((r) => r.id === focus)
            .map((r) => (
              <small key={r.id}>
                {r.title} · {r.value}
              </small>
            ))}
          {layer && (
            <div className="sp-version">
              <b>
                {layer.title} · {compare ? "기준 → 후보" : "선택한 환경"}
              </b>
              {layer.rows.map((r) => (
                <span key={r.label} data-tone={r.changed ? "warn" : "off"}>
                  {r.label}　{String(r.before ?? "미기록")}
                  {compare && " → " + String(r.after ?? "미기록")}
                </span>
              ))}
              {!layer.rows.length && <span>환경 정보 미기록</span>}
            </div>
          )}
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
          {compare && baseline && candidate && (
            <small>
              엔진 버전　{baseline.document.target.engine.version || "미기록"} →{" "}
              {candidate.document.target.engine.version || "미기록"}
            </small>
          )}
          <small>입력한 구성 기준 · 보안 판정은 보고서에서 확인</small>
          {children}
        </aside>
      </div>
      <div className="sp-legend">
        <span>{compare ? "구성 비교" : "환경 구성"}</span>
        {[...config].reverse().map((c) => (
          <button
            key={c.key}
            type="button"
            aria-pressed={focus === c.before.id}
            onClick={() => setFocus(focus === c.before.id ? "" : c.before.id)}
          >
            {c.title}
            {c.changed && <b> · 변경</b>}
          </button>
        ))}
      </div>
    </Console>
  );
}
