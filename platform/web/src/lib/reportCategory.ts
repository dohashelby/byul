// binary-v3 보고서(2026-12-09 결정) 화면 분류. 판정을 다시 하지 않고 원본 RPT의 보안 판정과 사유 태그만 읽는다.
// 원본 RPT와 API의 태그 값은 바꾸지 않는다. 아래 분류는 화면 표시 규칙이다.
import type { ReportCheck, ReportSide, ReportView } from "../api/types";
import { COMPARISON_INFO_CODE, FAILURE_REASON_ORDER, type Tone } from "./labels";

const CONFIRMED = "CONFIRMED_VIOLATION";

/** binary-v3 보고서인지(2026-12-09 결정: 영향도 HIGH 위반 확인만 FAIL, PASS에도 사유 태그). */
export function isBinaryV3(report: Pick<ReportView, "verdict_version">) {
  return report.verdict_version === "binary-v3";
}

/** 대표 쪽: update는 후보, audit는 검증 대상(서버 `_head_side`와 같다). */
export function headSide(check: ReportCheck, update: boolean): ReportSide | null | undefined {
  return update ? check.candidate : check.single;
}

/** binary-v3 PASS의 대표 사유(FAILURE_REASON_ORDER에서 처음 나오는 태그). 사유 태그가 없는 PASS는 null이다. */
export function primaryPassReason(side: ReportSide | null | undefined): string | null {
  if (side?.security !== "PASS") return null;
  const tags: readonly string[] = side.security_reason_tags ?? [];
  if (tags.length === 0) return null;
  return FAILURE_REASON_ORDER.find((tag) => tags.includes(tag)) ?? "UNRECORDED";
}

/**
 * binary-v3 화면 분류.
 * - FAIL: 영향도 HIGH 점검의 위반 확인(v3 FAIL 그대로)
 * - BELOW_HIGH: 위반은 확인됐지만 영향도가 HIGH 아래라 PASS(대표 사유 CONFIRMED_VIOLATION)
 * - PASS_WITH_REASON: 대표 사유가 판정 기준 부재·조건 미충족·미실행·실행 실패 등인 PASS
 * - PASS: 사유 없는 PASS와 대표 사유가 증거 부족인 PASS(2026-12-13 사용자 결정)
 */
export type V3Category = "FAIL" | "BELOW_HIGH" | "PASS_WITH_REASON" | "PASS" | "NOT_APPLICABLE";

export const V3_ORDER: readonly V3Category[] = ["FAIL", "BELOW_HIGH", "PASS_WITH_REASON", "PASS", "NOT_APPLICABLE"];

export const V3_CATEGORY: Record<V3Category, { label: string; short: string; tone: Tone; color: string; dot: "ok" | "bad" | "warn" | "none"; note: string }> = {
  FAIL: { label: "FAIL", short: "FAIL", tone: "error", color: "var(--error)", dot: "bad",
    note: "영향도 HIGH 점검에서 위반 확인" },
  BELOW_HIGH: { label: "영향 낮은 위반", short: "낮은 위반", tone: "warn", color: "var(--chart-amber)", dot: "warn",
    note: "위반은 확인됐지만 영향도가 HIGH 아래라 PASS" },
  PASS_WITH_REASON: { label: "사유 있는 PASS", short: "사유 PASS", tone: "muted", color: "var(--accent-3)", dot: "none",
    note: "위반은 관측되지 않았고 대표 사유가 판정 기준 부재·조건 미충족·미실행·실행 실패" },
  PASS: { label: "PASS", short: "PASS", tone: "accent", color: "var(--success)", dot: "ok",
    note: "위반 미관측(대표 사유가 증거 부족인 PASS 포함)" },
  NOT_APPLICABLE: { label: "해당 없음", short: "해당 없음", tone: "faint", color: "var(--chart-gray-2)", dot: "none",
    note: "적용 대상 아님" },
};

/** 대표 사유가 이것인 PASS는 사유 없는 PASS로 센다(2026-12-13 사용자 결정). 태그 하나만 빼는 방식이 아니다. */
export const PLAIN_PASS_REASONS: ReadonlySet<string> = new Set(["INSUFFICIENT_EVIDENCE"]);

export function v3Category(side: ReportSide | null | undefined): V3Category | null {
  switch (side?.security) {
    case "FAIL":
      return "FAIL";
    case "NOT_APPLICABLE":
      return "NOT_APPLICABLE";
    case "PASS": {
      const reason = primaryPassReason(side);
      if (reason === CONFIRMED) return "BELOW_HIGH";
      return reason === null || PLAIN_PASS_REASONS.has(reason) ? "PASS" : "PASS_WITH_REASON";
    }
    default:
      return null;
  }
}

/** 사유 있는 PASS의 대표 사유. 그 밖의 분류(증거 부족 PASS 포함)는 null이다. */
export function v3PassReason(side: ReportSide | null | undefined): string | null {
  return v3Category(side) === "PASS_WITH_REASON" ? primaryPassReason(side) : null;
}

/** 실행이 끝나지 않은 쪽(실행 중단·미실행). 분류와 상관없이 실행 상태를 따로 보인다. */
export const UNFINISHED_EXECUTION: Record<string, string> = { ABORTED: "실행 중단", NOT_RUN: "미실행" };

export function unfinishedExecution(side: ReportSide | null | undefined): string | null {
  const status = side?.execution_status;
  return status && Object.hasOwn(UNFINISHED_EXECUTION, status) ? status : null;
}

/** 실행 상태 배지를 따로 붙일지. 대표 사유가 같은 실행 상태(미실행·실행 실패)면 사유 배지와 겹치므로 붙이지 않는다. */
export function unfinishedBadge(side: ReportSide | null | undefined): string | null {
  const status = unfinishedExecution(side);
  if (!status || v3PassReason(side) === status) return null;
  return UNFINISHED_EXECUTION[status];
}

// "PASS는 위반 미관측(사유 있음)" 비교 정보는 그 쪽이 사유 있는 PASS일 때만 보인다(증거 부족 PASS는 그냥 PASS).
const PASS_REASON_INFO: Record<string, "baseline" | "candidate"> = {
  BASELINE_PASS_UNVERIFIED: "baseline",
  CANDIDATE_PASS_UNVERIFIED: "candidate",
};

/** binary-v3 비교 정보 코드 중 화면에 보일 것(원본 코드 목록은 그대로 둔다). */
export function v3ComparisonInfo(check: ReportCheck): string[] {
  return check.comparison_reasons
    .filter((code) => Object.hasOwn(COMPARISON_INFO_CODE, code))
    .filter((code) => !Object.hasOwn(PASS_REASON_INFO, code) || v3Category(check[PASS_REASON_INFO[code]]) === "PASS_WITH_REASON")
    .map((code) => COMPARISON_INFO_CODE[code]);
}
