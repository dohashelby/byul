import type { RequestRow } from "../../api/types";

export const isIssue = (row: RequestRow) =>
  ["denied", "invalid", "engine_rejected", "error"].includes(row.outcome);
export const isStopped = (row: RequestRow) =>
  row.delivery_attempted === false && ["denied", "invalid", "error"].includes(row.outcome);

export function reasonScope(rows: RequestRow[], reason: string): Record<string, string> {
  // The same reason can occur on a successful request.
  return rows.some((row) => row.reason_code === reason && !isIssue(row)) ? { reason, issue: "1" } : { reason };
}

export function requestBreakdown(rows: RequestRow[]) {
  const totals = new Map<string, number>();
  const reasons = new Map<string, number>();
  let stopped = 0,
    missingReason = 0;
  for (const row of rows) {
    totals.set(row.outcome, (totals.get(row.outcome) ?? 0) + 1);
    if (isStopped(row)) stopped++;
    if (isIssue(row)) {
      if (row.reason_code) reasons.set(row.reason_code, (reasons.get(row.reason_code) ?? 0) + 1);
      else missingReason++;
    }
  }
  return {
    stopped,
    missingReason,
    top: [...reasons].sort((a, b) => b[1] - a[1]).slice(0, 5),
    total: (outcome: string) => totals.get(outcome) ?? 0,
  };
}
