import { inRange } from "../lib/time";

export function unknownTargetCount<T extends { target_ref?: string | null; recorded_at: string | null }>(
  rows: readonly T[] | undefined, range: Parameters<typeof inRange>[1],
) {
  return rows?.filter((row) => row.target_ref == null && inRange(row.recorded_at, range)).length ?? 0;
}

export function UnknownTargetNotice({ environment, count }: { environment: string | null; count: number }) {
  return environment && count > 0
    ? <p role="status" className="notice">대상 미확인 {count}건 · 선택한 환경의 집계와 별도로 표시합니다.</p>
    : null;
}
