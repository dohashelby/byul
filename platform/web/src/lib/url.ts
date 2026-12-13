// 필터·기간·열린 상세를 쿼리스트링에 둔다. 새로고침해도 같은 화면이 나온다.
import { useCallback, useMemo } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import { resolveRange, type PeriodKey, type Range } from "./time";

export function useParam(name: string): [string | null, (v: string | null) => void] {
  const [params, setParams] = useSearchParams();
  const value = params.get(name);
  const set = useCallback(
    (v: string | null) =>
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (v == null || v === "") next.delete(name);
          else next.set(name, v);
          return next;
        },
        { replace: true },
      ),
    [name, setParams],
  );
  return [value, set];
}

export function useParams(): [URLSearchParams, (patch: Record<string, string | null>) => void] {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const patch = useCallback(
    (p: Record<string, string | null>) =>
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(p)) {
            if (v == null || v === "") next.delete(k);
            else next.set(k, v);
          }
          return next;
        },
        { replace: true, state },
      ),
    [setParams, state],
  );
  return [params, patch];
}

const PERIOD_KEYS: PeriodKey[] = ["1h", "24h", "7d", "all", "custom"];

/** 상단바의 기간·환경 선택. 기본 기간은 전체(예시 자료의 시각이 고정돼 있어서). */
export function useGlobalFilters(): {
  period: PeriodKey;
  from: string | null;
  to: string | null;
  env: string | null;
  range: Range;
} {
  const [params] = useSearchParams();
  const raw = params.get("period") as PeriodKey | null;
  const period: PeriodKey = raw && PERIOD_KEYS.includes(raw) ? raw : "all";
  const from = params.get("from");
  const to = params.get("to");
  const env = params.get("env");
  // 실시간 목록을 다시 그릴 때 조회 시작점도 함께 이동한다.
  const now = period === "all" || period === "custom" ? 0 : Math.floor(Date.now() / 1000) * 1000;
  const range = useMemo(() => resolveRange(period, from, to, now || Date.now()), [period, from, to, now]);
  return { period, from, to, env, range };
}

/** 다른 탭으로 갈 때 기간·환경 선택을 이어 간다. */
export function carry(params: URLSearchParams, extra: Record<string, string> = {}): string {
  const next = new URLSearchParams();
  for (const k of ["period", "from", "to", "env"]) {
    const v = params.get(k);
    if (v) next.set(k, v);
  }
  for (const [k, v] of Object.entries(extra)) next.set(k, v);
  const s = next.toString();
  return s ? `?${s}` : "";
}
