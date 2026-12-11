import type { RuntimeEvent } from "../../../api/types";
import { categoryText, eventResult, outcomeText, RESULT_SERIES, sourceText } from "./eventDisplay";
import type { useRuntimeView } from "./ViewControls";

export function eventMatches(e: RuntimeEvent, f: Record<string, string | null>): boolean {
  return (
    (!f.source || e.source === f.source) &&
    (!f.category || e.category === f.category) &&
    (!f.outcome || e.outcome === f.outcome) &&
    (!f.result || eventResult(e) === f.result) &&
    (!f.rule || e.rule_ref === f.rule) &&
    (!f.run || e.scope.run_id === f.run) &&
    (!f.request || e.scope.request_id === f.request) &&
    (!f.policy || e.policy_ref?.sha256 === f.policy) &&
    (!f.check || (e.related_checks ?? []).includes(f.check))
  );
}

const filters = [
  { key: "source", label: "출처", read: (e: RuntimeEvent) => e.source, text: sourceText },
  { key: "category", label: "분류", read: (e: RuntimeEvent) => e.category, text: categoryText },
  { key: "result", label: "결과", read: eventResult, text: outcomeText },
] as const;

const extraFilters = { rule: "규칙", run: "실행", request: "요청", policy: "정책 해시", check: "관련 점검" };

export function eventFilterValues(params: URLSearchParams) {
  return Object.fromEntries([...filters.map((filter) => filter.key), ...Object.keys(extraFilters), "outcome"]
    .map((key) => [key, params.get(key)]));
}

export function EventFilters({ view, scoped }: {
  view: ReturnType<typeof useRuntimeView>; scoped: RuntimeEvent[];
}) {
  const values = eventFilterValues(view.params);
  return <>
      {filters.map((filter) => {
        const available = filter.key === "result" ? RESULT_SERIES.map((series) => series.key) : scoped.map(filter.read);
        const options = [...new Set([...available, values[filter.key]].filter((value): value is string => Boolean(value)))];
        return <label key={filter.key}>{filter.label}<select value={values[filter.key] ?? ""} onChange={(e) => view.patch({ [filter.key]: e.target.value || null, page: null })}>
          <option value="">전체</option>{options.map((option) => <option key={option} value={option}>{filter.text(option)}</option>)}
        </select></label>;
      })}
      {values.outcome && <button type="button" onClick={() => view.patch({ outcome: null, page: null })}>{outcomeText(values.outcome)} 필터 해제</button>}
      {Object.entries(extraFilters).filter(([key]) => values[key]).map(([key, name]) =>
        <button type="button" key={key} onClick={() => view.patch({ [key]: null, page: null })}>{name} 필터 해제</button>)}
  </>;
}
