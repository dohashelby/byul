export type AttributionCounts = {
  gateway_interval_count: number;
  same_pod_node_count: number;
  same_session_count: number;
  time_overlap_count: number;
  limited_to_read_window: boolean;
};

const REASONS: Record<string, string> = {
  actor_identity_unconfirmed: "사건의 실행 주체 식별 근거 부족",
  event_scope_incomplete: "사건의 Pod UID·노드·실행 범위 정보 부족",
  event_time_invalid: "사건 시각을 확인할 수 없음",
  clock_sample_missing: "노드 시계 보정 표본 없음",
  clock_sample_unusable: "노드 시계 보정 표본을 이번 사건에 적용할 수 없음",
  gateway_journal_unavailable: "Gateway 보호 기록 조회 불가",
  observation_journal_unavailable: "센서 보호 기록 조회 불가",
  gateway_session_mismatch: "Gateway 관측 세션 불일치",
  no_qualified_gateway_intervals: "시작과 종료를 모두 확인한 Gateway 요청 구간 없음",
  no_matching_pod_node: "같은 Pod UID·노드의 요청 구간 없음",
  no_time_overlap: "시각 범위가 겹치지 않음",
  no_qualified_sensor_events: "읽은 범위에서 조건을 충족한 센서 사건 없음",
  request_interval_unqualified: "요청 시작·종료 또는 실제 처리 Pod 근거 부족",
  request_interval_outside_read_window: "비교할 Gateway 요청 구간이 읽은 범위에 없음",
  non_production_event: "시험 상태 점검 또는 합성 사건",
  time_overlap: "같은 Pod UID·노드·세션에서 보정 시각과 겹침",
  byte_limit: "바이트 한도",
  record_limit: "기록 건수 한도",
  bounded_read: "읽기 한도",
  corrupt_records: "손상된 기록",
  incomplete_final_line: "파일 끝 기록 불완전",
  nonmonotonic_timestamps: "기록 시각 순서 불일치",
  invalid_retained_timestamp: "읽은 기록 중 유효하지 않은 시각",
  journal_missing: "기록 파일 없음",
  journal_read_failed: "기록 파일을 읽지 못함",
  unpaired_gateway_records: "서로 대응하는 Gateway 시작·종료 기록 누락",
  gateway_journal_continuity_unverified: "Gateway 기록 연속성 미확인",
  conflicting_audit_ids: "엔진과 Gateway의 요청 식별자가 서로 다름",
  unresolved_audit: "일부 감사 기록과 요청을 연결할 수 없음",
  non_request_scope: "기동 또는 백그라운드 작업과 겹침",
  multiple_requests: "여러 요청의 실행 기록이 겹침",
  duplicate_candidate: "요청 식별자가 중복됨",
  incomplete_batch: "배치 구성원 기록이 불완전함",
  batch_scope: "배치 구성원 후보",
  degraded_coverage: "감사 기록 일부만 확인",
  event_before_oldest_audit_record: "감사 기록 보관 시작 전 사건",
  slot_overflow: "감사 슬롯 용량 초과",
  slot_copy_predates_event: "사건 발생 전 복사된 감사 슬롯",
  relay_gap_overlap: "감사 기록 전달 공백과 겹침",
  sensor_continuity_unverified: "센서 수집 연속성 미확인",
};

export function attributionReason(reason: string): string {
  return REASONS[reason] ?? "근거 미확인";
}

export function candidateLabel(count: number, limited: boolean): string {
  return `${limited ? "읽은 범위에서 " : ""}후보 ${count}건`;
}

export function attributionCountsText(counts: AttributionCounts): string {
  return `요청 구간 ${counts.gateway_interval_count}건 → 같은 Pod·노드 ${counts.same_pod_node_count}건 → 같은 세션 ${counts.same_session_count}건 → 시각 겹침 ${counts.time_overlap_count}건`;
}

function object(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function count(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function attributionState(value: unknown): "sole" | "candidate" | "unknown" | undefined {
  switch (value) {
    case "sole": case "plugin_matched": return "sole";
    case "candidate": case "candidate_set": case "plugin_candidates": return "candidate";
    case "unknown": case "unattributed": case "insufficient_coverage": return "unknown";
    default: return undefined;
  }
}

export function attributionVerdict(evidenceTier: unknown, gatewayState: unknown) {
  const timeWindowOnly = evidenceTier === "time_window_only";
  const requestState = attributionState(gatewayState);
  const state = timeWindowOnly
    ? (requestState === "candidate" ? "candidate" : "unknown")
    : attributionState(evidenceTier) ?? requestState;
  return state ? { state, timeWindowOnly } : undefined;
}

export function eventRequestAttribution(record: unknown, allowDetails = true) {
  const row = object(record);
  const attribution = object(row?.request_attribution);
  const request = object(attribution?.request);
  const plugin = object(request?.attribution_evidence);
  const evidenceTier = row?.attribution_state ?? plugin?.tier;
  const verdict = attributionVerdict(evidenceTier, row?.request_attribution_state ?? request?.state);
  if (!verdict) return undefined;
  const { state, timeWindowOnly } = verdict;
  const coverageData = object(row?.coverage ?? plugin?.coverage ?? request?.gateway_coverage);
  const rawCoverage = coverageData?.state;
  const coverage = typeof rawCoverage === "string" ? rawCoverage
    : coverageData ? (coverageData.truncated === true || coverageData.byte_limit_hit === true
      ? "incomplete" : undefined) : undefined;
  const rawCounts = allowDetails ? object(request?.counts) : undefined;
  const intervals = count(rawCounts?.gateway_interval_count);
  const samePod = count(rawCounts?.same_pod_node_count);
  const sameSession = count(rawCounts?.same_session_count);
  const overlap = count(rawCounts?.time_overlap_count);
  const limited = rawCounts?.limited_to_read_window === true || request?.gateway_window !== "read";
  const counts = intervals !== undefined && samePod !== undefined && sameSession !== undefined && overlap !== undefined
    ? { gateway_interval_count: intervals, same_pod_node_count: samePod, same_session_count: sameSession,
        time_overlap_count: overlap, limited_to_read_window: limited }
    : undefined;
  const matches = evidenceTier === "plugin_matched" || evidenceTier === "plugin_candidates"
    ? plugin?.plugin_matches : request?.candidates;
  const ids = allowDetails && state !== "unknown" && Array.isArray(matches)
    ? [...new Set(matches.flatMap((entry) => {
        const rid = object(entry)?.request_id;
        return typeof rid === "string" && /^[0-9a-f]{32}$/.test(rid) ? [rid] : [];
      }))]
    : [];
  return { actorConfirmed: allowDetails && attribution?.actor_state === "confirmed", state, coverage, timeWindowOnly,
           reason: allowDetails && typeof (plugin?.reason ?? request?.reason) === "string"
             ? String(plugin?.reason ?? request?.reason) : undefined,
           candidateCount: allowDetails
             ? evidenceTier === "plugin_candidates" && Array.isArray(matches) ? matches.length : count(request?.candidate_count)
             : undefined,
           limited, ids, counts };
}
