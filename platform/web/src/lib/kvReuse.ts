export const kvReuseReasons = {
  "audit_not_configured": "KV 감사 수집 경로가 설정되지 않았습니다.",
  "request_window_incomplete": "요청 감사 조회 범위가 불완전합니다.",
  "request_records_ambiguous": "요청 시작·최종 감사가 누락되거나 중복됐습니다.",
  "request_context_unverified": "요청의 인증·관측 세션·전달 대상을 확인하지 못했습니다.",
  "audit_window_incomplete": "KV 감사 조회가 잘렸거나 수집 공백·손상이 확인됐습니다.",
  "audit_record_missing": "이 요청의 KV 감사 기록을 찾지 못했습니다.",
  "audit_records_ambiguous": "이 요청의 KV 감사 기록이 중복됐습니다.",
  "audit_context_mismatch": "KV 감사의 요청 시각·Pod·형식을 확인하지 못했습니다.",
  "audit_hits_invalid_or_clipped": "KV 블록 기록의 형식 또는 전체 범위를 확인하지 못했습니다.",
  "producer_unverified": "일부 블록의 생산 요청·인증 계정 또는 동일 관측 범위를 확인하지 못했습니다.",
  "audit_read_failed": "KV 감사 기록을 읽지 못했습니다."
} as const;

export function kvReuseReason(reason: unknown): string | undefined {
  return typeof reason === "string" && Object.hasOwn(kvReuseReasons, reason)
    ? kvReuseReasons[reason as keyof typeof kvReuseReasons] : undefined;
}
