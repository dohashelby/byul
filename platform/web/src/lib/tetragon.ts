import type { RuntimeEvent } from "../api/types";

/** Tetragon의 원본 Override 기록으로만 파일 읽기 차단 시도를 표시한다. */
export function isTetragonOverride(event: RuntimeEvent): boolean {
  if (event.source !== "tetragon" || event.observation?.kind !== "file_access") return false;
  const record = event.native.record as Record<string, unknown>;
  return event.observation.action_mode === "enforce"
    && (record.action_raw === "KPROBE_ACTION_OVERRIDE" || record.action === "KPROBE_ACTION_OVERRIDE");
}

export function isTetragonSigkill(event: RuntimeEvent): boolean {
  if (event.source !== "tetragon" || event.observation?.kind !== "file_access") return false;
  const record = event.native.record as Record<string, unknown>;
  return event.observation.action_mode === "enforce"
    && (record.action_raw === "KPROBE_ACTION_SIGKILL" || record.action === "KPROBE_ACTION_SIGKILL");
}

export function isTetragonExecDenyAttempt(event: RuntimeEvent): boolean {
  const record = event.native.record as Record<string, unknown>;
  return event.source === "tetragon" && event.observation?.kind === "process_exec"
    && event.observation.rule_id === "TG-EXEC-01" && event.observation.exec_verdict === "deny_attempted"
    && event.observation.action_mode === "enforce"
    && (record.action_raw === "KPROBE_ACTION_OVERRIDE" || record.action === "KPROBE_ACTION_OVERRIDE");
}

function isSummaryAttempt(event: RuntimeEvent, kind: "file_access" | "process_exec") {
  return event.source === "tetragon" && event.native.schema_version == null
    && event.outcome === "enforce_attempted" && event.observation?.kind === kind
    && event.observation.action_mode === "enforce";
}

export const isTetragonExecAttempt = (event: RuntimeEvent): boolean =>
  isTetragonExecDenyAttempt(event) || (isSummaryAttempt(event, "process_exec")
    && event.observation?.exec_verdict === "deny_attempted");

export const isTetragonBlockAttempt = (event: RuntimeEvent): boolean =>
  isTetragonOverride(event) || isTetragonSigkill(event) || isTetragonExecAttempt(event)
  || isSummaryAttempt(event, "file_access");

export function tetragonBlockAction(event: RuntimeEvent): string {
  if (isTetragonSigkill(event)) return "Sigkill · 프로세스 종료 규칙";
  if (isTetragonOverride(event) || isTetragonExecDenyAttempt(event)) return "Override · 오류 반환 규칙";
  return "차단 시도 · 세부 동작은 반출 역할에서 확인";
}
