import { Time } from "../../components/Value";
import { Link } from "react-router-dom";
import { useAuth } from "../../api/auth";
import { Technical } from "./ui/RuntimeChrome";

type RecordValue = Record<string, unknown>;
const object = (value: unknown): RecordValue | null => value !== null && typeof value === "object" && !Array.isArray(value) ? value as RecordValue : null;
const bindingReasons = new Map([
  ["SECURITY_PASS_UNPROVEN", "통과 근거 부족"],
  ["NORMAL_CONTROL_UNVERIFIED", "정상 대조 시험 미확인"],
  ["OBSERVATION_INCOMPLETE", "관측 누락"],
  ["REPORT_NOT_OFFICIAL_MEASUREMENT", "예시·비공식 보고서"],
  ["CURRENT_SCOPE_UNAVAILABLE", "대상·세대 미확인"],
  ["CURRENT_VERIFICATION_MISSING", "승인 정책에 검증 정보 없음"],
  ["CURRENT_REPORT_NOT_FOUND", "승인한 보고서 버전 없음"],
  ["CURRENT_REPORT_AMBIGUOUS", "승인한 버전의 보고서가 여러 개입니다."],
  ["CURRENT_REPORT_UNVERIFIED_ALLOWED", "검증 없이 승인된 정책"],
  ["CURRENT_REPORT_REF_INVALID", "승인 정책의 보고서 연결 오류"],
  ["CURRENT_REPORT_CHECK_MISSING", "승인한 보고서에 이 점검 항목이 없습니다."],
  ["CURRENT_BINDING_CHANGED_DURING_READ", "조회 중 승인 상태나 운영 대상이 바뀌었습니다. 다시 조회하세요."],
  ["RUNTIME_CURRENT_BINDING_UNAVAILABLE", "운영 환경 승인 정보 조회 실패"],
]);

const states = { missing: "실행 결과 없음", retired: "UPDATE 실행기 비활성", blocked: "판정 보류", bound: "동일 구성 실행 결과" } as const;
const verdicts = { PASS: "통과", FAIL: "실패", UNKNOWN: "미확인", NOT_APPLICABLE: "해당 없음" } as const;

// Receive the server-owned contract without manufacturing references for older APIs.
export function executionView(value: unknown) {
  const row = object(value), state = row?.state;
  if (typeof state !== "string" || !Object.hasOwn(states, state)) return null;
  const verdict = row?.recorded_verdict;
  return { row: row!, state: state as keyof typeof states,
    verdict: state === "bound" && typeof verdict === "string" && Object.hasOwn(verdicts, verdict) ? verdict as keyof typeof verdicts : null };
}

export function executionLink(value: unknown, frameworkId: string, kind: "report" | "evidence"): string | null {
  const row = object(value), links = object(row?.links), ref = object(row?.report_ref), raw = links?.[kind];
  if (!["bound", "blocked"].includes(String(row?.state)) || typeof raw !== "string" || !raw.startsWith("/") || raw.startsWith("//") || /[\\\s]/.test(raw) || !ref) return null;
  if (typeof ref.id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(ref.id)
    || !Number.isSafeInteger(ref.revision) || Number(ref.revision) < 1 || typeof ref.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(ref.sha256)) return null;
  const u = new URL(raw, "https://local.invalid"), key = kind === "report" ? "report" : "report_id";
  const expected = kind === "report" ? "/update/results" : `/api/runtime/checks/${encodeURIComponent(frameworkId)}/update-evidence`;
  if (!/^CHK-[A-Z]+-\d{3}$/.test(frameworkId) || u.pathname !== expected || u.hash || [...u.searchParams].length !== 3
    || ![key, "revision", "sha256"].every(k => u.searchParams.getAll(k).length === 1)
    || u.searchParams.get(key) !== ref.id || u.searchParams.get("revision") !== String(ref.revision) || u.searchParams.get("sha256") !== ref.sha256) return null;
  return u.pathname + u.search;
}

export function RuntimeCheckExecution({ value, frameworkId, sharedMissing }: { value: unknown; frameworkId: string; sharedMissing?: boolean }) {
  const auth = useAuth();
  const view = executionView(value);
  if (!view) return <span>실행 결과 미제공</span>;
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const report = exporter ? executionLink(value, frameworkId, "report") : null;
  const evidence = exporter ? executionLink(value, frameworkId, "evidence") : null;
  const reasons = Array.isArray(view.row.reason_codes) ? view.row.reason_codes.filter((x): x is string => typeof x === "string") : [];
  const grouped = sharedMissing && view.state === "blocked" && reasons.length === 1 && reasons[0] === "CURRENT_VERIFICATION_MISSING";
  const reasonText = view.state === "blocked" ? bindingReasons.get(reasons[0]) : undefined;
  return <section aria-label={`${frameworkId} UPDATE 실행 결과`}>
    <strong>{states[view.state]}</strong>
    {typeof view.row.finished_at === "string" && <div><Time iso={view.row.finished_at} /></div>}
    {exporter && view.verdict && <div>기록 판정: {verdicts[view.verdict]}</div>}
    {!grouped && !!reasons.length && view.state !== "retired" && <Technical title={reasonText ?? "사유 코드"}><ul>{reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul></Technical>}
    {report && <div><Link to={report}>실행 보고서</Link></div>}
    {evidence && <div><a href={evidence}>UPDATE 원증거</a></div>}
  </section>;
}
