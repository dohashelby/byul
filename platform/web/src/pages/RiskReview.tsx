import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { FAILURE_REASON } from "../lib/labels";
import { reportSearch } from "../lib/reportRef";
import { ApiError, getJson } from "../api/client";
import type { components } from "../api/schema";
import "./RiskReview.css";

type Board = components["schemas"]["RiskBoard"];
const observations: Record<string, string> = {
  forbidden_plaintext_succeeded: "암호화가 필요한 구간에서 평문 API 요청이 성공했습니다.",
  tampered_cache_consumed: "변조된 컴파일 캐시가 사용됐습니다.",
  unapproved_reader_used: "승인되지 않은 해석기가 사용됐습니다.",
};

export function RiskReview({ policyId, revision, disabled }: { policyId: string; revision: number; disabled: boolean }) {
  const modal = useRef<HTMLDialogElement>(null);
  const [board, setBoard] = useState<Board | null>(null);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const path = "/api/policies/" + encodeURIComponent(policyId) + "/revisions/" + revision + "/risk-review";
  const item = board?.findings.find(f => f.check_id === selected);
  const pending = Object.values(board?.pending_checks ?? {}).reduce((n, checks) => n + checks.length, 0);
  const failures = board?.findings.filter(f => f.security === "FAIL").length ?? 0;
  const open = async () => {
    setError(""); setBoard(null); setSelected(""); setBusy(true);
    modal.current?.showModal();
    try {
      const b = await getJson<Board>(path);
      setBoard(b);
      setSelected((b.findings.find(f => f.security === "FAIL") ?? b.findings[0])?.check_id ?? "");
    } catch (e) {
      if (e instanceof ApiError && e.code === "UPDATE_POLICY_MISMATCH") {
        setError("최신 보고서의 검증 조건을 현재 정책 및 후보 환경과 대조할 수 없습니다.");
      } else if (e instanceof ApiError && e.code === "OFFICIAL_REPORT_REQUIRED") {
        setError("이 엔진의 공식 업데이트 검증 보고서가 필요합니다.");
      } else if (e instanceof ApiError && e.code === "STALE_POLICY") {
        setError("최신 정책 초안을 다시 열어 주세요.");
      } else {
        setError("보고서를 불러올 수 없습니다. 접근 권한과 검증 환경을 확인하세요.");
      }
    } finally { setBusy(false); }
  };
  return <>
    <button className="btn" type="button" disabled={disabled || busy} onClick={open}>위험 검토</button>
    <dialog className="risk-review" ref={modal} aria-labelledby="risk-title">
      <header>
        <div><h2 id="risk-title">위험 검토</h2><span>{policyId} · 정책 버전 {revision}</span></div>
        <button type="button" className="btn" onClick={() => modal.current?.close()}>닫기</button>
      </header>
      {busy && !board && <p role="status">검증 보고서를 확인하고 있습니다.</p>}
      {board && <>
        <section className="risk-counts">
          <b>검증 실패 {failures}건</b><span>통과 항목 중 위반 기록 {board.findings.length - failures}건</span>
          <span>확인 필요 {pending}건</span>
        </section>
        <p className="risk-link">검증 조건 일치 · 열람 전용</p>
        {pending > 0 && <details className="risk-pending">
          <summary>추가 확인이 필요한 항목과 사유</summary>
          {Object.entries(board.pending_checks ?? {}).map(([reason, checks]) => (
            <p key={reason}><b>{FAILURE_REASON[reason]?.label ?? "근거 미확인"} {checks.length}건</b> {checks.join(", ")}</p>
          ))}
          <p>근거를 보완한 뒤 다시 검증하세요.</p>
        </details>}
        <div className="risk-body">
          <nav aria-label="위반 항목">{[...board.findings].sort((a,b) =>
            Number(b.security === "FAIL") - Number(a.security === "FAIL")).map(f => (
            <button type="button" key={f.check_id} aria-pressed={selected === f.check_id}
              onClick={() => setSelected(f.check_id)}>
              <b>{f.check_id}</b><span>{f.security === "FAIL" ? "검증 실패" : "위반 기록"}</span>
            </button>
          ))}</nav>
          <article key={selected}>
            {item ? <>
              <h3>{item.check_id}</h3><p className="risk-question">{item.question}</p>
              <dl className="risk-evidence">
                <div><dt>후보 판정</dt><dd>{item.security === "FAIL" ? "실패" : "통과 · 위반 기록 있음"}</dd></div>
                <div><dt>영향도</dt><dd>{item.impact === "HIGH" ? "높음" : item.impact === "MEDIUM" ? "중간" :
                  item.impact === "LOW" ? "낮음" : item.impact || "미기록"}</dd></div>
                <div><dt>검증 근거</dt><dd>{item.verification_level === "MEASURED" ? "실측" :
                  item.verification_level === "DECLARED" ? "선언 기록" : item.verification_level || "미기록"}</dd></div>
                {item.observations?.map(code => Object.hasOwn(observations, code) &&
                  <div key={code}><dt>확인 내용</dt><dd>{observations[code]}</dd></div>)}
              </dl>
            </> : <p>검토할 위반 기록이 없습니다.</p>}
          </article>
        </div>
        <footer>
          <Link to={"/update/results" + reportSearch({
            id: board.report_id, revision: board.report_revision, sha256: board.report_sha256,
          })}>검증 보고서 열기</Link>
        </footer>
      </>}
      {error && <p role="alert">{error}</p>}
    </dialog>
  </>;
}
