import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../api/auth";
import { titleFor } from "../app/nav";

declare const __AUDIT_ROWS__: {
  criterion: string; evidence: string; customer: string; routes: string[];
}[];

export function AuditEvidenceLinks() {
  const [index, setIndex] = useState(0);
  const row = __AUDIT_ROWS__[index];
  const auth = useAuth();
  const admin = auth.status === "signed_in" && auth.user.role === "admin";
  return <details className="card card-pad">
    <summary>ISMS-P 감사 근거 찾기</summary>
    <div className="stack">
      <label>감사 항목{" "}
        <select value={index} onChange={e => setIndex(Number(e.target.value))}>
          {__AUDIT_ROWS__.map((item, i) =>
            <option key={item.criterion} value={i}>{item.criterion}</option>)}
        </select>
      </label>
      <div><strong>확인할 근거</strong> · {row.evidence}</div>
      <div className="row wrap">관련 조회 화면
        {row.routes.map(path => path === "/runtime/access" && !admin
          ? <span key={path}>사용자·그룹 (관리자 전용)</span>
          : <Link key={path} to={path}>{titleFor(path)}</Link>)}
      </div>
      <div><strong>고객 추가 자료</strong> · {row.customer}</div>
      <span className="small muted">2023.11 안내서 쪽수 기준 · 실제 보유 자료와 적용 범위를 확인한 후 준수 여부를 별도로 판단하세요.</span>
    </div>
  </details>;
}
