import type { ReactNode } from "react";
import type { UseQueryResult } from "@tanstack/react-query";
import { errorKind } from "../../../components/Misc";
import { EvidenceBadge } from "./Panels";
import { RuntimeSourceLabel } from "./RuntimeIndicator";
import s from "./runtime-ui.module.css";

const headings = {
  loading: "불러오는 중", empty: "데이터 없음", disconnected: "런타임 연결 단절",
  unauthorized: "런타임 인증 거부", forbidden: "권한 없음", invalid: "형식 오류", not_found: "항목 미발견", error: "API 오류",
};
type State = keyof typeof headings;

export function RuntimeStateView({ kind, detail, retry }: { kind: State; detail?: ReactNode; retry?: () => void }) {
  const problem = kind !== "loading" && kind !== "empty";
  return <div className={s.state} role={problem ? "alert" : "status"}>
    <span aria-hidden="true">{problem ? "!" : kind === "loading" ? "◷" : "○"}</span>
    <strong>{headings[kind]}</strong>
    {detail && <details data-technical><summary>상세 보기</summary>{detail}</details>}
    {retry && kind !== "loading" && kind !== "forbidden" && <button type="button" onClick={retry}>다시 시도</button>}
  </div>;
}

export function RuntimeQuery<T>({ q, children }: { q: UseQueryResult<T>; children: (data: T) => ReactNode }) {
  if (q.isPending) return <RuntimeStateView kind="loading" />;
  if (q.isError) return <RuntimeStateView kind={errorKind(q.error)} retry={() => void q.refetch()} />;
  return <>{children(q.data as T)}</>;
}

export function Technical({ children, title = "기술 정보" }: { children: ReactNode; title?: string }) {
  return <details className={s.technical} data-technical><summary>{title}</summary><div>{children}</div></details>;
}

export function RuntimeOrigin({ origin, detail }: { origin: string | null | undefined; detail?: string | null }) {
  if (origin === "EXAMPLE" || detail === "synthetic" || detail === "mock") return <EvidenceBadge variant="example">예시</EvidenceBadge>;
  if (origin === "MEASURED") return <RuntimeSourceLabel>실측</RuntimeSourceLabel>;
  if (origin === "DECLARED") return <RuntimeSourceLabel>신고</RuntimeSourceLabel>;
  return origin ? <EvidenceBadge variant="unknown">출처 확인 안 됨</EvidenceBadge> : null;
}
