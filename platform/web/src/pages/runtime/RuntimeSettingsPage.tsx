import { RuntimeCheckLinks } from "./RuntimeCheckLinks";
import { MaintenanceSettings } from "./MaintenanceSettings";
import { NodeSettings } from "./NodeSettings";
import { RetentionSettings } from "./RetentionSettings";
import { Link } from "react-router-dom";
import { useAuth } from "../../api/auth";
import { Technical } from "./ui/RuntimeChrome";
import runtimeUi from "./ui/runtime-ui.module.css";
import { RuntimeQuery as Query, RuntimeStateView as StateView } from "./ui/RuntimeChrome";
import { CopyValue } from "../../components/Value";
// 시스템 정보와 런타임 설정·인증을 조회한다. 플랫폼 로그인은 별도로 관리한다.
import { useMeta, useRuntimeStatus, RUNTIME_REFRESH_MS } from "../../api/hooks";
import { Scope } from "./LiveSummary";
import p from "../pages.module.css";
import { KeyValue } from "../../components/DetailPanel";
import { PageHead } from "../../components/Misc";

export function RuntimeSettingsPage() {
  const auth = useAuth();
  const q = useRuntimeStatus();
  const meta = useMeta();
  const retention = !q.isError && q.data?.source.mode === "live"
    ? q.data.item?.collectors.find(c => c.detail?.kind === "record_retention")?.detail : undefined;
  const theme = typeof document !== "undefined" ? document.documentElement.dataset.theme : undefined;
  const runtimeSource = meta.data?.sources.find((x) => x.name === "runtime");
  return (
    <div className={runtimeUi.surface}>
      <PageHead title="설정·인증" />
      <RuntimeCheckLinks />
      <Scope home status={q.data?.item} updated={q.dataUpdatedAt} />
      <article className="card card-pad stack">
        <h3>운영 설정</h3>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          {auth.status === "signed_in" && auth.user.role === "admin" &&
            <Link className="btn btn-primary" to="/runtime/access">사용자·그룹</Link>}
          <Link className="btn" to="/policies">정책 편집</Link>
          <Link className="btn" to="/environments">배포 환경</Link>
          <Link className="btn" to="/runtime/operations">운영 요청</Link>
          <Link className="btn" to="/runtime/policy">적용 정책 확인</Link>
        </div>
      </article>
      {auth.status === "signed_in" && auth.user.role === "admin" &&
        <><NodeSettings key={"node:" + auth.user.id} admin={auth.user.id} />
          <RetentionSettings report={retention && retention.kind === "record_retention" ? retention : undefined} key={auth.user.id} admin={auth.user.id} />
          <MaintenanceSettings key={"maintenance:" + auth.user.id} admin={auth.user.id} /></>}
      <article id="system-info" className="card card-pad stack">
        <h3>시스템 정보</h3>
        {meta.isError ? <StateView kind="disconnected" detail="자료 출처와 연동 정보를 불러오지 못했습니다. 연결 설정을 확인하세요." /> : meta.data ? <>
          <KeyValue items={[
            ["런타임 연결", ({ connected: "정상", example: "예시 자료 사용", disconnected: "연결 끊김", unauthorized: "인증 실패" } as Record<string, string>)[meta.data.runtime_connection] ?? "확인 안 됨"],
            ["연동 규격", `contracts ${meta.data.contracts_version}`],
          ]} />
          <h4 style={{ margin: 0 }}>자료 출처</h4>
          <KeyValue items={meta.data.sources.map((source) => [
            ({ runtime: "런타임", update: "업데이트 검증", evidence: "증거", store: "정책·환경 저장소" } as Record<string, string>)[source.name] ?? source.name,
            ({ live: "서버 연결", file: "저장 파일", example: "예시 자료" } as Record<string, string>)[source.mode] ?? "확인 안 됨",
          ])} />
        </> : <p className="small muted">시스템 정보를 불러오는 중입니다.</p>}
      </article>
      <Query q={q}>
        {(res) => {
          if (!res.item) return <StateView kind="invalid" />;
          const s = res.item;
          const userState = { not_configured: "인증 미적용", ok: "토큰 인증 적용", error: "인증 설정 오류" }[s.auth.state] ?? "확인 불가";
          return (
            <div className={p.grid2}>
              <article className="card card-pad stack">
                <h3>화면</h3>
                <KeyValue
                  items={[
                    ["화면 모드", theme ? `${theme === "dark" ? "다크" : "라이트"} (이 브라우저에 저장)` : "운영체제 설정 사용"],
                    ["자동 갱신", `상태 ${RUNTIME_REFRESH_MS / 1000}초마다, 목록은 화면별 설정 사용`],
                    ["런타임 주소", <span className="mono">{runtimeSource?.mode === "live" ? runtimeSource.detail || "주소 미제공" : runtimeSource?.mode === "example" ? "예시 자료(연결 안 함)" : runtimeSource?.mode === "file" ? "저장 파일" : "미확인"}</span>],
                    ["실행 환경", s.environment ?? "기록 없음"],
                    ["실행 ID", s.run_id ? <CopyValue value={s.run_id} label="실행 ID" /> : "기록 없음"],
                  ]}
                />
                <p className="notice"><Link to="/runtime/observe/collectors">센서별 수집 상태</Link></p>
              </article>
              <article className="card card-pad stack">
                <h3>인증</h3>
                <KeyValue
                  items={[
                    ["API 인증", <span style={{color: s.auth.state === "ok" ? "var(--success)" : s.auth.state === "error" ? "var(--error)" : "var(--warn)"}}>{userState}</span>],
                    ["방식", s.auth.method ?? "미설정"],
                    ["등록 주체 수", s.auth.state === "ok" && s.auth.principal_count != null ? `${s.auth.principal_count}명` : "미확인"],
                    ["보호 경로", s.auth.protected_routes.length ? s.auth.protected_routes.join(", ") : "없음"],
                    ["조회 토큰", <Technical title="서버에서 관리">플랫폼 서버가 환경변수 RUNTIME_VIEWER_TOKEN으로 보냅니다.</Technical>],
                  ]}
                />
                <p className="notice">플랫폼 로그인과 런타임 조회 인증은 별도로 설정합니다.</p>
              </article>
            </div>
          );
        }}
      </Query>
    </div>
  );
}
