import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, getJson, postJson } from "../../api/client";
import type { components } from "../../api/schema";
import s from "./access.module.css";

type State = components["schemas"]["MaintenanceState"];
type Request = components["schemas"]["MaintenanceRequest"];
const endpoint = "/api/runtime/maintenance";
const labels = {
  schedule: "백업 주기 저장", upgrade: "설치 판본 전환", rollback: "이전 판본 복귀", backup: "저널 백업",
  restore: "별도 폴더에 복구", renew: "설치 자격 교체",
};

export function MaintenanceSettings({ admin }: { admin: string }) {
  const key = ["runtime-maintenance", admin];
  const client = useQueryClient();
  const query = useQuery({ queryKey: key, queryFn: () => getJson<State>(endpoint), retry: false,
    gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false });
  const history = useQuery({
    queryKey: ["runtime-asset-history", admin], enabled: false, retry: false, gcTime: 0,
    queryFn: () => getJson<components["schemas"]["AssetHistory"]>("/api/runtime/asset-history"),
  });
  const [release, setRelease] = useState("");
  const [period, setPeriod] = useState<number | null>(null);
  const [archive, setArchive] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const data = query.data;
  function reset() {
    setPeriod(null); setError(""); setRelease(""); setArchive(""); setNotice("");
  }
  async function submit(action: Request["action"], target?: string) {
    if (busy || !data?.configured || query.isError) return;
    const description = {
      schedule: period ? period + "분마다 저널 백업을 시도합니다." : "예약 백업을 중지합니다.",
      upgrade: "현재 설치 링크를 " + target + " 판본으로 변경합니다. 프로세스 재시작은 별도 작업입니다.",
      rollback: "현재 설치 링크를 " + data.previous + " 판본으로 되돌립니다. 프로세스 재시작은 별도 작업입니다.",
      backup: "저널을 백업하기 전에 Gateway를 중지했는지 확인하세요.",
      restore: target + " 백업을 독립된 폴더로 복구합니다. 운영 중인 파일은 유지됩니다.",
      renew: "서버에서 사전 발급한 자격으로 교체합니다.",
    };
    if (!window.confirm(description[action] + " 계속할까요?")) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const body: Request = { action, revision: data.revision, ...(action === "schedule" ? { minutes: period } : {}), ...(target ? { target } : {}) };
      const next = await postJson<State>(endpoint, body);
      client.setQueryData(key, next);
      reset(); setNotice(labels[action] + " 완료");
    } catch (e) {
      const detail = e instanceof ApiError && (e.body as { detail?: unknown } | null)?.detail;
      setError(typeof detail === "string" ? detail : "작업 결과를 확인하지 못했습니다. 유지보수 상태를 다시 조회하세요.");
    } finally { setBusy(false); }
  }
  return <article id="maintenance" className="card card-pad stack" style={{ overflowWrap: "anywhere" }}>
    <div className={s.actions}>
      <h3>제품 유지보수</h3>
      <button type="button" className="btn btn-small" disabled={busy || query.isFetching}
        onClick={() => { reset(); void query.refetch(); }}>유지보수 다시 조회</button>
      {(busy || query.isFetching || notice) && <strong role="status">{busy ? "작업 중" : query.isFetching ? "조회 중" : notice}</strong>}
    </div>
    <details>
      <summary>승인 모델 파일·해시 이력</summary>
      <p>Gateway가 관측한 승인 목록과 디스크 대조 결과의 변화를 최근 20건·512KiB까지 보관합니다.</p>
      <button type="button" className="btn" disabled={history.isFetching}
        onClick={() => void history.refetch()}>모델 이력 조회</button>
      {history.isError ? <p role="alert">모델 이력을 조회하지 못했습니다.</p> : history.data && <>
        <p>수집 상태 {history.data.state} · 최근 관측순</p>
        {!history.data.entries?.length && <p>저장된 이력을 확인할 수 없습니다.</p>}
        {history.data.entries?.map((entry, index) => <details key={index}>
          <summary>{new Date(entry.at).toLocaleString("ko-KR")} · {entry.intact ? "일치" : "불일치"} · {entry.total}개</summary>
          <p>승인 목록 SHA-256 {entry.manifest}</p>
          {entry.files.length < entry.total && <p>상세 목록 용량 초과 · 비교 결과 SHA-256 {entry.fingerprint}</p>}
          {entry.files.map(file => <p key={file.name}>{file.name} · {file.state}<br />
            승인 SHA-256 {file.approved}<br />관측 SHA-256 {file.observed ?? "확인 불가"}</p>)}
        </details>)}
      </>}
    </details>
    {(error || query.isError) && <p role="alert">{error || "유지보수 상태를 조회하지 못했습니다. 서버 설정과 디렉터리 접근 권한을 확인하세요."}</p>}
    {data && !data.configured && <details data-technical><summary>유지보수 폴더 미연결</summary>서버의 BYUL_MAINTENANCE_DIR에 폴더 경로를 지정하세요.</details>}
    {data?.configured && <fieldset disabled={busy || query.isError || query.isFetching || !!error}
      className="stack" style={{ margin: 0, padding: 0, border: 0, minWidth: 0 }}>
      <h4>설치 판본</h4>
      <p>현재 연결 {data.current ?? "미연결"} · 이전 연결 {data.previous ?? "기록 없음"}</p>
      <p className="small muted">설치된 판본의 연결을 변경합니다. 실행 프로세스에 반영하려면 별도로 재시작한 뒤 상태를 확인하세요.</p>
      <div className={s.actions}>
        <select className="select" aria-label="전환할 설치 판본" value={release} onChange={e => setRelease(e.target.value)}>
          <option value="">설치 판본 선택</option>
          {data.releases.filter(r => r !== data.current).map(r => <option key={r}>{r}</option>)}
        </select>
        <button className="btn" disabled={!release || !data.current} onClick={() => void submit("upgrade", release)}>{labels.upgrade}</button>
        <button className="btn" disabled={!data.previous} onClick={() => void submit("rollback")}>{labels.rollback}</button>
      </div>
      <h4>운영 저널</h4>
      {data.schedule && <>
        <div className={s.actions}>
          <select className="select" aria-label="저널 백업 주기" value={period ?? data.schedule.minutes}
            onChange={e => setPeriod(Number(e.target.value))}>
            <option value="0">예약 안 함</option><option value="60">매시간</option>
            <option value="360">6시간마다</option><option value="1440">매일</option>
            <option value="10080">매주</option>
          </select>
          <button className="btn" disabled={period === null || period === data.schedule.minutes}
            onClick={() => void submit("schedule")}>{labels.schedule}</button>
        </div>
        <p>예약 상태 {{disabled:"꺼짐", waiting:"대기", running:"시작 기록만 있음", failed:"백업 실패", full:"보관 한도 또는 공간 부족", verified:"검증 완료"}[data.schedule.status]}
          {" · "}다음 시도 {data.schedule.due ? new Date(data.schedule.due * 1000).toLocaleString("ko-KR") : "없음"}
          {" · "}최근 예약 성공 {data.schedule.last_success ? new Date(data.schedule.last_success * 1000).toLocaleString("ko-KR") : "없음"}</p>
        <p className="small muted">플랫폼 실행 중 30초마다 예약을 확인합니다. 저널 변경 중에는 백업이 실패할 수 있습니다. 실패 시 다음 주기에 재시도하며 백업 30개 또는 예상 잔여 공간 256MiB 미만이면 자동 저장을 보류합니다.</p>
      </>}
      <p className="small muted">Gateway를 중지한 상태에서 백업하세요. 복구한 기록은 운영 저널과 분리해 보관합니다.</p>
      <div className={s.actions}>
        <button className="btn" onClick={() => void submit("backup")}>{labels.backup}</button>
        <select className="select" aria-label="복구할 저널 백업" value={archive} onChange={e => setArchive(e.target.value)}>
          <option value="">{data.backups.length ? "저널 백업 선택" : "백업 없음"}</option>
          {data.backups.map(b => <option key={b}>{b}</option>)}
        </select>
        <button className="btn" disabled={!archive} onClick={() => void submit("restore", archive)}>{labels.restore}</button>
      </div>
      <details><summary>복구 기록 {data.restores.length}건</summary>
        <ul>{data.restores.map(id => <li key={id}>{id}</li>)}</ul>
      </details>
      <h4>설치 자격</h4>
      <p>{data.credential_ready ? "교체 준비됨" : "교체 준비 전"} · 만료 시각 {data.credential_expires_at ?
        new Date(data.credential_expires_at).toLocaleString("ko-KR") : "확인 전"}</p>
      <div><button className="btn" disabled={!data.credential_ready} onClick={() => void submit("renew")}>{labels.renew}</button></div>
    </fieldset>}
  </article>;
}
