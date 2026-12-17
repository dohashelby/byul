import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, getJson, postJson } from "../../api/client";
import type { components } from "../../api/schema";
import s from "./access.module.css";

type State = components["schemas"]["MaintenanceState"];
type Request = components["schemas"]["MaintenanceRequest"];
const endpoint = "/api/runtime/maintenance";
const labels = {
  upgrade: "설치 판본 전환", rollback: "이전 판본 복귀", backup: "저널 백업",
  restore: "별도 폴더에 복구", renew: "설치 자격 교체",
};

export function MaintenanceSettings({ admin }: { admin: string }) {
  const key = ["runtime-maintenance", admin];
  const client = useQueryClient();
  const query = useQuery({ queryKey: key, queryFn: () => getJson<State>(endpoint), retry: false,
    gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false });
  const [release, setRelease] = useState("");
  const [archive, setArchive] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const data = query.data;
  function reset() {
    setError(""); setRelease(""); setArchive(""); setNotice("");
  }
  async function submit(action: Request["action"], target?: string) {
    if (busy || !data?.configured || query.isError) return;
    const description = {
      upgrade: "현재 설치 링크를 " + target + " 판본으로 변경합니다. 프로세스 재시작은 별도 작업입니다.",
      rollback: "현재 설치 링크를 " + data.previous + " 판본으로 되돌립니다. 프로세스 재시작은 별도 작업입니다.",
      backup: "저널을 백업하기 전에 Gateway를 중지했는지 확인하세요.",
      restore: target + " 백업을 독립된 폴더로 복구합니다. 운영 중인 파일은 유지됩니다.",
      renew: "서버에서 사전 발급한 자격으로 교체합니다.",
    };
    if (!window.confirm(description[action] + " 계속할까요?")) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const body: Request = { action, revision: data.revision, ...(target ? { target } : {}) };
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
