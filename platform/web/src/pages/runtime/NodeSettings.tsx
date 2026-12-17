import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, getJson, postJson } from "../../api/client";
import type { paths } from "../../api/schema";
import s from "./access.module.css";

const endpoint = "/api/runtime/node";
type Snapshot = paths[typeof endpoint]["get"]["responses"][200]["content"]["application/json"];
type Settings = NonNullable<Snapshot["settings"]>;
const statusLabel = { applied: "적용됨", failed: "적용 확인 실패", pending: "적용 대기", not_configured: "서버 설정 미연결" };
const fields = {
  engine_port: "엔진 포트", gateway_port: "Gateway 포트",
  max_concurrent_requests: "동시 요청 수", max_connections: "최대 연결 수",
  relay_timeout_s: "엔진 연결 제한 시간 (초)", stream_idle_timeout_s: "스트림 유휴 제한 시간 (초)",
  request_header_timeout_s: "요청 헤더 수신 제한 (초)", request_body_timeout_s: "요청 본문 수신 제한 (초)",
  fair_queue_wait_s: "대기열 제한 시간 (초, 0이면 대기 안 함)", fair_queue_max_waiting: "최대 대기 요청 수",
  retention_interval_s: "기록 정리 주기 (초)",
  request_deadline_s: "요청 제한 시간 (초)", collector_interval_s: "수집 주기 (초)",
  collector_stale_after_s: "수집 지연 판단 기준 (초)", asset_interval_s: "자산 점검 주기 (초)",
} as const;
const keys = Object.keys(fields) as (keyof typeof fields)[];
const queueField = (key: keyof typeof fields) => key === "fair_queue_wait_s" || key === "fair_queue_max_waiting";
type Action = "save" | "backup" | "restore" | "restart";
const notice = { save: "설정 저장 완료", backup: "백업 완료", restore: "설정 파일 복원 완료", restart: "재시작 요청 처리 완료" };

export function NodeSettings({ admin }: { admin: string }) {
  const key = ["runtime-node", admin];
  const client = useQueryClient();
  const query = useQuery({ queryKey: key, queryFn: () => getJson<Snapshot>(endpoint), retry: false, gcTime: 0,
    refetchOnWindowFocus: false, refetchOnReconnect: false });
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [noticeText, setNotice] = useState("");
  const [error, setError] = useState("");
  const [backup, setBackup] = useState("");
  const data = query.data;
  const settings = data?.settings;
  const current = data?.current;
  function refresh() {
    if (dirty && !window.confirm("편집한 값을 버리고 저장된 설정을 조회할까요?")) return;
    setError(""); setNotice(""); setDirty(false); setBackup(""); void query.refetch();
  }
  async function run(action: Action, values?: Settings) {
    if (!data || !settings || busy || query.isError) return;
    if (action === "restore" && (!data.backups.includes(backup) ||
      !window.confirm(backup + " 백업으로 서버 설정 파일을 덮어쓸까요?"))) return;
    if (action === "restart" && (!data.restart_available ||
      !window.confirm("Gateway를 재시작할까요? 처리 중인 요청과 연결이 끊길 수 있습니다."))) return;
    const body = { revision: data.revision, ...(action === "save" ? { settings: values } :
      action === "restore" ? { backup } : action === "restart" ? { confirmation: "GATEWAY_RESTART" } : {}) };
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await postJson<Snapshot>(action === "save" ? endpoint : endpoint + "/" + action,
        body, action === "save" ? "PUT" : "POST");
      client.setQueryData(key, result);
      setNotice(notice[action]); setBackup(""); setDirty(false);
    } catch (e) {
      const detail = e instanceof ApiError && (e.body as { detail?: unknown } | null)?.detail;
      setError(typeof detail === "string" ? detail : "작업 결과를 확인할 수 없습니다. 서버 설정을 다시 조회하세요.");
    } finally { setBusy(false); }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings) return;
    const form = new FormData(event.currentTarget);
    const values = { ...settings };
    for (const key of keys) if (form.has(key)) values[key] = Number(form.get(key));
    if (keys.some(key => values[key] < 0 || (!queueField(key) && values[key] === 0))) { setError("대기열 외 설정은 0보다 커야 합니다."); return; }
    if (values.collector_stale_after_s < values.collector_interval_s) {
      setError("수집 지연 판단 기준은 수집 주기 이상이어야 합니다."); return;
    }
    void run("save", values);
  }
  return <article className="card card-pad stack" id="server-settings">
    <div className={s.actions}>
      <h3>엔진·서버·수집 설정</h3>
      <strong role="status">{busy ? "처리 중" : query.isError ? "서버 설정 조회 실패" : query.isFetching ? "조회 중" :
        error ? "작업 확인 필요" : data && (noticeText ? noticeText + " · " : "") + statusLabel[data.status]}</strong>
      <button className="btn btn-small" disabled={busy || query.isFetching} onClick={refresh}>서버 설정 다시 조회</button>
    </div>
    {error && <p role="alert">{error}</p>}
    {data && <>
      <p>실행 엔진 {current?.backend ?? "확인 전"} · 마지막 확인 {data.checked_at ? new Date(data.checked_at).toLocaleString("ko-KR") : "기록 없음"}</p>
      <div className={s.actions}>
        <Link to="/runtime/target">실행 대상과 판본</Link>
        <Link to="/runtime/observe/collectors">센서 수집 상태</Link>
        <Link to="/runtime/enforce/tetragon">센서 정책</Link>
        <Link to="/update/results">검증 결과와 배포</Link>
      </div>
      {!settings || data.status === "not_configured" ? <details data-technical><summary>설정 파일 연결 방법</summary>서버의 BYUL_NODE_CONFIG_FILE에 설정 파일 경로를 지정하세요.</details> :
        <fieldset disabled={busy || query.isError || query.isFetching} className="stack" style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
          <p className="small muted">저장 후 Gateway를 재시작해야 변경값을 사용할 수 있습니다. 엔진 종류와 서비스 포트 변경은 배포 절차에서 처리합니다.</p>
          <form key={query.dataUpdatedAt} className="stack" onSubmit={submit} onChange={() => { setDirty(true); setNotice(""); }}>
            <div className={s.fields}>
              {keys.map(key => {
                const seconds = key.endsWith("_s");
                const locked = settings.backend_overrides.some(name => name === key) || key === "gateway_port" || (key === "engine_port" && settings.backend !== "mock");
                return <label key={key}>
                  {fields[key]}{locked ? " · 조회 전용" : ""}
                  <input className="input" aria-label={fields[key]} type="number" name={key} required disabled={locked}
                    min={seconds || queueField(key) ? 0 : 1} max={key === "fair_queue_wait_s" ? 60 : seconds ? 86400 : 65535} step={seconds ? "any" : 1}
                    defaultValue={settings[key]} />
                  <span className="small muted">마지막 적용값 {current?.[key] ?? "확인 전"}</span>
                </label>;
              })}
            </div>
            <div className={s.actions}>
              <button className="btn btn-primary" type="submit" disabled={!dirty}>서버 설정 저장</button>
              <button className="btn" type="button" disabled={dirty || !data.restart_available}
                onClick={() => void run("restart")}>Gateway 재시작</button>
              {!data.restart_available && <span className="small muted">서버에 재시작 작업이 연결되지 않았습니다.</span>}
            </div>
          </form>
          <h4>서버 설정 파일 백업·복원</h4>
          <div className={s.actions}>
            <button className="btn" disabled={dirty} onClick={() => void run("backup")}>저장된 설정 백업</button>
            <select className="select" aria-label="복원할 서버 설정" value={backup} onChange={e => setBackup(e.target.value)}>
              <option value="">{data.backups.length ? "백업 선택" : "백업 없음"}</option>
              {data.backups.map(id => <option key={id}>{id}</option>)}
            </select>
            <button className="btn" disabled={dirty || !backup} onClick={() => void run("restore")}>선택한 백업 복원</button>
          </div>
        </fieldset>}
    </>}
  </article>;
}
