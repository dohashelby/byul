import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, getJson, postJson } from "../../api/client";
import type { components } from "../../api/schema";
import s from "./access.module.css";

const path = "/api/runtime/notifications";
const statusLabel = { not_configured: "채널 미연결", pending: "반영 대기", failed: "반영 확인 실패", applied: "채널 적용됨" };
type Snapshot = components["schemas"]["NotificationSnapshot"];
type Selection = components["schemas"]["NotificationSelection"];

export function NotificationSettings({ admin }: { admin: string }) {
  const client = useQueryClient();
  const key = ["runtime-notifications", admin];
  const [edit, setEdit] = useState<Selection>();
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  const query = useQuery({ queryKey: key, queryFn: () => getJson<Snapshot>(path), retry: false, gcTime: 0,
    refetchInterval: busy || edit ? false : 30000, refetchOnWindowFocus: !busy && !edit, refetchOnReconnect: false });
  const data = query.data;
  const channels = data?.channels.filter(name => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) ?? [];
  const selected = edit?.channel ?? data?.channel;
  const show = (name?: string | null) => name && channels.includes(name) ? name : "미확인";
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!data || !edit || busy || !channels.includes(edit.channel)) return;
    setBusy(true); setSaved(false); setError("");
    try {
      const result = await postJson<Snapshot>(path, edit, "PUT");
      client.setQueryData(key, result);
      setEdit(undefined); setSaved(true);
    } catch (err) {
      setError(err instanceof ApiError && err.status === 409
        ? "채널 설정이 변경됐습니다. 다시 조회한 뒤 선택하세요." : "채널을 저장하지 못했습니다. 등록 상태를 확인하세요.");
    } finally { setBusy(false); }
  }
  return <article className="card card-pad stack">
    <div className={s.actions}>
      <h3>알림 채널</h3>
      <strong role="status">{busy ? "저장 중" : query.isError ? "채널 조회 실패" : error ? "저장 실패" :
        !data ? "조회 중" : (saved ? "저장 완료 · " : "") + statusLabel[data.status]}</strong>
      <button className="btn btn-small" disabled={busy || query.isFetching}
        onClick={() => { setEdit(undefined); setSaved(false); setError(""); void query.refetch(); }}>채널 다시 조회</button>
    </div>
    {data && (data.status === "not_configured" || !channels.length ?
      <details data-technical><summary>채널 연결 방법</summary>서버의 BYUL_NOTIFY_DIR에 등록된 채널과 접근 권한을 확인하세요.</details> :
      <>
        <form className={s.actions} onSubmit={submit}>
          <label>등록 채널 <select className="select" disabled={busy || query.isFetching || query.isError}
            value={selected && channels.includes(selected) ? selected : ""} required
            onChange={e => { setSaved(false); setEdit({ ...edit, channel: e.target.value, revision: data.revision }); }}>
            <option value="" disabled>채널 선택</option>
            {channels.map(name => <option key={name} value={name}>{name}</option>)}
          </select></label>
          <label>Gateway 연속 조회 실패 알림 기준
            <input className="input" type="number" name="failure_threshold" min={1} max={100} required
              value={edit?.failure_threshold === null ? "" : edit?.failure_threshold ?? data.failure_threshold ?? ""}
              disabled={!selected || busy || query.isFetching || query.isError}
              onChange={e => {
                setSaved(false);
                if (selected) setEdit({ channel: selected, revision: data.revision,
                  failure_threshold: e.target.value === "" ? null : e.target.valueAsNumber });
              }} />
          </label>
          <button className="btn btn-primary" disabled={busy || query.isFetching || query.isError || !edit || !!error}>채널 저장</button>
        </form>
        <p>저장 채널 {data.channel ? show(data.channel) : "미선택"} · 알림 도구의 마지막 확인 채널 {show(data.current)}
          {" · "}{data.mode === "preview" ? "미리보기 (발송 안 함)" : data.mode === "send" ? "발송 모드" : "모드 미확인"}
          {" · "}{data.checked_at ? new Date(data.checked_at).toLocaleString("ko-KR") : "확인 시각 없음"}</p>
        <p>연속 조회 실패 시 알림 · 저장 {data.failure_threshold}회 · 적용 {data.current_threshold == null ? "미확인" : data.current_threshold + "회"}</p>
        <p className="small muted">최근 5분 안에 알림 도구가 저장한 설정을 읽으면 적용됨으로 표시합니다. 발송 결과는 전송 기록에서 확인하세요. 전송 대기 건이 있으면 채널 전환이 늦어질 수 있습니다.</p>
      </>)}
    {error && <p role="alert">{error}</p>}
  </article>;
}
