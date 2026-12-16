import type { components } from "../../api/schema";
import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, getJson, postJson } from "../../api/client";
import s from "./access.module.css";

const path = "/api/runtime/retention";
const statusLabel = { applied: "적용됨", pending: "반영 중", failed: "반영 확인 실패", not_configured: "보존 설정 파일 미연결" };
type Retention = components["schemas"]["RetentionSnapshot"];

export function RetentionSettings({ admin }: { admin: string }) {
  const client = useQueryClient();
  const key = ["runtime-retention", admin];
  const query = useQuery({ queryKey: key, queryFn: () => getJson<Retention>(path), gcTime: 0,
    retry: false, refetchOnWindowFocus: false, refetchOnReconnect: false });
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  const data = query.data;
  const current = data?.current;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data || saving || data.status === "not_configured") return;
    const form = new FormData(event.currentTarget);
    const payload: components["schemas"]["RetentionUpdate"] = { revision: data.revision, max_age_days: Number(form.get("days")), max_bytes: Number(form.get("bytes")) };
    setSaving(true); setSaved(false); setError("");
    try {
      const result = await postJson<Retention>(path, payload, "PUT");
      client.setQueryData(key, result);
      setSaved(true);
    } catch (e) {
      const detail = e instanceof ApiError && (e.body as { detail?: unknown } | null)?.detail;
      setError(e instanceof ApiError && e.status === 409 ? "다른 변경이 있습니다. 다시 조회한 뒤 수정하세요." :
        typeof detail === "string" ? detail : "보존 설정을 저장하지 못했습니다.");
    } finally { setSaving(false); }
  }
  return <article className="card card-pad stack">
    <div className={s.actions}>
      <h3>런타임 기록 보존</h3>
      <strong role="status">{query.isFetching ? "조회 중" : query.isError ? "조회 실패" : saving ? "저장 중" :
        error ? "저장 실패" : data && (saved ? "저장 완료 · " : "") + statusLabel[data.status]}</strong>
      <button className="btn btn-small" disabled={saving || query.isFetching}
        onClick={() => { setSaved(false); setError(""); void query.refetch(); }}>보존 설정 다시 조회</button>
    </div>
    {data && <>
      <p>{query.isError || error ? "이전 Gateway 기록" : "Gateway 적용값"} · {current?.max_age_days != null && current.max_bytes != null
        ? current.max_age_days + "일 / " + current.max_bytes.toLocaleString("ko-KR") + "바이트" : "확인 전"}
        {" · "}{data.checked_at ? new Date(data.checked_at).toLocaleString("ko-KR") : "확인 시각 없음"}</p>
      <p>삭제 모드 (조회 전용) · {!current ? "확인 전" : current.enforce ? "자동 삭제" : "삭제 대상 집계만 수행"}
        {current && !current.managed && " · Gateway에 보존 설정 파일이 연결되지 않았습니다."}
        {current?.error && " · Gateway가 보존 설정 파일을 읽지 못했습니다."}</p>
      <p className="small muted">요청·거부 기록, 엔진 수신 기록, 관측 기록에 적용합니다. 자동 삭제 모드에서 기간이나 용량을 줄이면 다음 정리 때 기준을 초과한 오래된 기록이 삭제될 수 있습니다. 증거 보존 대상으로 지정한 기록은 유지합니다.</p>
      {data.status === "not_configured" ? <p>편집하려면 플랫폼 서버의 BYUL_RETENTION_FILE을 연결하세요.</p> :
        <form className="stack" key={query.dataUpdatedAt} onSubmit={submit}>
          <div className={s.fields}>
            <label>보존 기간 (일)<input className="input" name="days" type="number" disabled={saving || query.isFetching} min={1} max={36500} required
              defaultValue={data.max_age_days ?? current?.max_age_days ?? ""} /></label>
            <label>전체 용량 (바이트)<input className="input" name="bytes" type="number" disabled={saving || query.isFetching} min={1} max={Number.MAX_SAFE_INTEGER} required
              defaultValue={data.max_bytes ?? current?.max_bytes ?? ""} /></label>
          </div>
          <div><button className="btn btn-primary" disabled={saving || query.isFetching || query.isError}>보존 설정 저장</button></div>
        </form>}
      {error && <p role="alert">{error}</p>}
    </>}
  </article>;
}
