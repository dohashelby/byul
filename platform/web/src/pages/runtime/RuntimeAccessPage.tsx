import { modelInput } from "../../lib/modelNames";
import type { components } from "../../api/schema";
import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../../api/auth";
import { ApiError, getJson, postJson } from "../../api/client";
import { PageHead } from "../../components/Misc";
import { change, rates, type Access, type Group, type Rules, type User } from "./access";
import s from "./access.module.css";
import ui from "./ui/runtime-ui.module.css";

const path = "/api/runtime/access";
const statusLabel = { applied: "적용됨", pending: "반영 중", failed: "반영 확인 실패", not_configured: "인증 파일 미연결" };
const service = { interactive: "대화형", standard: "일반", batch: "배치" };
const fields = {
  roles: "역할", allowed_models: "허용 모델", allowed_tools: "허용 도구", max_output_tokens: "최대 출력 토큰",
  service_class: "서비스 등급", rate_limit: "요청·토큰 한도",
};

function Effective({ user, applied, group }: { user: User; applied: boolean; group?: Group }) {
  const values = user.effective;
  function format(key: keyof Rules) {
    const value = values[key];
    if (value == null) return "별도 지정 없음";
    if (Array.isArray(value)) return (key === "allowed_models" ? modelInput(value) : value.join(", ")) || "모두 금지";
    if (typeof value === "object") return Object.entries(rates).flatMap(([k, title]) => {
      const n = value[k as keyof typeof rates];
      return n ? [title + " " + n] : [];
    }).join(" · ");
    return typeof value === "string" ? service[value as keyof typeof service] : value;
  }
  return <section className="stack">
    <h3>{applied ? "Gateway 인증 적용값" : "저장값 · 적용 미확인"}</h3>
    <p>{user.revoked ? "키 철회" : user.disabled ? "사용 중지" : "사용 설정"} · 모델과 도구에는 배포 정책도 적용됩니다.</p>
    <dl className={s.values}>
      {(Object.keys(fields) as (keyof Rules)[]).map(key => <div key={key}>
        <dt>{fields[key]}</dt><dd>{format(key)}</dd>
        <dd className="muted">{user[key] != null ? "개인" : group?.[key] != null ? group.group_id : "기본"}</dd>
      </div>)}
      {group?.shared_rate_limit && <div><dt>그룹 합산 한도</dt>
        <dd>{Object.entries(rates).flatMap(([key, title]) => {
          const n = group.shared_rate_limit?.[key as keyof typeof rates];
          return n ? [title + " " + n] : [];
        }).join(" · ")}</dd><dd>{group.group_id}</dd></div>}
    </dl>
  </section>;
}

function defaultDepartment(data: Access, id: string) {
  const defaults = data.department_defaults;
  return defaults && Object.prototype.hasOwnProperty.call(defaults, id) ? defaults[id] : undefined;
}

function groupLabel(group: Group, data: Access) {
  const name = group.department ?? defaultDepartment(data, group.group_id);
  return name ? group.group_id + " · " + name : group.group_id;
}

type Impact = components["schemas"]["AccessPreview"] & { deletion: boolean };
function Editor({ row, group, data, applied, save, dirty, preview }: {
  preview?: Impact;
  row?: User | Group; group: boolean; data: Access; applied: boolean;
  save: (form: FormData, remove: boolean, previewOnly?: boolean) => void; dirty: () => void;
}) {
  const user = row && "principal_id" in row ? row : undefined;
  const id = user?.principal_id ?? row?.group_id ?? "";
  const members = group && id ? data.users.filter(u => u.group_id === id) : [];
  const [deny, setDeny] = useState(row?.allowed_tools?.length === 0);
  const [revoke, setRevoke] = useState(false);
  const title = group ? "그룹" : "사용자";
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    save(new FormData(e.currentTarget), false);
  }
  return <form className="card card-pad stack" onSubmit={submit} onChange={dirty} autoComplete="off">
    <h3>{title} {row ? "설정" : "등록"}</h3>
    <div className={s.fields}>
      <label>{title} ID<input className="input" name="id" defaultValue={id} required readOnly={!!row}
        pattern="[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}" title="영문 또는 숫자로 시작하는 128자 이내 ID" /></label>
      {group && <label>부서명<input className="input" name="department" maxLength={80}
        defaultValue={row && "department" in row ? row.department ?? "" : ""}
        placeholder={defaultDepartment(data, id) || "부서 미확인"} /></label>}
      {!group && <label>소속 그룹<select className="select" name="group_id" defaultValue={user?.group_id ?? ""}>
        <option value="">소속 없음</option>{data.groups.map(g => <option key={g.group_id} value={g.group_id}>{groupLabel(g, data)}</option>)}
      </select></label>}
    </div>
    {group && <p className="small muted">요청 목록과 KV 캐시 격리 화면의 과거 기록에도 현재 부서명이 표시됩니다.
      비우면 서버 기본값을 사용하며, 기본값이 없으면 부서 미확인으로 표시됩니다.</p>}
    {group && row && <p>구성원 {members.length}명 · {members.map(u => u.principal_id).join(", ") || "없음"}</p>}
    <p className="small muted">{group ? "개인 설정이 없으면 그룹 기본값을 사용합니다." :
      "빈 항목은 그룹 설정을 따릅니다. 그룹 한도를 쓰려면 요청·토큰 한도 다섯 항목을 모두 비우세요."}
      {" "}여러 값은 쉼표로 구분하세요.</p>
    <details data-technical><summary>모델 이름에 쉼표가 있다면</summary><code>["model,a", "model-b"]</code>처럼 입력하세요.</details>
    <div className={s.fields}>
      {(["roles", "allowed_models", "allowed_tools"] as const).map(key => <label key={key}>{fields[key]}
        <input className="input" name={key} defaultValue={key === "allowed_models" ? modelInput(row?.allowed_models) : row?.[key]?.join(", ")} disabled={key === "allowed_tools" && deny} />
      </label>)}
      <label>서비스 등급<select className="select" name="service_class" defaultValue={row?.service_class ?? ""}>
        <option value="">기본값</option>{Object.entries(service).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
      </select></label>
    </div>
    <label><input type="checkbox" name="deny" checked={deny} onChange={e => setDeny(e.target.checked)} /> 도구 모두 금지</label>
    <h4>사용자별 한도</h4>
    <p className="small muted">개인 토큰 잔액이 1개 미만이면 다음 요청부터 거절합니다. 한 요청의 출력은 최대 출력 토큰으로 제한합니다.</p>
    <div className={s.fields}>
      {Object.entries({ max_output_tokens: fields.max_output_tokens, ...rates }).map(([key, label]) =>
        <label key={key}>{label}<input className="input" type="number" min={1} max={Number.MAX_SAFE_INTEGER} name={key}
          defaultValue={key === "max_output_tokens" ? row?.max_output_tokens ?? "" : row?.rate_limit?.[key as keyof typeof rates] ?? ""} /></label>)}
    </div>
    {group && <>
      <h4>그룹 합산 한도</h4>
      <p className="small muted">그룹 토큰 잔액이 입력과 최대 출력의 합보다 적으면 생성 전에 거절합니다. 모두 비우면 합산 한도를 해제합니다.</p>
      <div className={s.fields}>
        {Object.entries(rates).map(([key, label]) => <label key={key}>그룹 {label}
          <input className="input" type="number" min={1} max={Number.MAX_SAFE_INTEGER} name={"shared_" + key}
            defaultValue={(row as Group | undefined)?.shared_rate_limit?.[key as keyof typeof rates] ?? ""} /></label>)}
      </div>
    </>}
    {!group && <>
      <div className={s.actions}>
        <label><input type="checkbox" name="disabled" defaultChecked={user?.disabled} /> 사용 중지</label>
        {user && !user.revoked && <label><input type="checkbox" name="revoke" checked={revoke} onChange={e => setRevoke(e.target.checked)} /> 기존 키 철회</label>}
      </div>
      <label>{user ? "새 인증 키 (교체할 때만 입력)" : "인증 키"}
        <input className="input" type="password" autoComplete="new-password" name="token" required={!user}
          disabled={revoke} minLength={16} maxLength={512} pattern="[!-~]{16,512}" title="공백 없는 ASCII 16~512자" /></label>
      <p className="small muted">키 변경과 중지는 다음 인증부터 적용됩니다. 진행 중인 요청의 종료 여부는 별도로 확인하세요.</p>
    </>}
    <div className={s.actions}>
      <button className="btn btn-primary" type="submit">저장</button>
      <button type="button" className="btn" onClick={e => {
        const form = e.currentTarget.form!;
        if (form.reportValidity()) save(new FormData(form), false, true);
      }}>변경 영향 미리보기</button>
      {row && <button type="button" className="btn" disabled={members.length > 0}
        onClick={e => save(new FormData(e.currentTarget.form!), true, true)}>삭제 영향 미리보기</button>}
      {row && <button type="button" className="btn" disabled={members.length > 0}
        onClick={e => { if (window.confirm(id + " 항목을 삭제할까요?")) save(new FormData(e.currentTarget.form!), true); }}>삭제</button>}
      {members.length > 0 && <span className="small muted">구성원을 먼저 이동해야 삭제할 수 있습니다.</span>}
    </div>
    {preview && <section className="stack" aria-label="접근 권한 영향">
      <h4>{preview.deletion ? "삭제" : "변경"} 예상 영향 · 저장 전</h4>
      <p>추가 {preview.added.length}명 · 변경 {preview.changed.length}명 · 삭제 {preview.removed.length}명 · 유지 {preview.unchanged}명</p>
      {preview.added.length > 0 && <p>추가 대상 {preview.added.join(", ")}</p>}
      {preview.changed.length > 0 && <p>변경 대상 {preview.changed.join(", ")}</p>}
      {preview.removed.length > 0 && <p>삭제 대상 {preview.removed.join(", ")}</p>}
    </section>}
    {user && <Effective user={user} applied={applied} group={data.groups.find(g => g.group_id === user.group_id)} />}
  </form>;
}

export default function RuntimeAccessPage() {
  const auth = useAuth();
  return <div className={ui.surface}>
    <PageHead title="사용자·그룹" />
    {auth.status === "signed_in" && auth.user.role === "admin" ?
      <AccessPanel key={auth.user.id} admin={auth.user.id} /> : <p>관리자 로그인이 필요합니다.</p>}
  </div>;
}

function AccessPanel({ admin }: { admin: string }) {
  const client = useQueryClient();
  const key = ["runtime-access", admin];
  const query = useQuery({ queryKey: key, queryFn: () => getJson<Access>(path), gcTime: 0,
    refetchOnWindowFocus: false, refetchOnReconnect: false, retry: false });
  const [group, setGroup] = useState(false);
  const [selected, select] = useState<string>();
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<Impact>();
  const [previewOnly, setPreviewOnly] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [version, reset] = useState(0);
  function choose(next: boolean, id?: string) {
    if (dirty && !window.confirm("저장하지 않은 변경 사항을 버릴까요?")) return false;
    setPreview(undefined); select(id); setGroup(next); setDirty(false); setSaved(false); setError(""); reset(v => v + 1);
    return true;
  }
  const data = query.data;
  if (!data) return query.isError ? <div role="alert">접근 설정을 불러오지 못했습니다. <button className="btn" onClick={() => query.refetch()}>다시 조회</button></div> : <p>접근 설정 조회 중…</p>;
  const ids = group ? data.groups.map(g => g.group_id) : data.users.map(u => u.principal_id);
  const id = selected ?? ids[0];
  const row = group ? data.groups.find(g => g.group_id === id) : data.users.find(u => u.principal_id === id);
  async function save(form: FormData, remove: boolean, check = false) {
    if (!data || busy) return;
    setPreviewOnly(check); setPreview(undefined); setError(""); setSaved(false); setBusy(true);
    try {
      const target = String(form.get("id"));
      if (!row && ids.includes(target)) throw new Error("이미 등록된 ID입니다.");
      const payload = change(data, form, group, remove);
      if (check) {
        const impact = await postJson<components["schemas"]["AccessPreview"]>(path + "/preview", payload);
        if (impact.revision !== data.revision) throw new Error("기준 판본이 달라졌습니다. 다시 조회하세요.");
        setPreview({ ...impact, deletion: remove });
        return;
      }
      const next = await postJson<Access>(path, payload, "PUT");
      client.setQueryData(key, next);
      select(remove ? undefined : target);
      setDirty(false); setSaved(true); reset(v => v + 1);
    } catch (e) {
      if (e instanceof ApiError) {
        const detail = (e.body as { detail?: unknown } | null)?.detail;
        setError(e.status === 409 ? "설정이 변경됐습니다. 다시 조회한 뒤 수정하세요." :
          typeof detail === "string" ? detail : e.message);
      } else setError(e instanceof Error ? e.message : "저장에 실패했습니다.");
    } finally { setBusy(false); }
  }
  const applied = !query.isError && !query.isFetching && !busy && !error && data.status === "applied";
  return <fieldset className="stack" style={{ margin: 0, padding: 0, border: 0, minWidth: 0 }} disabled={busy || query.isFetching}>
    <div className={s.actions}>
      <strong role="status">{busy ? (previewOnly ? "영향 확인 중" : "저장 중") : query.isFetching ? "확인 중" : query.isError ? "조회 실패 · 이전 기록" : error ? (previewOnly ? "영향 확인 실패" : "저장 실패 · 이전 기록") :
        (saved ? "저장 완료 · " : "") + statusLabel[data.status]}</strong>
      <span className="small muted">Gateway 확인 {data.checked_at ? new Date(data.checked_at).toLocaleString("ko-KR") : "기록 없음"}</span>
      <button className="btn btn-small" onClick={() => { if (choose(group, selected)) void query.refetch(); }}>다시 조회</button>
    </div>
    {data.status === "not_configured" ? <p>플랫폼 서버에 Gateway 인증 파일을 연결하세요 (BYUL_RUNTIME_AUTH_FILE).</p> :
      <div className={s.layout}>
        <aside className="card card-pad stack">
          <h3>추론 접근 관리</h3>
          <div className={s.actions}>
            <button className="btn" aria-pressed={!group} onClick={() => choose(false)}>사용자 {data.users.length}</button>
            <button className="btn" aria-pressed={group} onClick={() => choose(true)}>그룹 {data.groups.length}</button>
          </div>
          <button className="btn" onClick={() => choose(group, "")}>{group ? "그룹" : "사용자"} 추가</button>
          <div className={s.members}>{ids.map((i, index) =>
            <button className="btn" key={i} aria-pressed={id === i} onClick={() => choose(group, i)}>{group ? groupLabel(data.groups[index], data) : i}</button>)}</div>
        </aside>
        <div className="stack">
          <Editor key={version} row={row} data={data} group={group} preview={preview} save={save} dirty={() => { setPreview(undefined); setSaved(false); setDirty(true); }} applied={applied} />
          {error && <p role="alert" style={{ color: "var(--error)" }}>{error}</p>}
        </div>
      </div>}
  </fieldset>;
}
