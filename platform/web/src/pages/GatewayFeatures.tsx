import { FieldMessages, getIn, ListField, NumberField, TextField, type FormCtx } from "../components/Form";
import p from "./pages.module.css";

const gatewayPath = "/runtime/gateway";
const path = gatewayPath + "/field_opening";
const tools = path + "/tools";
const output = path + "/structured_output";

export function GatewayFeatures({ ctx }: { ctx: FormCtx }) {
  const read = (key: string) => getIn(ctx.doc, key);
  const gateway = read(gatewayPath) as Record<string, unknown>;
  const profile = gateway.profile ?? "default";
  const opening = gateway.field_opening;
  const toolOn = read(tools + "/enabled") === true;
  const outputOn = read(output + "/enabled") === true;
  if (profile !== "default" && profile !== "agent" || profile === "agent" && !opening) {
    return <p role="alert">기존 프로필({String(profile)})은 여기서 수정할 수 없습니다. 운영 정책에서 명시적으로 두 기능을 설정하세요.</p>;
  }
  function change(key: string, value: string | boolean) {
    const initial = { tools: { enabled: false }, structured_output: { enabled: false } };
    if (key === "profile") {
      ctx.set(gatewayPath, { ...gateway, profile: value, field_opening: opening ?? initial });
    } else if (opening) {
      ctx.set(path + "/" + key, { enabled: value });
    } else {
      ctx.set(path, { ...initial, [key]: { enabled: value } });
    }
  }
  const names = (read(tools + "/allowed_tool_names") ?? []) as string[];
  const roles = (read(tools + "/tool_roles") ?? {}) as Record<string, string[]>;
  const mapped = Object.keys(roles).length > 0;
  const toolRoles: FormCtx = { ...ctx, set: (key, value) => {
    const name = key.slice((tools + "/tool_roles/").length);
    ctx.set(tools + "/tool_roles", { ...roles, [name]: value });
  } };
  const registered = read(output + "/mode") === "registered";
  const optionalLists: FormCtx = { ...ctx, set: (key, value) => ctx.set(key, Array.isArray(value) && !value.length ? undefined : value) };
  return <div className="stack" data-field-path={path}>
    <strong>도구 호출과 구조화 출력</strong>
    <div className="small muted">환경의 배치 설정에서 Gateway 정책 스키마 1.3을 선택하세요. 저장 후 승인과 배포가 필요합니다. 두 기능은 기본 텍스트 전용 검증 범위에서 제외됩니다. 허용을 해제하면 해당 기능의 세부 입력이 초기화됩니다. 선택 항목을 비워 두면 Gateway 기본값을 사용합니다.</div>
    <label>집행 프로필
      <select className="select" value={profile} onChange={e => change("profile", e.target.value)}>
        <option value="default">기본 (default)</option><option value="agent">에이전트 (agent)</option>
      </select>
    </label>
    {!!opening && !toolOn && !outputOn && <button type="button" className="btn" onClick={() => {
      const { field_opening: _opening, profile: _profile, ...base } = gateway;
      ctx.set(gatewayPath, base);
    }}>도구·구조화 출력 설정을 제거하고 기본 프로필로 복귀</button>}
    <FieldMessages ctx={ctx} path={gatewayPath + "/profile"} />
    {toolOn !== outputOn && <span role="status" className={p.fieldWarn}>한 기능만 허용한 조합은 미검증 상태입니다.</span>}
    <label><input type="checkbox" checked={toolOn} onChange={e => change("tools", e.target.checked)} /> 도구 호출 허용</label>
    {toolOn && <div className={p.formGrid}>
      <ListField ctx={ctx} path={tools + "/allowed_tool_names"} label="허용 도구 이름" required />
      <TextField ctx={ctx} path={tools + "/required_role"} label="도구 호출 공통 역할" optional />
      <NumberField ctx={ctx} path={tools + "/max_tools"} label="최대 도구 수" optional />
      <NumberField ctx={ctx} path={tools + "/max_tool_definition_bytes"} label="개별 도구 정의 상한 (바이트)" optional />
      <NumberField ctx={ctx} path={tools + "/max_total_definition_bytes"} label="전체 도구 정의 상한 (바이트)" optional />
      <ListField ctx={optionalLists} path={tools + "/tool_choice"} label="선택 방식 (none, named, required, auto)" />
      <label><input type="checkbox" checked={read(tools + "/parallel_tool_calls") !== false} onChange={e => ctx.set(tools + "/parallel_tool_calls", e.target.checked)} /> 병렬 도구 호출 허용</label>
      <label><input type="checkbox" checked={mapped} disabled={!mapped && !names.length} onChange={e => ctx.set(tools + "/tool_roles", e.target.checked ? Object.fromEntries(names.map(n => [n, []])) : undefined)} /> 도구별 추가 역할 지정</label>
      {mapped && [...new Set(names)].map(n => /^[A-Za-z0-9_-]{1,64}$/.test(n) && <ListField key={n} ctx={toolRoles} path={tools + "/tool_roles/" + n} label={n + " 추가 역할"} required />)}
      {mapped && Object.keys(roles).some(n => !names.includes(n)) && <button type="button" className="btn" onClick={() => ctx.set(tools + "/tool_roles", names.length ? Object.fromEntries(names.map(n => [n, Object.hasOwn(roles, n) ? roles[n] : []])) : undefined)}>목록에서 빠진 도구의 역할 삭제</button>}
    </div>}
    <label><input type="checkbox" checked={outputOn} onChange={e => change("structured_output", e.target.checked)} /> 구조화 출력 허용</label>
    {outputOn && <div className={p.formGrid}>
      <TextField ctx={ctx} path={output + "/required_role"} label="구조화 출력 역할" optional />
      <label>스키마 검증 방식
        <select className="select" value={registered ? "registered" : "limits"} onChange={e => ctx.set(output, { ...read(output) as Record<string, unknown>, mode: e.target.value, registered_sha256: undefined })}>
          <option value="limits">크기와 구조 제한</option><option value="registered">등록한 SHA-256만 허용</option>
        </select>
      </label>
      {registered && <ListField ctx={ctx} path={output + "/registered_sha256"} label="등록 스키마 SHA-256" required />}
      <NumberField ctx={ctx} path={output + "/limits/max_schema_bytes"} label="최대 스키마 바이트" optional />
      <NumberField ctx={ctx} path={output + "/limits/max_depth"} label="최대 중첩 깊이" optional />
      <NumberField ctx={ctx} path={output + "/limits/max_properties"} label="최대 속성 수" optional />
      <NumberField ctx={ctx} path={output + "/limits/max_enum_items"} label="최대 열거값 수" optional />
      <ListField ctx={optionalLists} path={output + "/limits/allowed_keywords"} label="허용 스키마 키워드" />
    </div>}
    <FieldMessages ctx={ctx} path={path} />
  </div>;
}
