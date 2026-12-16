import type { components } from "../../api/schema";

export const rates = {
  requests_per_minute: "분당 요청 수", burst: "순간 요청 수", max_concurrent: "동시 요청 수",
  tokens_per_minute: "분당 토큰 수", token_burst: "순간 토큰 수",
};
type Schema = components["schemas"];
type Rate = Partial<Schema["RateLimit"]>;
export type Rules = Schema["AccessValues"];
export type Group = Schema["AccessGroup"];
export type User = Schema["AccessMember"];
export type Access = Schema["AccessSnapshot"];
type Write = Omit<Schema["AccessUpdate"], "users"> & {
  users: (Omit<Schema["AccessChange"], "revoke"> & { revoke?: boolean })[];
};

export function modelInput(names?: string[] | null) {
  if (!names?.length) return "";
  return names.some(name => /[,\r\n]/.test(name) || name.startsWith("[")) ? JSON.stringify(names) : names.join(", ");
}

export function change(data: Access, form: FormData, group: boolean, remove: boolean) {
  const text = (key: string) => String(form.get(key) ?? "").trim();
  const list = (key: string) => {
    if (!text(key)) return null;
    let items: string[];
    if (key === "allowed_models" && text(key).startsWith("[")) {
      const error = new Error('모델 이름에 쉼표가 있으면 ["model,a", "model-b"] 형식으로 입력하세요.');
      try { items = JSON.parse(text(key)); } catch { throw error; }
      if (!Array.isArray(items) || !items.length || items.some(v => typeof v !== "string" || !v || v.trim() !== v)) throw error;
    } else {
      items = text(key).split(",").map(v => v.trim());
    }
    if (items.some(v => !v) || new Set(items).size !== items.length) {
      throw new Error("쉼표로 구분한 각 항목을 중복 없이 입력하세요.");
    }
    return items;
  };
  const id = text("id");
  const users = data.users.map(({ effective, revoked, ...user }) => user);
  const body: Write = { revision: data.revision, groups: data.groups, users };
  if (remove) {
    if (group) body.groups = data.groups.filter(g => g.group_id !== id);
    else body.users = users.filter(u => u.principal_id !== id);
    return body;
  }
  function rate(prefix = "") {
    const limit: Rate = {};
    for (const key of Object.keys(rates) as (keyof Rate)[]) {
      if (text(prefix + key)) limit[key] = Number(text(prefix + key));
    }
    if (!Object.keys(limit).length) return null;
    const target = prefix ? "그룹 합산" : "사용자별";
    if (!limit.requests_per_minute || !limit.burst) {
      throw new Error(target + " 한도를 지정하려면 분당 요청 수와 순간 요청 수를 함께 입력하세요.");
    }
    if (limit.token_burst && !limit.tokens_per_minute) throw new Error(target + " 분당 토큰 수도 입력하세요.");
    return { ...limit, requests_per_minute: limit.requests_per_minute, burst: limit.burst };
  }
  const rules: Rules = {
    roles: list("roles"), allowed_models: list("allowed_models"),
    allowed_tools: form.has("deny") ? [] : list("allowed_tools"),
    max_output_tokens: Number(text("max_output_tokens")) || null,
    service_class: (text("service_class") || null) as Rules["service_class"],
    rate_limit: rate(),
  };
  if (!group && !rules.roles && !text("group_id")) throw new Error("역할을 입력하거나 소속 그룹을 선택하세요.");
  if (rules.roles?.some(role => !/^[a-z][a-z0-9_-]{0,63}$/.test(role))) {
    throw new Error("역할은 영문 소문자로 시작하고 소문자, 숫자, -, _만 사용해 64자 이내로 입력하세요.");
  }
  if (group) {
    if (!rules.roles) throw new Error("그룹 역할을 입력하세요.");
    const item = { group_id: id, ...rules, roles: rules.roles, shared_rate_limit: rate("shared_") };
    body.groups = data.groups.some(g => g.group_id === id)
      ? data.groups.map(g => g.group_id === id ? item : g) : [...data.groups, item];
  } else {
    const user = {
      principal_id: id, group_id: text("group_id") || null, disabled: form.has("disabled"), ...rules,
      ...(form.has("revoke") ? { revoke: true } : text("token") ? { token: text("token") } : {}),
    };
    body.users = users.some(u => u.principal_id === id)
      ? users.map(u => u.principal_id === id ? user : u) : [...users, user];
  }
  return body;
}
