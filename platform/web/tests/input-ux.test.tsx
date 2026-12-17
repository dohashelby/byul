import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import type { InputCatalog, PolicyDoc, PolicyInputPreview } from "../src/api/types";
import { InputIssueSummary } from "../src/components/InputEditor";
import { TextField } from "../src/components/Form";
import { Segmented } from "../src/components/Choice";
import { hasConfirmedAnswer, inputIssueGroup } from "../src/lib/inputUx";
import { EnvironmentEditorPage, PolicyEditorPage } from "../src/pages/DocumentsPage";
import { PolicyForm, newEnvironment, newPolicy } from "../src/pages/forms";
import { mockApi, renderAt } from "./helpers";

const catalog: InputCatalog = { pack: { id: "PACK-BASELINE", revision: 34 }, available: false, reason: "Pack 34 준비 미완료", versions: [], bindings: [], parameters: {}, fixed_values: {}, limitations: [] };
function policy(): PolicyDoc {
  return { ...newPolicy(), policy_id: "ux-policy", target_ref: "demo-target", validity: { valid_from: "2026-11-12T00:00:00Z", valid_until: null }, verification: { ...newPolicy().verification, pack: { id: "PACK-BASELINE", revision: 34 } },
    runtime: { ...newPolicy().runtime, gateway: { ...newPolicy().runtime.gateway, allowed_models: ["demo-model"] } },
    framework_values: { catalog_version: "byul-framework-input/0.1", framework_checklist_sha256: null,
      requirements: {}, approval_terms: { decision: "adopted", scope: "시험 환경", conditions: null } } };
}
const meta = { doc_id: "ux-policy", revision: 1, status: "DRAFT", sha256: "a".repeat(64), label: "1", saved_at: "2026-11-12T00:00:00Z" };
function routes(doc = policy(), preview?: Partial<PolicyInputPreview>) {
  return { "/api/inputs/catalog": catalog, "/api/environments": { items: [] },
    "/api/policies/ux-policy/revisions": { items: [meta] },
    "/api/policies/ux-policy/revisions/1": { meta, document: doc },
    "/api/inputs/policy-preview": { document: doc, errors: [], warnings: [], gaps: [], connected: [], pack_available: false, engine_executed: false, ...preview },
  };
}

describe("input UX boundaries", () => {
  it("checks identifiers and the engine before posting a new environment", async () => {
    const calls = mockApi(routes());
    renderAt("/environments/new", "/environments/new", <EnvironmentEditorPage />);
    const id = screen.getByLabelText("환경 ID");
    fireEvent.change(id, { target: { value: "잘못된 ID" } });
    fireEvent.click(screen.getByRole("button", { name: "초안 저장" }));
    const summary = screen.getByRole("alert", { name: "입력 내용을 확인해 주세요" });
    expect(within(summary).getAllByRole("button")).toHaveLength(3);
    fireEvent.click(within(summary).getByRole("button", { name: /환경 ID/ }));
    expect(document.activeElement).toBe(id);
    expect(id.getAttribute("aria-invalid")).toBe("true");
    fireEvent.change(id, { target: { value: "prod" } });
    expect(within(summary).getAllByRole("button")).toHaveLength(2);
    expect(id.getAttribute("aria-invalid")).toBeNull();
    expect(calls.some(({ method, url }) => method === "POST" && url === "/api/environments")).toBe(false);
  });

  it("preserves environment changes after rejection and saves the corrected revision", async () => {
    const doc = newEnvironment();
    doc.environment_id = "prod";
    doc.target.target_ref = "original";
    doc.target.engine.name = "vllm";
    const first = { ...meta, doc_id: "prod" };
    mockApi({ ...routes(), "/api/environments/prod/revisions": { items: [first] },
      "/api/environments/prod/revisions/1": { meta: first, document: doc } });
    const fallback = globalThis.fetch;
    const attempts: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) !== "/api/environments" || init?.method !== "POST") return fallback(input, init);
      const submitted = JSON.parse(String(init.body));
      attempts.push(submitted.target.target_ref);
      if (attempts.length === 1) return new Response(JSON.stringify({ code: "SCHEMA_INVALID",
        errors: [{ path: "/target/target_ref", message: "대상 ID를 다시 확인하세요." }] }), { status: 422 });
      return new Response(JSON.stringify({ saved: { meta: { ...first, revision: 2 },
        document: { ...submitted, revision: 2 } }, warnings: [] }), { status: 201 });
    }));
    renderAt("/environments/prod", "/environments/:id", <EnvironmentEditorPage />);
    const input = await screen.findByDisplayValue("original") as HTMLInputElement;
    const save = screen.getByRole("button", { name: "초안 저장" });
    fireEvent.change(input, { target: { value: "edited" } });
    fireEvent.click(save);
    await screen.findByText("저장 실패 · 입력 확인 필요");
    expect(input.value).toBe("edited");
    expect(input.getAttribute("aria-invalid")).toBe("true");
    fireEvent.change(input, { target: { value: "corrected" } });
    fireEvent.click(save);
    await screen.findByText("저장 완료 · Rev. 2");
    expect(attempts).toEqual(["edited", "corrected"]);
    expect(input.value).toBe("corrected");
  });

  it("does not display schema errors on untouched policy fields", async () => {
    const doc = newPolicy();
    doc.policy_id = "demo";
    doc.target_ref = "prod";
    doc.validity.valid_from = "2026-12-13T00:00:00Z";
    mockApi(routes(doc, { errors: [{ path: "/runtime/gateway/allowed_models", message: "[] should be non-empty" }] }));
    renderAt("/", "/", <PolicyForm doc={doc} setDoc={() => {}} isNew issues={[]} warnings={[]} />);
    await screen.findByText("0개 카드값 연결");
    expect(screen.queryByText(/should be non-empty|does not match/)).toBeNull();
    expect(screen.getByLabelText("허용 모델").closest("section")?.id).toBe("pol-basic");
  });

  beforeEach(() => __setAuthForTest({ status: "disabled" }));
  afterEach(() => __setAuthForTest({ status: "loading" }));

  it.each(["viewer", "evidence_exporter", "runtime_operator"] as const)("keeps policy editing read-only for %s", async (role) => {
    __setAuthForTest({ status: "signed_in", user: {
      id: "test-user", role, default_password: false, must_change: false, password_change_required: false,
    } });
    const calls = mockApi(routes());
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    const field = await screen.findByDisplayValue("ux-policy");
    expect(field.closest("fieldset")?.disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "정책 승인하기" })).toBeNull();
    expect(screen.queryByRole("button", { name: "정책 묶음 내보내기" })).toBeNull();
    expect(calls.some(({ url, method }) => method === "POST" && url.includes("policy-preview"))).toBe(false);
  });
  it("keeps unknown answers incomplete while recognizing explicit false and empty lists", () => {
    expect(hasConfirmedAnswer(null)).toBe(false);
    expect(hasConfirmedAnswer({ torch: null })).toBe(false);
    expect(hasConfirmedAnswer(["a", null])).toBe(false);
    expect(hasConfirmedAnswer(false)).toBe(true);
    expect(hasConfirmedAnswer([])).toBe(true);
    expect(hasConfirmedAnswer(0)).toBe(true);
  });

  it("opens a collapsed error location and focuses its field without changing its value", () => {
    const issue = { path: "/target/engine/version", message: "판본을 확인하세요." };
    renderAt("/", "/", <><InputIssueSummary issues={[issue]} /><details><summary>엔진 입력</summary>
      <TextField ctx={{ doc: { target: { engine: { version: "preserved" } } }, set: vi.fn(), issues: [issue], warnings: [] }} path={issue.path} label="엔진 판본" />
    </details></>);
    const field = screen.getByLabelText("엔진 판본") as HTMLInputElement;
    expect(field.closest("details")!.open).toBe(false);
    fireEvent.click(within(screen.getByRole("alert", { name: "입력 내용을 확인해 주세요" })).getByRole("button"));
    expect(field.closest("details")!.open).toBe(true);
    expect(document.activeElement).toBe(field);
    expect(field.value).toBe("preserved");
    expect(field.getAttribute("aria-invalid")).toBe("true");
  });

  it("supports arrow keys, Home and End in segmented radio controls", () => {
    function Harness() { const [value, setValue] = useState<unknown>(); return <Segmented label="확인 상태" value={value} onChange={setValue} options={[{ value: true, label: "예" }, { value: false, label: "아니오" }, { value: null, label: "모름" }]} />; }
    renderAt("/", "/", <Harness />);
    const yes = screen.getByRole("radio", { name: "예" });
    fireEvent.keyDown(yes, { key: "ArrowRight" });
    const no = screen.getByRole("radio", { name: "아니오" });
    expect(no.getAttribute("aria-checked")).toBe("true");
    expect(document.activeElement).toBe(no);
    fireEvent.keyDown(no, { key: "End" });
    expect(screen.getByRole("radio", { name: "모름" }).getAttribute("aria-checked")).toBe("true");
    fireEvent.keyDown(screen.getByRole("radio", { name: "모름" }), { key: "Home" });
    expect(yes.getAttribute("aria-checked")).toBe("true");
  });

  it("separates customer work from generated sensor references", async () => {
    const gaps = [{ path: "/verification/values/REQ-15/sensor_target_sha256", message: "준비 값이 없습니다." },
      { path: "/environment_ref", message: "연결할 환경을 선택하세요." },
      { path: "/framework_values/requirements/5.1/values/allowed_return", message: "현재 검증에 연결되지 않음" }];
    expect(gaps.map(inputIssueGroup)).toEqual(["system", "customer", "connection"]);
    mockApi(routes(policy(), { gaps }));
    renderAt("/", "/", <PolicyForm doc={policy()} setDoc={() => {}} issues={[]} warnings={[]} isNew />);
    const system = await screen.findByText("시스템 준비·수집에서 확보할 내용");
    expect(system.closest("details")?.textContent).toContain("고객이 직접 만들어 입력할 항목이 아닙니다");
    expect(screen.getByText("입력에서 확인할 내용").closest("details")?.textContent).not.toContain("sensor_target_sha256");
  });

  it("does not count measurement-pending numbers as a completed policy card", async () => {
    const doc = { ...policy(), framework_values: { catalog_version: "byul-framework-input/0.1", framework_checklist_sha256: null,
      requirements: { "5.6": { decision: "change", values: { acceptance: "bounded" }, numbers: { max_inference_rate: { value: null, unit: "%", scope: "공격자 관측 범위별", condition: null, status: "after_measurement" } }, basis: null, note: null } },
      approval_terms: { decision: null, scope: null, conditions: null } } } as unknown as PolicyDoc;
    mockApi(routes(doc));
    renderAt("/", "/", <PolicyForm doc={doc} setDoc={() => {}} issues={[]} warnings={[]} isNew />);
    expect(screen.getByText("측정 후 결정할 수치가 있습니다")).toBeTruthy();
    expect(screen.getAllByText("입력 확정 0/35").length).toBeGreaterThan(0);
  });

  it("blocks saving an invalid JSON buffer instead of silently saving the previous value", async () => {
    const calls = mockApi(routes());
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    await screen.findByDisplayValue("ux-policy");
    fireEvent.click(screen.getByRole("link", { name: "고급(JSON)" }));
    expect(document.getElementById("pol-advanced")?.hasAttribute("open")).toBe(true);
    const json = screen.getByLabelText(/점검별 정책 값/);
    fireEvent.change(json, { target: { value: "{" } });
    const save = screen.getByRole("button", { name: "초안 저장" }) as HTMLButtonElement;
    await waitFor(() => expect(save.disabled).toBe(true));
    fireEvent.click(save);
    expect(calls.some((call) => call.method === "POST" && call.url === "/api/policies")).toBe(false);
    expect((json as HTMLTextAreaElement).value).toBe("{");
    expect(screen.getByRole("textbox", { name: "점검별 정책 값 (check_id → 값)" })).toBe(json);
    fireEvent.change(json, { target: { value: "{}" } });
    await waitFor(() => expect(save.disabled).toBe(false));
  });

  it("shows the stored revision after reopening without claiming unsaved input", async () => {
    mockApi(routes());
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    await screen.findByDisplayValue("ux-policy");
    expect(await screen.findByText("저장 완료 · Rev. 1")).toBeTruthy();
    expect(screen.queryByText("아직 저장하지 않음")).toBeNull();
    expect(screen.queryByText("미저장 변경 있음")).toBeNull();
  });

  it("blocks draft submission when a required policy field is blank", async () => {
    const calls = mockApi(routes());
    renderAt("/policies/new", "/policies/new", <PolicyEditorPage />);
    fireEvent.click(screen.getByRole("button", { name: "초안 저장" }));
    const issues = await screen.findByRole("alert", { name: "입력 내용을 확인해 주세요" });
    expect(calls.some(({ url, method }) => url === "/api/inputs/policy-preview" && method === "POST")).toBe(false);
    expect(issues.textContent).toContain("정책 ID");
    expect(calls.some(({ url, method }) => url === "/api/policies" && method === "POST")).toBe(false);
  });

  it("shows a recoverable load failure instead of leaving the editor loading forever", async () => {
    mockApi(routes());
    const fallback = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => String(input) === "/api/policies/ux-policy/revisions/1"
      ? Promise.resolve(new Response(JSON.stringify({ code: "UNAVAILABLE", message: "연결 실패" }), { status: 503 })) : fallback(input, init)));
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    expect(await screen.findByRole("button", { name: "다시 불러오기" })).toBeTruthy();
    expect(screen.getByText(/저장된 입력을 불러오지 못했습니다/)).toBeTruthy();
  });

  it("preserves edits after a failed save and links the error to the actual control", async () => {
    mockApi(routes());
    const fallback = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => String(input) === "/api/policies" && init?.method === "POST"
      ? Promise.resolve(new Response(JSON.stringify({ code: "SCHEMA_INVALID", errors: [{ path: "/target_ref", message: "대상을 다시 확인하세요." }] }), { status: 422 })) : fallback(input, init)));
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    await screen.findByDisplayValue("ux-policy");
    const target = screen.getByLabelText(/^서비스 ID/) as HTMLInputElement;
    fireEvent.change(target, { target: { value: "edited-target" } });
    expect(screen.getByText("미저장 변경 있음")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "초안 저장" }));
    await screen.findByText("저장 실패 · 입력 확인 필요");
    expect(target.value).toBe("edited-target");
    fireEvent.click(within(screen.getByRole("alert", { name: "입력 내용을 확인해 주세요" })).getByRole("button"));
    expect(document.activeElement).toBe(target);
  });

  it("확정 API의 실제 거부 코드에만 초안 유지 안내를 표시한다", async () => {
    mockApi(routes(policy()));
    const fallback = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "/api/policies/ux-policy/confirm") {
        expect(JSON.parse(String(init?.body)).allow_unverified_update).toBe(false);
        return Response.json({ code: "UPDATE_VERIFICATION_FAIL", errors: [] }, {status: 409});
      }
      return fallback(input, init);
    }));
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    fireEvent.click(await screen.findByRole("button", { name: "정책 승인하기" }));
    await screen.findByText("승인 거부 · 정책 초안 유지");
    expect(screen.getByText("HTTP 409 · UPDATE_VERIFICATION_FAIL")).toBeTruthy();
    expect(screen.queryByText(/Rev\. 2 승인됨/)).toBeNull();
  });

  it("keeps the confirmed revision saved after approval metadata changes", async () => {
    const draft = policy();
    const confirmedMeta = { ...meta, revision: 2, status: "CONFIRMED" };
    const approved = { ...draft, status: "CONFIRMED", approval: { approval_ref: "fixture-approval", approved_by: "fixture-approver" } };
    const api = routes(draft);
    mockApi({ ...api, "/api/policies/ux-policy/revisions/2": { meta: confirmedMeta, document: approved } });
    const fallback = globalThis.fetch;
    let confirmed = false;
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "/api/policies/ux-policy/confirm") {
        confirmed = true;
        return Response.json({ saved: { meta: confirmedMeta, document: approved }, warnings: [] });
      }
      if (confirmed && String(input) === "/api/policies/ux-policy/revisions") {
        return Response.json({ items: [meta, confirmedMeta] });
      }
      return fallback(input, init);
    }));
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    fireEvent.click(await screen.findByRole("button", { name: "정책 승인하기" }));
    await screen.findByText(/Rev\. 2 승인됨/);
    expect(screen.getByText("저장 완료 · Rev. 2")).toBeTruthy();
    expect((screen.getByRole("combobox", { name: "묶음 정책 버전" }) as HTMLSelectElement).value).toBe("2");
    expect(screen.queryByText("미저장 변경 있음")).toBeNull();
    fireEvent.change(screen.getByLabelText(/^서비스 ID/), { target: { value: "changed-after-approving" } });
    expect(screen.getByText("미저장 변경 있음")).toBeTruthy();
  });

  it("shows draft-save warnings after navigation without marking the save as failed", async () => {
    const draft = policy();
    const warnings = [{ path: "/environment_ref", message: "환경 판본을 연결하세요." }];
    mockApi({ ...routes(draft), "/api/policies": { saved: { meta, document: draft }, warnings } });
    renderAt("/policies/new", "/policies/*", <Routes>
      <Route path="new" element={<PolicyEditorPage key="new" />} />
      <Route path=":id" element={<PolicyEditorPage key="saved" />} />
    </Routes>);
    fireEvent.change(await screen.findByLabelText(/^서비스 ID/), { target: { value: draft.target_ref } });
    fireEvent.change(screen.getByLabelText(/정책 ID/), { target: { value: draft.policy_id } });
    fireEvent.change(screen.getByLabelText(/허용 모델/), { target: { value: "demo-model" } });
    fireEvent.change(screen.getByLabelText(/유효 시작/), { target: { value: "2026-11-12T00:00" } });
    fireEvent.change(screen.getByLabelText("승인 범위"), { target: { value: "시험 환경" } });
    fireEvent.click(screen.getByRole("radio", { name: "채택" }));
    fireEvent.click(screen.getByRole("button", { name: "초안 저장" }));
    await waitFor(() => {
      expect(screen.getByText("정책 편집")).toBeTruthy();
      expect(screen.getByText("저장 후 확인할 내용")).toBeTruthy();
      expect(screen.getByText("저장 완료 · Rev. 1")).toBeTruthy();
    });
    expect(screen.queryByText("저장 전 확인 필요")).toBeNull();
    expect(screen.queryByRole("alert", { name: "입력 내용을 확인해 주세요" })).toBeNull();
  });

  it("locks fields during save and clears the dirty state only after the server confirms", async () => {
    mockApi(routes());
    const fallback = globalThis.fetch;
    let finish: (response: Response) => void = () => {};
    let submitted = policy();
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) !== "/api/policies" || init?.method !== "POST") return fallback(input, init);
      submitted = JSON.parse(String(init.body));
      return new Promise<Response>((resolve) => { finish = resolve; });
    }));
    renderAt("/policies/ux-policy", "/policies/:id", <PolicyEditorPage />);
    await screen.findByDisplayValue("ux-policy");
    fireEvent.change(screen.getByLabelText(/^서비스 ID/), { target: { value: "edited-target" } });
    const unload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "초안 저장" }));
    await waitFor(() => expect(screen.getByRole("group", { name: "정책 입력" }).hasAttribute("disabled")).toBe(true));
    expect(submitted).not.toHaveProperty("approval");
    finish(new Response(JSON.stringify({ saved: { meta: { ...meta, revision: 2 }, document: { ...submitted, approval: null } }, warnings: [] }), { status: 201 }));
    await screen.findByText("저장 완료 · Rev. 2");
    expect((screen.getByLabelText(/^서비스 ID/) as HTMLInputElement).value).toBe("edited-target");
    expect(screen.queryByText("미저장 변경 있음")).toBeNull();
    const savedUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(savedUnload);
    expect(savedUnload.defaultPrevented).toBe(false);
  });
});
