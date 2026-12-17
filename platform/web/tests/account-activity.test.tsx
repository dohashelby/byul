import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { __setAuthForTest } from "../src/api/auth";
import { AccountActivityPanel } from "../src/pages/runtime/AccountActivityPanel";
import { mockApi, renderAt } from "./helpers";

function role(name: "viewer" | "evidence_exporter") {
  __setAuthForTest({ status: "signed_in", user: {
    id: "signed-in-viewer", role: name, default_password: false, must_change: false, password_change_required: false,
  } });
}

const end = "2026-12-15T11:01:00Z";
const activity = {
  start_at: "2026-12-15T10:01:00Z", end_at: end, truncated: true,
  buckets: [
    { minute: "2026-12-15T11:00:00Z", principal_id: "request-account", group_id: "team-a", requests: 5,
      allowed: 4, denied: 1, token_samples: 2, prompt_tokens: 9, completion_tokens: 0 },
    { minute: "2026-12-15T11:01:00Z", principal_id: null, requests: 1,
      allowed: 1, denied: 0, token_samples: 0, prompt_tokens: 0, completion_tokens: 0 },
  ],
};

afterEach(() => { vi.unstubAllGlobals(); __setAuthForTest({ status: "loading" }); });

describe("계정별 요청 사용량", () => {
  it("표본 없는 토큰과 측정값 0을 구분하고 30·60분을 전환한다", async () => {
    role("evidence_exporter");
    const calls = vi.fn(async (url: string) => new Response(JSON.stringify(url.endsWith("minutes=30")
      ? { ...activity, start_at: "2026-12-15T10:31:00Z", buckets: [] } : activity)));
    vi.stubGlobal("fetch", calls);
    renderAt("/", "*", <AccountActivityPanel />);
    const account = await screen.findByRole("row", { name: /request-account/ });
    expect(within(account).getByText("0")).toBeTruthy();
    expect(within(account).getByText("2건")).toBeTruthy();
    const unknown = screen.getByRole("row", { name: /인증 계정 미확인/ });
    expect(within(unknown).getAllByText("–")).toHaveLength(2);
    expect(screen.getByText(/확인된 최소값/)).toBeTruthy();
    expect(screen.queryByText("signed-in-viewer")).toBeNull();
    fireEvent.change(screen.getByLabelText("요청 당시 그룹"), { target: { value: "team-a" } });
    expect(screen.queryByRole("row", { name: /인증 계정 미확인/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("요청 당시 그룹"), { target: { value: "" } });
    expect(screen.queryByRole("row", { name: /request-account/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("조회 기간"), { target: { value: "30" } });
    expect(await screen.findByText("조회 범위에서 확인한 계정 기록이 없습니다.")).toBeTruthy();
    expect(calls.mock.calls.some(([url]) => url.endsWith("minutes=30"))).toBe(true);
  });

  it("일반 조회자는 계정 목록을 요청하지 않는다", () => {
    role("viewer");
    const calls = mockApi({ "/api/runtime/account-activity?minutes=60": activity });
    renderAt("/", "*", <AccountActivityPanel />);
    expect(screen.queryByLabelText("계정별 요청 사용량")).toBeNull();
    expect(calls).toHaveLength(0);
  });
});

it("선택 그룹 내려받기 전에 다시 인가하고 거부 시 저장하지 않는다", async () => {
  role("evidence_exporter");
  const calls = vi.fn().mockResolvedValueOnce(new Response(JSON.stringify(activity)))
    .mockResolvedValueOnce(new Response("{}", { status: 403 }));
  vi.stubGlobal("fetch", calls);
  const createObjectURL = vi.fn();
  vi.stubGlobal("URL", class extends URL { static createObjectURL = createObjectURL; });
  renderAt("/", "*", <AccountActivityPanel />);
  const group = await screen.findByLabelText("요청 당시 그룹");
  expect(screen.queryByText("그룹 집계 내려받기")).toBeNull();
  fireEvent.change(group, { target: { value: "" } });
  expect(screen.queryByText("그룹 집계 내려받기")).toBeNull();
  fireEvent.change(group, { target: { value: "team-a" } });
  fireEvent.click(screen.getByText("그룹 집계 내려받기"));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(calls).toHaveBeenCalledTimes(2);
  expect(createObjectURL).not.toHaveBeenCalled();
});

it("부분 집계 파일에서 다른 그룹·추가 필드를 제외하고 미확인 토큰을 구분한다", async () => {
  role("evidence_exporter");
  const data = { ...activity, buckets: [
    { ...activity.buckets[0], token_samples: 0, prompt_tokens: 0, extra: "private" },
    { ...activity.buckets[0], group_id: "team-b" },
  ] };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(data))));
  const create = vi.fn((_file: Blob | MediaSource) => "blob:activity");
  vi.stubGlobal("URL", class extends URL { static createObjectURL = create; static revokeObjectURL = vi.fn(); });
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  try {
    renderAt("/", "*", <AccountActivityPanel />);
    fireEvent.change(await screen.findByLabelText("요청 당시 그룹"), { target: { value: "team-a" } });
    fireEvent.click(screen.getByText("그룹 집계 내려받기"));
    await vi.waitFor(() => expect(click).toHaveBeenCalledOnce());
    expect((click.mock.instances[0] as HTMLAnchorElement).download).toBe("group-activity-partial.json");
    const blob = create.mock.calls[0][0] as Blob;
    const json = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = reject;
      reader.readAsText(blob);
    });
    expect(json).not.toMatch(/team-b|private/);
    expect(JSON.parse(json)).toMatchObject({ truncated: true, group_id: "team-a",
      buckets: [{ prompt_tokens: null, completion_tokens: null, missing_token_samples: 4 }] });
  } finally {
    click.mockRestore();
  }
});
