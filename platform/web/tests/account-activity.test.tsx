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

afterEach(() => __setAuthForTest({ status: "loading" }));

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
