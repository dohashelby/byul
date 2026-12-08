import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MeasurementPanel } from "../src/pages/MeasurementPanel";
import { renderAt } from "./helpers";

const SETTINGS = { available: true, can_execute: true, unavailable_reason: null, instance_type: "g6.2xlarge",
  hourly_usd: "0.9776", expected_hours: "3", estimated_usd: "2.94", budget_usd: "6", last_dispatch: null };

function api(settings: Record<string, unknown> = SETTINGS) {
  const posts: unknown[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) !== "/api/update/measurement") return new Response("{}", { status: 404 });
    if ((init?.method ?? "GET") === "POST") {
      posts.push(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify({ request_id: "MEAS-" + "a".repeat(32), requested_at: "2026-12-01T09:00:00Z",
        estimated_usd: "2.94", workflow: "campaign-measure.yml", ref: "main" }), { status: 202 });
    }
    return new Response(JSON.stringify(settings), { status: 200 });
  }));
  return posts;
}

describe("AWS 실측 실행", () => {
  it("비용을 보여 주고 확인한 뒤에만 그 비용으로 요청한다", async () => {
    const posts = api();
    renderAt("/", "/", <MeasurementPanel />);
    expect(await screen.findByText(/추정 \$2\.94 \(예산 \$6\)/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "실측 실행" }));
    expect(posts).toEqual([]);
    expect(screen.getByRole("alertdialog", { name: "실측 비용 확인" }).textContent).toContain("$2.94");
    fireEvent.click(screen.getByRole("button", { name: "비용 확인, 실측 시작" }));
    await waitFor(() => expect(posts).toEqual([{ confirmed_estimate_usd: "2.94" }]));
    expect(await screen.findByRole("status")).toBeTruthy();
  });

  it("취소하면 요청하지 않는다", async () => {
    const posts = api();
    renderAt("/", "/", <MeasurementPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "실측 실행" }));
    fireEvent.click(screen.getByRole("button", { name: "취소" }));
    expect(posts).toEqual([]);
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("설정이 없으면 이유를 보이고 버튼을 막는다", async () => {
    api({ ...SETTINGS, available: false, unavailable_reason: "워크플로 실행 토큰이 설정되지 않았습니다", estimated_usd: null });
    renderAt("/", "/", <MeasurementPanel />);
    expect(await screen.findByText("워크플로 실행 토큰이 설정되지 않았습니다")).toBeTruthy();
    expect((screen.getByRole("button", { name: "실측 실행" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
