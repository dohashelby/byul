import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { DashboardPage } from "../src/pages/DashboardPage";
import { EventsPage } from "../src/pages/EventsPage";
import { useAuth, __setAuthForTest } from "../src/api/auth";
import { renderAt, SOURCE } from "./helpers";

const raw = Object.values(import.meta.glob("../../../contracts/examples/runtime-events.jsonl", { eager: true, query: "?raw", import: "default" }))[0] as string;
const fixture = raw.trim().split("\n").map((line) => JSON.parse(line)).find((event) => event.source === "tetragon");
const base = {
  "/api/overview": { status: null, requests: null, open_revalidation: 0 },
  "/api/runtime/requests": { items: [], source: SOURCE, invalid: [] },
  "/api/runtime/events": { items: [fixture], source: SOURCE, invalid: [] },
  "/api/runtime/gpu-status": { item: null, source: SOURCE },
  "/api/environments": { items: [], invalid: [], source: SOURCE },
};
const response = (payload: unknown, status = 200) => new Response(JSON.stringify(payload), { status });

it("10-second default polls four dashboard endpoints, off stops local timers, manual refresh still works", async () => {
  vi.useFakeTimers();
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input);
    calls.push(path);
    return response(base[path as keyof typeof base]);
  }));
  const count = () => ["/api/overview", "/api/runtime/requests", "/api/runtime/events", "/api/runtime/gpu-status"].map((url) => calls.filter((c) => c === url).length);
  try {
    renderAt("/runtime/overview", "/runtime/overview", <DashboardPage />);
    await act(async () => { await vi.advanceTimersByTimeAsync(9900); });
    expect(count()).toEqual([1, 1, 1, 1]);
    expect((screen.getByRole("combobox", { name: "자동 갱신" }) as HTMLSelectElement).value).toBe("10000");
    await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    expect(count()).toEqual([2, 2, 2, 2]);
    fireEvent.change(screen.getByRole("combobox", { name: "자동 갱신" }), { target: { value: "0" } });
    await act(async () => { await vi.advanceTimersByTimeAsync(31000); });
    expect(count()).toEqual([2, 2, 2, 2]);
    fireEvent.click(screen.getByRole("button", { name: "지금 갱신" }));
    await act(async () => { await vi.advanceTimersByTimeAsync(50); });
    expect(count()).toEqual([3, 3, 3, 3]);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["RUNTIME_UNREACHABLE", "RUNTIME_UNAUTHORIZED"])("Events labels cached rows after runtime error %s", async (code) => {
  let requests = 0;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input);
    if (path === "/api/runtime/events" && ++requests === 2) return response({ detail: { code, message: "fixture failure" } }, code === "RUNTIME_UNAUTHORIZED" ? 502 : 503);
    return response(base[path as keyof typeof base]);
  }));
  renderAt("/runtime/events?refresh=0", "/runtime/events", <EventsPage />);
  const table = await screen.findByRole("table");
  fireEvent.click(screen.getByRole("button", { name: "지금 갱신" }));
  await waitFor(() => expect(requests).toBe(2));
  expect(table.querySelectorAll("tbody tr")).toHaveLength(1);
  expect(await screen.findByText("사건 갱신 실패")).toBeTruthy();
  expect(screen.getByText(/표시 중인 기록/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "지금 갱신" }));
  await waitFor(() => expect(screen.queryByText("사건 갱신 실패")).toBeNull());
});

it("401 AUTH_REQUIRED switches session from signed-in to anonymous", async () => {
  __setAuthForTest({ status: "signed_in", user: { id: "fixture", role: "viewer", default_password: false, must_change: false, password_change_required: false } });
  function Harness() { return <><output data-testid="auth-state">{useAuth().status}</output><EventsPage /></>; }
  let requests = 0;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input);
    if (path === "/api/runtime/events" && ++requests > 1) return response({ detail: { code: "AUTH_REQUIRED", message: "fixture auth" } }, 401);
    return response(base[path as keyof typeof base]);
  }));
  renderAt("/runtime/events?refresh=0", "/runtime/events", <Harness />);
  await screen.findByRole("table");
  fireEvent.click(screen.getByRole("button", { name: "지금 갱신" }));
  await waitFor(() => expect(screen.getByTestId("auth-state").textContent).toBe("anonymous"));
});
