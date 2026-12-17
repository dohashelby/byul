import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { DashboardPage } from "../src/pages/DashboardPage";
import { RuntimeObservePage } from "../src/pages/runtime/RuntimeObservePage";
import { ResultsPage } from "../src/pages/ResultsPage";
import { mockApi, renderAt, SOURCE } from "./helpers";

const raw = Object.values(import.meta.glob("../../../contracts/examples/runtime-events.jsonl", { eager: true, query: "?raw", import: "default" }))[0] as string;
const fixture = raw.trim().split("\n").map((line) => JSON.parse(line)).find((event) => event.source === "tetragon");
const time = "2026-12-10T00:00:10Z";
const rows = [
  { ...fixture, event_id: "a", outcome: "detected", occurred_at: "2026-12-09T23:59:59Z", recorded_at: time, target_ref: "one", observation: { ...fixture.observation, kind: "process_exec", binary: "/example/a", phases: [] } },
  { ...fixture, event_id: "b", outcome: "observed", occurred_at: time, recorded_at: time, target_ref: "one", observation: { ...fixture.observation, kind: "process_exit", binary: "/example/b", phases: [] } },
];
const list = { items: rows, invalid: [], source: SOURCE, truncated: false };

it("3D process drilldown preserves the recorded time and result scopes", async () => {
  mockApi({
    "/api/overview": { status: null, requests: null, open_revalidation: 0 },
    "/api/runtime/requests": { items: [], source: SOURCE, invalid: [] },
    "/api/runtime/events": list,
    "/api/runtime/gpu-status": { item: null, source: SOURCE },
  });
  const path = "/runtime/overview?period=custom&from=2026-12-10T00:00:00Z&to=2026-12-10T00:01:00Z&target=one&result=detected&refresh=0";
  const page = renderAt(path, "/runtime/overview", <DashboardPage />);
  fireEvent.click(await screen.findByRole("button", { name: "3D 관제" }));
  const module = await waitFor(() => {
    const element = page.container.querySelector('button[data-module="process"]');
    expect(element?.textContent).toContain("1건");
    return element!;
  });
  fireEvent.click(module);
  const panel = screen.getByRole("complementary", { name: "장비 상세" });
  const correct = within(panel).getByRole("link", { name: "사건 근거 →" }).getAttribute("href");
  expect(correct).toContain("sel=a");
  const inner = within(panel).getByRole("link", { name: /내역 보기/ }).getAttribute("href")!;
  expect(inner).toContain("result=detected");
  expect(inner).toContain("event_time=recorded");
  page.unmount();
  renderAt(inner, "/runtime/observe/:sub", <RuntimeObservePage />);
  const table = await screen.findByRole("table", { name: "프로세스·파일 이벤트 (Tetragon)" });
  expect(within(table).getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual([expect.stringContaining("sel=a")]);
});

it("detailed report mode fetches the report without an overview request", async () => {
  localStorage.setItem("byul.view.update", "analysis");
  try {
    const calls = mockApi({
      "/api/update/results": { items: [{ created_at: time, report_ref: { id: "RPT-test", revision: 1, sha256: "a".repeat(64) } }], invalid: [] },
    });
    renderAt("/update/results", "/update/results", <ResultsPage />);
    await waitFor(() => expect(calls.some((c) => c.url.startsWith("/api/update/results/RPT-test"))).toBe(true));
    expect(calls.some((c) => c.url === "/api/overview")).toBe(false);
    expect(screen.getByRole("button", { name: "상세 분석" }).getAttribute("aria-pressed")).toBe("true");
  } finally {
    localStorage.removeItem("byul.view.update");
  }
});


import { runtimeScene } from "../src/components/spatial/RuntimeConsole";

it("3D evidence separates restricted viewers from an empty exporter list", () => {
  const sample = { ...rows[0], evidence_refs: [{ evidence_id: "fixture-id", sha256: "a".repeat(64) }] };
  const options = { blocked: 0, dropped: 0, process: 0, files: 0, processDetected: 0, fileDetected: 0, gpuFailed: false };
  const proof = (events: typeof rows, evidenceRestricted = false) => runtimeScene({ ...options, events, evidenceRestricted }, (path) => path).modules.find((m) => m.id === "evidence");
  expect(proof([sample])?.value).toBe("1건");
  const viewerProjected = { ...sample, evidence_refs: [] };
  expect(proof([viewerProjected], true)?.value).toBe("열람 제한");
  expect(proof([viewerProjected], true)?.rows).toContainEqual(["고유 증거", "열람 제한"]);
  expect(proof([viewerProjected])?.value).toBe("0건");
  expect(proof([viewerProjected])?.rows).toContainEqual(["고유 증거", "연결 기록 없음"]);
});
