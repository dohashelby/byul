import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Stage } from "../src/components/spatial/Stage";
import { runtimeScene } from "../src/components/spatial/RuntimeConsole";
import { ReportConsole, reportRacks } from "../src/components/spatial/UpdateConsole";
import { place } from "../src/components/spatial/model";
import { DashboardPage } from "../src/pages/DashboardPage";
import type { RequestRow, RuntimeStatus, ReportView } from "../src/api/types";
import { mockApi, renderAt, SOURCE } from "./helpers";

const counts = { blocked: 0, dropped: 0, process: 0, files: 0, processDetected: 0, fileDetected: 0, gpuFailed: false };
const url = (path: string) => path;
const report = {
  mode: "update",
  overall: "FAIL",
  verdict_version: "binary-v2",
  failures: { confirmed: [], unverified: ["OBS-01"] },
  checks: [
    { area: "REQ", check_id: "REQ-01", selected: true, comparison: "FIXED" },
    { area: "SUP", check_id: "SUP-01", selected: true, comparison: "REGRESSED" },
    { area: "SUP", check_id: "SUP-02", selected: true, comparison: "FIXED" },
    {
      area: "OBS",
      check_id: "OBS-01",
      selected: true,
      comparison: "NOT_COMPARABLE",
      baseline: { security: "PASS" },
      candidate: { security: "FAIL", security_failure_tags: ["INSUFFICIENT_EVIDENCE"] },
    },
    { area: "PLT", check_id: "PLT-01", selected: false, comparison: "REGRESSED" },
  ],
} as unknown as ReportView;

describe("Runtime 관제", () => {
  it("미조회, 빈 범위와 미수집을 구별한다", () => {
    const empty = runtimeScene({ ...counts, requests: [], events: [] }, url);
    const absent = runtimeScene(counts, url);
    for (const id of ["gateway", "network", "process", "file", "evidence"]) {
      expect(empty.modules.find((m) => m.id === id)?.value).toBe("0건");
      expect(absent.modules.find((m) => m.id === id)?.value).toBe("미확인");
    }
    expect(absent.layout.racks.some((r) => r.slot === "gpu")).toBe(false);
    expect(absent.layout.delivery).toBeFalsy();
    expect(absent.layout.policy).toBeFalsy();
  });

  it("수집기 오류 구간은 빈 기록을 0건으로 단정하지 않고 관측한 기록은 남긴다", () => {
    const status = {
      target: {}, policy: {}, collectors: [{ source: "observation_feed_tetragon", state: "error" }],
    } as unknown as RuntimeStatus;
    const scene = runtimeScene({ ...counts, status, events: [], files: 2 }, url);
    expect(scene.modules.find(m => m.id === "process")?.value).toBe("미확인");
    expect(scene.modules.find(m => m.id === "file")?.value).toBe("2건");
    expect(scene.modules.find(m => m.id === "network")?.value).toBe("미확인");
  });

  it("실제 대상에 전달을 시도한 기록만 연결한다", () => {
    const status = {
      target: { target_ref: "one" },
      collectors: [],
      policy: { loaded: true, gateway_active: false },
    } as unknown as RuntimeStatus;
    const make = (target_ref: string, delivery_attempted: boolean) =>
      runtimeScene({ ...counts, status, requests: [{ target_ref, delivery_attempted } as RequestRow] }, url).layout;
    expect(make("two", true).delivery).toBe(false);
    expect(make("one", false).delivery).toBe(false);
    expect(make("one", true).delivery).toBe(true);
    expect(make("one", true).policy).toBe(false);
  });

  it("마지막 GPU 목록을 보존하되 중단된 수집값은 정상으로 표시하지 않는다", () => {
    const scene = runtimeScene(
      {
        ...counts,
        gpu: {
          schema_version: "runtime-gpu-status/1.0",
          state: "stale",
          fresh: false,
          gpus: [
            { index: 2, name: "A", utilization_percent: 0 },
            { index: 5, name: "B", temperature_c: 61 },
          ],
        },
      },
      url
    );
    expect(scene.layout.racks.filter((r) => r.slot === "gpu").map((r) => r.id)).toEqual(["device-2", "device-5"]);
    const gpu = scene.modules.find((m) => m.id === "resource")!;
    expect(gpu.tone).toBe("warn");
    expect(gpu.rows.some(([, v]) => v.includes("0%"))).toBe(true);
    expect(gpu.rows.some(([, v]) => v.includes("61°C"))).toBe(true);
  });

  it("API 오류 시 0건을 만들지 않고 모드와 선택, 기간을 유지한다", async () => {
    mockApi({
      "/api/overview": { status: null, open_revalidation: 0 },
      "/api/runtime/events": { items: [], invalid: [], source: SOURCE, truncated: false },
    });
    const route = "/runtime/overview";
    const page = renderAt(route + "?period=1h", route, <DashboardPage />);
    await screen.findByText(/실시간 관측에 문제가/);
    expect(screen.getByRole("button", {name:"상세 분석"}).getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(screen.getByRole("button", {name:"3D 관제"}));
    expect(screen.getByRole("link", { name: "전체 요청 미확인" }).getAttribute("href")).toBe("/runtime/requests?period=1h");
    fireEvent.click(screen.getByRole("button", { name: "API Gateway" }));
    expect(await screen.findByLabelText("장비 상세")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "상세 분석" }));
    expect(screen.queryByLabelText("장비 상세")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "3D 관제" }));
    const detail = screen.getByLabelText("장비 상세");
    expect(within(detail).getByRole("link").getAttribute("href")).toBe("/runtime/requests?period=1h");
    fireEvent.keyDown(detail, { key: "Escape" });
    expect(screen.queryByLabelText("장비 상세")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "상세 분석" }));
    page.unmount();
    renderAt(route, route, <DashboardPage />);
    expect((await screen.findByRole("button", { name: "상세 분석" })).getAttribute("aria-pressed")).toBe("true");
    localStorage.removeItem("byul.view.runtime");
  });
});

it("WebGL을 지원하지 않아도 구성도와 키보드 조작 버튼을 유지한다", async () => {
  vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
    }
  );
  vi.stubGlobal("WebGL2RenderingContext", undefined);
  const pick = vi.fn();
  try {
    const page = renderAt("/", "/", <Stage title="관제" active="" select={pick} layout={{ racks: reportRacks(report) }} />);
    expect(await screen.findByText("2D 대체")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "층 분리" }));
    expect(screen.getByRole("button", { name: "층 결합" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "기본 시점" }));
    expect(pick).toHaveBeenCalledWith("");
    page.unmount();
  } finally {
    vi.unstubAllGlobals();
  }
});

describe("Update 관제", () => {
  it("선정된 영역만 순서와 크기를 맞추고 비교 불가를 변경에 넣지 않는다", () => {
    const racks = reportRacks(report);
    expect(racks[1].blades.map((b) => [b.id, b.tone])).toEqual([
      ["OBS", "off"],
      ["SUP", "warn"],
      ["REQ", "ok"],
    ]);
    for (const width of [320, 700, 1100]) {
      const [a, b] = place({ racks }, width, 340, { spread: 1, yaw: 0.6, focus: 1, zoom: 1 }, "REQ");
      expect(a.size).toEqual(b.size);
      expect(a.y).toEqual(b.y);
      expect(a.x + b.x).toBeCloseTo(width);
    }
    expect(reportRacks({ ...report, mode: "audit" })).toHaveLength(1);
  });

  it("선택된 점검은 비교 불가 사유와 원본 점검 ID를 유지한다", () => {
    const onSelect = vi.fn();
    renderAt("/", "/", <ReportConsole report={report} area="OBS" setArea={vi.fn()} onSelect={onSelect} />);
    expect(screen.getByText("변경 3건")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /OBS-01 .*비교 불가.*PASS 미입증.*증거 부족/ }));
    expect(onSelect).toHaveBeenCalledWith("OBS-01");
  });
});
