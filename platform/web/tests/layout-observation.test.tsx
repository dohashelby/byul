import { cleanup, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useLabReport, useRuntimeStatus } from "../src/api/hooks";
import type { Collector, RuntimeLabReport, RuntimeStatus } from "../src/api/types";
import { Layout } from "../src/app/Layout";
import { RuntimeEnforcePage } from "../src/pages/runtime/RuntimeEnforcePage";
import { TetragonPolicyPage } from "../src/pages/runtime/TetragonPolicyPage";
import { observationState } from "../src/pages/runtime/parts";
import { SOURCE, mockApi, renderAt } from "./helpers";

const STATUS = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-status.json", { eager: true, import: "default" }),
)[0] as RuntimeStatus;

const LAB_REPORT = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-lab-report.json", { eager: true, import: "default" }),
)[0] as RuntimeLabReport;

function StatusReady() {
  return useRuntimeStatus().data?.item ? <span>상태 조회 완료</span> : null;
}

function renderLayout(status: RuntimeStatus, path = "/runtime/overview") {
  mockApi({
    "/api/meta": { example_mode: true, sources: [{ name: "runtime", mode: "example" }], runtime_connection: "example", contracts_version: "test" },
    "/api/runtime/status": { item: status, invalid: null, source: SOURCE },
  });
  renderAt(path, path, <><Layout /><StatusReady /></>);
}

function LabReportReady() {
  return useLabReport().isFetched ? <span>Lab 조회 완료</span> : null;
}

describe("런타임 Lab 메뉴", () => {
  it.each([
    { mode: "live", state: "not_configured", visible: false },
    { mode: "example", state: "ok", visible: false },
    { mode: "live", state: "ok", visible: true },
    { mode: "live", state: "missing", visible: true },
    { mode: "live", state: "error", visible: true },
  ])("$mode / $state 상태에서 사이드바와 정책 화면의 Lab 메뉴를 일관되게 표시한다", async ({ mode, state, visible }) => {
    mockApi({
      "/api/runtime/status": { item: STATUS, invalid: null, source: { ...SOURCE, mode } },
      "/api/runtime/lab-report": { item: { ...LAB_REPORT, state, configured_path: null, path: null, report: state === "ok" ? LAB_REPORT.report : null }, invalid: null, source: { ...SOURCE, mode } },
    });
    for (const [path, page] of [
      ["/runtime/enforce/cilium", <RuntimeEnforcePage />],
      ["/runtime/enforce/tetragon", <TetragonPolicyPage />],
    ] as const) {
      const view = renderAt(path, "/runtime/enforce/:sub", <><Layout />{page}<LabReportReady /></>);
      await screen.findByText("Lab 조회 완료");
      const link = screen.queryByRole("link", { name: "검증 시험 (Lab)" });
      const tab = screen.queryByRole("tab", { name: /검증 시험 \(Lab\)/ });
      if (visible) {
        expect(link?.getAttribute("href")).toBe("/runtime/enforce/lab");
        expect(tab?.getAttribute("href")).toBe("/runtime/enforce/lab");
      } else {
        expect(link).toBeNull();
        expect(tab).toBeNull();
      }
      view.unmount();
    }
  });
});

describe("관측 연결 경고", () => {
  it("실제 runtime과 예시 증거가 섞이면 예시 경고의 대상을 구분한다", async () => {
    const status = structuredClone(STATUS);
    status.collectors = [];
    mockApi({
      "/api/meta": { example_mode: true, sources: [{ name: "runtime", mode: "live" }, { name: "evidence", mode: "example" }], runtime_connection: "connected", contracts_version: "test" },
      "/api/runtime/status": { item: status, invalid: null, source: { ...SOURCE, mode: "live" } },
    });
    renderAt("/runtime/enforce/tetragon", "/runtime/enforce/tetragon", <><Layout /><StatusReady /></>);
    await screen.findByText("상태 조회 완료");
    expect(screen.getByText("일부 예시 자료 포함")).toBeTruthy();
    expect(screen.getByText(/예시 자료는 검증 결과에 포함되지 않습니다/)).toBeTruthy();
    expect(screen.queryByText("예시 화면")).toBeNull();
  });
  it("영역별 메뉴를 표시하고 Update·입력 화면에서는 출처 안내를 숨긴다", async () => {
    const status = structuredClone(STATUS);
    renderLayout(status);
    await screen.findByText("상태 조회 완료");
    expect(screen.getByText("런타임 · 운영 통제")).toBeTruthy();
    expect(screen.getByText("요청 통제")).toBeTruthy();
    expect(screen.getByRole("link", { name: "차단 내역" })).toBeTruthy();
    cleanup();
    renderLayout(status, "/update/results");
    await screen.findByText("상태 조회 완료");
    expect(screen.getByText("Update · 격리 검증")).toBeTruthy();
    expect(screen.getByText("검증")).toBeTruthy();
    expect(screen.getByRole("link", { name: "검증 결과" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "검증 실행" })).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/예시|공식 판정 근거 제외/);
    expect(screen.queryByText("runtime")).toBeNull();
    for (const path of ["/update/execute", "/environments", "/environments/new", "/policies", "/policies/new"]) {
      cleanup();
      renderLayout(status, path);
      await screen.findByText("상태 조회 완료");
      expect(document.body.textContent).not.toMatch(/예시|공식 판정 근거 제외/);
      expect(screen.queryByText("runtime")).toBeNull();
    }
  });
  it("수집원이 없는 합성 자료 시연에서는 관측 불가 경고를 띄우지 않는다", async () => {
    const status = structuredClone(STATUS);
    status.collectors = [];
    expect(observationState(status.observations.origins_by_kind.network_flow, undefined)).toEqual(["합성 데이터", "synthetic"]);
    renderLayout(status);

    await screen.findByText("상태 조회 완료");
    expect(screen.getByText("예시 화면")).toBeTruthy();
    expect(screen.queryByText(/^관측 불가:/)).toBeNull();
  });

  it("존재하는 Tetragon 수집원이 비정상이면 해당 수집원만 경고한다", async () => {
    const status = structuredClone(STATUS);
    status.collectors = [{ ...status.collectors[0], source: "observation_feed_tetragon", state: "stale" }];
    renderLayout(status);

    expect((await screen.findByText(/^관측 불가:/)).textContent).toContain("(Tetragon)");
    expect(screen.getByText("예시 화면")).toBeTruthy();
  });

  it("수집기 상태 문구를 한국어로 표시한다", () => {
    const collector = (state: string, detail: unknown, last_error: string | null = null) =>
      ({ state, detail, last_error } as unknown as Collector);
    expect(observationState(undefined, collector("stale", { kind: "observation_feed", writer: { configured: false } }))[0])
      .toBe("관측 불가 · 수집기 생존 신호 미설정 · 지연");
    expect(observationState(undefined, collector("error", null, "writer heartbeat failed"))[0])
      .toBe("관측 불가 · 수집기 생존 신호 오류");
    expect(observationState(undefined, collector("ok", null))[0])
      .toBe("실시간 수집 · 수집기 생존 신호 미확인");
  });
});
