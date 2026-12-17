import { DashboardPage } from "../src/pages/DashboardPage";
import { fireEvent, render, renderHook, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { GpuStatusResponse, RuntimeStatus } from "../src/api/types";
import { useDashboardGpu } from "../src/pages/runtime/ui/dashboardGpu";
import { gpuChipState } from "../src/lib/gpu";
import { GpuTrend } from "../src/pages/runtime/GpuPanel";
import { RuntimeOverviewPage } from "../src/pages/runtime/RuntimeOverviewPage";
import { SOURCE, mockApi, renderAt } from "./helpers";

const STATUS = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-status.json", { eager: true, import: "default" }),
)[0] as RuntimeStatus;
const L4 = { index: 0, name: "NVIDIA L4", utilization_percent: 37, memory_used_mib: 18120, memory_total_mib: 23034, temperature_c: 54, power_w: 71.5 };

function routes(gpu: unknown) {
  return {
    "/api/runtime/status": { item: STATUS, invalid: null, source: SOURCE },
    "/api/runtime/summary": { counts: { allowed: 0, denied: 0, invalid: 0, engine_rejected: 0, error: 0, unknown: 0 }, total: 0, corrupt_lines: 0, generated_at: STATUS.generated_at, source: SOURCE },
    "/api/runtime/requests": { items: [], invalid: [], source: SOURCE, truncated: false },
    "/api/runtime/events": { items: [], invalid: [], source: SOURCE, truncated: false },
    "/api/runtime/gpu-status": { item: gpu, source: SOURCE },
  };
}

describe("GPU 상태 카드", () => {
  it("수집 정상이면 사용률·메모리·온도·전력을 보여 준다", async () => {
    mockApi(routes({ schema_version: "runtime-gpu-status/1.0", state: "ok", fresh: true, collected_at: "2026-11-09T00:00:00Z", reason: null, gpus: [L4] }));
    renderAt("/runtime/overview", "/runtime/overview", <RuntimeOverviewPage />);
    const card = await screen.findByLabelText("GPU 상태");
    expect(await screen.findByText("NVIDIA L4")).toBeTruthy();
    expect(card.textContent).toContain("37%");
    expect(card.textContent).toContain("18120 / 23034 MiB");
    expect(card.textContent).toContain("54°C · 71.5 W");
    expect(screen.getByText("GPU 관측 · 수집 정상 · 1개")).toBeTruthy();
  });

  it("수집 중단은 마지막 값을 현재 값처럼 보이지 않게 경고한다", async () => {
    mockApi(routes({ schema_version: "runtime-gpu-status/1.0", state: "stale", fresh: false, collected_at: "2026-11-09T00:00:00Z", reason: null, gpus: [L4] }));
    renderAt("/runtime/overview", "/runtime/overview", <RuntimeOverviewPage />);
    expect(await screen.findByText("수집기가 멈춰 마지막 값이 오래됐습니다(현재 값 아님)")).toBeTruthy();
    expect(screen.getByText(/GPU 관측 · 관측 불가 · 수집 중단/)).toBeTruthy();
  });

  it.each([
    [undefined, "미연결", "off"],
    [{ state: "not_configured", gpus: [] }, "미연결", "off"],
    [{ state: "missing", gpus: [] }, "관측 불가 · 수집 결과 없음", "off"],
    [{ state: "error", reason: "TIMEOUT", gpus: [] }, "관측 불가 · 조회 시간 초과", "off"],
  ] as const)("상태 %#를 관측 불가와 구분한다", (item, label, kind) => {
    expect(gpuChipState(item as never)).toEqual([label, kind]);
  });
});

describe("현황(대시보드) 화면의 GPU 패널", () => {
  const overview = { status: null, requests: null, latest_verification: null, open_revalidation: 0 };
  it("실제 현황 화면에 GPU 값이 보인다", async () => {
    mockApi({ ...routes({ schema_version: "runtime-gpu-status/1.0", state: "ok", fresh: true, collected_at: "2026-11-09T00:00:00Z", reason: null, gpus: [L4] }), "/api/overview": overview });
    renderAt("/runtime/overview", "/runtime/overview", <DashboardPage />);
    const panel = await screen.findByLabelText("서빙 상태");
    expect(await screen.findByText("NVIDIA L4")).toBeTruthy();
    expect(panel.textContent).toContain("예시");
    expect(panel.textContent).toContain("18120 / 23034 MiB");
  });

  it("미연결이면 0이 아니라 연결 안 됨으로 보인다", async () => {
    mockApi({ ...routes({ schema_version: "runtime-gpu-status/1.0", state: "not_configured", fresh: false, collected_at: null, reason: null, gpus: [] }), "/api/overview": overview });
    renderAt("/runtime/overview", "/runtime/overview", <DashboardPage />);
    const panel = await screen.findByLabelText("서빙 상태");
    const gpu = await within(panel).findByText("GPU 사용률", { selector: "dt" });
    expect(gpu.nextElementSibling?.textContent).toBe("미수집");
    expect(screen.getByRole("link", { name: "수집 설정 보기" })).toBeTruthy();
    expect(screen.queryByText(/--gpu-state/)).toBeNull();
  });
});

it("현황에서 요청 목록이 잘리면 추이와 누적 집계의 범위를 구분한다", async () => {
  mockApi({ ...routes(null), "/api/runtime/requests": { items: [], invalid: [], source: SOURCE, truncated: true } });
  renderAt("/runtime/overview", "/runtime/overview", <RuntimeOverviewPage />);
  expect(await screen.findByText(/최근 조회분만 표시/)).toBeTruthy();
});

it("GPU 추이는 한 시간 동안 60개가 넘는 고유 표본을 유지하고 수집 공백을 표시한다", async () => {
  const { GpuTrend } = await import("../src/pages/runtime/GpuPanel");
  const { render } = await import("@testing-library/react");
  const start = Date.now();
  const clock = vi.spyOn(Date, "now");
  try {
    const frame = (sec: number) => {
      const time = start + sec * 1000;
      clock.mockReturnValue(time);
      return <GpuTrend gpu={{ schema_version: "runtime-gpu-status/1.0", state: "ok", fresh: true,
        collected_at: new Date(time).toISOString(), reason: null, gpus: [L4] }} />;
    };
    const view = render(frame(0));
    for (let n = 1; n <= 60; n++) view.rerender(frame(n * 10));
    view.rerender(frame(600));
    expect(screen.getByText(/표본 61개/).textContent).toContain("메모리");
    view.rerender(frame(3601));
    expect(screen.getByText(/표본 61개/).textContent).toContain("수집 공백");
  } finally {
    clock.mockRestore();
  }
});

it("상세 목록이 잘려도 같은 요약의 요청 3100건과 거부 100건을 표시한다", async () => {
  const trend = Array.from({ length: 3100 }, (_, i) => ({
    recorded_at: new Date(Date.now() - i * 500).toISOString(),
    outcome: i < 3000 ? "allowed" : "denied",
    reason_code: i < 3000 ? "OK" : "ROLE_DENIED",
  }));
  const data = routes(null);
  mockApi({ ...data,
    "/api/runtime/requests": { ...data["/api/runtime/requests"], truncated: true },
    "/api/runtime/summary": { ...data["/api/runtime/summary"], total: 3100, trend,
      counts: { ...data["/api/runtime/summary"].counts, allowed: 3000, denied: 100 } },
  });
  renderAt("/runtime/overview", "/runtime/overview", <RuntimeOverviewPage />);
  expect(await screen.findByText("선택 기간 3100건")).toBeTruthy();
  expect(screen.queryByText(/최근 조회분만 표시/)).toBeNull();
  expect(screen.getByText("ROLE_DENIED").parentElement?.textContent).toContain("100");
});


it("GPU 추이는 30·60분을 선택하고 관측 중단 시 이전 표본과 공백을 보존한다", async () => {
  const start = Date.now() - 42 * 60_000;
  const sample = (time: number) => ({
    schema_version: "runtime-gpu-status/1.0" as const, state: "ok" as const, fresh: true, reason: null,
    collected_at: new Date(time).toISOString(), gpus: [L4],
  });
  const fixture = render(<GpuTrend gpu={sample(start)} />);
  fixture.rerender(<GpuTrend gpu={undefined} />);
  expect(screen.getByText("현재 GPU 표본을 확인할 수 없습니다.")).toBeTruthy();
  expect(screen.getByText(/추이 표본 1개/)).toBeTruthy();
  fixture.rerender(<GpuTrend gpu={sample(Date.now() - 12 * 60_000)} />);
  expect(screen.getByText(/표본 2개.*수집 공백/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("GPU 표시 기간"), { target: { value: "30" } });
  expect(screen.getByText(/추이 표본 1개/)).toBeTruthy();
});

it("KV는 열린 뒤의 수집 시각만 사용하고 중복·공백·30분 창을 구분한다", () => {
  const start = Date.now();
  const clock = vi.spyOn(Date, "now").mockReturnValue(start);
  try {
    const kvPanel = () => screen.getByRole("region", { name: "KV 캐시 사용률 추이" });
    const frame = (seconds: number, collected: number | null, value: number | null) => {
      clock.mockReturnValue(start + seconds * 1000);
      return <GpuTrend openedAt={start} kv={{
        time: collected === null ? null : start + collected * 1000, value, gapAfterMs: 60_000,
      }} />;
    };
    const view = render(frame(0, -1, 99));
    expect(kvPanel().textContent).toContain("표본 0개");
    view.rerender(frame(1, 1, 17));
    view.rerender(frame(10, 1, 17));
    expect(kvPanel().textContent).toContain("표본 1개");
    expect(kvPanel().querySelector("time")?.dateTime).toBe(new Date(start + 1000).toISOString());
    view.rerender(frame(11, null, null));
    expect(kvPanel().textContent).toContain("현재 KV 표본 미수집");
    view.rerender(frame(12, 1, 17));  // A cached result must not erase the interruption.
    view.rerender(frame(13, 13, 0));
    expect(kvPanel().textContent).toContain("표본 2개");
    expect(kvPanel().textContent).toContain("수집 공백");
    view.rerender(frame(1830, 1829, 31));
    expect(kvPanel().textContent).toContain("표본 3개");
    fireEvent.change(screen.getByLabelText("표시 기간"), { target: { value: "30" } });
    expect(kvPanel().textContent).toContain("표본 1개");
    expect(kvPanel().querySelector("time")?.dateTime).toBe(new Date(start + 1_829_000).toISOString());
  } finally {
    clock.mockRestore();
  }
});

it("같은 대상 인스턴스 교체와 뒤늦은 GPU 응답을 현재값에서 제외한다", () => {
  const status = (id: string, time: string) => ({
    ...STATUS, generated_at: time, target: { ...STATUS.target, instance_id: id },
  });
  const snapshot = (time: string, value: number, since?: string): GpuStatusResponse => ({
    source: { ...SOURCE, mode: "live" },
    item: { schema_version: "runtime-gpu-status/1.0", state: "ok", fresh: true, collected_at: time,
      scope_started_at: since, gpus: [{ ...L4, utilization_percent: value, memory_used_mib: value }] },
  });
  const oldTime = "2026-12-15T04:00:00Z";
  const scopeTime = "2026-12-15T04:00:10Z";
  const newTime = "2026-12-15T04:00:20Z";
  const old = snapshot(oldTime, 37);
  const replacement = status("replacement", scopeTime);
  const view = renderHook(({ identity, gpu }) => useDashboardGpu(identity, gpu), {
    initialProps: { identity: status("initial", oldTime), gpu: old },
  });
  expect(view.result.current.gpu?.item.gpus?.[0].utilization_percent).toBe(37);
  view.rerender({ identity: replacement, gpu: old });
  expect(view.result.current.gpu).toBeUndefined();
  view.rerender({ identity: replacement, gpu: snapshot(newTime, 0) });
  expect(view.result.current.gpu?.item.gpus?.[0].utilization_percent).toBe(0);
  view.rerender({ identity: replacement, gpu: snapshot(scopeTime, 99) });
  expect(view.result.current.gpu?.item.gpus?.[0].memory_used_mib).toBe(0);
  const noSample = { ...snapshot(newTime, 0), item: {
    ...snapshot(newTime, 0).item, state: "error" as const, fresh: false, collected_at: null, gpus: [],
  } };
  view.rerender({ identity: replacement, gpu: noSample });
  view.rerender({ identity: replacement, gpu: snapshot(scopeTime, 99) });
  expect(view.result.current.gpu?.item.gpus).toEqual([]);

  const viewer = status("", oldTime);
  const markerView = renderHook(({ gpu }) => useDashboardGpu(viewer, gpu), {
    initialProps: { gpu: snapshot(oldTime, 37, oldTime) },
  });
  markerView.rerender({ gpu: snapshot(oldTime, 37, scopeTime) });
  expect(markerView.result.current.gpu).toBeUndefined();
  markerView.rerender({ gpu: snapshot(newTime, 0, scopeTime) });
  expect(markerView.result.current.gpu?.item.gpus?.[0].memory_used_mib).toBe(0);
  markerView.rerender({ gpu: snapshot("2026-12-15T04:00:30Z", 99, oldTime) });
  expect(markerView.result.current.gpu?.item.gpus?.[0].utilization_percent).toBe(0);
});

it.each([
  { order: "GPU first", marker: 1895, collected: 1898, observed: 1905 },
  { order: "overview first", marker: 1935, collected: 1936, observed: 1937 },
])("최근 관측 시각이 달라도 공유 경계는 한 번만 적용한다 ($order)", ({ order, marker, collected, observed }) => {
  const at = (seconds: number) => new Date(Date.UTC(2026, 11, 15, 4, 0, seconds)).toISOString();
  const status = (id: string | null, generated: number, observedAt: number, since: number) => ({
    ...STATUS, generated_at: at(generated), target: {
      ...STATUS.target, target_ref: "target", instance_id: id,
      instance_observed_at: at(observedAt), scope_started_at: at(since),
    },
  });
  const sample = (time: number, scope: number, value: number): GpuStatusResponse => ({
    source: { ...SOURCE, mode: "live" },
    item: { schema_version: "runtime-gpu-status/1.0", state: "ok", fresh: true, collected_at: at(time),
      scope_started_at: at(scope), gpus: [{ ...L4, utilization_percent: value, memory_used_mib: value }] },
  });
  const before = status("before", marker - 2, marker - 3, marker - 10);
  const after = status("after", observed + 1, observed, marker);
  const oldSample = sample(marker - 4, marker - 10, 37);
  const newSample = sample(collected, marker, 23);
  const view = renderHook(({ identity, gpu }) => useDashboardGpu(identity, gpu), {
    initialProps: { identity: before, gpu: oldSample },
  });

  view.rerender(order === "GPU first" ? { identity: before, gpu: newSample } : { identity: after, gpu: oldSample });
  expect(view.result.current.gpu).toBe(order === "GPU first" ? newSample : undefined);
  expect(view.result.current.kvScopePending).toBe(order === "GPU first");
  const boundary = view.result.current.epoch;
  view.rerender({ identity: after, gpu: newSample });
  expect(view.result.current.gpu).toBe(newSample);
  expect(view.result.current.epoch).toBe(boundary);
  expect(view.result.current.kvScopePending).toBe(false);

  view.rerender({ identity: before, gpu: oldSample });
  expect(view.result.current.gpu).toBe(newSample);
  expect(view.result.current.observedStatus?.target.instance_id).toBe("after");

  const repeatedStatus = status(null, observed + 11, observed + 10, marker);
  view.rerender({ identity: repeatedStatus, gpu: newSample });
  expect(view.result.current.epoch).toBe(boundary);
  const more = sample(observed + 9, marker, 0);
  view.rerender({ identity: repeatedStatus, gpu: more });
  expect(view.result.current.gpu).toBe(more);

  const third = status("third", observed + 31, observed + 30, observed + 20);
  view.rerender({ identity: third, gpu: more });
  expect(view.result.current.gpu).toBeUndefined();
  expect(view.result.current.epoch).toBe(Date.parse(at(observed + 20)));
  const thirdSample = sample(observed + 21, observed + 20, 42);
  view.rerender({ identity: third, gpu: thirdSample });
  expect(view.result.current.gpu).toBe(thirdSample);
  expect(view.result.current.epoch).toBe(Date.parse(at(observed + 20)));
});

it("확인 시각이 같아도 다른 대상의 표본을 이어 붙이지 않는다", () => {
  const at = (seconds: number) => new Date(Date.UTC(2026, 11, 15, 5, 0, seconds)).toISOString();
  const a = { ...STATUS, generated_at: at(1), target: { ...STATUS.target, target_ref: "a",
    instance_id: "previous", instance_observed_at: at(0) } };
  const b = { ...a, generated_at: at(19), target: { ...a.target, target_ref: "b",
    instance_id: "new", instance_observed_at: at(10) } };
  const gpu: GpuStatusResponse = { source: { ...SOURCE, mode: "live" }, item: {
    schema_version: "runtime-gpu-status/1.0", state: "ok", fresh: true, scope_started_at: at(10),
    collected_at: at(18), gpus: [L4],
  } };
  const view = renderHook(({ status }) => useDashboardGpu(status, gpu), { initialProps: { status: a } });
  expect(view.result.current.gpu).toBe(gpu);
  view.rerender({ status: b });
  expect(view.result.current.gpu).toBeUndefined();
});
