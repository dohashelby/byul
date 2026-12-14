import { describe, expect, it } from "vitest";
import type { EnvironmentRevision, RequestRow, RuntimeEvent, RuntimeStatus } from "../src/api/types";
import { activity, sensor, verification } from "../src/components/spatial/protection";
import { compareInputs } from "../src/components/spatial/comparison";
import { runtimeScene } from "../src/components/spatial/RuntimeConsole";
import { place } from "../src/components/spatial/model";

const ref = { kind: "RPT", id: "report", revision: 3, sha256: "a".repeat(64) };
const engine = { name: "vllm", version: "1.1", image_digest: null };
const binding = { state: "report_found", engine, report_ref: ref };
const source = {
  target: { target_ref: "engine-1", instance_state: "running" },
  backend: { kind: "vllm", healthy: true },
  policy: { gateway_active: true, loaded: true, approval_state: "verified" },
  collectors: [],
  comparisons: {
    target: {
      rows: [
        { field: "engine.version", observed: "1.1" },
        { field: "model.id", observed: "observed" },
      ],
    },
  },
  update_verification: binding,
};
const status = source as unknown as RuntimeStatus;
const stats = { blocked: 0, dropped: 0, process: 0, files: 0, processDetected: 0, fileDetected: 0, gpuFailed: false };
const scene = (data: Partial<Parameters<typeof runtimeScene>[0]> = {}) =>
  runtimeScene({ ...stats, status, ...data }, (p) => p);
const request = (id: string, attempted: boolean, target = "engine-1") =>
  ({
    event_id: id,
    recorded_at: "2026-12-10T00:00:01Z",
    target_ref: target,
    delivery_attempted: attempted,
  }) as RequestRow;
const event = (kind: string, id = "evt") =>
  ({
    event_id: id,
    source: "tetragon",
    observation: { kind },
    recorded_at: "2026-12-10T01:00:00Z",
    outcome: "enforce_attempted",
  }) as RuntimeEvent;

describe("BYUL 보호 구조", () => {
  it("실제 관측 판본과 고정한 보고서 참조가 모두 일치해야 해당 보고서를 연다", () => {
    expect(verification(status, ref).linked).toEqual(ref);
    for (const mismatch of [{ revision: 2 }, { id: "other" }, { sha256: "b".repeat(64) }])
      expect(verification(status, { ...ref, ...mismatch }).linked).toBeUndefined();
    const envelope = { ...source, update_verification: { update_verification: binding } } as unknown as RuntimeStatus;
    expect(verification(envelope).linked).toEqual(ref);
  });
  it("버전·이미지·대상 확인이 안 되거나 미검증 허용이면 연결하지 않는다", () => {
    for (const patch of [
      { engine: { ...engine, version: "1.2" } },
      { state: "unverified_allowed" },
      { engine: { ...engine, image_digest: "digest" } },
      { report_ref: { ...ref, sha256: "" } },
    ]) {
      expect(
        verification({ ...source, update_verification: { ...binding, ...patch } } as unknown as RuntimeStatus).linked,
      ).toBeUndefined();
    }
    expect(verification({ ...status, target: { ...status.target, target_ref: null } }).linked).toBeUndefined();
    expect(verification().label).toContain("미수집");
  });
  it("모델은 요청값 대신 관측값을 표시하고 미수집 GPU와 캐시는 생략한다", () => {
    const data = scene({ requests: [{ ...request("a", false), model: "requested" }] });
    expect(data.modules.find((m) => m.id === "assets")?.value).toBe("observed");
    expect(data.layout.racks.find((r) => r.id === "engine")?.blades.map((b) => b.id)).toEqual([
      "serving",
      "engine",
      "assets",
    ]);
    expect(data.version).toBe("1.1");
    const absent = scene({ status: null, requests: [{ ...request("a", false), model: "requested" }] });
    expect(absent.layout.racks.find((r) => r.id === "engine")?.blades.map((b) => b.id)).toEqual(["engine"]);
  });
  it("실제 수집한 0%도 캐시 계층에 포함한다", () => {
    const withMetrics = {
      ...source,
      collectors: [{ source: "metrics", state: "ok", detail: { kind: "metrics", kv_cache_usage_percent: 0 } }],
    } as unknown as RuntimeStatus;
    expect(
      scene({ status: withMetrics })
        .layout.racks.find((r) => r.id === "engine")
        ?.blades.some((b) => b.id === "cache"),
    ).toBe(true);
  });
  it("최초 조회와 재조회는 조용하고 같은 시각의 신규 요청만 경로별로 표시한다", () => {
    const history = {},
      first = request("a", true),
      second = request("b", false);
    expect(activity(history, { status, requests: [first] })).toEqual([]);
    expect(activity(history, { status, requests: [first, second] })).toEqual(["gateway", "stop"]);
    expect(activity(history, { status, requests: [first] })).toEqual([]);
    expect(activity(history, { status, requests: [second] })).toEqual([]);
    expect(activity(history, { status, requests: [request("c", true, "elsewhere")] })).toEqual(["gateway"]);
    expect(activity(history, { status, requests: [request("d", true)] })).toEqual(["gateway", "delivery"]);
    activity(history, {});
    expect(activity(history, { status, requests: [first] })).toEqual([]);
  });
  it("프로세스와 파일 관측은 전달 경로를 켜지 않고 통제 시도는 성공으로 세지 않는다", () => {
    const history = {};
    activity(history, { events: [] });
    const events = [event("process_exec", "a"), event("process_exit", "b"), event("file_access", "c")];
    expect(activity(history, { events })).toEqual(["process", "file"]);
    expect(activity(history, { events })).toEqual([]);
    expect(sensor(event("unknown"))).toBeUndefined();
    const rows = scene({ events, files: 1 }).modules.find((m) => m.id === "file")!.rows;
    expect(rows).toContainEqual(["통제 적용 시도", "1건 · 성공 여부 별도"]);
  });
  it("수집기가 오류로 전환될 때만 해당 영역을 강조한다", () => {
    const history = {};
    activity(history, { status });
    const failed = {
      ...source,
      collectors: [{ source: "observation_feed_tetragon", state: "error" }],
    } as unknown as RuntimeStatus;
    expect(activity(history, { status: failed })).toEqual(["process", "file", "collector"]);
    expect(activity(history, { status: failed })).toEqual([]);
  });
  it("작은 화면에서는 핵심 모듈을 먼저 보여주고 숨은 장비도 집중 선택할 수 있다", () => {
    const view = { zoom: 1, yaw: 0, spread: 1, focus: 1 };
    const { layout } = scene();
    expect(place(layout, 345, 300, view, "").map((r) => r.id)).toEqual(["policy", "gateway", "engine"]);
    expect(place({ ...layout, isolate: "network" }, 345, 300, view, "network").map((r) => r.id)).toEqual(["network"]);
  });
  it("양쪽 값이 존재하는 항목만 변경으로 표시하고 0과 false를 유지한다", () => {
    const input = (v: string, enabled: boolean, gpu_count?: number) =>
      ({
        document: {
          target: { engine: { name: "vllm", version: v }, model: { id: "m" }, runtime: { gpu_count } },
          deployment: { kind: "host", launch_settings: { enable_lora: enabled } },
        },
      }) as unknown as EnvironmentRevision;
    const rows = compareInputs(input("1", false, 0), input("2", true));
    expect(rows.filter((r) => r.changed).map((r) => r.key)).toEqual(["deployment", "engine"]);
    expect(rows.find((r) => r.key === "gpu")?.rows[0].before).toBe(0);
    expect(rows.find((r) => r.key === "model")?.changed).toBe(false);
    expect(compareInputs(input("1", false)).some((r) => r.changed)).toBe(false);
  });
});
