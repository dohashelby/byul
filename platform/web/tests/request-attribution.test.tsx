import { beforeEach as roleBeforeEach, afterEach as roleAfterEach } from "vitest";
import { __setAuthForTest as setFixtureRole } from "../src/api/auth";
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { RuntimeRequestDetail } from "../src/api/types";
import { RequestsPage } from "../src/pages/RequestsPage";
import { RequestDrawer } from "../src/pages/runtime/RequestDrawer";
import { SOURCE, mockApi, renderAt } from "./helpers";

const sample = Object.values(
  import.meta.glob("../../../contracts/examples/runtime-request-detail.json", { eager: true, import: "default" }),
)[0] as RuntimeRequestDetail;

function renderRequest(detail: RuntimeRequestDetail) {
  mockApi({
    [`/api/runtime/requests/${detail.request_id}`]: {
      row: null, event: null, event_invalid: null, detail, detail_invalid: null, evidence: [], source: SOURCE,
    },
  });
  renderAt("/", "*", <RequestDrawer id={detail.request_id} onClose={() => undefined} />);
}

describe("요청의 실제 처리 Pod와 관측 근거", () => {
  it("shows exact Pod UID and node and keeps temporal attribution at candidate", async () => {
    const detail = structuredClone(sample);
    detail.delivery.backend_pod = {
      namespace: "serving", pod_name: "engine-7f4", pod_uid: "76dbac79-be86-4a60-9739-066be9dd4cdc",
      node: "worker-2", source: "direct_pod",
    };
    const eventId = "feed:" + "a".repeat(64);
    const observedAt = "2026-11-25T07:33:21Z";
    detail.tetragon_attribution = {
      state: "candidate", gateway_window: "incomplete", observation_window: "read", truncated: false,
      entries: [{
        event_id: eventId, observed_at: observedAt, actor_state: "confirmed", request_state: "candidate",
        basis: "same_pod_node_and_gateway_interval", candidate_count: 2,
        reason: "time_overlap",
        counts: {
          gateway_interval_count: 4, same_pod_node_count: 3, same_session_count: 3,
          time_overlap_count: 2, limited_to_read_window: true,
        },
        clock: {
          state: "bounded", evidence_sha256: "b".repeat(64), gateway_earliest_at: observedAt,
          gateway_latest_at: observedAt, gateway_observation_session_id: "c".repeat(32),
        },
      }],
    };
    renderRequest(detail);
    expect(await screen.findByText("serving/engine-7f4")).toBeTruthy();
    expect(screen.getByText("76dbac79-be86-4a60-9739-066be9dd4cdc")).toBeTruthy();
    expect(screen.getByText("worker-2")).toBeTruthy();
    const section = within(screen.getByRole("region", { name: "Tetragon 요청 귀속" }));
    expect(section.getByText("시간창이 겹친 사건 1건")).toBeTruthy();
    expect(section.getByText(/읽은 범위에서 후보 2건/)).toBeTruthy();
    expect(section.getByText(/같은 Pod·노드 3건/)).toBeTruthy();
    expect(section.getByRole("link", { name: "사건 기록" }).getAttribute("href")).toBe(
      `/runtime/events?sel=${encodeURIComponent(eventId)}`,
    );
  });

  it.each([
    ["byul.file.read", "파일 읽기", true], ["byul.file.write", "파일 쓰기", true],
    ["subprocess.Popen", "프로세스 실행", true], ["byul.file.read", "파일 읽기", false],
  ] as const)("limits audited action to the matched request %s %s %s", async (audit_event, label, own) => {
    const detail = structuredClone(sample);
    const at = "2026-11-25T07:33:21Z";
    const match = { request_id: own ? detail.request_id : "9".repeat(32), upstream_request_id: null,
      source: "sys_audit" as const, audit_event, stage: "tokenize", stage_id: 24 };
    detail.tetragon_attribution = {
      state: "candidate", gateway_window: "read", observation_window: "read", truncated: false,
      entries: [{
        event_id: "feed:" + "a".repeat(64), observed_at: at, actor_state: "confirmed", request_state: "candidate",
        basis: "same_pod_node_and_gateway_interval", candidate_count: 2, reason: "time_overlap",
        clock: {state:"bounded", evidence_sha256:"b".repeat(64), gateway_earliest_at:at,
          gateway_latest_at:at, gateway_observation_session_id:"c".repeat(32)},
        attribution_evidence: { tier:"plugin_matched", plugin_match:match, plugin_matches:[match] },
      }],
    };
    renderRequest(detail);
    const section = within(await screen.findByRole("region", {name:"Tetragon 요청 귀속"}));
    expect(Boolean(section.queryByText(/단계 번호 24/))).toBe(own);
    expect(Boolean(section.queryByText(new RegExp("감사 기록과 일치한 동작 · " + label)))).toBe(own);
  });

  it("shows only the local batch reference and preserves the attribution hold", async () => {
    const detail = structuredClone(sample);
    const at = "2026-11-25T07:33:21Z";
    const local = { request_id: detail.request_id, upstream_request_id: null,
      source: "sys_audit" as const, batch_tick: 33 };
    detail.tetragon_attribution = {
      state: "candidate", gateway_window: "read", observation_window: "read", truncated: false,
      entries: [{
        event_id: "feed:" + "a".repeat(64), observed_at: at, actor_state: "confirmed", request_state: "candidate",
        basis: "same_pod_node_and_gateway_interval", candidate_count: 2, reason: "time_overlap",
        clock: { state: "bounded", evidence_sha256: "b".repeat(64), gateway_earliest_at: at,
          gateway_latest_at: at, gateway_observation_session_id: "c".repeat(32) },
        attribution_evidence: { tier: "plugin_candidates", plugin_match: null, reason: "batch_scope",
          plugin_matches: [{ ...local, request_id: "9".repeat(32), batch_tick: 44 }, local] },
      }],
    };
    renderRequest(detail);
    const section = within(await screen.findByRole("region", { name: "Tetragon 요청 귀속" }));
    expect(section.getByText(/배치 번호 33/)).toBeTruthy();
    expect(section.queryByText(/배치 번호 44/)).toBeNull();
    expect(section.getByText("배치 구성원 후보")).toBeTruthy();
    expect(section.queryByText(/감사 기록과 일치한 동작/)).toBeNull();
  });

  it("shows a missing clock separately from unverified sensor continuity", async () => {
    const detail = structuredClone(sample);
    const retained = { earliest_at: "2026-11-25T07:33:20Z", latest_at: "2026-11-25T07:33:21Z" };
    detail.tetragon_attribution = {
      state: "unknown", gateway_window: "read", observation_window: "read", truncated: false,
      entries: [], reasons: ["clock_sample_missing"],
      coverage: {
        gateway: { state: "incomplete", read: null, retained_time_range: retained, journal_order: "nondecreasing",
          continuity: "unverified", reasons: ["gateway_journal_continuity_unverified"] },
        observation: { state: "incomplete", read: null, retained_time_range: retained, journal_order: "nondecreasing",
          continuity: "unverified", reasons: ["sensor_continuity_unverified"] },
      },
    };
    renderRequest(detail);
    const section = within(await screen.findByRole("region", { name: "Tetragon 요청 귀속" }));
    expect(section.getByText("모름")).toBeTruthy();
    expect(section.getByText("노드 시계 보정 표본 없음")).toBeTruthy();
    expect(section.getByText(/센서 수집 연속성 미확인/)).toBeTruthy();
    expect(section.queryByText("일부 범위만 확인")).toBeNull();
  });

  it("shows an uppercase final disconnect as client-side termination", async () => {
    const detail = structuredClone(sample);
    detail.final_outcome = "CLIENT_DISCONNECTED";
    detail.decision.reason_code = "CLIENT_DISCONNECTED";
    renderRequest(detail);
    expect(await screen.findByText("클라이언트 연결 끊김")).toBeTruthy();
    expect(screen.getByText("클라이언트 연결 중단")).toBeTruthy();
  });

  it("shows Gateway disconnect even with no native receipt", async () => {
    const detail = structuredClone(sample);
    detail.backend_kind = "sglang";
    detail.native.engine_receipts = [];
    detail.termination_observation = {
      gateway_outcome: "client_disconnected", client_disconnect: "observed", engine_termination: "unconfirmed",
      worker_gpu_release: "unconfirmed", evidence_kind: null, projection_sha256: null,
    };
    renderRequest(detail);
    const section = within(await screen.findByRole("region", { name: "연결 종료와 엔진 관측" }));
    expect(section.getByText("클라이언트 연결 종료").parentElement?.textContent).toContain("관측");
    expect(section.getByText("엔진 취소 전달").parentElement?.textContent).toContain("미확인");
    expect(section.getByText("스케줄러 작업 종료").parentElement?.textContent).toContain("미확인");
    expect(section.getByText("엔진 작업 종료").parentElement?.textContent).toContain("미확인");
    expect(section.getByText("worker GPU 자원 회수").parentElement?.textContent).toContain("미확인");
    expect(screen.queryByRole("region", { name: "요청별 native 종결" })).toBeNull();
  });
});


describe("정확한 요청 ID 조회", () => {
  const page = "/runtime/requests";
  const detailPath = `/api/runtime/requests/${sample.request_id}`;
  const detailResponse = {
    row: null, event: null, event_invalid: null, detail: sample, detail_invalid: null, evidence: [], source: SOURCE,
  };

  it("opens a deep link while the recent list is still pending", async () => {
    const fetch = vi.fn((input: RequestInfo | URL) => {
      const path = String(input);
      if (path === "/api/runtime/requests") return new Promise<Response>(() => undefined);
      return Promise.resolve(new Response(JSON.stringify(path === detailPath ? detailResponse : { items: [] })));
    });
    vi.stubGlobal("fetch", fetch);
    renderAt(`${page}?sel=${sample.request_id}&period=1h&outcome=denied&env=other`, page, <RequestsPage />);
    const panel = within(await screen.findByRole("complementary", { name: "상세" }));
    expect(await panel.findByRole("heading", { name: "요청 상세" })).toBeTruthy();
    const download = await panel.findByRole("link", { name: "증거 파일 내려받기" });
    expect(download.getAttribute("href")).toBe(detailPath + "/evidence");
    expect(fetch.mock.calls.some(([input]) => String(input) === detailPath)).toBe(true);
  });

  it("validates the whole ID and opens the exact path despite an empty filtered list", async () => {
    const calls = mockApi({
      "/api/runtime/requests": { items: [], invalid: [], truncated: true, source: SOURCE },
      [detailPath]: detailResponse,
    });
    renderAt(`${page}?period=1h&outcome=denied&q=another`, page, <RequestsPage />);
    const input = screen.getByRole("textbox", { name: "전체 요청 ID" });
    fireEvent.change(input, { target: { value: "a123" } });
    fireEvent.click(screen.getByRole("button", { name: "ID로 조회" }));
    expect(screen.getByText("요청 ID는 32자리 16진수입니다.")).toBeTruthy();
    expect(calls.some(call => call.url.startsWith("/api/runtime/requests/"))).toBe(false);

    fireEvent.change(input, { target: { value: ` ${sample.request_id.toUpperCase()} ` } });
    fireEvent.click(screen.getByRole("button", { name: "ID로 조회" }));
    expect(await screen.findByRole("link", { name: "증거 파일 내려받기" })).toBeTruthy();
    expect(calls.some(call => call.url === detailPath && call.method === "GET")).toBe(true);
  });

  it("omits the download when Platform denies the export permission", async () => {
    mockApi({ [detailPath]: { ...detailResponse, can_export_evidence: false } });
    renderAt(`${page}?sel=${sample.request_id}`, page, <RequestsPage />);
    await screen.findByRole("region", { name: "요청 판정 요약" });
    expect(screen.queryByRole("link", { name: "증거 파일 내려받기" })).toBeNull();
  });

  it("keeps a bounded-window lookup open and separate from a missing request", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input) === detailPath
      ? new Response(JSON.stringify({ detail: { code: "REQUEST_WINDOW_INCOMPLETE", message: "bounded" } }), { status: 503 })
      : new Response(JSON.stringify({ items: [], invalid: [], truncated: true, source: SOURCE }))));
    renderAt(`${page}?sel=${sample.request_id}`, page, <RequestsPage />);
    const panel = within(await screen.findByRole("complementary", { name: "상세" }));
    expect(await panel.findByText("조회 범위에서 이 요청의 존재 여부를 확인할 수 없습니다.")).toBeTruthy();
    expect(panel.queryByText("항목 미발견")).toBeNull();
    fireEvent.click(panel.getByRole("button", { name: "상세 닫기" }));
    expect(screen.queryByRole("complementary", { name: "상세" })).toBeNull();
  });
});


roleBeforeEach(() => setFixtureRole({ status: "signed_in", user: {
  id: "fixture-exporter", role: "evidence_exporter", default_password: false,
  must_change: false, password_change_required: false,
} }));
roleAfterEach(() => setFixtureRole({ status: "loading" }));
