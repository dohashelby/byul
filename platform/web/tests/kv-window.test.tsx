import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { __setAuthForTest } from "../src/api/auth";
import KvReusePage from "../src/pages/runtime/KvReusePage";
import { summarize, type WindowData, type Item } from "../src/pages/runtime/kvWindow";
import { mockApi, renderAt } from "./helpers";

const since = "2026-01-01T00:00:00Z", until = "2026-01-01T00:30:00Z";
const first: Item = {
  request_id: "a".repeat(32), recorded_at: since, principal_id: "staff-1", department: "심사",
  same_principal_blocks: 3, cross_principal_blocks: 7, source_unknown_blocks: 0, reason: null,
  producers: [{department:"영업", blocks:7}], cache_isolation_applied: false,
};
const last: Item = {
  ...first, request_id: "b".repeat(32), recorded_at: until, department:null, principal_id:"staff-2",
  cross_principal_blocks:0, producers:[], cache_isolation_applied: true,
};
const complete: WindowData = {since, until, incomplete:false, truncated:false, items:[first,last]};
function mount(data: WindowData, role: "viewer" | "admin" | "evidence_exporter" = "evidence_exporter") {
  __setAuthForTest({status:"signed_in",user:{role,id:"observer",default_password:false,must_change:false,password_change_required:false}});
  const calls = mockApi({"/api/runtime/kv-reuse": data});
  renderAt("/runtime/kv-reuse","/runtime/kv-reuse",<KvReusePage/>);
  return calls;
}

it("counts both time endpoints once, keeps empty intervals distinct and groups by consumer",()=>{
  const summary = summarize(complete);
  expect(summary).toMatchObject({requests:2, reused:2, shared:1, blocks:13, isolated:1, isolatedCross:0, uncertain:false});
  expect(summary.departments).toEqual([expect.objectContaining({name:null,blocks:3}),expect.objectContaining({name:"심사",blocks:10})]);
  expect(summary.points).toHaveLength(30);
  expect(summary.points[0].shared).toBe(1);
  expect(summary.points[1].shared).toBeNull();
  expect(summary.points[29].shared).toBe(0);
});
it("retains confirmed reuse alongside unknown producers without declaring clean isolation",()=>{
  const row = {...first,source_unknown_blocks:2, reason:"producer_unverified",cache_isolation_applied:true};
  expect(summarize({...complete, items:[row]})).toMatchObject({unknown:2,uncertain:true,blocks:12,shared:1,isolatedCross:1,history:[row]});
});
it.each(["viewer","admin"] as const)("does not fetch restricted records for %s", role=>{
  expect(mount(complete,role)).toHaveLength(0);
  expect(screen.getByText("권한 없음")).toBeTruthy();
});
it.each([
  {...complete, truncated:true, items:[last]},
  {...complete, incomplete:true, items:[last]},
  {...complete, items:[{...last,source_unknown_blocks:2,reason:"producer_unverified"}]},
  {...complete, incomplete:true, items:[{...last,same_principal_blocks:null,cross_principal_blocks:null,source_unknown_blocks:null,reason:"missing"}]},
])("does not show false zero on partial or unknown evidence",async data=>{
  mount(data);
  expect(await screen.findByText("교차 재사용 여부 미확인")).toBeTruthy();
  if (data.items[0].source_unknown_blocks) expect(screen.getByText(/출처 미확인 2블록/)).toBeTruthy();
  expect(screen.queryByText("0건")).toBeNull();
});
it("fetches one batch, changes duration, and requests details only on demand",async()=>{
  const calls=mount(complete);
  expect(await screen.findByText("영업 7블록")).toBeTruthy();
  expect(screen.getByText("staff-1")).toBeTruthy();
  expect(calls.map(c=>c.url)).toEqual(["/api/runtime/kv-reuse?minutes=30"]);
  fireEvent.change(screen.getByLabelText("KV 조회 기간"),{target:{value:"60"}});
  fireEvent.click(await screen.findByRole("button",{name:/aaaaaaaa/}));
  await waitFor(()=>expect(calls.map(c=>c.url)).toEqual(["/api/runtime/kv-reuse?minutes=30","/api/runtime/kv-reuse?minutes=60","/api/runtime/requests/"+first.request_id]));
});

it("filters all metrics by requesting department while retaining the producer and unknown option", async () => {
  const calls = mount(complete);
  await screen.findByText("영업 7블록");
  const filter = screen.getByLabelText("요청 부서") as HTMLSelectElement;
  function pick(label: string) {
    const value = Array.from(filter.options).find(o => o.text === label)!.value;
    fireEvent.change(filter, {target: {value}});
  }
  pick("심사");
  expect(screen.getByText("영업 7블록")).toBeTruthy();
  expect(screen.getAllByText("10블록").length).toBeGreaterThan(1);
  expect(screen.queryByText("3블록")).toBeNull();
  pick("부서 미확인");
  expect(screen.getByText("교차 재사용 기록 없음")).toBeTruthy();
  expect(screen.queryByText("staff-1")).toBeNull();
  expect(screen.getAllByText("3블록").length).toBeGreaterThan(1);
  pick("전체 부서");
  expect(screen.getByText("13블록")).toBeTruthy();
  expect(screen.getByText("staff-1")).toBeTruthy();
  expect(calls).toHaveLength(1);
});
