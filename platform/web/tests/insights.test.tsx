import { fireEvent, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { bucketize, sliceRange } from "../src/lib/time";
import { EvidencePage } from "../src/pages/EvidencePage";
import { LandingPage } from "../src/pages/LandingPage";
import { mockApi, renderAt, SOURCE } from "./helpers";

it("차트의 양끝을 기존 범위에 맞추고 다음 구간의 첫 기록을 제외한다", () => {
  const range = {from:5000, to:65000};
  expect(sliceRange(range, 0, 60000)).toEqual({period:"custom",from:new Date(5000).toISOString(),to:new Date(59999).toISOString()});
  expect(sliceRange(range,60000,120000).to).toBe(new Date(65000).toISOString());
});

it("긴 이력의 대량 데이터에서 최근 건을 누락하지 않고 시각 누락은 별도로 센다", () => {
  const times: (string | null)[] = Array.from({length:150000},(_,i) => new Date(i * 3600000).toISOString());
  times.push(null);
  const {buckets,untimed} = bucketize(times, t => t, () => "seen" as const, ["seen"], {from:null,to:null});
  expect(untimed).toBe(1);
  expect(buckets.length).toBeLessThanOrEqual(500);
  expect(buckets.reduce((sum,b) => sum + b.seen,0)).toBe(150000);
  expect(buckets.at(-1)!.seen).toBeGreaterThan(0);
});

it("처음 여는 홈에서 등록 시작을 안내하고 운영 상태 조회 실패를 0건으로 표시하지 않는다", async () => {
  const empty = {items:[],invalid:[],source:SOURCE};
  mockApi({"/api/environments":empty, "/api/policies":empty, "/api/update/results":empty, "/api/update/runs":empty, "/api/runtime/events":empty});
  renderAt("/", "/", <LandingPage />);
  expect((await screen.findByRole("link",{name:"첫 환경 등록"})).getAttribute("href")).toBe("/environments/new");
  expect((await screen.findByRole("alert")).textContent).toContain("운영 상태");
  expect(screen.getByRole("link",{name:/운영 확인/}).textContent).not.toContain("0개");
});

it("증거 출처·해시로 좁힌 뒤 키보드로 원본 메타데이터를 연다", async () => {
  const items = ["gateway","runtime"].map((source,index) => ({
    producer:"byul", index_path:"index.json", item:{source, evidence_id:"ev-" + index, sha256:(index ? "b":"a").repeat(64),
      collector:{name:"test"},collected_at:"2026-12-10T00:00:00Z",data_origin:"EXAMPLE",refs:[],path:"test.json",bytes:2}
  }));
  mockApi({"/api/evidence":{items,invalid:[],source:SOURCE}});
  renderAt("/evidence","/evidence",<EvidencePage />);
  fireEvent.click(await screen.findByRole("button",{name:"gateway 1건"}));
  expect(screen.queryByText("ev-1")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox",{name:"증거 검색"}),{target:{value:"aaaa"}});
  fireEvent.keyDown(screen.getByRole("row",{name:/ev-0/}),{key:"Enter"});
  fireEvent.click(screen.getByRole("tab",{name:"원본 메타데이터"}));
  expect(screen.getByLabelText("상세").textContent).toContain("index.json");
});

it("증거 파일 조회 실패와 목록 형식 오류를 구분한다", async () => {
  mockApi({ "/api/evidence": {
    items: [], source: SOURCE,
    invalid: [
      { index: 1, errors: ["EVIDENCE_UNAVAILABLE"], raw: {} },
      { index: 2, errors: ["EVIDENCE_SYMLINK"], raw: {} },
      { index: 3, errors: ["/items/0: missing property"], raw: {} },
    ],
  } });
  renderAt("/evidence", "/evidence", <EvidencePage />);
  expect(await screen.findByText("파일 확인 실패 2건")).toBeTruthy();
  expect(screen.getByText("형식 오류 1건")).toBeTruthy();
  expect(screen.getByText("EVIDENCE_UNAVAILABLE")).toBeTruthy();
});
