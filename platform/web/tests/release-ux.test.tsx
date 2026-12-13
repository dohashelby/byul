import { fireEvent, screen, waitFor } from "@testing-library/react";
import { useLocation } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { DataTable } from "../src/components/DataTable";
import { DetailPanel } from "../src/components/DetailPanel";
import { CopyValue } from "../src/components/Value";
import { RequestsPage } from "../src/pages/RequestsPage";
import { BlockedPage } from "../src/pages/BlockedPage";
import { mockApi, renderAt, SOURCE } from "./helpers";

const empty = { items: [], invalid: [], source: SOURCE, truncated: false };
function Location() {
  return <span data-testid="params">{useLocation().search}</span>;
}
const params = () => new URLSearchParams(screen.getByTestId("params").textContent ?? "");

describe("운영 탐색과 접근성", () => {
  it("접힌 요청 조건을 하나씩 해제하고 기간과 다른 조건을 유지한다", async () => {
    mockApi({ "/api/runtime/requests": empty });
    renderAt("/runtime/requests?period=24h&model=test-model&outcome=denied", "/runtime/requests", <><Location/><RequestsPage/></>);
    fireEvent.click(await screen.findByRole("button", { name: "모델 필터 해제" }));
    expect(params().has("model")).toBe(false);
    expect(params().get("outcome")).toBe("denied");
    expect(params().get("period")).toBe("24h");
    fireEvent.click(screen.getByText("필터 지우기"));
    expect(params().toString()).toBe("period=24h");
  });

  it("차단 검색을 지워도 선택한 유형은 유지한다", async () => {
    mockApi({ "/api/runtime/requests": empty, "/api/runtime/events": empty });
    renderAt("/runtime/blocked?section=network&q=demo", "/runtime/blocked", <><Location/><BlockedPage/></>);
    expect(await screen.findByText(/이 유형에 검색 결과가 없습니다/)).toBeTruthy();
    expect(screen.queryByText(/Hubble DROPPED 기록이 없습니다/)).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "검색 지우기" }));
    expect(await screen.findByText(/Hubble DROPPED 기록이 없습니다/)).toBeTruthy();
    expect(params().toString()).toBe("section=network");
    expect(screen.getByRole("tab", { name: "정책 차단 0건 / 기타 드롭 0건" }).getAttribute("aria-selected")).toBe("true");
  });

  it("열 설정이 잘못되어도 빈 표가 되지 않고 마지막 열은 유지한다", () => {
    const key = "cols:release-test";
    localStorage.setItem(key, '["a","b"]');
    try {
      renderAt("/update/results", "/update/results", <DataTable storageKey="release-test" rows={["row"]} rowKey={x => x}
        columns={["a","b"].map(id => ({id, header:id, cell: () => id}))} />);
      const toggle = screen.getByRole("button", { name: "열 2/2" });
      fireEvent.click(toggle);
      fireEvent.click(screen.getByRole("checkbox", {name:"a"}));
      expect(screen.getByRole("checkbox", {name:"b"}).hasAttribute("disabled")).toBe(true);
      fireEvent.click(screen.getByText("기본 열 복원"));
      expect(screen.getAllByRole("columnheader")).toHaveLength(2);
      fireEvent.keyDown(screen.getByRole("checkbox", {name:"b"}), {key:"Escape"});
      expect(document.activeElement).toBe(toggle);
    } finally { localStorage.removeItem(key); }
  });

  it("원본 탭을 방향키로 열고 Home으로 요약에 돌아간다", () => {
    renderAt("/", "/", <DetailPanel title="요청" onClose={vi.fn()} tabs={[
      {id:"summary", label:"요약", content:"기록"}, {id:"raw", label:"원본", content:"원본 데이터"}
    ]}/>);
    const tab = (name:string) => screen.getByRole("tab", { name });
    fireEvent.keyDown(tab("요약"), {key:"ArrowRight"});
    expect(document.activeElement).toBe(tab("원본"));
    expect(screen.getByRole("tabpanel", {name:"원본"}).textContent).toBe("원본 데이터");
    fireEvent.keyDown(tab("원본"), {key:"Home"});
    expect(document.activeElement).toBe(tab("요약"));
  });

  it("축약된 값은 전체를 복사하며 거부 시 직접 선택할 값을 표시한다", async () => {
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("denied"));
    const value = "0123456789abcdef";
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    try {
      renderAt("/", "/", <CopyValue value={value} n={8} label="요청 ID"/>);
      expect(screen.getByText("01234567…")).toBeTruthy();
      const button = screen.getByRole("button", {name:"요청 ID 복사"});
      fireEvent.click(button);
      await waitFor(() => expect(screen.getByRole("status").textContent).toBe("복사됨"));
      expect(writeText).toHaveBeenCalledWith(value);
      fireEvent.click(button);
      expect(await screen.findByText(value)).toBeTruthy();
    } finally { vi.unstubAllGlobals(); }
  });
});
