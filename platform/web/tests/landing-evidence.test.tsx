import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { LandingPage } from "../src/pages/LandingPage";
import { __setAuthForTest } from "../src/api/auth";
import { useMeta } from "../src/api/hooks";
import { mockApi, renderAt } from "./helpers";

function MetaReady() {
  return useMeta().data ? <span>출처 조회 완료</span> : null;
}

describe("첫 화면 자료 출처", () => {
  it("로그인한 첫 화면에 기본 비밀번호 경고와 계정 동작을 표시한다", () => {
    __setAuthForTest({ status: "signed_in", user: {
      id: "admin", role: "admin", default_password: true, must_change: true, password_change_required: false,
    } });
    try {
      mockApi({});
      renderAt("/", "/", <LandingPage />);
      expect(screen.getByText(/기본 비밀번호.*사용 중/)).toBeTruthy();
      expect(screen.getByRole("link", { name: "비밀번호 변경" })).toBeTruthy();
      expect(screen.getByRole("button", { name: "로그아웃" })).toBeTruthy();
    } finally {
      __setAuthForTest({ status: "loading" });
    }
  });

  it("비밀번호 변경이 필요한 계정에 머리글 아래 안내를 표시한다", () => {
    __setAuthForTest({ status: "signed_in", user: {
      id: "fixture-operator", role: "runtime_operator", default_password: false, must_change: true, password_change_required: false,
    } });
    try {
      mockApi({});
      renderAt("/", "/", <LandingPage />);
      const header = screen.getByRole("banner");
      const notice = screen.getByText(/비밀번호 변경이 필요합니다/).closest('[role="status"]');
      expect(header.nextElementSibling).toBe(notice);
      expect(screen.getByRole("link", { name: "안내에서 비밀번호 변경" }).getAttribute("href")).toBe("/account/password");
      expect(screen.getByRole("link", { name: /업데이트 · 격리 검증/ }).textContent).toContain("엔진 업데이트를 격리 환경에서 검증합니다.");
    } finally {
      __setAuthForTest({ status: "loading" });
    }
  });

  it("실측 증거가 연결되면 여전히 예시인 출처만 알린다", async () => {
    mockApi({ "/api/meta": { example_mode: true, sources: [
      { name: "runtime", mode: "example" }, { name: "update", mode: "example" },
      { name: "evidence", mode: "file" }, { name: "store", mode: "example" },
    ], runtime_connection: "example", contracts_version: "0.1" } });
    renderAt("/", "/", <LandingPage />);
    const banner = (await screen.findByText("일부 예시 자료 포함")).closest('[role="status"]')!;
    expect(banner.textContent).not.toContain("evidence");
    expect(screen.queryByText(/일부 수집원은 합성/)).toBeNull();
  });

  it("모든 출처가 실제 연결되면 예시 배너가 없다", async () => {
    mockApi({ "/api/meta": { example_mode: false, sources: [
      { name: "runtime", mode: "live" }, { name: "update", mode: "file" },
      { name: "evidence", mode: "file" }, { name: "store", mode: "file" },
    ], runtime_connection: "connected", contracts_version: "0.1" } });
    renderAt("/", "/", <><LandingPage /><MetaReady /></>);
    await screen.findByText("출처 조회 완료");
    expect(screen.queryByText(/예시 자료는 검증 결과에 포함되지 않습니다/)).toBeNull();
  });
});
