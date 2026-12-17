import { afterEach, expect, it } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { __setAuthForTest } from "../src/api/auth";
import { AuditEvidenceLinks } from "../src/pages/AuditEvidenceLinks";
import { renderAt } from "./helpers";

afterEach(() => __setAuthForTest({ status: "loading" }));

it("공개 대조표 전 항목을 등록된 조회 화면에 연결하고 관리자 경로를 제한한다", () => {
  renderAt("/", "*", <AuditEvidenceLinks />);
  fireEvent.click(screen.getByText("ISMS-P 감사 근거 찾기"));
  const select = screen.getByLabelText("감사 항목") as HTMLSelectElement;
  expect(new Set(Array.from(select.options, opt => opt.text.split(" ")[0])).size).toBe(36);
  for (const option of Array.from(select.options)) {
    fireEvent.change(select, { target: { value: option.value } });
    for (const link of screen.getAllByRole("link")) {
      expect(link.textContent).not.toBe("byul");
      expect(link.getAttribute("href")).toMatch(/^\/(runtime|update)\//);
      expect(link.getAttribute("href")).not.toBe("/runtime/access");
    }
  }
  fireEvent.change(select, { target: { value: "1" } });
  expect(screen.getByText(/관리자 전용/)).toBeTruthy();
  __setAuthForTest({ status: "signed_in", user: {
    id: "admin", role: "admin", default_password: false, must_change: false, password_change_required: false,
  } });
  return screen.findByRole("link", { name: "사용자·그룹" }).then(el => {
    expect(el.getAttribute("href")).toBe("/runtime/access");
  });
});
