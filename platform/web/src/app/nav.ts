export type NavItem = { path: string; label: string; match?: string; description?: string; badge?: string; requiresLab?: boolean };
export type NavGroup = { title: string; items: NavItem[] };
export type AreaKey = "input" | "update" | "runtime";
export type Area = { key: AreaKey; title: string; short: string; home: string; groups: NavGroup[] };

// 화면은 세 영역으로 나뉜다. 첫 화면(/)에서 영역을 고르면 사이드바에는 그 영역 메뉴만 뜬다.
// 증거 목록은 update·runtime 양쪽이 만든 증거라 두 영역 모두에 둔다.
const EVIDENCE: NavGroup = { title: "증거", items: [{ path: "/evidence", label: "증거 목록" }] };

// Runtime 묶음은 삭제된 runtime 대시보드의 메뉴 구성(요청 통제·관측·통제 적용)을 그대로 따른다.
export const AREAS: Area[] = [
  {
    key: "input",
    title: "정책 · 환경 입력",
    short: "정책·환경",
    home: "/environments",
    groups: [
      {
        title: "입력",
        items: [
          { path: "/environments", label: "환경" },
          { path: "/policies", label: "정책" },
        ],
      },
    ],
  },
  {
    key: "update",
    title: "Update · 격리 검증",
    short: "Update",
    home: "/update/results",
    groups: [{ title: "검증", items: [{ path: "/update/execute", label: "검증 실행" }, { path: "/update/results", label: "검증 결과" }] }, EVIDENCE],
  },
  {
    key: "runtime",
    title: "런타임 · 운영 통제",
    short: "런타임",
    home: "/runtime/overview",
    groups: [
      {
        title: "요청 통제",
        items: [
          { path: "/runtime/overview", badge: "overview", label: "현황", description: "요청 판정과 관측 사건을 통합 조회" },
          { path: "/runtime/requests", badge: "requests", label: "요청" },
          { path: "/runtime/kv-reuse", label: "KV 캐시 격리" },
          { path: "/runtime/blocked", label: "차단 내역", description: "엔진 미전달 요청·네트워크 차단·파일 차단 시도" },
          { path: "/runtime/policy", badge: "policy", label: "적용 정책", description: "Gateway가 요청에 적용하는 정책" },
          { path: "/runtime/target", badge: "target", label: "대상 엔진", description: "등록·검증된 추론 엔진" },
          // 재검증 요청은 runtime이 운영 중 변화(자산·구성 drift·정책 내용)를 보고 연다.
          { path: "/runtime/revalidation", badge: "revalidation", label: "재검증 요청", description: "자산·구성 변경으로 다시 확인할 항목" },
        ],
      },
      {
        title: "관측",
        items: [
          { path: "/runtime/observe/checks", label: "점검 범위", description: "선정 점검의 적용 조건·관측원·증거와 미확인 범위" },
          { path: "/runtime/observe/collectors", badge: "observe", label: "수집 상태", description: "관측 수집기의 연결·지연·오류 상태" },
          { path: "/runtime/observe/hubble", label: "네트워크 이벤트 (Hubble)", description: "네트워크 통신 결과와 차단 기록" },
          { path: "/runtime/observe/tetragon", badge: "tetragonFlagged", label: "프로세스·파일 이벤트 (Tetragon)", description: "엔진 내부 실행과 파일 접근 기록" },
          { path: "/runtime/observe/phases", label: "엔진 실행 단계", description: "모델 적재·컴파일·추론 시간 구간" },
          { path: "/runtime/alerts", label: "탐지 알림", description: "판정·대상·단계별 탐지 이벤트 집계" },
          { path: "/runtime/events", label: "사건 로그" },
        ],
      },
      {
        title: "통제 적용",
        items: [
          { path: "/runtime/operations", label: "운영 요청", description: "정책 묶음·모드 전환의 승인·실행 기록" },
          { path: "/runtime/enforce/cilium", badge: "cilium", label: "네트워크 정책 (Cilium)", description: "통신 차단 정책과 적용 상태" },
          { path: "/runtime/enforce/tetragon", label: "파일·프로세스 정책 (Tetragon)", description: "실제 정책 모드·서버 점검·전환 결과·시험 근거" },
          { path: "/runtime/enforce/lab", badge: "lab", label: "검증 시험 (Lab)", requiresLab: true, description: "실제 차단·허용 결과 확인" },
        ],
      },
      { title: "설정", items: [{ path: "/runtime/access", label: "사용자·그룹" }, { path: "/runtime/settings", label: "설정·인증" }] },
      EVIDENCE,
    ],
  },
];

export const matchesNavPath = (pathname: string, path: string) => pathname === path || pathname.startsWith(`${path}/`);

export function isDashboardPath(pathname: string) {
  const path = pathname.replace(/\/$/, "");
  return path === "/dashboard" || path === "/runtime/overview";
}

/** 주소가 속한 영역. 두 영역에 걸친 화면(증거 목록)은 직전에 있던 영역을 따른다. */
export function areaFor(pathname: string, last: AreaKey | null): AreaKey {
  if (isDashboardPath(pathname)) return "runtime";
  const owners = AREAS.filter((a) => a.groups.some((g) => g.items.some((i) => matchesNavPath(pathname, i.path))));
  if (owners.length === 1) return owners[0].key;
  if (last && owners.some((a) => a.key === last)) return last;
  return owners[0]?.key ?? last ?? "runtime";
}

export function titleFor(pathname: string): string {
  if (isDashboardPath(pathname)) return "현황";
  if (pathname === "/account/password") return "비밀번호 변경";
  for (const a of AREAS) for (const g of a.groups) for (const i of g.items) if (matchesNavPath(pathname, i.path)) return i.label;
  return "byul";
}
