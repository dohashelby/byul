import { Alert, HeadlessMantineProvider } from "@mantine/core";
import bannerStyle from "../components/ui.module.css";
import { Suspense, useEffect, useRef, useState } from "react";
import { Link, Outlet, useLocation, useSearchParams } from "react-router-dom";
import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { hasLabReportSource, useLabReport, useDocList, useMeta, useRevalidation, useRuntimeStatus } from "../api/hooks";
import { useRuntimeProblems, type RuntimeProblems } from "../pages/runtime/problems";
import { observationState } from "../pages/runtime/parts";
import { Banner, StateView } from "../components/Misc";
import { ApiError } from "../api/client";
import type { Meta } from "../api/types";
import { SourceExampleBanner } from "../components/SourceExampleBanner";
import { PERIODS, fromLocalInput, toLocalInput, type PeriodKey } from "../lib/time";
import { carry, useGlobalFilters, useParams } from "../lib/url";
import { AREAS, areaFor, isDashboardPath, matchesNavPath, titleFor, type AreaKey } from "./nav";
import { logout, ROLE_NAMES, useAuth } from "../api/auth";
import {
  Database, Users, Activity, Archive, Ban, Bell, BookOpenCheck, Boxes, ChartNoAxesCombined,
  ChevronRight, CirclePlay, ClipboardCheck, CloudCog, Cpu, FileCheck2, FileSearch,
  FolderSync, History, Layers3, ListFilter, Network, PanelLeft, Radar, Server, Settings2,
  ShieldCheck, Waypoints, type LucideIcon,
} from "lucide-react";
import l from "./Layout.module.css";

const navIcons: Record<string, LucideIcon> = {
  "/environments": Server,
  "/policies": ShieldCheck,
  "/update/execute": CirclePlay,
  "/update/results": FileCheck2,
  "/runtime/overview": ChartNoAxesCombined,
  "/runtime/requests": ListFilter,
  "/runtime/kv-reuse": Database,
  "/runtime/blocked": Ban,
  "/runtime/policy": ShieldCheck,
  "/runtime/target": Cpu,
  "/runtime/revalidation": FolderSync,
  "/runtime/observe/checks": ClipboardCheck,
  "/runtime/observe/collectors": Radar,
  "/runtime/observe/hubble": Network,
  "/runtime/observe/tetragon": FileSearch,
  "/runtime/observe/phases": Layers3,
  "/runtime/alerts": Bell,
  "/runtime/events": History,
  "/runtime/operations": Activity,
  "/runtime/enforce/cilium": Waypoints,
  "/runtime/enforce/tetragon": Boxes,
  "/runtime/enforce/lab": BookOpenCheck,
  "/runtime/access": Users,
  "/runtime/settings": Settings2,
  "/evidence": Archive,
};

const THEME_KEY = "byul-platform-theme";
const AREA_KEY = "byul-platform-area";

/** 마지막으로 있던 영역. 두 영역에 걸친 화면(증거 목록)에서 사이드바를 정하는 데만 쓴다. */
function useArea(pathname: string): AreaKey {
  const [last, setLast] = useState<AreaKey | null>(() => {
    try {
      return (sessionStorage.getItem(AREA_KEY) as AreaKey | null) ?? null;
    } catch {
      return null;
    }
  });
  const area = areaFor(pathname, last);
  useEffect(() => {
    if (area === last) return;
    setLast(area);
    try {
      sessionStorage.setItem(AREA_KEY, area);
    } catch {
      /* 저장 못 해도 주소로 영역을 정한다 */
    }
  }, [area, last]);
  return area;
}

function storedTheme(): "light" | "dark" | null {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null;
  }
}

function effectiveDark(): boolean {
  const t = document.documentElement.dataset.theme;
  if (t === "dark") return true;
  if (t === "light") return false;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

/** serving-runtime처럼 OS 설정을 따르고, 누르면 반대 모드를 기억한다. */
export function ThemeToggle() {
  const [dark, setDark] = useState(false);
  useEffect(() => {
    const t = storedTheme();
    if (t) document.documentElement.dataset.theme = t;
    setDark(effectiveDark());
  }, []);
  const toggle = () => {
    const next = effectiveDark() ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      /* 저장 못 해도 이번 화면에는 적용된다 */
    }
    setDark(next === "dark");
  };
  return (
    <button type="button" className={l.iconButton} onClick={toggle} aria-label="화면 모드 전환" title="화면 모드 전환">
      {dark ? (
        <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
          <circle cx="12" cy="12" r="4" fill="none" stroke="currentColor" strokeWidth="1.8" />
          <path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        </svg>
      ) : (
        <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
          <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
        </svg>
      )}
    </button>
  );
}

export function Brand() {
  return <span className={l.brandWordmark}>
    <span className={l.brandMark} aria-hidden="true"><svg width="34" height="34" viewBox="0 0 36 36" fill="currentColor">
        <path d="m18 0 3.7 11.4L30 6l-5.4 8.3L36 18l-11.4 3.7L30 30l-8.3-5.4L18 36l-3.7-11.4L6 30l5.4-8.3L0 18l11.4-3.7L6 6l8.3 5.4Z"/>
        <path d="m18 11 2.1 4.9L25 18l-4.9 2.1L18 25l-2.1-4.9L11 18l4.9-2.1Z" fill="var(--surface)"/>
      </svg></span>
    <span className={l.brandName}>BYUL <span>Platform</span></span>
  </span>;
}

function Sidebar({ areaKey }: { areaKey: AreaKey }) {
  const { pathname } = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  useEffect(() => setMenuOpen(false), [pathname]);
  const [params] = useSearchParams();
  const current = AREAS.find((a) => a.key === areaKey)!;
  const activePath = isDashboardPath(pathname) ? current.home : pathname;
  const auth = useAuth();
  const admin = auth.status === "signed_in" && auth.user.role === "admin";
  const showLab = hasLabReportSource(useLabReport().data);
  const reval = useRevalidation();
  const keep = carry(params);
  const openReval = reval.data?.items.filter((r) => r.status === "open").length ?? 0;
  const problems = useRuntimeProblems(false);
  const badgeOf = (key: string | undefined): number => {
    if (!key) return 0;
    if (key === "revalidation") return openReval;
    return problems ? (problems[key as keyof RuntimeProblems] as number) || 0 : 0;
  };
  // 오류 성격(처리 오류·Gateway 비활성·실패 등)은 빨강, 나머지 경고는 강조색(runtime 대시보드와 같음)
  const errorBadges = new Set(["requests", "policy", "cilium", "lab"]);

  return (
    <aside className={l.sidebar} onKeyDown={(event) => {
      if (event.key === "Escape" && menuOpen) {
        setMenuOpen(false);
        menuButton.current?.focus();
      }
    }}>
      <div className={l.sidebarHeader}>
        <Link to={`/${keep}`} className={l.brand} title="첫 화면으로"><Brand /></Link>
        <button ref={menuButton} type="button" className={l.menuButton} onClick={() => setMenuOpen(!menuOpen)} aria-controls="sidebar-menu" aria-expanded={menuOpen}>
          <PanelLeft size={17} aria-hidden /> 메뉴
        </button>
      </div>
      <div id="sidebar-menu" className={`${l.sidebarBody} ${menuOpen ? l.sidebarOpen : ""}`}>
        <nav className={l.areaSwitch} aria-label="영역">
          {AREAS.map((a) => (
            <Link
              key={a.key}
              to={`${a.home}${keep}`}
              aria-current={a.key === current.key ? "true" : undefined}
              className={`${l.areaTab} ${a.key === current.key ? l.areaTabActive : ""}`}
            >
              {a.short}
            </Link>
          ))}
        </nav>
        <nav className={l.nav} aria-label={`${current.title} 화면`}>
          <span className={l.areaTitle}>{current.title}</span>
          {current.groups.map((g) => (
            <div key={g.title} className={l.group}>
              <span className={l.groupTitle}>{g.title}</span>
              {g.items.filter(i => (!i.requiresLab || showLab) && (i.path !== "/runtime/access" || admin)
                && (i.path !== "/runtime/kv-reuse" || (auth.status === "signed_in" && auth.user.role === "evidence_exporter"))).map((i) => {
                const active = matchesNavPath(activePath, i.path);
                const badge = badgeOf(i.badge);
                const Icon = navIcons[i.path];
                return <Link key={i.path} to={`${i.path}${keep}`} title={i.description} aria-current={active ? "page" : undefined} className={`${l.link} ${active ? l.active : ""}`}>
                  {Icon && <Icon size={17} aria-hidden />}
                  <span className={l.navLabel}>{i.label}</span>
                  {badge > 0 && <span className={`${l.navBadge} ${errorBadges.has(i.badge ?? "") ? l.navBadgeError : ""}`}>{badge}</span>}
                </Link>;
              })}
            </div>
          ))}
        </nav>
        {areaKey === "runtime" && <div className={l.footer}>
          <Link className={l.link} to={`/runtime/settings${keep}#system-info`}><CloudCog size={17} aria-hidden />시스템 정보</Link>
        </div>}
      </div>
    </aside>
  );
}

function pad(n: number) {
  return String(n).padStart(2, "0");
}

function Pagebar({ areaKey }: { areaKey: AreaKey }) {
  const { pathname } = useLocation();
  const isDashboard = isDashboardPath(pathname);
  const editing = /^\/(environments|policies)\//.test(pathname);
  const title = titleFor(pathname);
  const area = AREAS.find((item) => item.key === areaKey)!;
  const { period, from, to, env } = useGlobalFilters();
  const [, patch] = useParams();
  const envs = useDocList("environments");
  const qc = useQueryClient();
  const fetching = useIsFetching();
  const [refreshedAt, setRefreshedAt] = useState<Date | null>(null);

  const refresh = async () => {
    await qc.invalidateQueries();
    setRefreshedAt(new Date());
  };
  const d = refreshedAt;

  return (
    <header className={`${l.pagebar} ${editing ? l.editorBar : ""}`}>
      <div className={l.pageContext}>
        <span className={l.contextArea}>{area.short}</span>
        <ChevronRight className={l.contextDivider} size={15} aria-hidden />
        {isDashboard || editing ? <span className={l.title}>{title}</span> : <h1 className={l.title}>{title}</h1>}
      </div>
      {areaKey === "runtime" && !matchesNavPath(pathname, "/runtime/kv-reuse") && <div className={l.filters} aria-label="표시 범위">
        <label className={`${l.chip} ${period !== "all" ? l.chipActive : ""}`}>
          <span className={l.chipKey}>기간</span>
          <select
            aria-label="기간"
            value={period}
            onChange={(e) => patch({ period: e.target.value as PeriodKey, ...(e.target.value !== "custom" ? { from: null, to: null } : {}) })}
          >
            {PERIODS.map((p) => (
              <option key={p.key} value={p.key}>
                {p.label}
              </option>
            ))}
          </select>
        </label>
        {period === "custom" && (
          <>
            <label className={l.chip}>
              <span className={l.chipKey}>시작</span>
              <input type="datetime-local" value={toLocalInput(from)} onChange={(e) => patch({ from: fromLocalInput(e.target.value) })} />
            </label>
            <label className={l.chip}>
              <span className={l.chipKey}>끝</span>
              <input type="datetime-local" value={toLocalInput(to)} onChange={(e) => patch({ to: fromLocalInput(e.target.value) })} />
            </label>
            <button type="button" className={l.chipReset} onClick={() => patch({ period: null, from: null, to: null })} title="기간을 전체로 되돌림">
              기간 초기화 ×
            </button>
          </>
        )}
        <label className={l.chip}>
          <span className={l.chipKey}>환경</span>
          <select aria-label="환경" value={env ?? ""} onChange={(e) => patch({ env: e.target.value || null })}>
            <option value="">전체</option>
            {envs.data?.items.map((e) => (
              <option key={e.doc_id} value={e.doc_id}>
                {e.doc_id}
                {e.target_ref ? ` (${e.target_ref})` : ""}
              </option>
            ))}
          </select>
        </label>
      </div>}
      <div className={l.right}>
        <span className={l.refreshState} title={d?.toISOString()}>
          {d && `새로고침 ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`}
        </span>
        <button type="button" className={l.iconButton} onClick={refresh} disabled={fetching > 0} aria-label="새로고침" title="새로고침">
          <svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true">
            <path d="M20 12a8 8 0 1 1-2.34-5.66M20 4v4h-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
        <ThemeToggle />
        <UserMenu />
      </div>
    </header>
  );
}

/** 로그인한 계정·역할, 비밀번호 변경, 로그아웃. 로그인이 꺼진 배포에서는 숨긴다. */
export function UserMenu() {
  const auth = useAuth();
  const [params] = useSearchParams();
  if (auth.status !== "signed_in") return null;
  return (
    <span className={l.user}>
      <span title={`역할: ${auth.user.role}`}>
        {auth.user.id} · {ROLE_NAMES[auth.user.role]}
      </span>
      <Link to={`/account/password${carry(params)}`} className={l.userLink}>
        비밀번호 변경
      </Link>
      <button type="button" className="btn btn-small" onClick={() => void logout()}>
        로그아웃
      </button>
    </span>
  );
}

export function PasswordChangeWarning() {
  const auth = useAuth();
  const [params] = useSearchParams();
  if (auth.status !== "signed_in" || !(auth.user.default_password || auth.user.must_change)) return null;
  return <HeadlessMantineProvider>
    <Alert unstyled role="status" className={`${bannerStyle.banner} ${bannerStyle.bannerUnofficial}`}>
      {auth.user.default_password ? "기본 비밀번호 사용 중입니다. " : "비밀번호 변경이 필요합니다. "}
      <Link to={`/account/password${carry(params)}`} aria-label="안내에서 비밀번호 변경">비밀번호 변경</Link>
    </Alert>
  </HeadlessMantineProvider>;
}

function pad2(n: number) {
  return String(n).padStart(2, "0");
}

/** runtime 대시보드처럼 연결이 끊기면 마지막 성공 시각과 함께 띠를 띄우고 화면을 흐리게 한다. */
function useRuntimeStale(connection: Meta["runtime_connection"] | undefined): string | null {
  const q = useRuntimeStatus();
  if (connection === "unauthorized" || (q.isError && q.error instanceof ApiError && q.error.kind === "unauthorized")) {
    return "런타임 인증에 실패했습니다. 조회 인증 정보를 확인하세요.";
  }
  if (!q.isError && connection !== "disconnected") return null;
  const last = q.dataUpdatedAt ? new Date(q.dataUpdatedAt) : null;
  const since = last ? `마지막 수집 ${pad2(last.getHours())}:${pad2(last.getMinutes())}:${pad2(last.getSeconds())}` : "수신 기록 없음";
  return `런타임 연결 단절 · ${since}. 서버와 연결 설정을 확인하세요.`;
}

export function Layout() {
  const meta = useMeta();
  const runtimeStale = useRuntimeStale(meta.data?.runtime_connection);
  const { pathname } = useLocation();
  const areaKey = useArea(pathname);
  useEffect(() => {
    if (!window.location.hash) document.documentElement.scrollTop = 0;
  }, [pathname]);
  const stale = areaKey === "runtime" ? runtimeStale : null;
  const status = useRuntimeStatus().data?.item;
  const unavailable = areaKey === "runtime" && status
    ? ([
        ["Hubble", "observation_feed_hubble", "network_flow"],
        ["Tetragon", "observation_feed_tetragon", "process_exec"],
      ] as const).filter(([, source, kind]) => {
        const collector = status.collectors.find((c) => c.source === source);
        return collector !== undefined && (collector.state !== "ok" || observationState(status.observations.origins_by_kind[kind], collector)[1] === "off");
      }).map(([name]) => name)
    : [];
  return (
    <div className={l.shell} data-runtime-ui={areaKey === "runtime" ? "" : undefined}>
      <a href="#byul-main" className={l.skip}>본문으로 이동</a>
      <Sidebar areaKey={areaKey} />
      <div className={l.main}>
        <Pagebar areaKey={areaKey} />
        <PasswordChangeWarning />
        {areaKey === "runtime" && meta.isError && !stale && <Banner kind="unofficial">자료 출처를 확인하지 못했습니다. 시스템 정보에서 연결 상태를 확인하세요.</Banner>}
        {stale && <Banner kind="unofficial">{stale} <Link to="/runtime/settings#system-info">연결 설정 보기</Link></Banner>}
        {areaKey === "runtime" && <SourceExampleBanner meta={meta.data} />}
        <main id="byul-main" tabIndex={-1} className={areaKey === "runtime" ? l.runtimeBody : undefined}>
          <Suspense fallback={<StateView kind="loading" />}><Outlet /></Suspense>
        </main>
        {areaKey === "runtime" && unavailable.length > 0 && (
          <details className={l.sourceNotes}>
            <summary>수집 범위 · {unavailable.join(", ")} 수집 공백 확인 필요</summary>
            <Banner kind="unofficial">관측 불가: 해당 구간 이벤트 누락 가능 ({unavailable.join(", ")})</Banner>
          </details>
        )}
      </div>
    </div>
  );
}
