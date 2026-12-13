import { useRef } from "react";
import {
  ChevronRight,
  X,
  Activity,
  Cpu,
  FileText,
  Network,
  Server,
  ShieldCheck,
  Folder,
  Radio,
  Database,
  Boxes,
} from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { useGpuStatus } from "../../api/hooks";
import type { RequestRow, RuntimeEvent, RuntimeStatus, GpuSnapshot } from "../../api/types";
import { fmt, gpuChipState } from "../../lib/gpu";
import { APPROVAL_STATE, COLLECTOR_STATE, GATEWAY_REASON } from "../../lib/labels";
import { formatLocal } from "../../lib/time";
import { carry } from "../../lib/url";
import { type Layout, type Part, type Rack, type Signal } from "./model";
import { Console, Stage } from "./Stage";

type Module = Part & { url: string; rows: [string, string][]; icon: typeof Cpu };
type Runtime = {
  status?: RuntimeStatus | null;
  requests?: RequestRow[];
  events?: RuntimeEvent[];
  gpu?: GpuSnapshot;
  gpuFailed: boolean;
  blocked: number;
  dropped: number;
  process: number;
  files: number;
  processDetected: number;
  fileDetected: number;
};
const count = (n?: number) => (n == null ? "미확인" : n.toLocaleString("ko-KR") + "건");
const stamp = (s?: string | null) => (s ? formatLocal(s) : "시각 미확인");
const latest = (list: (string | null)[]) =>
  list.reduce<string>((a, v) => (v && (!a || Date.parse(v) > Date.parse(a)) ? v : a), "");
const state = (ok?: boolean | null): Signal => (ok == null ? "off" : ok ? "ok" : "bad");
const shown = (value?: boolean | null) => (value == null ? "미확인" : value ? "확인" : "아니요");
const signal = (v?: string): Signal =>
  v === "ok" ? "ok" : v === "error" ? "bad" : v === "partial" || v === "stale" ? "warn" : "off";

export function runtimeScene(data: Runtime, href: (path: string, extra?: Record<string, string>) => string) {
  const { requests, events, gpu, gpuFailed, status: s } = data;
  const p = s?.policy,
    b = s?.backend;
  const active = p?.gateway_active;
  const n = (type: string) => requests?.filter((r) => r.outcome === type).length;
  const delivered = requests?.filter((r) => r.delivery_attempted);
  const ok = s?.collectors.filter((c) => c.state === "ok").length;
  const models = [...new Set(requests?.flatMap((r) => (r.model ? [r.model] : [])))];
  const evidence = events?.filter((e) => e.evidence_refs?.length);
  const collector = (source: string) => s?.collectors.find((c) => c.source === "observation_feed_" + source);
  const observation = (id: string, title: string, icon: typeof Cpu, value?: number, extra?: string): Module => {
    const network = id === "network",
      feed = collector(network ? "hubble" : "tetragon");
    const status = feed ? (COLLECTOR_STATE[feed.state]?.label ?? feed.state) : "미확인";
    const kind = id === "process" ? "process_exec" : "file_access";
    return {
      id,
      title,
      icon,
      value: count(events ? value : undefined),
      tone: signal(feed?.state),
      note: status + " · " + stamp(feed?.last_success_at),
      url: network ? href("/runtime/observe/hubble") : href("/runtime/observe/tetragon", { kind }),
      rows: [
        ["수집기", status],
        ["최근 수집", stamp(feed?.last_success_at)],
        ["관측 내역", events ? extra! : "미확인"],
        ["구분", "관측 기록 · 요청 차단과 별도"],
      ],
    };
  };
  const devices = gpu?.gpus ?? [];
  const fresh = !!gpu?.gpus && !gpuFailed && gpu.fresh && gpu.state === "ok";
  const gpuLabel = gpuFailed
    ? "조회 실패"
    : !gpu
      ? "미확인"
      : fresh && gpu.gpus
        ? devices.length + "개"
        : gpu.state === "ok"
          ? "현황 미확인"
          : gpuChipState(gpu)[0];
  const modules: Module[] = [
    {
      id: "engine",
      title: "추론 엔진",
      icon: Cpu,
      value: b?.kind || "엔진 미확인",
      tone: state(b?.healthy),
      note: (b?.healthy == null ? "상태 미확인" : b.healthy ? "상태 정상" : "상태 오류") + " · " + stamp(b?.checked_at),
      url: href("/runtime/target"),
      rows: [
        ["운영 대상", s?.target?.target_ref ?? "미확인"],
        ["실행 판본", "미확인"],
        ["상태 점검", b?.healthy == null ? "미확인" : b.healthy ? "정상" : "오류"],
        ["추론 확인", shown(b?.inference_verified)],
        ["확인 시각", stamp(b?.checked_at)],
      ],
    },
    {
      id: "policy",
      title: "운영 정책",
      icon: ShieldCheck,
      value: p?.loaded ? (p.policy_ref?.policy_version ?? "판본 미기록") : p ? "미적용" : "미확인",
      tone: !p ? "off" : p.error_code ? "bad" : p.loaded && active ? "ok" : "warn",
      note: (active ? "통제 활성 · " : active === false ? "통제 꺼짐 · " : "통제 미확인 · ") + stamp(p?.loaded_at),
      url: href("/runtime/policy"),
      rows: [
        ["정책", p?.policy_ref?.policy_id ?? "미확인"],
        ["승인", p ? (APPROVAL_STATE[p.approval_state]?.label ?? "미확인") : "미확인"],
        ["로드", shown(p?.loaded)],
        ["게이트웨이 통제", shown(active)],
        ["불러온 시각", stamp(p?.loaded_at)],
      ],
    },
    {
      id: "gateway",
      title: "API Gateway",
      icon: Server,
      value: count(requests?.length),
      tone: active == null ? "off" : !active ? "warn" : n("error") ? "bad" : "blue",
      note: "허용 " + count(n("allowed")) + " · 최근 요청 " + stamp(latest(requests?.map((r) => r.recorded_at) ?? [])),
      url: href("/runtime/requests"),
      rows: [
        ["통제 활성", shown(active)],
        ["허용", count(n("allowed"))],
        ["전달 시도", count(delivered?.length)],
        ["미전달", count(requests ? data.blocked : undefined)],
        ["정책 거부", count(n("denied"))],
        ["오류", count(n("error"))],
      ],
    },
    {
      id: "assets",
      title: "요청 모델",
      icon: Boxes,
      value: requests ? models.length + "종" : "미확인",
      tone: models.length ? "blue" : "off",
      note: "요청에 기록된 모델 · 배포 상태 별도",
      url: href("/runtime/requests"),
      rows: [
        ["모델명", models.join(", ") || "기록 없음"],
        ["집계 범위", "조회 요청의 모델명 · 실제 로드 여부 미확인"],
      ],
    },
    {
      id: "resource",
      title: "GPU 자원",
      icon: Database,
      value: gpuLabel,
      tone: fresh ? "ok" : gpuFailed || gpu?.state === "error" ? "bad" : gpu?.state === "stale" ? "warn" : "off",
      note: "최근 수집 · " + stamp(gpu?.collected_at),
      url: href("/runtime/observe/collectors"),
      rows: [
        ["운영 전체", fresh ? "최근 수집값" : "현재 상태 미확인"],
        ["수집 시각", stamp(gpu?.collected_at)],
        ...devices.map((g): [string, string] => [
          "GPU " + g.index,
          [
            g.name,
            fmt(g.utilization_percent, "%"),
            fmt(g.memory_used_mib, "") + " / " + fmt(g.memory_total_mib, " MiB"),
            fmt(g.temperature_c, "°C"),
            fmt(g.power_w, " W", 1),
          ].join(" · "),
        ]),
      ],
    },
    observation(
      "network",
      "네트워크",
      Network,
      events?.filter((e) => e.source === "hubble").length,
      "드롭 " + count(data.dropped)
    ),
    observation("process", "프로세스", Activity, data.process, "탐지 " + count(data.processDetected)),
    observation("file", "파일", Folder, data.files, "탐지 " + count(data.fileDetected)),
    {
      id: "collector",
      title: "수집기 연결",
      icon: Radio,
      value: s?.collectors.length ? ok + "/" + s.collectors.length : s ? "미등록" : "미확인",
      tone: !s?.collectors.length ? "off" : ok === s.collectors.length ? "ok" : "warn",
      note: "최근 성공 · " + stamp(latest(s?.collectors.map((c) => c.last_success_at) ?? [])),
      url: href("/runtime/observe/collectors"),
      rows:
        s?.collectors.map((c) => [c.source, (COLLECTOR_STATE[c.state]?.label ?? c.state) + " · " + stamp(c.last_success_at)]) ??
        [],
    },
    {
      id: "evidence",
      title: "증거 연결 이벤트",
      icon: FileText,
      value: count(evidence?.length),
      tone: evidence?.length ? "blue" : "off",
      note: "최근 기록 · " + stamp(latest(evidence?.map((e) => e.recorded_at) ?? [])),
      url: href("/evidence"),
      rows: [
        ["조회 범위", "증거 참조가 있는 이벤트"],
        ["최근 기록", stamp(latest(evidence?.map((e) => e.recorded_at) ?? []))],
        ["저장소", s?.store?.state ?? "미확인"],
      ],
    },
  ];
  const [engine, policy, gateway, assets, resource, ...observe] = modules;
  const racks: Rack[] = [
    { ...policy, slot: "policy", blades: [policy] },
    { ...gateway, slot: "gateway", blades: [gateway, gateway] },
    { ...observe[3], slot: "observe", blades: [...observe].reverse() },
    { ...engine, slot: "core", blades: [observe[4], resource, assets, engine, gateway, policy] },
    ...devices.map(
      (g): Rack => ({
        ...resource,
        slot: "gpu",
        id: "device-" + g.index,
        title: "GPU " + g.index,
        value: g.name + " · " + (fresh ? "사용률 " : "마지막 사용률 ") + fmt(g.utilization_percent, "%"),
        blades: [{ ...resource, id: "device-" + g.index }],
      })
    ),
  ];
  const layout: Layout = {
    racks,
    delivery: !!s?.target?.target_ref && delivered?.some((r) => r.target_ref === s.target.target_ref),
    policy: !!p?.loaded && !!active,
  };
  return { modules, layout, n };
}

export function RuntimeConsole(
  props: Omit<Runtime, "gpu" | "gpuFailed"> & { active: string; select: (id: string) => void; reasons: [string, number][] }
) {
  const [params] = useSearchParams();
  const href = (path: string, extra: Record<string, string> = {}) => path + carry(params, extra);
  const gpu = useGpuStatus();
  const { modules, layout, n } = runtimeScene({ ...props, gpu: gpu.data?.item, gpuFailed: gpu.isError }, href);
  const { requests, select, active } = props;
  const current = modules.find((r) => r.id === active);
  const detail = useRef<HTMLElement>(null);
  const [engine, policy, gateway, , resource, ...observe] = modules;
  const counters: [Module, string, string][] = [
    [gateway, "전체 요청", gateway.value],
    [gateway, "허용", count(n("allowed"))],
    [gateway, "엔진 미전달", count(requests ? props.blocked : undefined)],
    [gateway, "정책 거부", count(n("denied"))],
    [observe[3], "정상 수집기", observe[3].value],
  ];
  const labels: [Module, string, string][] = [
    [engine, "engine", engine.value + " · 판본 미확인"],
    [policy, "policy", "정책 " + policy.value],
    [gateway, "gateway", "Gateway · " + gateway.value],
    [observe[3], "observe", "관측 · " + observe[3].value],
    [resource, "gpu", "GPU · " + resource.value],
  ];
  const returnTo = useRef<HTMLButtonElement | null>(null);
  const right = useRef<HTMLDivElement>(null);
  function close() {
    select("");
    const restore = returnTo.current;
    requestAnimationFrame(() => {
      if (restore?.isConnected) restore.focus({ preventScroll: true });
      else right.current?.querySelector<HTMLButtonElement>('[data-module="' + active + '"]')?.focus({ preventScroll: true });
    });
  }
  function show(id: string) {
    if (!active) returnTo.current = document.activeElement instanceof HTMLButtonElement ? document.activeElement : null;
    select(id.startsWith("device-") ? "resource" : id);
    if (id) requestAnimationFrame(() => detail.current?.focus({ preventScroll: window.innerWidth > 850 }));
  }
  const row = (m: Module) => (
    <button
      key={m.id}
      type="button"
      className="sp-row"
      data-module={m.id}
      data-tone={m.tone}
      aria-pressed={active === m.id}
      onClick={() => show(m.id)}
    >
      <m.icon size={16} />
      <span>{m.title}</span>
      <strong>{m.value}</strong>
      <ChevronRight size={13} />
    </button>
  );
  const outcomes = [
    ["허용", "allowed", "ok"],
    ["정책 거부", "denied", "warn"],
    ["입력 오류", "invalid", "warn"],
    ["엔진 거부", "engine_rejected", "bad"],
    ["오류", "error", "bad"],
    ["판정 미기록", "unknown", "off"],
  ];
  return (
    <Console close={close} className="sp-runtime">
      <div className="sp-kpis" aria-label="조회 범위의 요청과 운영 전체 수집기">
        {counters.map(([m, title, value], i) => (
          <Link
            key={title}
            aria-label={title + " " + value}
            to={
              i === 2
                ? href("/runtime/blocked", { section: "requests" })
                : i === 1 || i === 3
                  ? href("/runtime/requests", { outcome: i === 1 ? "allowed" : "denied" })
                  : m.url
            }
          >
            <span>{title}</span>
            <strong>{value}</strong>
          </Link>
        ))}
      </div>
      <div className="sp-grid">
        <div className="sp-rail sp-left">
          <h3>요청 처리</h3>
          <div className="sp-distribution">
            {outcomes.map(([, id, tone]) => (
              <i key={id} data-tone={tone} style={{ width: ((n(id) ?? 0) / Math.max(requests?.length ?? 0, 1)) * 100 + "%" }} />
            ))}
          </div>
          {outcomes.map(([title, id, tone]) => (
            <Link key={id} className="sp-result" data-tone={tone} to={href("/runtime/requests", { outcome: id })}>
              <i />
              {title}
              <b>{count(n(id))}</b>
            </Link>
          ))}
          <h3>주요 사유</h3>
          {props.reasons.slice(0, 2).map(([id, num]) => (
            <Link key={id} className="sp-result" to={href("/runtime/requests", { reason: id })}>
              <span>
                {(GATEWAY_REASON[id] ?? "사유 확인 필요").replace(/ \(엔진 미전달\)$/, "")} · {count(num)}
              </span>
            </Link>
          ))}
          {!props.reasons.length && <small>{requests ? "기록 없음" : "집계 미확인"}</small>}
        </div>
        <Stage layout={layout} active={active} select={show} title="운영 인프라 논리 구성도">
          {labels.map(([mod, slot, label]) => (
            <button
              key={slot}
              type="button"
              className={"sp-tag sp-" + slot}
              data-tone={mod.tone}
              title={label}
              onClick={() => show(mod.id)}
            >
              <i />
              <span>{label}</span>
            </button>
          ))}
        </Stage>
        {current ? (
          <aside tabIndex={-1} ref={detail} className="sp-rail sp-detail" aria-label="장비 상세">
            <button className="sp-close" type="button" aria-label="장비 상세 닫기" onClick={close}>
              <X size={17} />
            </button>
            <h3>{current.title}</h3>
            <strong>{current.value}</strong>
            <dl>
              {current.rows.map(([key, val]) => (
                <div key={key}>
                  <dt>{key}</dt>
                  <dd>{val}</dd>
                </div>
              ))}
            </dl>
            <Link to={current.url} className="btn">
              {current.id === "resource" ? "수집기" : current.title} 내역 보기 →
            </Link>
          </aside>
        ) : (
          <div className="sp-rail sp-right" ref={right}>
            <h3>관측과 수집</h3>
            {observe.map(row)}
            <h3>엔진과 자원</h3>
            {modules.slice(0, 2).map(row)}
            {row(resource)}
          </div>
        )}
      </div>
      <div className="sp-legend">
        <span>논리 구성도 · 위층부터</span>
        {[policy, gateway, engine, modules[3], resource, observe[4]].map((m) => (
          <button type="button" key={m.id} aria-pressed={active === m.id} onClick={() => show(m.id)}>
            {m.title}
          </button>
        ))}
        <span>{layout.delivery ? "대상 일치 · 전달 시도 기록" : "운영 장비는 전체 기준"}</span>
      </div>
    </Console>
  );
}
