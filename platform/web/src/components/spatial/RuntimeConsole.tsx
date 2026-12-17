import { requestBreakdown, reasonScope } from "../../pages/runtime/requestStats";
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
  RefreshCw,
  Layers,
} from "lucide-react";
import { Link } from "react-router-dom";
import type { RequestRow, RuntimeEvent, RuntimeStatus, GpuSnapshot } from "../../api/types";
import { fmt, gpuChipState } from "../../lib/gpu";
import { APPROVAL_STATE, COLLECTOR_STATE, GATEWAY_REASON } from "../../lib/labels";
import { formatLocal } from "../../lib/time";
import { type Layout, type Part, type Rack, type Signal } from "./model";
import { engineLabel, observed, sensor, useActivity, verification } from "./protection";
import { Sparkline } from "../../pages/runtime/ui/Panels";
import { useAuth } from "../../api/auth";
import { reportSearch } from "../../lib/reportRef";
import { Console, Stage } from "./Stage";

type Module = Part & { url: string; rows: [string, string][]; event?: string; icon: typeof Cpu };
type Runtime = {
  status?: RuntimeStatus | null;
  requests?: RequestRow[];
  stats?: ReturnType<typeof requestBreakdown>;
  events?: RuntimeEvent[];
  evidenceRestricted?: boolean;
  gpu?: GpuSnapshot;
  samples?: number[];
  limited?: boolean;
  scope?: string;
  pending?: number | null;
  failed?: boolean;
  verificationError?: boolean;
  gpuFailed: boolean;
  blocked: number;
  dropped: number;
  process: number;
  files: number;
  processDetected: number;
  fileDetected: number;
};
const count = (n?: number | null) => (n == null ? "미확인" : n.toLocaleString("ko-KR") + "건");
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
  const version = observed(s, "engine.version");
  const name = engineLabel(observed(s, "engine.kind") ?? b?.kind);
  const model = observed(s, "model.id"),
    modelRevision = observed(s, "model.revision");
  const metric = s?.collectors.find((c) => c.source === "metrics" && c.state === "ok")?.detail;
  const cache = metric?.kind === "metrics" ? metric.kv_cache_usage_percent : null;
  const binding = verification(s);
  const pending = data.pending ?? s?.revalidation?.open_count;
  const records = new Set(events?.flatMap((e) => (e.evidence_refs ?? []).map((r) => r.evidence_id + "@" + r.sha256)));
  const drift = s?.comparisons?.target.rows.filter((r) => r.state === "mismatch") ?? [];
  const stats = data.stats ?? (requests && requestBreakdown(requests));
  const n = (type: string) => requests ? stats?.total(type) : undefined;
  const delivered = requests?.filter((r) => r.delivery_attempted);
  const ok = s?.collectors.filter((c) => c.state === "ok").length;
  const models = [...new Set(requests?.flatMap((r) => (r.model ? [r.model] : [])))];
  const evidence = data.evidenceRestricted ? undefined : events?.filter((e) => e.evidence_refs?.length);
  const lastEvidence = latest(evidence?.map((e) => e.recorded_at) ?? []);
  const collector = (source: string) => s?.collectors.find((c) => c.source === "observation_feed_" + source);
  const observation = (id: string, title: string, icon: typeof Cpu, value?: number, extra?: string): Module => {
    const network = id === "network",
      feed = collector(network ? "hubble" : "tetragon");
    const status = feed ? (COLLECTOR_STATE[feed.state]?.label ?? feed.state) : "미확인";
    const kind = id === "process" ? "process" : "file_access";
    // 수집이 불완전해도 이미 기록된 건은 표시한다. 빈 구간을 정상 0건으로 해석하지 않는다.
    const missing = !events || (!value && s != null && feed?.state !== "ok");
    const rows = events?.filter((e) => sensor(e) === id) ?? [];
    const last = rows.reduce<RuntimeEvent | undefined>(
      (a, e) => (!a || Date.parse(e.recorded_at) > Date.parse(a.recorded_at) ? e : a),
      undefined,
    );
    const attempts = rows.filter((e) => e.outcome === "enforce_attempted").length;
    return {
      event: last?.event_id,
      id,
      title,
      icon,
      value: count(missing ? undefined : value),
      tone:
        feed?.state === "error"
          ? "bad"
          : !network && (attempts || rows.some((e) => e.outcome === "detected"))
            ? "warn"
            : signal(feed?.state),
      note: status + " · " + stamp(feed?.last_success_at),
      url: network ? href("/runtime/observe/hubble") : href("/runtime/observe/tetragon", { kind }),
      rows: [
        ["관측원", network ? "Hubble" : "Tetragon"],
        ["수집기", status],
        ["최근 사건", stamp(last?.occurred_at ?? last?.recorded_at)],
        ["최근 수집", stamp(feed?.last_success_at)],
        ...(feed?.stale_after_s != null ? [["지연 기준", feed.stale_after_s + "초"] as [string, string]] : []),
        ...(last?.policy_ref
          ? [["사건 정책", last.policy_ref.policy_id + " · " + last.policy_ref.policy_version] as [string, string]]
          : []),
        ["관측 내역", missing ? "미확인" : (extra ?? "미확인")],
        ...(missing
          ? []
          : network
            ? [
                [
                  "전달 관측",
                  count(rows.filter((e) => e.observation?.verdict?.toLowerCase() === "forwarded").length),
                ] as [string, string],
              ]
            : [["통제 적용 시도", count(attempts) + " · 성공 여부 별도"] as [string, string]]),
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
      value: name || "엔진 미확인",
      tone: state(b?.healthy),
      note: (b?.healthy == null ? "상태 미확인" : b.healthy ? "상태 정상" : "상태 오류") + " · " + stamp(b?.checked_at),
      url: href("/runtime/target"),
      rows: [
        ["운영 대상", s?.target?.target_ref ?? "미확인"],
        ["실행 판본", version || "미확인"],
        [
          "등록값 → 관측값",
          s?.comparisons?.target.rows.length
            ? drift
                .map((r) => r.field + " · " + (r.expected ?? "미기록") + " → " + (r.observed ?? "미수집"))
                .join(", ") || "불일치 기록 없음"
            : "미수집",
        ],
        ["검증 연결", binding.label],
        ["상태 점검", b?.healthy == null ? "미확인" : b.healthy ? "정상" : "오류"],
        ["추론 확인", shown(b?.inference_verified)],
        ["확인 시각", stamp(b?.checked_at)],
      ],
    },
    {
      id: "policy",
      title: "운영 정책",
      icon: ShieldCheck,
      value: p?.loaded
        ? (p.policy_ref?.policy_version ?? "판본 미기록") + (active ? "" : " · 통제 꺼짐")
        : p
          ? "미적용"
          : "미확인",
      tone: !p
        ? "off"
        : p.error_code || p.load_valid === false
          ? "bad"
          : p.loaded && active && p.approval_state === "verified"
            ? "ok"
            : "warn",
      note: (active ? "통제 활성 · " : active === false ? "통제 꺼짐 · " : "통제 미확인 · ") + stamp(p?.loaded_at),
      url: href("/runtime/policy"),
      rows: [
        ["정책", p?.policy_ref?.policy_id ?? "미확인"],
        ["승인", p ? (APPROVAL_STATE[p.approval_state]?.label ?? "미확인") : "미확인"],
        ["판본", p?.policy_ref?.policy_version ?? "미확인"],
        ["유효 기한", stamp(p?.valid_until)],
        ["불러오기 검증", shown(p?.load_valid)],
        [
          "적용 이력",
          p?.history?.length
            ? count(p.history.length) + " · " + stamp(latest(p.history.map((h) => h.at)))
            : "기록 미확인",
        ],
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
        ["최근 요청", stamp(latest(requests?.map((r) => r.recorded_at) ?? []))],
        ["허용", count(n("allowed"))],
        ["전달 시도", count(delivered?.length)],
        ["미전달", count(requests ? data.blocked : undefined)],
        ["정책 거부", count(n("denied"))],
        ["입력 오류", count(n("invalid"))],
        ["오류", count(n("error"))],
      ],
    },
    {
      id: "assets",
      title: model ? "관측 모델" : "요청 모델",
      icon: Boxes,
      value: model ?? (requests ? models.length + "종" : "미확인"),
      tone: model || models.length ? "blue" : "off",
      note: model ? "관측 모델 · " + (modelRevision ?? "판본 미수집") : "요청에 기록된 모델 · 배포 상태 별도",
      url: href("/runtime/requests"),
      rows: [
        ["관측 모델", model ?? "미수집"],
        ["모델 판본", modelRevision ?? "미수집"],
        [
          "등록값과 비교",
          !model ? "미확인" : drift.some((r) => r.field.startsWith("model.")) ? "불일치" : "불일치 기록 없음",
        ],
        ["요청 모델", models.join(", ") || "기록 없음"],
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
      "드롭 " + count(data.dropped),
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
        s?.collectors.map((c) => [
          c.source,
          (COLLECTOR_STATE[c.state]?.label ?? c.state) + " · " + stamp(c.last_success_at),
        ]) ?? [],
    },
    {
      id: "evidence",
      event: evidence?.find((e) => e.recorded_at === lastEvidence)?.event_id,
      title: "증거 연결 이벤트",
      icon: FileText,
      value: data.evidenceRestricted ? "열람 제한" : count(evidence?.length),
      tone: evidence?.length ? "blue" : "off",
      note: data.evidenceRestricted ? "증거 내보내기 권한 필요" : "최근 기록 · " + stamp(lastEvidence),
      url: href("/evidence"),
      rows: [
        ["고유 증거", data.evidenceRestricted ? "열람 제한" : events ? (records.size ? count(records.size) : "연결 기록 없음") : "미확인"],
        ["조회 범위", "증거 참조가 있는 이벤트"],
        ["최근 기록", stamp(latest(evidence?.map((e) => e.recorded_at) ?? []))],
        ["저장소", s?.store?.state ?? "미확인"],
      ],
    },
    {
      id: "revalidation",
      title: "재검증 대기",
      value: count(pending ?? undefined),
      icon: RefreshCw,
      tone: pending ? "warn" : "off",
      url: href("/runtime/revalidation"),
      rows: [
        ["운영 전체 대기", count(pending ?? undefined)],
        ["검증 연결", data.verificationError ? "결과 조회 실패" : binding.label],
        [
          "검증 엔진",
          [engineLabel(binding.engine?.name), binding.engine?.version].filter(Boolean).join(" ") || "미수집",
        ],
        ["운영 엔진", [name, version].filter(Boolean).join(" ") || "미수집"],
        [
          "운영 정책",
          [p?.policy_ref?.policy_id, p?.policy_ref?.policy_version].filter(Boolean).join(" · ") || "미수집",
        ],
      ],
    },
    {
      id: "cache",
      title: "KV 캐시",
      value: cache == null ? "미수집" : fmt(cache, "%", 1),
      icon: Layers,
      tone: cache == null ? "off" : "blue",
      url: href("/runtime/target"),
      rows: [
        ["사용률", cache == null ? "미수집" : fmt(cache, "%", 1)],
        ["분리 준비", shown(p?.cache_isolation?.ready)],
      ],
    },
    {
      id: "serving",
      title: "실행 환경",
      value: s?.target?.instance_state ?? "미확인",
      icon: Server,
      tone: state(b?.healthy),
      url: href("/runtime/target"),
      rows: [
        ["동시 요청", count(s?.concurrency?.in_flight)],
        ["인스턴스 관측", stamp(s?.target?.instance_observed_at)],
        ["추론 확인", shown(b?.inference_verified)],
      ],
    },
  ];
  const [engine, policy, gateway, assets, resource, network, process, file, , proof, recheck, memory, serving] =
    modules;
  const racks: Rack[] = [
    { ...policy, slot: "policy", blades: [] },
    { ...gateway, slot: "gateway", blades: [] },
    { ...network, slot: "network", blades: [] },
    { ...process, slot: "process", blades: [] },
    { ...file, slot: "file", blades: [] },
    { ...proof, slot: "evidence", blades: [] },
    { ...recheck, slot: "revalidation", blades: [] },
    {
      ...engine,
      slot: "core",
      blades: [
        ...(devices.length ? [resource] : []),
        ...(cache != null ? [memory] : []),
        ...(s?.target?.instance_state ? [serving] : []),
        engine,
        ...(model ? [assets] : []),
      ],
    },
    ...devices.map(
      (g): Rack => ({
        ...resource,
        slot: "gpu",
        id: "device-" + g.index,
        title: "GPU " + g.index,
        value: g.name + " · " + (fresh ? "사용률 " : "마지막 사용률 ") + fmt(g.utilization_percent, "%"),
        blades: [{ ...resource, id: "device-" + g.index }],
      }),
    ),
  ];
  const layout: Layout = {
    racks,
    stopped: !!requests && data.blocked > 0,
    delivery: !!s?.target?.target_ref && delivered?.some((r) => r.target_ref === s.target.target_ref),
    policy: !!p?.loaded && !!active,
  };
  return { modules, layout, n, binding, version, model };
}

export function RuntimeConsole(
  props: Runtime & {
    href: Parameters<typeof runtimeScene>[1];
    active: string;
    select: (id: string) => void;
    reasons: [string, number][];
  },
) {
  const { href } = props;
  const auth = useAuth();
  const exporter = auth.status === "signed_in" && auth.user.role === "evidence_exporter";
  const { modules, layout, n, binding, version, model } = runtimeScene(
    { ...props, evidenceRestricted: auth.status === "signed_in" && !exporter }, href,
  );
  layout.pulse = useActivity(props.scope ?? "", props);
  const [network, process, file, collector, proof, recheck, memory, serving] = modules.slice(5);
  const { requests, select, active } = props;
  const current = modules.find((r) => r.id === active);
  const detail = useRef<HTMLElement>(null);
  const [engine, policy, gateway, , resource] = modules;
  const counters: [Module, string, string][] = [
    [gateway, "전체 요청", gateway.value],
    [gateway, "허용", count(n("allowed"))],
    [gateway, "엔진 미전달", count(requests ? props.blocked : undefined)],
    [gateway, "정책 거부", count(n("denied"))],
    [collector, "정상 수집기", collector.value],
  ];
  const labels: [Module, string, string][] = [
    [engine, "engine", ["LLM ·", engine.value, version ?? "판본 미수집"].join(" ")],
    [policy, "policy", "정책 " + policy.value],
    [gateway, "gateway", "Gateway · " + gateway.value],
    [network, "network", "Hubble · " + network.value],
    [process, "process", "프로세스 · " + process.value],
    [file, "file", "파일 · " + file.value],
    [proof, "proof", "증거 연결 · " + proof.value],
    [recheck, "recheck", "재검증 · " + recheck.value],
  ];
  const returnTo = useRef<HTMLButtonElement | null>(null);
  const right = useRef<HTMLDivElement>(null);
  function close() {
    select("");
    const restore = returnTo.current;
    requestAnimationFrame(() => {
      if (restore?.isConnected) restore.focus({ preventScroll: true });
      else
        right.current
          ?.querySelector<HTMLButtonElement>('[data-module="' + active + '"]')
          ?.focus({ preventScroll: true });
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
      data-flash={layout.pulse?.includes(m.id) || undefined}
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
    ["처리 오류", "error", "bad"],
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
          {props.failed && (
            <p className="sp-notice" role="status">
              일부 자료 조회 실패
            </p>
          )}
          <div className="sp-distribution">
            {outcomes.map(([, id, tone]) => (
              <i
                key={id}
                data-tone={tone}
                style={{ width: ((n(id) ?? 0) / Math.max(requests?.length ?? 0, 1)) * 100 + "%" }}
              />
            ))}
          </div>
          {outcomes.map(([title, id, tone]) => (
            <Link key={id} className="sp-result" data-tone={tone} to={href("/runtime/requests", { outcome: id })}>
              <i />
              {title}
              <b>{count(n(id))}</b>
            </Link>
          ))}
          {requests?.length && props.samples && props.samples.length > 1 ? (
            <div aria-label="선택 기간 요청 추이">
              <Sparkline samples={props.samples} backdrop="sp-spark" />
            </div>
          ) : null}
          <h3 className="sp-section">주요 사유</h3>
          {props.reasons.slice(0, 2).map(([id, num]) => (
            <Link
              key={id}
              className="sp-result"
              aria-label={`${count(num)} · ${GATEWAY_REASON[id] ?? "사유 확인 필요"} 요청 보기`}
              to={href("/runtime/requests", reasonScope(requests ?? [], id))}
            >
              <span>
                {(GATEWAY_REASON[id] ?? "사유 확인 필요").replace(/ \(엔진 미전달\)$/, "")} · {count(num)}
              </span>
            </Link>
          ))}
          {!props.reasons.length && <small>{requests ? "기록 없음" : "집계 미확인"}</small>}
        </div>
        <Stage layout={layout} active={active} select={show} title="추론 엔진 보호 구조">
          {labels.map(([mod, slot, label]) => (
            <button
              key={slot}
              type="button"
              className={"sp-tag sp-" + slot}
              data-tone={mod.tone}
              aria-pressed={active === mod.id}
              data-flash={layout.pulse?.includes(mod.id) || undefined}
              title={label + " · " + (mod.note ?? mod.title)}
              onClick={() => show(mod.id)}
            >
              <i />
              <span>{label}</span>
              {slot === "engine" && (
                <small>
                  {props.status?.backend.healthy == null
                    ? "준비 미확인"
                    : props.status.backend.healthy
                      ? "준비됨"
                      : "준비 안 됨"}
                  {model && " · " + model}
                </small>
              )}
            </button>
          ))}
          <button
            type="button"
            className="sp-tag sp-stop"
            data-tone={props.blocked ? "warn" : "off"}
            data-flash={layout.pulse?.includes("stop") || undefined}
            onClick={() => show("gateway")}
          >
            <span>미전달 {count(requests ? props.blocked : undefined)}</span>
          </button>
        </Stage>
        {current ? (
          <aside key={current.id} tabIndex={-1} ref={detail} className="sp-rail sp-detail" aria-label="장비 상세">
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
            {current.id === "evidence" && !exporter ? (
              <small>증거 목록은 증거 내보내기 권한이 필요합니다.</small>
            ) : (
              <Link to={current.url} className="btn">
                {current.id === "resource" ? "수집기" : current.title} 내역 보기 →
              </Link>
            )}
            {current.id === "gateway" && requests && (
              <Link className="sp-next" to={href("/runtime/blocked", { section: "requests" })}>
                미전달 내역 →
              </Link>
            )}
            {current.event && (
              <Link className="sp-next" to={href("/runtime/events", { sel: current.event })}>
                사건 근거 →
              </Link>
            )}
            {["engine", "revalidation", "policy"].includes(current.id) && binding.linked && (
              <Link className="sp-next" to={"/update/results" + reportSearch(binding.linked)}>
                연결된 검증 결과 →
              </Link>
            )}
          </aside>
        ) : (
          <div className="sp-rail sp-right" ref={right}>
            <h3>관측과 수집</h3>
            {row(network)}
            <small className="sp-sub">Tetragon</small>
            {[process, file, collector, proof, recheck].map(row)}
            <h3 className="sp-section">정책과 자원</h3>
            {row(policy)}
            {row(resource)}
          </div>
        )}
      </div>
      <div className="sp-legend">
        <span>{props.limited && "일부 기록 · "}점선은 논리 관계</span>
        {[policy, gateway, engine, modules[3], serving, memory, resource, proof].map((m) => (
          <button type="button" key={m.id} aria-pressed={active === m.id} onClick={() => show(m.id)}>
            {m.title}
          </button>
        ))}
        <span>{layout.delivery ? "실선 · 엔진 전달 시도" : "전달 시도 미확인"}</span>
      </div>
    </Console>
  );
}
