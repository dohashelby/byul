import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import {
  Focus,
  ChevronLeft,
  ChevronRight,
  Layers,
  Maximize,
  Minimize,
  RotateCcw,
  Settings2,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { clamp, owns, place, type Frame, type Layout, type Painter, type View } from "./model";
import { floor, schematic } from "./schematic";
import "./spatial.css";
import { useLocation, useNavigate } from "react-router-dom";

// History can survive a reload. Scope the choice to the current document so
// only back/forward navigation within this visit restores the 3D view.
const visit = performance.timeOrigin;
export function useSpatialMode(area: "runtime" | "update") {
  const location = useLocation();
  const navigate = useNavigate();
  const runtime = area === "runtime";
  const [updateEnabled, setUpdate] = useState(() => {
    if (runtime) return false;
    try {
      return localStorage.getItem("byul.view.update") !== "analysis";
    } catch {
      return true;
    }
  });
  const enabled = runtime ? location.state?.runtimeSpatial === visit : updateEnabled;
  const change = (value: boolean) => {
    if (runtime) {
      if (value === enabled) return;
      const { pathname, search, hash, state } = location;
      void navigate({ pathname, search, hash }, {
        replace: true,
        preventScrollReset: true,
        state: { ...state, runtimeSpatial: value ? visit : null },
      });
      return;
    }
    setUpdate(value);
    try {
      localStorage.setItem("byul.view.update", value ? "spatial" : "analysis");
    } catch {
      /* Session-only view */
    }
  };
  return {
    enabled,
    toggle: (
      <div className="sp-mode" role="group" aria-label="보기 방식">
        {(runtime ? [false, true] : [true, false]).map((spatial) => (
          <button
            key={String(spatial)}
            type="button"
            aria-pressed={enabled === spatial}
            onClick={() => change(spatial)}
          >
            {spatial ? "3D 관제" : "상세 분석"}
          </button>
        ))}
      </div>
    ),
  };
}

export function Console({
  children,
  close,
  className = "",
}: {
  children: ReactNode;
  close?: () => void;
  className?: string;
}) {
  const host = useRef<HTMLDivElement>(null);
  const [full, setFull] = useState(false);
  useEffect(() => {
    const sync = () => setFull(document.fullscreenElement === host.current);
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);
  async function toggle() {
    if (document.fullscreenElement) {
      await document.exitFullscreen();
      return;
    }
    if (full) {
      setFull(false);
      return;
    }
    try {
      await host.current!.requestFullscreen();
    } catch {
      setFull(true);
    }
  }
  return (
    <div
      className={"sp-console " + className + (full ? " sp-full" : "")}
      ref={host}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          if (full) void toggle();
          else close?.();
        }
      }}
    >
      {children}
      <button
        className="sp-screen"
        type="button"
        title={full ? "전체화면 종료" : "전체화면"}
        aria-label={full ? "전체화면 종료" : "전체화면"}
        onClick={() => void toggle()}
      >
        {full ? <Minimize size={16} /> : <Maximize size={16} />}
      </button>
    </div>
  );
}

const initial = { yaw: 0.61, zoom: 1, spread: 0, focus: 0 };
type Props = {
  layout: Layout;
  active: string;
  select: (id: string) => void;
  children?: ReactNode;
  title: string;
  busy?: boolean;
};
export function Stage(props: Props) {
  const { layout, active, select, children, title, busy } = props;
  const wrap = useRef<HTMLDivElement>(null),
    base = useRef<HTMLCanvasElement>(null);
  const ref = useRef(props),
    target = useRef<View>({ ...initial }),
    redraw = useRef(() => {}),
    pick = useRef<(x: number, y: number) => string>(() => "");
  const drag = useRef<{ x: number; y: number; turn: number; moved: boolean } | null>(null);
  const [hover, setHover] = useState(""),
    hoverId = useRef("");
  const [renderer, setRenderer] = useState("준비 중"),
    [quality, setQuality] = useState("auto");
  const [split, setSplit] = useState(false),
    [settings, setSettings] = useState(false),
    [labels, setLabels] = useState(true),
    [isolated, isolate] = useState(""),
    [motionOff, setMotionOff] = useState(false);
  const motionDisabled = useRef(false);
  const sample = useRef<{ start: number; count: number; totalMs: number } | null>(null);
  const [speed, setSpeed] = useState("");
  const selected = layout.racks.find((r) => owns(r, active));
  const focused = !!selected && !!active && isolated === active;
  const info = layout.racks.flatMap((r) => [r, ...r.blades]).find((p) => p.id === hover);
  const signature = JSON.stringify([
    layout.racks.map((r) => [r.id, r.slot, r.tone, r.blades.map((b) => [b.id, b.tone])]),
    layout.stopped,
    layout.pulse,
    motionOff,
    focused,
    layout.delivery,
    layout.policy,
    active,
  ]);
  useLayoutEffect(() => {
    ref.current = focused ? { ...props, layout: { ...layout, isolate: active } } : props;
    motionDisabled.current = motionOff;
  });
  useEffect(() => {
    if (!active || isolated !== active) isolate("");
    target.current.focus = active ? 1 : 0;
    redraw.current();
  }, [signature, active]);
  useEffect(() => {
    if (typeof matchMedia === "undefined" || typeof ResizeObserver === "undefined") {
      setRenderer("목록 보기");
      return;
    }
    const host = wrap.current!,
      under = base.current!;
    let canvas = document.createElement("canvas");
    host.append(canvas);
    let draw: Painter | undefined,
      closed = false,
      visible = true,
      raf = 0;
    const motion = matchMedia("(prefers-reduced-motion: reduce)");
    const theme = matchMedia("(prefers-color-scheme: dark)");
    const current = { ...target.current };
    const render = (time: number) => {
      raf = 0;
      if (!draw || !visible || document.hidden || closed) return;
      const width = host.clientWidth,
        height = host.clientHeight;
      if (!width || !height) return;
      const { layout, active } = ref.current;
      const quiet = motionDisabled.current || motion.matches;
      let animate = false;
      const trial = sample.current;
      if (trial) {
        if (!trial.start) trial.start = time;
        const elapsed = time - trial.start;
        if (elapsed >= 2000) {
          setSpeed(
            [
              ((trial.count * 1000) / elapsed).toFixed(1) + " FPS",
              "그리기 호출 평균 " + (trial.totalMs / trial.count).toFixed(2) + " ms",
              draw.stats?.(),
            ]
              .filter(Boolean)
              .join(" · "),
          );
          sample.current = null;
        } else {
          trial.count++;
          animate = true;
        }
      }
      for (const k of Object.keys(current) as (keyof View)[]) {
        const diff = target.current[k] - current[k];
        if (quiet || Math.abs(diff) < 0.001) current[k] = target.current[k];
        else {
          current[k] += diff * (drag.current?.moved ? 0.55 : 0.2);
          animate = true;
        }
      }
      const scene = {
        ...current,
        yaw:
          current.yaw + (sample.current && !quiet ? 0.45 * Math.sin(((time - trial!.start) * Math.PI) / 1000) : 0),
      };
      const light = (document.documentElement.dataset.theme ?? (theme.matches ? "dark" : "light")) === "light";
      const dpr = quality === "low" ? 1 : Math.min(devicePixelRatio || 1, width < 500 ? 1.35 : 1.75);
      const frame: Frame = {
        bodies: place(layout, width, height, scene, active),
        width,
        height,
        dpr,
        light,
        yaw: scene.yaw,
        active,
        hover: hoverId.current,
        pulse: quiet ? undefined : layout.pulse,
      };
      const beforePaint = trial ? performance.now() : 0;
      if (!under.getContext("2d")) {
        draw.dispose();
        draw = undefined;
        setRenderer("목록 보기");
        return;
      }
      floor(under, frame, layout);
      try {
        draw.paint(frame);
      } catch (error) {
        if (!draw.stats) throw error;
        return fallback();
      }
      if (trial && sample.current) trial.totalMs += performance.now() - beforePaint;
      if (animate) schedule();
    };
    function schedule() {
      if (!closed && !raf && visible && !document.hidden) raf = requestAnimationFrame(render);
    }
    redraw.current = schedule;
    pick.current = (x, y) => {
      const id = draw?.hit(x, y) ?? "";
      const rack = ref.current.layout.racks.find((r) => owns(r, id));
      if (!rack) return "";
      if (!target.current.spread && rack.slot === "core" && rack.id === "engine") return rack.id;
      return id;
    };
    function fallback() {
      if (closed) return;
      canvas.removeEventListener("webglcontextlost", fallback);
      sample.current = null;
      setSpeed("");
      draw?.dispose();
      canvas.remove();
      canvas = document.createElement("canvas");
      host.append(canvas);
      if (
        typeof CanvasRenderingContext2D !== "undefined" &&
        (!canvas.getContext("2d") || !under.getContext("2d"))
      ) {
        draw = undefined;
        setRenderer("목록 보기");
        return;
      }
      draw = schematic(canvas);
      setRenderer(quality === "flat" ? "2D" : "2D 대체");
      schedule();
    }
    async function start() {
      setRenderer("준비 중");
      sample.current = null;
      setSpeed("");
      try {
        const gl =
          quality !== "flat" &&
          typeof WebGL2RenderingContext !== "undefined" &&
          canvas.getContext("webgl2", { alpha: true, antialias: quality !== "low" });
        if (!gl) return fallback();
        const mod = await import("./hardware");
        if (closed) return;
        if (gl.isContextLost()) return fallback();
        draw = mod.hardware(canvas, gl);
        canvas.addEventListener("webglcontextlost", fallback);
        setRenderer("WebGL");
        schedule();
      } catch {
        fallback();
      }
    }
    const resize = new ResizeObserver(schedule);
    resize.observe(host);
    const observer =
      typeof IntersectionObserver === "undefined"
        ? null
        : new IntersectionObserver(([e]) => {
            visible = e.isIntersecting;
            wake();
          });
    observer?.observe(host);
    function wake() {
      if (!visible || document.hidden) {
        if (sample.current) {
          sample.current = null;
          setSpeed("");
        }
      } else schedule();
    }
    // Repaint the new viewport even when a layout change moves the scene out of view for one frame.
    window.addEventListener("resize", wake);
    const colors = new MutationObserver(schedule);
    colors.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    motion.addEventListener("change", schedule);
    theme.addEventListener("change", schedule);
    document.addEventListener("visibilitychange", wake);
    void start();
    return () => {
      closed = true;
      cancelAnimationFrame(raf);
      resize.disconnect();
      observer?.disconnect();
      colors.disconnect();
      window.removeEventListener("resize", wake);
      motion.removeEventListener("change", schedule);
      theme.removeEventListener("change", schedule);
      document.removeEventListener("visibilitychange", wake);
      canvas.removeEventListener("webglcontextlost", fallback);
      draw?.dispose();
      canvas.remove();
    };
  }, [quality]);
  const hoverFrame = useRef(0);
  const cursor = useRef({ clientX: 0, clientY: 0 });
  function stopHover() {
    cancelAnimationFrame(hoverFrame.current);
    hoverFrame.current = 0;
  }
  useEffect(() => stopHover, []);
  function point(e: { clientX: number; clientY: number }) {
    const box = wrap.current!.getBoundingClientRect();
    return pick.current(e.clientX - box.left, e.clientY - box.top);
  }
  function highlight(id: string) {
    if (hoverId.current !== id) {
      hoverId.current = id;
      setHover(id);
      redraw.current();
    }
  }
  function change(delta: Partial<View>) {
    Object.assign(target.current, delta);
    redraw.current();
  }
  function turn(n: number) {
    change({ yaw: target.current.yaw + n });
  }
  function zoom(n: number) {
    change({ zoom: clamp(target.current.zoom + n, 0.78, 1.16) });
  }
  function reset() {
    select("");
    isolate("");
    setSplit(false);
    change(initial);
  }
  function layers() {
    change({ spread: split ? 0 : 1 });
    setSplit(!split);
  }
  return (
    <div
      data-motion={motionOff ? "off" : "auto"}
      className={"sp-stage" + (busy ? " sp-busy" : "")}
      role="group"
      aria-label={title}
    >
      <div className="sp-scene">
        <canvas className="sp-floor" ref={base} aria-hidden />
        <div
          className="sp-drag"
          aria-hidden
          ref={wrap}
          onPointerDown={(e) => {
            if (!e.isPrimary) return;
            stopHover();
            drag.current = { x: e.clientX, y: e.clientY, turn: target.current.yaw, moved: false };
            e.currentTarget.setPointerCapture(e.pointerId);
          }}
          onPointerMove={(e) => {
            const d = drag.current;
            if (!d) {
              if (e.pointerType === "mouse") {
                cursor.current = { clientX: e.clientX, clientY: e.clientY };
                if (!hoverFrame.current)
                  hoverFrame.current = requestAnimationFrame(() => {
                    hoverFrame.current = 0;
                    if (wrap.current) highlight(point(cursor.current));
                  });
              }
              return;
            }
            if (Math.hypot(e.clientX - d.x, e.clientY - d.y) > 4) d.moved = true;
            if (d.moved) {
              highlight("");
              change({ yaw: d.turn + (e.clientX - d.x) * 0.009 });
            }
          }}
          onPointerUp={(e) => {
            const id = point(e);
            if (drag.current && !drag.current.moved) select(id);
            drag.current = null;
            highlight("");
          }}
          onPointerCancel={() => {
            drag.current = null;
          }}
          onPointerLeave={() => {
            stopHover();
            highlight("");
          }}
        />
        {labels && !focused && children}
        {focused && labels && <span className="sp-tag sp-isolated">{selected?.title} · 집중 보기</span>}
        {info && !settings && (
          <div className="sp-tip" role="tooltip">
            <b>{info.title}</b> · {info.value}
            {info.note && <small>{info.note}</small>}
          </div>
        )}
        {renderer !== "WebGL" && <span className="sp-renderer">{renderer}</span>}
      </div>
      <div className="sp-tools" role="group" aria-label="시점 조절">
        <button type="button" aria-label="왼쪽 회전" title="왼쪽 회전" onClick={() => turn(-0.38)}>
          <ChevronLeft />
        </button>
        <button type="button" aria-label="오른쪽 회전" title="오른쪽 회전" onClick={() => turn(0.38)}>
          <ChevronRight />
        </button>
        <button type="button" aria-label="축소" title="축소" onClick={() => zoom(-0.1)}>
          <ZoomOut />
        </button>
        <button type="button" aria-label="확대" title="확대" onClick={() => zoom(0.1)}>
          <ZoomIn />
        </button>
        <button type="button" aria-label="기본 시점" title="기본 시점" onClick={reset}>
          <RotateCcw />
        </button>
        <button type="button" aria-pressed={split} onClick={layers}>
          <Layers />
          {split ? "층 결합" : "층 분리"}
        </button>
        <button
          type="button"
          title="선택한 구성 요소 집중 보기"
          aria-label="선택 집중"
          disabled={!selected}
          aria-pressed={focused}
          onClick={() => isolate(focused ? "" : active)}
        >
          <Focus />
        </button>
        <button
          type="button"
          aria-label="논리 구성도"
          title="3D · 2D 구성도 전환"
          aria-pressed={quality === "flat"}
          onClick={() => setQuality(quality === "flat" ? "auto" : "flat")}
        >
          {quality === "flat" ? "3D" : "2D"}
        </button>
        <button
          type="button"
          title="렌더링 설정"
          aria-label="렌더링 설정"
          aria-expanded={settings}
          onClick={() => setSettings(!settings)}
        >
          <Settings2 />
        </button>
      </div>
      {settings && (
        <div className="sp-settings">
          <label>
            렌더링 · {renderer}
            <select className="select" value={quality} onChange={(e) => setQuality(e.target.value)}>
              <option value="auto">자동</option>
              <option value="low">저사양</option>
              <option value="flat">2D 구성도</option>
            </select>
          </label>
          <label>
            <input type="checkbox" checked={labels} onChange={(e) => setLabels(e.target.checked)} /> 라벨 표시
          </label>
          <label>
            <input type="checkbox" checked={!motionOff} onChange={(e) => setMotionOff(!e.target.checked)} /> 모션
            허용
          </label>
          <button
            className="btn"
            type="button"
            disabled={!!sample.current || renderer === "준비 중"}
            onClick={() => {
              sample.current = { start: 0, count: 0, totalMs: 0 };
              setSpeed("측정 중");
              redraw.current();
            }}
          >
            2초 렌더링 측정
          </button>
          <output>{speed}</output>
        </div>
      )}
    </div>
  );
}
