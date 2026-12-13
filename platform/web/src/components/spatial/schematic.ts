import { elevation, ink, owns, isEngine, type Layout, type Frame, type Painter } from "./model";

type Point = [number, number];
const lean = Math.sin(elevation);
function start(canvas: HTMLCanvasElement, f: Frame) {
  const c = canvas.getContext("2d")!;
  const w = Math.round(f.width * f.dpr),
    h = Math.round(f.height * f.dpr);
  if (canvas.width !== w || canvas.height !== h) {
    canvas.width = w;
    canvas.height = h;
  }
  c.setTransform(f.dpr, 0, 0, f.dpr, 0, 0);
  c.clearRect(0, 0, f.width, f.height);
  c.lineJoin = "round";
  return c;
}

// The underlay is independent of the renderer. Links describe recorded relationships only.
export function floor(canvas: HTMLCanvasElement, f: Frame, layout: Layout) {
  const c = start(canvas, f);
  const core = f.bodies.find((r) => r.slot === "core");
  const get = (slot: string) => f.bodies.find((r) => r.slot === slot);
  const gate = get("gateway"),
    validation = get("validation");
  // Dashes are logical scope. A solid arrow requires matching delivery records.
  function route(from: typeof core, to: typeof core, pulse: string, recorded = false) {
    if (!from || !to) return;
    const lit = f.pulse?.includes(pulse);
    const color = lit ? (f.light ? "#1770ff" : "#abffff") : recorded ? "#458dfb" : f.light ? "#6786ae" : "#6083ac";
    const mx = (from.x + to.x) / 2;
    c.save();
    c.beginPath();
    c.moveTo(from.x, from.y);
    c.bezierCurveTo(mx, from.y, mx, to.y, to.x, to.y);
    c.lineWidth = lit ? 2.3 : recorded ? 1.6 : 1.15;
    if (!recorded) c.setLineDash([5, 5]);
    c.strokeStyle = color;
    c.stroke();
    if (recorded) {
      c.translate(mx, (from.y + to.y) / 2);
      c.rotate(Math.atan2(2 * (to.y - from.y), to.x - from.x));
      c.fillStyle = color;
      c.beginPath();
      c.moveTo(6, 0);
      c.lineTo(-5, -5);
      c.lineTo(-5, 5);
      c.fill();
    }
    c.restore();
  }
  route(get("policy"), gate, "policy");
  route(gate, core, "delivery", layout.delivery);
  for (const id of ["network", "process", "file", "evidence"]) route(core, get(id), id);
  route(get("evidence"), get("revalidation"), "revalidation");
  route(get("left"), validation, "");
  route(get("right"), validation, "");
  if (gate && core && f.width >= 480) {
    c.save();
    c.lineWidth = 2.1;
    c.strokeStyle = f.pulse?.includes("gateway") ? "#36c8e8" : "#688dbe";
    for (const x of [0.02, 0.037, 0.054]) {
      c.beginPath();
      c.moveTo(f.width * x, gate.y - 8);
      c.lineTo(f.width * x + 5, gate.y - 3);
      c.lineTo(f.width * x, gate.y + 2);
      c.stroke();
    }
    if (layout.stopped) {
      const end = 0.78 * f.height;
      c.strokeStyle = f.pulse?.includes("stop") ? "#ff6953" : "#cd9052";
      c.beginPath();
      c.moveTo(gate.x, gate.y);
      c.lineTo(gate.x, end);
      c.moveTo(gate.x - 6, end);
      c.lineTo(gate.x + 6, end);
      c.stroke();
    }
    c.restore();
  }
  for (const r of f.bodies) {
    const { x, y, size: s } = r;
    const selected = owns(r, f.hover) || owns(r, f.active) || f.pulse?.includes(r.id);
    c.save();
    c.translate(x, y);
    c.scale(s, s * lean);
    const shadow = c.createRadialGradient(0, 0, 0.75, 0, 0, 1.97);
    shadow.addColorStop(0, f.light ? "#294c727a" : "#000918");
    shadow.addColorStop(0.51, selected ? "#567aa73b" : "#10172025");
    shadow.addColorStop(1, "#0e172100");
    c.fillStyle = shadow;
    c.fillRect(-2, -2, 4, 4);
    c.restore();
  }
}

// Canvas fallback uses the same dimensions and hit regions as the hardware view.
export function schematic(canvas: HTMLCanvasElement): Painter {
  let zones: [Path2D, string][] = [];
  return {
    paint(f) {
      const c = start(canvas, f);
      zones = [];
      function shape(points: Point[], fill: string | CanvasGradient, stroke: string, width: number, id?: string) {
        const path = new Path2D();
        path.moveTo(...points[0]);
        for (const p of points.slice(1)) path.lineTo(...p);
        if (fill) {
          path.closePath();
          c.fillStyle = fill;
          c.fill(path);
        }
        c.strokeStyle = stroke;
        c.lineWidth = width;
        c.stroke(path);
        if (id) zones.unshift([path, id]);
      }
      function gradient(a: Point, b: Point, ...colors: string[]) {
        const g = c.createLinearGradient(...a, ...b);
        colors.forEach((col, i) => g.addColorStop(i / (colors.length - 1), col));
        return g;
      }
      for (const r of f.bodies) {
        const { x, y, size: s } = r;
        const color = ink[r.tone];
        c.globalAlpha = r.faded && !owns(r, f.hover) ? 0.56 : 1;
        function project(u: number, d: number, z: number, t = f.yaw): Point {
          return [
            x + s * (Math.cos(t) * u - Math.sin(t) * d),
            y + s * ((Math.sin(t) * u + Math.cos(t) * d) * lean - z),
          ];
        }
        const rim = (w: number, h: number) =>
          [
            [-w + 0.12, -w],
            [w - 0.12, -w],
            [w, -w + 0.12],
            [w, w - 0.12],
            [w - 0.12, w],
            [-w + 0.12, w],
            [-w, w - 0.12],
            [-w, -w + 0.12],
          ].map(([u, d]) => project(u, d, h));
        function slab(w: number, h: number, z: number, id: string, led: string, vent = false, glass = false) {
          const up = rim(w, z + h),
            down = rim(w, z),
            on = f.hover === id || f.active === id;
          for (let i = 0; i < 8; i++) {
            const j = (i + 1) % 8;
            if (up[i][0] <= up[j][0]) continue;
            const colors = glass
              ? [led + "22", led + "66"]
              : f.light
                ? ["#425a78", "#aec4d8", "#758fae"]
                : i % 2
                  ? ["#294362", "#6e90ae", "#253c5b"]
                  : up[i][0] > x + s
                    ? ["#061528", "#0e213a", "#31516e"]
                    : ["#132941", "#294864", "#416183"];
            shape([down[i], down[j], up[j], up[i]], gradient(down[i], up[i], ...colors), "#a8c9ea66", 0.55, id);
            if (!vent || i % 2) continue;
            const at = (a: number, b: number): Point => [
              up[i][0] + (up[j][0] - up[i][0]) * a,
              up[i][1] + (up[j][1] - up[i][1]) * a + h * s * b,
            ];
            for (let k = 0; k < 13; k++) {
              const a = 0.08 + k * 0.038;
              shape([at(a, 0.25), at(a, 0.76)], "", "#081426", Math.max(0.8, s * 0.024));
            }
            shape([at(0.61, 0.5), at(0.93, 0.5)], "", "#09182c", s * 0.108);
            for (let k = 0; k < 3; k++)
              shape([at(0.65 + k * 0.087, 0.5), at(0.69 + k * 0.087, 0.5)], "", led, s * 0.044);
            shape([at(0, 0.92), at(1, 0.92)], "", led, on ? 3 : 1.35);
          }
          const finish = glass
            ? gradient(up[1], up[5], led + "37", "#caeaff0d", led + "22")
            : gradient(
                up[0],
                up[4],
                ...(f.light ? ["#c1d6eb", "#778fa9", "#234267"] : ["#396283", "#122742", "#1d3f5b"]),
              );
          shape(up, finish, on ? "#e2fbff" : led, on ? 2.1 : 0.9, id);
        }
        slab(1.05, 0.126, 0, r.id, color);
        if (!isEngine(r.slot)) {
          const n = r.slot === "evidence" ? 3 : r.slot === "policy" ? 1 : 2;
          for (let i = 0; i < n; i++) slab(0.91, 0.15, 0.14 + i * 0.19, r.id, "#8195ad", r.slot === "gateway");
          const z = 0.14 + n * 0.19;
          if (r.slot === "network") {
            for (const x of [-0.58, 0.58])
              for (const y of [-0.58, 0.58]) {
                shape([project(0, 0, z), project(x, y, z)], "", color, 1.3);
              }
          } else {
            for (const d of [-0.3, 0, 0.3]) {
              const line =
                r.slot === "process"
                  ? [project(d, -0.6, z), project(d, 0.6, z)]
                  : [project(-0.6, d, z), project(0.6, d, z)];
              shape(line, "", color, 1.45);
            }
          }
          continue;
        }
        r.blades.forEach((p, i) => slab(0.95, 0.225, 0.16 + i * r.gap, p.id, ink[p.tone], true));
        const z = 0.19 + r.blades.length * r.gap;
        slab(0.93, 0.07, z - 0.07, r.id, color);
        for (let i = 0; i < 4; i++) {
          const turn = (a: number, b: number) => project(a, b, z, f.yaw + (i * Math.PI) / 2);
          for (let j = -4; j <= 4; j++) {
            const p = 0.084 * j,
              d = 0.45 + Math.abs(j) * 0.045;
            shape(
              [turn(0.28, p), turn(d, p), turn(d + 0.08, p * 1.47), turn(0.78, p * 1.47)],
              "",
              color + "af",
              0.9,
            );
          }
        }
        slab(0.79, 0.063, z, r.id, color, false, true);
        shape(
          rim(0.33, z + 0.09),
          gradient([x - 0.3 * s, y], [x + 0.3 * s, y], color, "#d9f9ff", color),
          color,
          1,
          r.id,
        );
        shape(
          Array.from({ length: 16 }, (_, i) => {
            const a = (i * Math.PI) / 8,
              b = i % 2 ? 0.044 : i % 4 ? 0.108 : 0.18;
            return project(b * Math.cos(a), b * Math.sin(a), z + 0.095);
          }),
          "#062049",
          "#1a527f",
          0.6,
        );
      }
      c.globalAlpha = 1;
    },
    hit(x, y) {
      const c = canvas.getContext("2d")!,
        ratio = c.getTransform().a;
      return zones.find(([path]) => c.isPointInPath(path, x * ratio, y * ratio))?.[1] ?? "";
    },
    dispose() {
      zones = [];
    },
  };
}
