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

// Identical symbols in WebGL and in the lightweight canvas view.
export function badge(kind: "policy" | "validation" | "revalidation") {
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = 192;
  const c = canvas.getContext("2d");
  if (!c) return canvas;
  c.lineJoin = c.lineCap = "round";
  const gradient = c.createLinearGradient(20, 0, 165, 183);
  gradient.addColorStop(0, "#86ebff");
  gradient.addColorStop(0.35, "#387dfe");
  gradient.addColorStop(1, "#193881");
  c.strokeStyle = "#bef2ff";
  c.lineWidth = 6;
  c.fillStyle = gradient;
  c.beginPath();
  if (kind === "policy") {
    c.moveTo(96, 10);
    c.lineTo(170, 38);
    c.quadraticCurveTo(174, 142, 96, 179);
    c.quadraticCurveTo(18, 142, 22, 38);
    c.closePath();
  } else c.arc(96, 96, 85, 0, Math.PI * 2);
  c.fill();
  c.stroke();
  c.strokeStyle = "white";
  c.lineWidth = 11;
  c.beginPath();
  if (kind === "revalidation") {
    c.arc(96, 96, 47, 0.1, Math.PI * 1.76);
    c.lineTo(126, 30);
    c.moveTo(129, 63);
    c.lineTo(98, 66);
  } else if (kind === "validation") {
    c.arc(82, 82, 37, 0, Math.PI * 2);
    c.moveTo(108, 108);
    c.lineTo(141, 141);
    c.moveTo(70, 82);
    c.lineTo(79, 91);
    c.lineTo(96, 73);
  } else {
    c.moveTo(61, 91);
    c.lineTo(85, 115);
    c.lineTo(132, 65);
  }
  c.stroke();
  return canvas;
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
    c.lineWidth = lit ? 3.5 : recorded ? 2.1 : 1.45;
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
    const color = f.pulse?.includes(r.id) ? "#47deff" : isEngine(r.slot) ? "#4c95fc" : ink[r.tone];
    c.save();
    c.translate(x, y);
    c.scale(s, s * lean);
    const shadow = c.createRadialGradient(0, 0, 0.75, 0, 0, 1.97);
    shadow.addColorStop(0, f.light ? "#294c727a" : "#000918");
    shadow.addColorStop(0.51, color + "27");
    shadow.addColorStop(1, color + "00");
    c.fillStyle = shadow;
    c.fillRect(-2, -2, 4, 4);
    c.strokeStyle = color + (owns(r, f.hover) ? "ee" : f.light ? "ac" : "68");
    c.lineWidth = 1 / s;
    for (const radius of isEngine(r.slot) ? [1.52, 1.65, 1.77] : [1.26]) {
      c.beginPath();
      c.arc(0, 0, radius, 0, 2 * Math.PI);
      c.stroke();
      c.setLineDash([0.025, 0.15]);
    }
    c.restore();
  }
}

// Canvas fallback uses the same dimensions and hit regions as the hardware view.
export function schematic(canvas: HTMLCanvasElement): Painter {
  let badges: Record<"policy" | "validation" | "revalidation", HTMLCanvasElement> | undefined;
  let zones: [Path2D, string][] = [];
  return {
    paint(f) {
      badges ??= { policy: badge("policy"), validation: badge("validation"), revalidation: badge("revalidation") };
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
          const w = s * 1.51,
            top = y - w;
          const path = new Path2D();
          path.roundRect(x - w / 2, top, w, w, 0.14 * s);
          zones.unshift([path, r.id]);
          if (r.slot === "validation" || r.slot === "policy" || r.slot === "revalidation") {
            c.drawImage(badges[r.slot], x - w / 2, top, w, w);
          } else if (r.slot === "evidence") {
            for (let i = 0; i < 3; i++) slab(0.75, 0.27, 0.19 + i * 0.34, r.id, color);
          } else if (r.slot === "gateway") {
            const a = x - w / 2;
            shape(
              [
                [a, y],
                [a, top],
                [a + w, top],
                [a + w, y],
              ],
              color + "44",
              color,
              2.5,
              r.id,
            );
            shape(
              [
                [a, y],
                [a, top],
                [a + w, top],
                [a + w, y],
              ],
              "",
              "#4d78b6",
              0.14 * s,
            );
          } else if (r.slot === "network") {
            const nodes: Point[] = [
              [x, top],
              [x - w / 2, y - s * 0.4],
              [x + w / 2, y - s * 0.4],
              [x, y],
            ];
            for (const p of nodes) for (const q of nodes) shape([p, q], "", color, 1.4);
            for (const p of nodes) {
              c.beginPath();
              c.arc(...p, s * 0.17, 0, Math.PI * 2);
              c.fillStyle = color;
              c.fill();
            }
          } else {
            const line = r.slot === "process";
            for (let i = line ? 0 : 2; i >= 0; i--) {
              const left = x - w / 2 + 0.14 * s * i,
                z = top + 0.15 * s - 0.13 * s * i;
              shape(
                [
                  [left, z],
                  [left + w, z],
                  [left + w, z + w * 0.73],
                  [left, z + w * 0.73],
                ],
                "#19375d",
                color,
                1.3,
                r.id,
              );
              if (line)
                shape(
                  [0, 0, 0.2, -0.26, 0.19, 0, 0].map((val, i) => [left + w * (0.08 + i * 0.14), z + w * (0.36 + val)]),
                  "",
                  color,
                  1.65,
                );
              else
                for (const d of [0.19, 0.36, 0.53])
                  shape(
                    [
                      [left + w * 0.16, z + d * w],
                      [left + w * 0.8, z + d * w],
                    ],
                    "",
                    color,
                    1.2,
                  );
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
            shape([turn(0.28, p), turn(d, p), turn(d + 0.08, p * 1.47), turn(0.78, p * 1.47)], "", color + "af", 0.9);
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
              b = i % 2 ? 0.067 : i % 4 ? 0.152 : 0.26;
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
