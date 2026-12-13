export type Signal = "blue" | "ok" | "warn" | "bad" | "off";
export type Part = { id: string; title: string; value: string; tone: Signal; note?: string };
export type Rack = Part & { slot: "core" | "left" | "right" | "policy" | "gateway" | "observe" | "gpu"; blades: Part[] };
export type Layout = { racks: Rack[]; delivery?: boolean; policy?: boolean };
export type View = { yaw: number; zoom: number; spread: number; focus: number };
export type Body = Rack & { x: number; y: number; size: number; gap: number; faded: boolean };
export type Frame = {
  bodies: Body[];
  width: number;
  height: number;
  dpr: number;
  light: boolean;
  yaw: number;
  active: string;
  hover: string;
};
export type Painter = { stats?: () => string; paint: (frame: Frame) => void; hit: (x: number, y: number) => string; dispose: () => void };
export const elevation = (Math.PI * 32) / 180;
export const ink = { blue: "#58bcff", ok: "#36e2bc", warn: "#ffb454", bad: "#ff6376", off: "#869cb5" };
export const owns = (rack: Rack, id: string) => rack.id === id || rack.blades.some((b) => b.id === id);
export const clamp = (n: number, lo: number, hi: number) => Math.max(lo, Math.min(n, hi));

// Orthographic screen-space anchors shared by WebGL, the fallback and HTML labels.
// Blades are ordered from the base up. A GPU row exists only for collected devices.
export function place({ racks }: Layout, width: number, height: number, v: View, active: string): Body[] {
  const gpuCount = racks.filter((r) => r.slot === "gpu").length;
  let index = 0;
  return racks.map((r) => {
    const paired = r.slot === "left" || r.slot === "right";
    const chosen =
      r.id === active ||
      (r.slot === "observe" && owns(r, active)) ||
      (r.slot === "gpu" && active === "resource") ||
      (r.slot === "core" && active === "assets") ||
      ((r.slot === "left" || r.slot === "right" || racks.length === 1) && owns(r, active));
    const runtime = r.slot === "core" && racks.length > 1;
    const gap = 0.284 + (["core", "left", "right"].includes(r.slot) ? v.spread * 0.32 : 0);
    const tall = 0.33 + gap * r.blades.length;
    const limit = (height * 0.73) / (tall + 1.6);
    let x = 0.5,
      y = 0.52,
      size = Math.min(width * 0.19, limit);
    switch (r.slot) {
      case "core":
        if (runtime) {
          size = Math.min(width * 0.108, limit * 0.91);
          y = gpuCount ? 0.46 : 0.5;
        }
        break;
      case "left":
      case "right":
        x = r.slot === "left" ? 0.252 : 0.748;
        size = Math.min(width * 0.126, limit);
        break;
      case "policy":
        x = 0.215;
        y = 0.26;
        size = Math.min(width * 0.057, height * 0.089);
        break;
      case "gateway":
        x = 0.158;
        y = 0.646;
        size = Math.min(width * 0.076, height * 0.126);
        break;
      case "observe":
        x = 0.845;
        y = 0.555;
        size = Math.min(width * 0.079, height * 0.129);
        break;
      case "gpu":
        x = 0.5 + ((index++ + 0.5) / gpuCount - 0.5) * 0.5;
        y = 0.852;
        size = Math.min((width * 0.147) / gpuCount, height * 0.058);
        break;
    }
    size *= v.zoom * (1 + (paired ? 0.035 : chosen ? 0.1 : -0.045) * v.focus);
    return {
      ...r,
      x: width * (x + (chosen && !paired ? (0.5 - x) * v.focus * 0.09 : 0)),
      y: y * height + tall * size * 0.5,
      gap,
      size,
      faded: !!active && !chosen,
    };
  });
}
