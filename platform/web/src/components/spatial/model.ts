export type Signal = "blue" | "ok" | "warn" | "bad" | "off";
export type Part = { id: string; title: string; value: string; tone: Signal; note?: string };
export type Slot =
  | "core"
  | "left"
  | "right"
  | "policy"
  | "gateway"
  | "network"
  | "process"
  | "file"
  | "evidence"
  | "revalidation"
  | "validation"
  | "gpu";
export type Rack = Part & { slot: Slot; blades: Part[] };
export type Layout = {
  isolate?: string;
  racks: Rack[];
  delivery?: boolean;
  policy?: boolean;
  stopped?: boolean;
  pulse?: string[];
};
export type View = { yaw: number; zoom: number; spread: number; focus: number };
export type Body = Rack & { x: number; y: number; size: number; gap: number; faded: boolean; height: number };
export type Frame = {
  bodies: Body[];
  width: number;
  height: number;
  dpr: number;
  light: boolean;
  yaw: number;
  active: string;
  hover: string;
  pulse?: string[];
};
export type Painter = {
  stats?: () => string;
  paint: (frame: Frame) => void;
  hit: (x: number, y: number) => string;
  dispose: () => void;
};
export const elevation = (Math.PI * 32) / 180;
export const ink = { blue: "#799ed1", ok: "#60b79f", warn: "#d8a657", bad: "#df727c", off: "#8998aa" };
export const owns = (rack: Rack, id: string) => rack.id === id || rack.blades.some((b) => b.id === id);
export const clamp = (n: number, lo: number, hi: number) => Math.max(lo, Math.min(n, hi));
export const isEngine = (slot: Slot) => slot === "core" || slot === "left" || slot === "right";

// Screen-space bays reserve room for labels. Only the hardware rotates within a bay.
// Dimensions are fractions of the stage. The height of each engine follows its real layers.
const bays = {
  policy: [0.146, 0.26, 0.066, 1.62],
  gateway: [0.146, 0.59, 0.081, 1.67],
  network: [0.855, 0.204, 0.06, 1.24],
  process: [0.855, 0.482, 0.058, 1.38],
  file: [0.855, 0.756, 0.058, 1.32],
  evidence: [0.376, 0.827, 0.048, 1.3],
  revalidation: [0.624, 0.827, 0.048, 1.3],
  validation: [0.5, 0.5, 0.068, 1.63],
} as const;
export function place({ racks, isolate }: Layout, width: number, height: number, v: View, active: string): Body[] {
  const runtime = racks.some((r) => r.slot === "gateway");
  const compact = width < 480 && runtime;
  const bodies: Body[] = [];
  const hasSelection = !!active && racks.some((r) => owns(r, active));
  const isolated = isolate && racks.find((r) => owns(r, isolate) && r.slot !== "gpu");
  for (const r of racks) {
    if (isolated && isolated !== r) continue;
    // Device records share a single resource tier, even on multi-GPU hosts.
    if (r.slot === "gpu" || (!isolated && compact && !["core", "gateway", "policy"].includes(r.slot))) continue;
    const paired = r.slot === "left" || r.slot === "right";
    const chosen = owns(r, active);
    const gap = 0.31 + v.spread * 0.35;
    let x: number, y: number, size: number, tall: number;
    if (r.slot === "left" || r.slot === "right" || r.slot === "core") {
      tall = 0.66 + gap * r.blades.length;
      x = paired ? (r.slot === "left" ? 0.218 : 0.782) : 0.5;
      y = runtime ? (compact ? 0.495 : 0.441) : 0.497;
      const maxWidth = paired ? 0.113 : compact ? 0.171 : runtime ? 0.125 : 0.19;
      const maxHeight = runtime ? 0.505 : 0.568;
      const scale = v.zoom * (1 + (paired ? 0.02 : chosen ? 0.05 : 0) * v.focus);
      size = Math.min(
        width * maxWidth * scale,
        (height * maxHeight * Math.min(scale, 1.1)) / (tall * Math.cos(elevation) + 1.46),
      );
    } else {
      const [u, d, ratio, h] = bays[r.slot];
      x = compact ? (r.slot === "gateway" ? 0.15 : 0.85) : u;
      y = compact ? 0.68 : d;
      tall = h;
      size = Math.min(
        width * ratio,
        height * (r.slot === "validation" ? 0.164 : 0.21 / (h * Math.cos(elevation) + 1.34)),
      );
      size *= (1 + (v.zoom - 1) * 0.48) * (chosen ? 1 + 0.09 * v.focus : 1);
    }
    if (isolated) {
      x = y = 0.5;
      size = Math.min(width * 0.25, (height * 0.7) / (tall * Math.cos(elevation) + 1.46)) * v.zoom;
    }
    bodies.push({
      ...r,
      x: width * x,
      y: height * y + (tall * size * Math.cos(elevation)) / 2,
      size,
      height: tall,
      gap,
      faded: hasSelection && !chosen,
    });
  }
  return bodies;
}
