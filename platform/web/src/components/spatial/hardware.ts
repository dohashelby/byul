import {
  AmbientLight,
  BoxGeometry,
  CanvasTexture,
  Color,
  DirectionalLight,
  DynamicDrawUsage,
  ExtrudeGeometry,
  Group,
  Vector3,
  SphereGeometry,
  DoubleSide,
  InstancedMesh,
  MeshBasicMaterial,
  MeshStandardMaterial,
  Object3D,
  OrthographicCamera,
  PlaneGeometry,
  Raycaster,
  Scene,
  Shape,
  SRGBColorSpace,
  Vector2,
  WebGLRenderer,
  type BufferGeometry,
  type Material,
} from "three";
import { elevation, ink, owns, isEngine, type Body, type Frame, type Painter } from "./model";

// One atlas for the etched traces, solder pads and the BYUL star. No external assets.
function texture(star: boolean, fan = false) {
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = 256;
  const c = canvas.getContext("2d")!;
  c.translate(128, 128);
  if (fan) {
    c.fillStyle = "#091629";
    c.beginPath();
    c.arc(0, 0, 125, 0, Math.PI * 2);
    c.fill();
    for (let i = 0; i < 12; i++) {
      c.rotate(Math.PI / 6);
      c.beginPath();
      c.moveTo(18, 2);
      c.lineTo(101, -33);
      c.lineTo(116, -8);
      c.lineTo(17, 12);
      c.fillStyle = "#6588ab";
      c.fill();
    }
    c.fillStyle = "#a3d9ff";
    c.beginPath();
    c.arc(0, 0, 24, 0, Math.PI * 2);
    c.fill();
  } else if (star) {
    c.fillStyle = "#082042";
    c.beginPath();
    for (let i = 0; i < 16; i++) {
      const r = i % 2 ? 31 : i % 4 ? 61 : 104;
      c.lineTo(r * Math.cos((i * Math.PI) / 8), r * Math.sin((i * Math.PI) / 8));
    }
    c.fill();
  } else {
    c.strokeStyle = "#b6e6ff";
    c.fillStyle = "#e5f8ff";
    c.lineWidth = 1.5;
    for (let k = 0; k < 4; k++) {
      for (let n = -5; n <= 5; n++) {
        const y = n * 8,
          d = 64 + Math.abs(n) * 4;
        c.beginPath();
        c.moveTo(32, y);
        c.lineTo(d, y);
        c.lineTo(d + 12, 1.46 * y);
        c.lineTo(111, 1.46 * y);
        c.stroke();
        c.fillRect(109, y * 1.46 - 2, 4, 4);
      }
      for (let n = 0; n < 5; n++) c.fillRect(72, 72 + n * 7, 30, 3);
      c.rotate(Math.PI / 2);
    }
  }
  const map = new CanvasTexture(canvas);
  map.colorSpace = SRGBColorSpace;
  return map;
}

function housing() {
  const path = new Shape();
  path.moveTo(-0.43, -0.5);
  for (const [x, z] of [
    [0.43, -0.5],
    [0.5, -0.43],
    [0.5, 0.43],
    [0.43, 0.5],
    [-0.43, 0.5],
    [-0.5, 0.43],
    [-0.5, -0.43],
  ])
    path.lineTo(x, z);
  path.closePath();
  return new ExtrudeGeometry(path, {
    depth: 0.88,
    bevelEnabled: true,
    bevelSize: 0.01,
    bevelThickness: 0.06,
    bevelSegments: 2,
  })
    .rotateX(-Math.PI / 2)
    .translate(0, -0.44, 0);
}

// Instance batches are shared across the entire stage. Picking uses the same instance IDs.
export function hardware(canvas: HTMLCanvasElement, context: WebGL2RenderingContext): Painter {
  const renderer = new WebGLRenderer({ canvas, context, alpha: true, antialias: true });
  const scene = new Scene(),
    camera = new OrthographicCamera(-1, 1, 1, -1, 1, 10000);
  const root = new Group();
  scene.add(root, new AmbientLight(0xc9dfff, 1.16));
  for (const [x, y, z, intensity, color] of [
    [-4, 8, 4, 2.7, 0xffffff],
    [2, 3, -5, 3.8, 0x8bd8ff],
    [4, 1, 3, 1, 0x81aaff],
  ]) {
    const light = new DirectionalLight(color, intensity);
    light.position.set(x, y, z);
    scene.add(light);
  }
  const box = new BoxGeometry(),
    plate = housing(),
    plane = new PlaneGeometry().rotateX(-Math.PI / 2);
  const metal = new MeshStandardMaterial({ roughness: 0.68, metalness: 0.35 });
  const trim = new MeshStandardMaterial({ roughness: 0.52, metalness: 0.36 });
  const glass = new MeshStandardMaterial({
    roughness: 0.17,
    metalness: 0.16,
    transparent: true,
    opacity: 0.095,
    depthWrite: false,
  });
  const led = new MeshBasicMaterial();
  const sphere = new SphereGeometry(0.5, 14, 8);
  const maps = [texture(false), texture(true), texture(false, true)];
  const print = maps.map(
    (map) =>
      new MeshBasicMaterial({ map, transparent: true, depthWrite: false, side: DoubleSide, alphaTest: 0.12 }),
  );
  const temp = new Object3D(),
    color = new Color();
  const batches: { mesh: InstancedMesh; ids: string[] }[] = [];
  let turn = 0,
    cx = 0,
    cy = 0,
    cz = 0,
    unit = 1,
    dim = 1,
    key = "";
  function batch(geometry: BufferGeometry, material: Material, capacity: number) {
    const entry = { mesh: new InstancedMesh(geometry, material, capacity), ids: [] as string[] };
    batches.push(entry);
    root.add(entry.mesh);
    entry.mesh.frustumCulled = false;
    entry.mesh.instanceMatrix.setUsage(DynamicDrawUsage);
    return (
      tint: string,
      x: number,
      y: number,
      z: number,
      w: number,
      h: number,
      d: number,
      angle = 0,
      direction?: Vector3,
    ) => {
      let mesh = entry.mesh;
      if (mesh.count === entry.ids.length && mesh.count >= mesh.instanceMatrix.count) {
        const larger = new InstancedMesh(geometry, material, mesh.count * 2);
        larger.instanceMatrix.array.set(mesh.instanceMatrix.array);
        larger.frustumCulled = false;
        for (let i = 0; i < mesh.count; i++) {
          mesh.getColorAt(i, color);
          larger.setColorAt(i, color);
        }
        larger.count = mesh.count;
        root.remove(mesh);
        mesh.dispose();
        root.add(larger);
        entry.mesh = mesh = larger;
      }
      const a = turn + angle;
      temp.position.set(
        cx + unit * (Math.cos(a) * x + Math.sin(a) * z),
        cy + unit * y,
        cz + unit * (-Math.sin(a) * x + Math.cos(a) * z),
      );
      if (direction) temp.quaternion.setFromUnitVectors(up, direction);
      else temp.rotation.set(0, a, 0);
      temp.scale.set(unit * w, unit * h, unit * d);
      temp.updateMatrix();
      mesh.setMatrixAt(mesh.count, temp.matrix);
      mesh.setColorAt(mesh.count, color.set(tint).multiplyScalar(dim));
      entry.ids[mesh.count++] = key;
    };
  }
  const shell = batch(plate, metal, 96),
    edge = batch(plate, trim, 96),
    port = batch(box, metal, 2048);
  const strip = batch(box, led, 512),
    diode = batch(plate, led, 64),
    cover = batch(plate, glass, 20);
  const board = batch(plane, print[0], 20),
    logo = batch(plane, print[1], 20),
    fan = batch(plane, print[2], 32),
    orb = batch(sphere, trim, 8);
  // Local coordinates are shared across instances. A thin circuit trace can run
  // in any direction, including between suspended network nodes.
  const up = new Vector3(0, 1, 0),
    delta = new Vector3();
  function wire(tint: string, a: number[], b: number[], thickness = 0.028) {
    const x = b[0] - a[0],
      y = b[1] - a[1],
      z = b[2] - a[2];
    delta.set(Math.cos(turn) * x + Math.sin(turn) * z, y, -Math.sin(turn) * x + Math.cos(turn) * z);
    const length = delta.length();
    strip(
      tint,
      (a[0] + b[0]) / 2,
      (a[1] + b[1]) / 2,
      (a[2] + b[2]) / 2,
      thickness,
      length,
      thickness,
      0,
      delta.normalize(),
    );
  }
  const dark = "#273445",
    pale = "#bfcbd8",
    silver = "#8495a9",
    carbon = "#101924",
    blue = "#7187a6";
  function draw(r: Body, f: Frame) {
    unit = r.size;
    cx = r.x - f.width / 2;
    cy = 0;
    cz = (r.y - f.height / 2) / Math.sin(elevation);
    const bright = owns(r, f.hover) || owns(r, f.active) || f.pulse?.includes(r.id);
    dim = r.faded && !bright ? 0.56 : 1;
    const tint = bright ? "#9bbff0" : ink[r.tone];
    const metalColor = f.light ? "#8798ac" : "#51647c";
    key = r.id;
    if (!isEngine(r.slot)) {
      const gate = r.slot === "gateway";
      // Connection ports, observation taps and low-profile trays have distinct
      // silhouettes. Status is confined to the indicator on the front edge.
      const paired = r.slot === "validation";
      const depth = gate ? 1.08 : paired ? 1.04 : 1.45;
      const width = gate ? 2.26 : paired ? 2.12 : 1.86;
      shell(carbon, 0, 0.08, 0, width, 0.16, depth);
      edge(metalColor, 0, 0.21, 0, width - 0.02, 0.14, depth - 0.02);
      strip(tint, width / 2 - 0.28, 0.21, depth / 2, 0.24, 0.045, 0.025);
      if (gate) {
        shell(silver, 0, 0.39, 0, 2.18, 0.23, 1.02);
        for (let i = 0; i < 6; i++) {
          const x = -0.85 + i * 0.34;
          port(carbon, x, 0.385, 0.52, 0.25, 0.145, 0.03);
          port(metalColor, x, 0.36, 0.54, 0.16, 0.046, 0.01);
          port(dark, x, 0.51, -0.12, 0.045, 0.018, 0.43);
        }
      } else if (r.slot === "network") {
        const hub = [0, 0.48, 0];
        for (const x of [-0.65, 0.65])
          for (const z of [-0.48, 0.48]) {
            wire(silver, hub, [x, 0.32, z], 0.034);
            port(pale, x, 0.33, z, 0.18, 0.1, 0.16);
          }
        edge(silver, 0, 0.4, 0, 0.46, 0.27, 0.46);
      } else if (r.slot === "policy" || paired) {
        // Paired inset plates compare inputs. Policy uses a single thin plane.
        for (const side of paired ? [-1, 1] : [0]) {
          const x = side * 0.51,
            w = paired ? 0.87 : 1.54;
          edge(silver, x, 0.345, 0, w, 0.1, depth - 0.16);
          port(dark, x, 0.414, 0, w - 0.14, 0.044, depth - 0.3);
          for (const z of [-0.16, 0, 0.16]) port(pale, x, 0.44, z, w * 0.57, 0.01, 0.035);
        }
        if (paired) strip(tint, 0, 0.325, 0, 0.035, 0.06, 0.78);
      } else if (r.slot === "process" || r.slot === "file") {
        const proc = r.slot === "process";
        const count = proc ? 5 : 3;
        for (let i = 0; i < count; i++) {
          const offset = (i - (count - 1) / 2) * (proc ? 0.31 : 0.39);
          port(
            silver,
            proc ? offset : 0,
            0.43,
            proc ? 0 : offset,
            proc ? 0.15 : 1.52,
            proc ? 0.3 : 0.16,
            proc ? 1.05 : 0.26,
          );
        }
      } else {
        const layers = r.slot === "evidence" ? 3 : 1;
        for (let i = 0; i < layers; i++) {
          const y = 0.39 + i * 0.2;
          shell(i === layers - 1 ? silver : metalColor, 0, y, 0, 1.64, 0.16, 1.25);
          port(carbon, -0.14, y, 0.634, 1.03, 0.062, 0.025);
        }
      }
      return;
    }

    // The stacked inference package has a ceramic interposer, individual dies,
    // two rows of contacts and a transparent cap. The lights encode layer state.
    shell(carbon, 0, 0.07, 0, 2.08, 0.135, 2.08);
    diode(blue, 0, 0.137, 0, 2.04, 0.021, 2.04);
    edge(silver, 0, 0.189, 0, 2.03, 0.079, 2.03);
    r.blades.forEach((part, i) => {
      key = part.id;
      const selected = key === f.active || key === f.hover;
      const signal = selected ? "#dcfaff" : ink[part.tone];
      const h = 0.24 + i * r.gap;
      const model = part.id === "assets" || part.id.endsWith(":model");
      const gpu = part.id === "resource" || part.id.endsWith(":gpu");
      const w = model ? 1.54 : 1.91 - i * 0.044;
      const half = w / 2;
      shell(carbon, 0, h + 0.045, 0, w, 0.08, w);
      diode(
        selected || part.tone === "bad" || part.tone === "warn" ? signal : metalColor,
        0,
        h + 0.094,
        0,
        w + 0.006,
        selected ? 0.032 : 0.013,
        w + 0.006,
      );
      edge(selected ? "#8bbff6" : metalColor, 0, h + 0.167, 0, w, 0.12, w);
      shell(dark, 0, h + 0.232, 0, w - 0.054, 0.043, w - 0.054);
      if (model) {
        cover("#4faaff", 0, h + 0.2, 0, 1.59, 0.266, 1.59);
        for (const x of [-0.42, 0, 0.42])
          for (const y of [-0.42, 0, 0.42]) diode(signal, x, h + 0.267, y, 0.215, 0.041, 0.215);
      } else if (gpu) {
        for (const x of [-0.41, 0.41])
          for (const z of [-0.41, 0.41]) fan("#ffffff", x, h + 0.263, z, 0.75, 1, 0.75);
      } else {
        board(signal, 0, h + 0.26, 0, w - 0.13, 1, w - 0.13);
        edge(silver, 0, h + 0.268, 0, 0.64, 0.042, 0.64);
        diode(signal, 0, h + 0.292, 0, 0.53, 0.018, 0.53);
      }
      for (let face = 0; face < 4; face++) {
        const a = (face * Math.PI) / 2;
        port(carbon, -0.21, h + 0.17, half + 0.014, 0.81, 0.095, 0.024, a);
        for (let j = 0; j < 8; j++)
          port(j % 2 ? pale : silver, -0.54 + j * 0.095, h + 0.17, half + 0.031, 0.032, 0.085, 0.018, a);
        strip(signal, 0.44, h + 0.17, half + 0.02, 0.175, 0.035, 0.025, a);
        if (r.gap > 0.32 && i < r.blades.length - 1) {
          port(silver, 0.62, h + (r.gap + 0.25) / 2, 0.62, 0.037, r.gap - 0.25, 0.037, a);
        }
      }
    });
    const last = r.blades.at(-1);
    key = last?.id === "assets" || last?.id.endsWith(":model") ? last.id : r.id;
    const z = 0.24 + r.gap * r.blades.length;
    const modelCap = key !== r.id;
    const chip = bright ? "#b0c7e2" : "#9daec1";
    shell(dark, 0, z, 0, 1.69, 0.065, 1.69);
    board("#91a2b3", 0, z + 0.04, 0, 1.65, 1, 1.65);
    for (let i = 0; i < 4; i++) {
      const a = (i * Math.PI) / 2;
      for (let j = 0; j < 9; j++) port("#e3c48e", -0.34 + j * 0.085, z + 0.072, 0.47, 0.045, 0.056, 0.16, a);
      port(pale, 0.712, z + 0.17, 0.712, 0.052, 0.252, 0.052, a);
      strip(chip, 0, z + 0.315, 0.778, 1.36, 0.012, 0.016, a);
    }
    edge(silver, 0, z + 0.104, 0, 0.868, 0.133, 0.868);
    diode(chip, 0, z + 0.19, 0, 0.762, 0.05, 0.762);
    logo("#ffffff", 0, z + 0.219, 0, 0.46, 1, 0.46);
    cover("#6bbaf8", 0, z + 0.291, 0, 1.55, 0.052, 1.55);
    if (modelCap) {
      // A distinct lattice identifies an observed model, never a requested model string.
      const vertices = [
        [-0.56, 0, -0.55],
        [0.56, 0, -0.55],
        [-0.56, 0, 0.55],
        [0.56, 0, 0.55],
        [0, 0.42, 0],
      ];
      const nodes = vertices.map(([x, y, d]) => [x, z + 0.34 + y, d]);
      for (const [i, p] of nodes.entries()) {
        orb(i === 4 ? "#d5f8ff" : "#59caff", p[0], p[1], p[2], 0.125, 0.125, 0.125);
        if (i < 4) wire("#81d4ff", p, nodes[4], 0.014);
      }
    }

    // Cut-away glass rails describe scope, never a positive security verdict.
    key = r.id;
    for (let i = 0; i < 4; i++) {
      const a = (i * Math.PI) / 2;
      const h = z + 0.345;
      cover("#6198ff", 0.686, h / 2, 1.079, 0.48, h, 0.023, a);
      cover("#65c5f9", 1.079, h / 2, 0.686, 0.023, h, 0.48, a);
      for (const y of [0.06, h]) {
        strip("#7c93ac", 0.686, y, 1.079, 0.48, 0.013, 0.014, a);
        strip("#7c93ac", 1.079, y, 0.686, 0.014, 0.013, 0.48, a);
      }
      strip("#72859b", 0.925, h / 2, 1.079, 0.012, h, 0.012, a);
    }
  }
  const ray = new Raycaster();
  let w = 1,
    h = 1;
  return {
    paint(f) {
      w = f.width;
      h = f.height;
      turn = -f.yaw;
      if (canvas.width !== Math.round(w * f.dpr) || canvas.height !== Math.round(h * f.dpr))
        renderer.setSize(Math.round(w * f.dpr), Math.round(h * f.dpr), false);
      camera.left = -w / 2;
      camera.right = w / 2;
      camera.top = h / 2;
      camera.bottom = -h / 2;
      camera.position.set(0, 4500 * Math.sin(elevation), 4500 * Math.cos(elevation));
      camera.lookAt(0, 0, 0);
      camera.updateProjectionMatrix();
      for (const b of batches) b.mesh.count = 0;
      for (const r of f.bodies) draw(r, f);
      for (const { mesh } of batches) {
        mesh.instanceMatrix.needsUpdate = true;
        if (mesh.instanceColor) mesh.instanceColor.needsUpdate = true;
        mesh.boundingSphere = null;
      }
      renderer.render(scene, camera);
    },
    stats() {
      const { render, memory } = renderer.info;
      return `드로 호출 ${render.calls}회 · 삼각형 ${render.triangles.toLocaleString("ko-KR")}개 · 지오메트리 ${memory.geometries}개 · 텍스처 ${memory.textures}개`;
    },
    hit(x, y) {
      ray.setFromCamera(new Vector2((x / w) * 2 - 1, 1 - (y / h) * 2), camera);
      const hit = ray.intersectObjects(root.children, false)[0];
      return hit ? (batches.find((b) => b.mesh === hit.object)?.ids[hit.instanceId ?? 0] ?? "") : "";
    },
    dispose() {
      for (const b of batches) b.mesh.dispose();
      for (const item of [box, plate, plane, sphere, metal, trim, glass, led, ...maps, ...print]) item.dispose();
      renderer.dispose();
    },
  };
}
