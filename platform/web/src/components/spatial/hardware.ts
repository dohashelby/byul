import {
  AmbientLight,
  BoxGeometry,
  CanvasTexture,
  Color,
  DirectionalLight,
  DynamicDrawUsage,
  ExtrudeGeometry,
  Group,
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
import { elevation, ink, owns, type Body, type Frame, type Painter } from "./model";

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
  return new ExtrudeGeometry(path, { depth: 0.88, bevelEnabled: true, bevelSize: 0.01, bevelThickness: 0.06, bevelSegments: 2 })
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
  const metal = new MeshStandardMaterial({ roughness: 0.35, metalness: 0.43 });
  const trim = new MeshStandardMaterial({ roughness: 0.21, metalness: 0.25 });
  const glass = new MeshStandardMaterial({
    roughness: 0.17,
    metalness: 0.16,
    transparent: true,
    opacity: 0.19,
    depthWrite: false,
  });
  const led = new MeshBasicMaterial();
  const maps = [texture(false), texture(true), texture(false, true)];
  const print = maps.map((map) => new MeshBasicMaterial({ map, transparent: true, depthWrite: false }));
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
    return (tint: string, x: number, y: number, z: number, w: number, h: number, d: number, angle = 0) => {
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
        cz + unit * (-Math.sin(a) * x + Math.cos(a) * z)
      );
      temp.rotation.y = a;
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
    fan = batch(plane, print[2], 32);
  function draw(r: Body, f: Frame) {
    unit = r.size;
    cx = r.x - f.width / 2;
    cy = 0;
    cz = (r.y - f.height / 2) / Math.sin(elevation);
    const bright = owns(r, f.hover) || owns(r, f.active);
    dim = r.faded && !bright ? 0.39 : 1;
    const metalColor = f.light ? "#839ab1" : "#405875";
    const rimColor = f.light ? "#c9d5df" : "#7994b2";
    const tint = bright ? "#88dcff" : ink[r.tone];
    key = r.id;
    shell("#192e47", 0, 0.04, 0, 2.08, 0.085, 2.08);
    diode(tint, 0, 0.097, 0, 2.035, 0.021, 2.035);
    edge(rimColor, 0, 0.128, 0, 2.04, 0.036, 2.04);
    r.blades.forEach((blade, i) => {
      key = blade.id;
      const z = 0.155 + i * r.gap;
      const selected = key === f.active || key === f.hover;
      const signal = selected ? "#d8fcff" : ink[blade.tone];
      shell("#13243a", 0, z + 0.025, 0, 1.815, 0.051, 1.815);
      diode(signal, 0, z + 0.05, 0, 1.91, selected ? 0.049 : 0.018, 1.91);
      shell(selected ? "#80bfee" : metalColor, 0, z + 0.153, 0, 1.905, 0.19, 1.905);
      edge(selected ? "#95e6ff" : rimColor, 0, z + 0.248, 0, 1.9, 0.021, 1.9);
      if (selected || r.gap > 0.3) {
        shell("#172f4c", 0, z + 0.255, 0, 1.78, 0.025, 1.78);
        board(signal, 0, z + 0.271, 0, 1.65, 1, 1.65);
        edge("#6484a2", 0, z + 0.28, 0, 0.58, 0.025, 0.58);
        diode(signal, 0, z + 0.299, 0, 0.46, 0.015, 0.46);
        for (let corner = 0; corner < 4; corner++) {
          const a = (corner * Math.PI) / 2;
          port("#556f90", 0.79, z + 0.26 + (r.gap - 0.26) * 0.5, 0.79, 0.052, r.gap - 0.26, 0.052, a);
          if (selected) strip("#81eeff", 0, z + 0.244, 0.98, 1.62, 0.039, 0.026, a);
        }
      }
      for (let j = 0; j < 4; j++) {
        const a = (j * Math.PI) / 2;
        port("#101e31", -0.31, z + 0.15, 0.978, 0.94, 0.135, 0.013, a);
        for (let k = 0; k < 13; k++) port(rimColor, -0.743 + k * 0.071, z + 0.15, 0.989, 0.021, 0.113, 0.015, a);
        port("#101c30", 0.49, z + 0.15, 0.979, 0.48, 0.132, 0.022, a);
        strip(signal, 0.391, z + 0.15, 0.994, 0.19, 0.037, 0.012, a);
        for (let k = 0; k < 2; k++) strip(k ? "#d4ebff" : signal, 0.58 + k * 0.078, z + 0.15, 0.994, 0.035, 0.04, 0.012, a);
      }
    });
    key = r.id;
    const z = 0.155 + r.gap * r.blades.length;
    shell("#162a46", 0, z + 0.028, 0, 1.9, 0.069, 1.9);
    if (r.slot === "gpu") {
      for (const x of [-0.46, 0.46]) for (const d of [-0.46, 0.46]) fan("#ffffff", x, z + 0.08, d, 0.78, 1, 0.78);
      return;
    }
    board("#ffffff", 0, z + 0.067, 0, 1.83, 1, 1.83);
    edge(rimColor, 0, z + 0.093, 0, 0.77, 0.06, 0.77);
    diode(tint, 0, z + 0.145, 0, 0.61, 0.053, 0.61);
    logo("#ffffff", 0, z + 0.175, 0, 0.58, 1, 0.58);
    cover("#90d3f9", 0, z + 0.193, 0, 1.77, 0.035, 1.77);
    for (let k = 0; k < 4; k++) {
      const a = (k * Math.PI) / 2;
      if (r.gap > 0.3) port("#6883a3", 0.79, z - (r.gap - 0.23) * 0.5, 0.79, 0.051, r.gap - 0.23, 0.051, a);
      strip(tint, 0, z + 0.199, 0.886, 1.52, 0.012, 0.014, a);
      port(rimColor, 0.79, z + 0.142, 0.79, 0.064, 0.16, 0.064, a);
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
      for (const item of [box, plate, plane, metal, trim, glass, led, ...maps, ...print]) item.dispose();
      renderer.dispose();
    },
  };
}
