/* three.js scene for the 3D attack graph. Loaded only through dynamic import (separate chunk). */
import * as THREE from "three";
import { OrbitControls } from "three/examples/jsm/controls/OrbitControls.js";
import {
  CSS2DRenderer,
  CSS2DObject,
} from "three/examples/jsm/renderers/CSS2DRenderer.js";
import { gsap } from "gsap";
import { layout } from "./layout";
import { clusterKeys } from "./Graph2D";
import {
  INFERRED,
  OBSERVED,
  PULSE,
  TYPE_LABEL,
  degreeMap,
  nodeColor,
  type GraphEdge,
  type GraphNode,
  type Mode,
} from "./types";

export type SceneHandle = {
  setMode(mode: Mode): void;
  setSelected(id: string | null): void;
  setPlayhead(
    nodeId: string | null,
    prevId: string | null,
    trail: string[],
    reduced: boolean,
  ): void;
  setAutoRotate(on: boolean): void;
  focus(id: string): void;
  dispose(): void;
};

export function webglAvailable() {
  try {
    const c = document.createElement("canvas");
    return Boolean(c.getContext("webgl2") || c.getContext("webgl"));
  } catch {
    return false;
  }
}

const FOG = { dark: 0x070b15, light: 0xeef2f8 } as const;
const PARTICLE_LIMIT = 420;
const SEGMENTS = 10;

function glowTexture() {
  const size = 128;
  const c = document.createElement("canvas");
  c.width = c.height = size;
  const g = c.getContext("2d")!;
  const grad = g.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  grad.addColorStop(0, "rgba(255,255,255,1)");
  grad.addColorStop(0.22, "rgba(255,255,255,0.55)");
  grad.addColorStop(0.5, "rgba(255,255,255,0.14)");
  grad.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, size, size);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace;
  return t;
}

/** Point on a quadratic Bézier from a through control c to b. */
function bezier(a: THREE.Vector3, c: THREE.Vector3, b: THREE.Vector3, t: number, out: THREE.Vector3) {
  const u = 1 - t;
  out.set(
    u * u * a.x + 2 * u * t * c.x + t * t * b.x,
    u * u * a.y + 2 * u * t * c.y + t * t * b.y,
    u * u * a.z + 2 * u * t * c.z + t * t * b.z,
  );
  return out;
}

export function createScene(
  host: HTMLElement,
  data: {
    nodes: GraphNode[];
    edges: GraphEdge[];
    shared: Set<string>;
    mode: Mode;
    reducedMotion?: boolean;
  },
  onSelect: (id: string | null) => void,
): SceneHandle {
  let mode = data.mode;
  const reduced = Boolean(data.reducedMotion);
  const width = () => Math.max(host.clientWidth, 1);
  const height = () => Math.max(host.clientHeight, 1);

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(width(), height());
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.domElement.className = "ap-gl";
  renderer.domElement.setAttribute("aria-hidden", "true");
  host.appendChild(renderer.domElement);

  const labels = new CSS2DRenderer();
  labels.setSize(width(), height());
  labels.domElement.className = "ap-gl-labels";
  host.appendChild(labels.domElement);

  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(FOG[mode], 0.0009);
  const camera = new THREE.PerspectiveCamera(48, width() / height(), 1, 8000);
  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  controls.dampingFactor = 0.07;
  controls.autoRotateSpeed = 0.55;

  const hemi = new THREE.HemisphereLight(0xbfd8ff, 0x1a1030, 1.5);
  scene.add(hemi);
  const key = new THREE.DirectionalLight(0xffffff, 1.6);
  key.position.set(260, 380, 420);
  scene.add(key);
  const rim = new THREE.PointLight(0x7cc4ff, 2.2, 0, 0);
  scene.add(rim);

  const pos = layout(
    data.nodes.map((n) => n.id),
    data.edges,
    3,
    {
      spread: Math.max(420, Math.sqrt(data.nodes.length) * 84),
      groups: clusterKeys(data.nodes, data.edges),
    },
  );
  const vec = new Map<string, THREE.Vector3>();
  for (const [id, p] of pos) vec.set(id, new THREE.Vector3(p.x, p.y, p.z));
  const degree = degreeMap(data.edges);
  const dists = [...vec.values()].map((p) => p.length()).sort((a, b) => a - b);
  const reach = Math.max(80, dists[Math.floor(dists.length * 0.85)] ?? 80);
  const unit = reach / 220;
  scene.fog = new THREE.FogExp2(FOG[mode], 0.55 / (reach * 6));
  const home = new THREE.Vector3(0, reach * 0.45, reach * 3.1);
  camera.position.copy(reduced ? home : home.clone().multiplyScalar(1.7));
  controls.minDistance = reach * 0.25;
  controls.maxDistance = reach * 6;
  rim.position.set(-reach, reach * 0.8, reach * 0.6);

  const disposables: { dispose(): void }[] = [];
  const glowTex = glowTexture();
  disposables.push(glowTex);

  /* ---- starfield ---- */
  const starCount = 900;
  const starPos = new Float32Array(starCount * 3);
  for (let i = 0; i < starCount; i++) {
    const r = reach * (3 + Math.random() * 4);
    const th = Math.random() * Math.PI * 2;
    const ph = Math.acos(2 * Math.random() - 1);
    starPos.set([r * Math.sin(ph) * Math.cos(th), r * Math.cos(ph), r * Math.sin(ph) * Math.sin(th)], i * 3);
  }
  const starGeom = new THREE.BufferGeometry();
  starGeom.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
  const starMat = new THREE.PointsMaterial({
    size: 2.2 * unit,
    color: 0x9fb8ff,
    transparent: true,
    opacity: 0.55,
    depthWrite: false,
    fog: false,
  });
  const stars = new THREE.Points(starGeom, starMat);
  scene.add(stars);
  disposables.push(starGeom, starMat);

  /* ---- nodes ---- */
  const geoms = {
    box: new THREE.BoxGeometry(1.1, 1.1, 1.1),
    hex: new THREE.CylinderGeometry(0.72, 0.72, 0.62, 6),
    oct: new THREE.OctahedronGeometry(0.78),
    sphere: new THREE.SphereGeometry(0.6, 28, 18),
    ring: new THREE.TorusGeometry(1, 0.03, 6, 48),
  };
  Object.values(geoms).forEach((g) => disposables.push(g));
  const meshes = new Map<string, THREE.Mesh>();
  const glows = new Map<string, THREE.Sprite>();
  const pickables: THREE.Object3D[] = [];
  const ringMat = new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.28 });
  disposables.push(ringMat);
  const rings = new Map<string, THREE.Mesh>();

  for (const n of data.nodes) {
    const p = vec.get(n.id)!;
    const size = Math.min(22, (n.type === "case" ? 6 : 7) + Math.sqrt(degree.get(n.id) ?? 0) * 1.9) * unit;
    const geom =
      n.type === "case" ? geoms.box : n.type === "host" ? geoms.hex : n.type === "technique" ? geoms.oct : geoms.sphere;
    const color = new THREE.Color(nodeColor(n, mode));
    const mat = new THREE.MeshStandardMaterial({
      color,
      emissive: color,
      emissiveIntensity: 0.28,
      roughness: 0.35,
      metalness: 0.15,
      transparent: true,
    });
    disposables.push(mat);
    const mesh = new THREE.Mesh(geom, mat);
    mesh.scale.setScalar(size);
    mesh.position.copy(p);
    if (n.type === "host") mesh.rotation.x = Math.PI / 2;
    mesh.userData = { id: n.id, size, spin: (Math.random() - 0.5) * 0.004 };
    scene.add(mesh);
    meshes.set(n.id, mesh);
    pickables.push(mesh);

    const spriteMat = new THREE.SpriteMaterial({
      map: glowTex,
      color,
      transparent: true,
      opacity: 0.55,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    disposables.push(spriteMat);
    const glow = new THREE.Sprite(spriteMat);
    glow.scale.setScalar(size * 3.2);
    glow.position.copy(p);
    scene.add(glow);
    glows.set(n.id, glow);

    if (data.shared.has(n.id)) {
      const ring = new THREE.Mesh(geoms.ring, ringMat);
      ring.scale.setScalar(size * 1.15);
      ring.position.copy(p);
      scene.add(ring);
      rings.set(n.id, ring);
    }
  }

  /* ---- labels (billboards for hubs, hosts, selection and replay) ---- */
  const important = [...data.nodes]
    .filter((n) => n.type !== "case")
    .sort(
      (a, b) =>
        Number(b.type === "host") - Number(a.type === "host") ||
        (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0),
    )
    .slice(0, width() < 600 ? 5 : 10);
  const labelObjs = new Map<string, CSS2DObject>();
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  const addLabel = (n: GraphNode) => {
    if (labelObjs.has(n.id)) return labelObjs.get(n.id)!;
    const el = document.createElement("div");
    el.className = "ap-gl-label";
    const dot = document.createElement("i");
    dot.style.background = nodeColor(n, mode);
    el.append(dot, document.createTextNode(n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label));
    el.title = `${TYPE_LABEL[n.type]}: ${n.label}`;
    const obj = new CSS2DObject(el);
    const mesh = meshes.get(n.id)!;
    obj.position.copy(mesh.position).add(new THREE.Vector3(0, (mesh.userData.size as number) * 0.95 + 5 * unit, 0));
    scene.add(obj);
    labelObjs.set(n.id, obj);
    return obj;
  };
  important.forEach(addLabel);

  /* ---- curved links ---- */
  type Curve = { e: GraphEdge; a: THREE.Vector3; c: THREE.Vector3; b: THREE.Vector3 };
  const curves: Curve[] = data.edges
    .filter((e) => vec.has(e.source) && vec.has(e.target))
    .map((e) => {
      const a = vec.get(e.source)!,
        b = vec.get(e.target)!;
      const mid = a.clone().add(b).multiplyScalar(0.5);
      const lift = mid.clone().normalize().multiplyScalar(a.distanceTo(b) * 0.16);
      return { e, a, b, c: mid.add(lift) };
    });
  function curveGeom(list: Curve[]) {
    const arr = new Float32Array(list.length * SEGMENTS * 6);
    const p = new THREE.Vector3(),
      q = new THREE.Vector3();
    list.forEach((cv, i) => {
      for (let s = 0; s < SEGMENTS; s++) {
        bezier(cv.a, cv.c, cv.b, s / SEGMENTS, p);
        bezier(cv.a, cv.c, cv.b, (s + 1) / SEGMENTS, q);
        arr.set([p.x, p.y, p.z, q.x, q.y, q.z], (i * SEGMENTS + s) * 6);
      }
    });
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.BufferAttribute(arr, 3));
    return g;
  }
  const observedGeom = curveGeom(curves.filter((c) => c.e.kind === "observed"));
  const inferredGeom = curveGeom(curves.filter((c) => c.e.kind === "inferred"));
  const observedMat = new THREE.LineBasicMaterial({ color: OBSERVED[mode], transparent: true, opacity: 0.5 });
  const inferredMat = new THREE.LineDashedMaterial({
    color: INFERRED[mode],
    dashSize: 4 * unit,
    gapSize: 3 * unit,
    transparent: true,
    opacity: 0.75,
  });
  disposables.push(observedGeom, inferredGeom, observedMat, inferredMat);
  const observedLines = new THREE.LineSegments(observedGeom, observedMat);
  const inferredLines = new THREE.LineSegments(inferredGeom, inferredMat);
  inferredLines.computeLineDistances();
  scene.add(observedLines, inferredLines);

  /* ---- particles flowing source → target ---- */
  const flow = new Float32Array(PARTICLE_LIMIT * 3);
  const flowCol = new Float32Array(PARTICLE_LIMIT * 3);
  const flowGeom = new THREE.BufferGeometry();
  flowGeom.setAttribute("position", new THREE.BufferAttribute(flow, 3));
  flowGeom.setAttribute("color", new THREE.BufferAttribute(flowCol, 3));
  const flowMat = new THREE.PointsMaterial({
    size: 7 * unit,
    map: glowTex,
    vertexColors: true,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  disposables.push(flowGeom, flowMat);
  const particles = new THREE.Points(flowGeom, flowMat);
  particles.visible = !reduced;
  scene.add(particles);
  let active: { cv: Curve; offset: number; speed: number }[] = [];

  /* ---- replay trail (glowing tube that draws itself) ---- */
  const trailMat = new THREE.MeshBasicMaterial({
    color: PULSE[mode],
    transparent: true,
    opacity: 0.95,
    depthWrite: false,
  });
  const trailGlowMat = new THREE.MeshBasicMaterial({
    color: PULSE[mode],
    transparent: true,
    opacity: 0.22,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  disposables.push(trailMat, trailGlowMat);
  let trailMesh: THREE.Mesh | null = null;
  let trailGlow: THREE.Mesh | null = null;
  const draw = { p: 1 };

  const pulseMat = new THREE.MeshBasicMaterial({ color: PULSE[mode] });
  const pulseGlowMat = new THREE.SpriteMaterial({
    map: glowTex,
    color: PULSE[mode],
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  disposables.push(pulseMat, pulseGlowMat);
  const pulse = new THREE.Mesh(geoms.sphere, pulseMat);
  pulse.scale.setScalar(9 * unit);
  const pulseGlow = new THREE.Sprite(pulseGlowMat);
  pulseGlow.scale.setScalar(46 * unit);
  pulse.add(pulseGlow);
  pulseGlow.scale.divideScalar(9 * unit);
  pulse.visible = false;
  scene.add(pulse);

  let selected: string | null = null;
  let trailSet = new Set<string>();

  function restyle() {
    const playing = trailSet.size > 0;
    const neighbours = new Set<string>();
    if (selected)
      for (const e of data.edges) {
        if (e.source === selected) neighbours.add(e.target);
        if (e.target === selected) neighbours.add(e.source);
      }
    const dark = mode === "dark";
    for (const [id, mesh] of meshes) {
      const mat = mesh.material as THREE.MeshStandardMaterial;
      const n = byId.get(id)!;
      const color = new THREE.Color(nodeColor(n, mode));
      mat.color.copy(color);
      const dim = (selected && id !== selected && !neighbours.has(id)) || (playing && !trailSet.has(id));
      mat.opacity = dim ? 0.14 : 1;
      mat.emissive.copy(id === selected ? new THREE.Color(PULSE[mode]) : color);
      mat.emissiveIntensity = id === selected ? 0.75 : dark ? 0.3 : 0.08;
      const glow = glows.get(id)!;
      (glow.material as THREE.SpriteMaterial).color.copy(color);
      (glow.material as THREE.SpriteMaterial).opacity = dim ? 0.04 : dark ? (id === selected ? 0.95 : 0.5) : 0.22;
      (glow.material as THREE.SpriteMaterial).blending = dark ? THREE.AdditiveBlending : THREE.NormalBlending;
      if (id === selected || neighbours.has(id) || trailSet.has(id)) addLabel(n);
      const label = labelObjs.get(id);
      if (label) {
        label.visible = !dim;
        label.element.classList.toggle("is-strong", id === selected || trailSet.has(id));
        const dot = label.element.querySelector("i");
        if (dot) (dot as HTMLElement).style.background = color.getStyle();
      }
      const ring = rings.get(id);
      if (ring) ring.visible = !dim;
    }
    observedMat.color.set(OBSERVED[mode]);
    inferredMat.color.set(INFERRED[mode]);
    observedMat.opacity = selected || playing ? 0.1 : dark ? 0.45 : 0.6;
    inferredMat.opacity = selected || playing ? 0.14 : 0.75;
    ringMat.color.set(dark ? 0xffffff : 0x1b2333);
    trailMat.color.set(PULSE[mode]);
    trailGlowMat.color.set(PULSE[mode]);
    trailGlowMat.blending = dark ? THREE.AdditiveBlending : THREE.NormalBlending;
    pulseMat.color.set(PULSE[mode]);
    pulseGlowMat.color.set(PULSE[mode]);
    starMat.opacity = dark ? 0.55 : 0.18;
    starMat.color.set(dark ? 0x9fb8ff : 0x5b6b8c);
    (scene.fog as THREE.FogExp2).color.set(FOG[mode]);
    flowMat.blending = dark ? THREE.AdditiveBlending : THREE.NormalBlending;
    flowMat.size = (dark ? 7 : 5) * unit;

    /* particles ride only the links in focus (or all links at rest) */
    const focus = curves.filter((cv) =>
      selected
        ? cv.e.source === selected || cv.e.target === selected
        : playing
          ? trailSet.has(cv.e.source) && trailSet.has(cv.e.target)
          : true,
    );
    const pool = focus.length > PARTICLE_LIMIT ? focus.slice(0, PARTICLE_LIMIT) : focus;
    active = pool.map((cv, i) => ({ cv, offset: (i * 0.618) % 1, speed: 0.18 + ((i * 7) % 10) / 60 }));
    const ob = new THREE.Color(dark ? 0x7cc4ff : 0x2563eb);
    const inf = new THREE.Color(INFERRED[mode]);
    active.forEach((p, i) => {
      const c = p.cv.e.kind === "inferred" ? inf : ob;
      flowCol.set([c.r, c.g, c.b], i * 3);
    });
    flowGeom.attributes.color.needsUpdate = true;
    flowGeom.setDrawRange(0, active.length);
  }
  restyle();

  /* ---- picking ---- */
  const ray = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let downAt = { x: 0, y: 0 };
  const onDown = (e: PointerEvent) => {
    downAt = { x: e.clientX, y: e.clientY };
  };
  const pick = (e: PointerEvent) => {
    const rect = renderer.domElement.getBoundingClientRect();
    pointer.set(((e.clientX - rect.left) / rect.width) * 2 - 1, -((e.clientY - rect.top) / rect.height) * 2 + 1);
    ray.setFromCamera(pointer, camera);
    return ray.intersectObjects(pickables, false)[0];
  };
  const onUp = (e: PointerEvent) => {
    if (Math.abs(e.clientX - downAt.x) + Math.abs(e.clientY - downAt.y) > 5) return;
    const hit = pick(e);
    onSelect(hit ? (hit.object.userData.id as string) : null);
  };
  let hoverId: string | null = null;
  const onMove = (e: PointerEvent) => {
    const hit = pick(e);
    const id = hit ? (hit.object.userData.id as string) : null;
    renderer.domElement.style.cursor = id ? "pointer" : "grab";
    if (id !== hoverId) {
      if (hoverId && hoverId !== selected) {
        const m = meshes.get(hoverId);
        if (m) gsap.to(m.scale, { x: m.userData.size, y: m.userData.size, z: m.userData.size, duration: 0.25 });
      }
      hoverId = id;
      if (id) {
        const m = meshes.get(id)!;
        const n = byId.get(id)!;
        addLabel(n).visible = true;
        const s = (m.userData.size as number) * 1.25;
        gsap.to(m.scale, { x: s, y: s, z: s, duration: 0.25, ease: "back.out(2)" });
      }
    }
  };
  renderer.domElement.addEventListener("pointerdown", onDown);
  renderer.domElement.addEventListener("pointerup", onUp);
  renderer.domElement.addEventListener("pointermove", onMove);

  /* ---- auto-rotate pauses on interaction and resumes after a quiet spell ---- */
  let rotateWanted = false;
  let idle: ReturnType<typeof setTimeout> | undefined;
  const onStart = () => {
    controls.autoRotate = false;
    clearTimeout(idle);
  };
  const onEnd = () => {
    clearTimeout(idle);
    idle = setTimeout(() => (controls.autoRotate = rotateWanted && !selected), 6000);
  };
  controls.addEventListener("start", onStart);
  controls.addEventListener("end", onEnd);

  const resize = new ResizeObserver(() => {
    camera.aspect = width() / height();
    camera.updateProjectionMatrix();
    renderer.setSize(width(), height());
    labels.setSize(width(), height());
  });
  resize.observe(host);

  const tmp = new THREE.Vector3();
  const clock = new THREE.Clock();
  let frame = 0;
  const tick = () => {
    frame = requestAnimationFrame(tick);
    const t = clock.getElapsedTime();
    controls.update();
    for (const r of rings.values()) r.lookAt(camera.position);
    if (!reduced) {
      for (const m of meshes.values()) {
        m.rotation.y += m.userData.spin as number;
      }
      for (let i = 0; i < active.length; i++) {
        const p = active[i];
        bezier(p.cv.a, p.cv.c, p.cv.b, (t * p.speed + p.offset) % 1, tmp);
        flow[i * 3] = tmp.x;
        flow[i * 3 + 1] = tmp.y;
        flow[i * 3 + 2] = tmp.z;
      }
      flowGeom.attributes.position.needsUpdate = true;
      stars.rotation.y = t * 0.004;
      if (pulse.visible) pulseGlow.material.opacity = 0.65 + Math.sin(t * 5) * 0.3;
    }
    if (trailMesh) {
      const g = trailMesh.geometry;
      const count = Math.floor((g.index?.count ?? 0) * draw.p / 6) * 6;
      g.setDrawRange(0, count);
      trailGlow?.geometry.setDrawRange(0, count);
    }
    renderer.render(scene, camera);
    labels.render(scene, camera);
  };
  tick();

  /* intro dolly */
  if (!reduced)
    gsap.to(camera.position, { x: home.x, y: home.y, z: home.z, duration: 2.2, ease: "power3.out" });

  let flight: gsap.core.Timeline | null = null;
  function flyTo(id: string) {
    const p = vec.get(id);
    if (!p) return;
    const dir = camera.position.clone().sub(controls.target).normalize();
    const dist = Math.max(reach * 1.1, controls.minDistance * 1.6);
    const to = p.clone().add(dir.multiplyScalar(dist));
    flight?.kill();
    controls.autoRotate = false;
    if (reduced) {
      controls.target.copy(p);
      camera.position.copy(to);
      return;
    }
    flight = gsap
      .timeline()
      .to(controls.target, { x: p.x, y: p.y, z: p.z, duration: 1.1, ease: "power3.inOut" }, 0)
      .to(camera.position, { x: to.x, y: to.y, z: to.z, duration: 1.1, ease: "power3.inOut" }, 0);
  }

  let tweens: gsap.core.Tween[] = [];
  let beat: gsap.core.Tween | null = null;
  return {
    setMode(m) {
      mode = m;
      restyle();
    },
    setSelected(id) {
      const prev = selected;
      selected = id;
      beat?.kill();
      if (prev) {
        const m = meshes.get(prev);
        if (m) m.scale.setScalar(m.userData.size as number);
      }
      restyle();
      if (id) {
        flyTo(id);
        const m = meshes.get(id);
        if (m && !reduced) {
          const s = (m.userData.size as number) * 1.3;
          beat = gsap.to(m.scale, { x: s, y: s, z: s, duration: 0.7, yoyo: true, repeat: -1, ease: "sine.inOut" });
        }
      } else if (rotateWanted) onEnd();
    },
    setPlayhead(nodeId, prevId, trail, reducedNow) {
      const prevTrail = trailSet.size;
      trailSet = new Set(trail);
      tweens.forEach((t) => t.kill());
      tweens = [];
      if (trailMesh) {
        scene.remove(trailMesh);
        trailMesh.geometry.dispose();
        trailMesh = null;
      }
      if (trailGlow) {
        scene.remove(trailGlow);
        trailGlow.geometry.dispose();
        trailGlow = null;
      }
      const pts = trail.map((id) => vec.get(id)).filter(Boolean) as THREE.Vector3[];
      if (pts.length > 1) {
        const curve = new THREE.CatmullRomCurve3(pts, false, "centripetal", 0.4);
        const seg = Math.max(24, pts.length * 28);
        trailMesh = new THREE.Mesh(new THREE.TubeGeometry(curve, seg, 1.15 * unit, 10, false), trailMat);
        trailGlow = new THREE.Mesh(new THREE.TubeGeometry(curve, seg, 3.4 * unit, 10, false), trailGlowMat);
        scene.add(trailGlow, trailMesh);
        const from = prevTrail > 1 && trail.length > 1 ? (trail.length - 1.6) / (trail.length - 1) : 0;
        if (reducedNow || reduced) draw.p = 1;
        else {
          draw.p = Math.max(0, from);
          tweens.push(gsap.to(draw, { p: 1, duration: 0.85, ease: "power2.inOut" }));
        }
      }
      const to = nodeId ? vec.get(nodeId) : undefined;
      pulse.visible = Boolean(to);
      if (to) {
        const from = (prevId && vec.get(prevId)) || to;
        if (reducedNow || reduced) pulse.position.copy(to);
        else {
          pulse.position.copy(from);
          tweens.push(gsap.to(pulse.position, { x: to.x, y: to.y, z: to.z, duration: 0.85, ease: "power2.inOut" }));
        }
        if (!selected && !reducedNow && !reduced) {
          const dir = camera.position.clone().sub(controls.target).normalize();
          const cam = to.clone().add(dir.multiplyScalar(reach * 2.1));
          tweens.push(gsap.to(controls.target, { x: to.x, y: to.y, z: to.z, duration: 1.2, ease: "power2.inOut" }));
          tweens.push(gsap.to(camera.position, { x: cam.x, y: cam.y, z: cam.z, duration: 1.2, ease: "power2.inOut" }));
        }
      }
      restyle();
    },
    setAutoRotate(on) {
      rotateWanted = on;
      controls.autoRotate = on && !selected;
    },
    focus(id) {
      selected = id;
      restyle();
      flyTo(id);
    },
    dispose() {
      cancelAnimationFrame(frame);
      clearTimeout(idle);
      flight?.kill();
      beat?.kill();
      tweens.forEach((t) => t.kill());
      gsap.killTweensOf(camera.position);
      for (const m of meshes.values()) gsap.killTweensOf(m.scale);
      resize.disconnect();
      renderer.domElement.removeEventListener("pointerdown", onDown);
      renderer.domElement.removeEventListener("pointerup", onUp);
      renderer.domElement.removeEventListener("pointermove", onMove);
      controls.removeEventListener("start", onStart);
      controls.removeEventListener("end", onEnd);
      controls.dispose();
      for (const obj of labelObjs.values()) obj.element.remove();
      trailMesh?.geometry.dispose();
      trailGlow?.geometry.dispose();
      disposables.forEach((d) => d.dispose());
      scene.clear();
      renderer.dispose();
      renderer.forceContextLoss();
      renderer.domElement.remove();
      labels.domElement.remove();
    },
  };
}
