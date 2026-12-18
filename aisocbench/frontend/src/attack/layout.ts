/** Small deterministic force-directed layout (2D or 3D). No dependencies; O(n²) repulsion is fine for ≤300 nodes. */
export type Vec = { x: number; y: number; z: number };
type Link = { source: string; target: string };

function seed(id: string, salt: number) {
  let h = 2166136261 ^ salt;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ((h >>> 0) % 10000) / 10000 - 0.5;
}

export function layout(
  ids: string[],
  links: Link[],
  dims: 2 | 3,
  options: {
    iterations?: number;
    spread?: number;
    anchors?: Set<string>;
    /** Optional cluster key per node: members are pulled toward a shared centre so clusters read as islands. */
    groups?: Map<string, string>;
  } = {},
): Map<string, Vec> {
  const iterations = options.iterations ?? 260;
  const spread = options.spread ?? 420;
  const n = ids.length;
  const index = new Map(ids.map((id, i) => [id, i]));
  const px = new Float64Array(n),
    py = new Float64Array(n),
    pz = new Float64Array(n);
  /* cluster centres on a golden-angle spiral, biggest cluster in the middle */
  const groupOf = new Int32Array(n).fill(-1);
  const centres: Vec[] = [];
  if (options.groups && options.groups.size) {
    const sizes = new Map<string, number>();
    for (const id of ids) {
      const g = options.groups.get(id);
      if (g) sizes.set(g, (sizes.get(g) ?? 0) + 1);
    }
    const keys = [...sizes.keys()].sort(
      (a, b) => (sizes.get(b) ?? 0) - (sizes.get(a) ?? 0) || a.localeCompare(b),
    );
    const slot = new Map(keys.map((k, i) => [k, i]));
    const ring = spread * 0.8;
    keys.forEach((_, i) => {
      const r = i === 0 ? 0 : ring * Math.sqrt(i / Math.max(keys.length - 1, 1)) + spread * 0.18;
      const a = i * 2.39996;
      centres.push({
        x: Math.cos(a) * r * 1.6,
        y: Math.sin(a) * r * 1.0,
        z: dims === 3 ? (seed(keys[i], 7) * spread) / 2 : 0,
      });
    });
    ids.forEach((id, i) => {
      const g = options.groups!.get(id);
      if (g !== undefined) groupOf[i] = slot.get(g) ?? -1;
    });
  }
  ids.forEach((id, i) => {
    const c = groupOf[i] >= 0 ? centres[groupOf[i]] : null;
    const local = c ? 0.3 : 1;
    px[i] = (c?.x ?? 0) + seed(id, 1) * spread * local;
    py[i] = (c?.y ?? 0) + seed(id, 2) * spread * local;
    pz[i] = dims === 3 ? (c?.z ?? 0) + seed(id, 3) * spread * local : 0;
  });
  const pairs = links
    .map((l) => [index.get(l.source), index.get(l.target)] as const)
    .filter(
      (p): p is readonly [number, number] =>
        p[0] !== undefined && p[1] !== undefined,
    );
  const degree = new Float64Array(n);
  for (const [a, b] of pairs) {
    degree[a]++;
    degree[b]++;
  }
  const ideal = Math.max(
    48,
    Math.min(110, (spread / Math.sqrt(Math.max(n, 1))) * 1.8),
  );
  const fx = new Float64Array(n),
    fy = new Float64Array(n),
    fz = new Float64Array(n);
  for (let step = 0; step < iterations; step++) {
    const temp = (1 - step / iterations) * 18 + 0.6;
    fx.fill(0);
    fy.fill(0);
    fz.fill(0);
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = px[i] - px[j],
          dy = py[i] - py[j];
        const dz = pz[i] - pz[j];
        let d2 = dx * dx + dy * dy + dz * dz;
        if (d2 < 0.01) {
          dx = 0.1;
          dy = 0.1;
          d2 = 0.02;
        }
        const f = (ideal * ideal) / d2;
        fx[i] += dx * f;
        fy[i] += dy * f;
        fz[i] += dz * f;
        fx[j] -= dx * f;
        fy[j] -= dy * f;
        fz[j] -= dz * f;
      }
    }
    for (const [a, b] of pairs) {
      const dx = px[b] - px[a],
        dy = py[b] - py[a],
        dz = pz[b] - pz[a];
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.1;
      const f = (d - ideal) / d / (1 + Math.min(degree[a], degree[b]) * 0.15);
      fx[a] += dx * f * 0.5;
      fy[a] += dy * f * 0.5;
      fz[a] += dz * f * 0.5;
      fx[b] -= dx * f * 0.5;
      fy[b] -= dy * f * 0.5;
      fz[b] -= dz * f * 0.5;
    }
    for (let i = 0; i < n; i++) {
      const c = groupOf[i] >= 0 ? centres[groupOf[i]] : null;
      if (c) {
        fx[i] -= (px[i] - c.x) * 0.05;
        fy[i] -= (py[i] - c.y) * 0.05;
        fz[i] -= (pz[i] - c.z) * 0.05;
      }
      fx[i] -= px[i] * 0.008;
      fy[i] -= py[i] * 0.011;
      fz[i] -= pz[i] * 0.012;
      const m = Math.sqrt(fx[i] * fx[i] + fy[i] * fy[i] + fz[i] * fz[i]) || 1;
      const s = Math.min(m, temp) / m;
      px[i] += fx[i] * s;
      py[i] += fy[i] * s;
      if (dims === 3) pz[i] += fz[i] * s;
    }
  }
  const out = new Map<string, Vec>();
  ids.forEach((id, i) => out.set(id, { x: px[i], y: py[i], z: pz[i] }));
  return out;
}

export function bounds(points: Iterable<Vec>, pad = 40) {
  let minX = Infinity,
    minY = Infinity,
    maxX = -Infinity,
    maxY = -Infinity;
  for (const p of points) {
    minX = Math.min(minX, p.x);
    minY = Math.min(minY, p.y);
    maxX = Math.max(maxX, p.x);
    maxY = Math.max(maxY, p.y);
  }
  if (!Number.isFinite(minX)) return { x: -100, y: -100, w: 200, h: 200 };
  return {
    x: minX - pad,
    y: minY - pad,
    w: maxX - minX + pad * 2,
    h: maxY - minY + pad * 2,
  };
}

export type LabelBox = { id: string; x: number; y: number; w: number; h: number };

/** Greedy label placement: candidates arrive in priority order; a label is kept only when its box does not
 * overlap a label already placed. Boxes are centred horizontally on x with their top at y. */
export function placeLabels(candidates: LabelBox[], max = Infinity, obstacles: LabelBox[] = []) {
  const placed: LabelBox[] = [...obstacles];
  const keep = new Set<string>();
  for (const c of candidates) {
    if (keep.size >= max) break;
    const l = c.x - c.w / 2,
      r = c.x + c.w / 2,
      t = c.y,
      b = c.y + c.h;
    const hit = placed.some(
      (p) => l < p.x + p.w / 2 && r > p.x - p.w / 2 && t < p.y + p.h && b > p.y,
    );
    if (!hit) {
      placed.push(c);
      keep.add(c.id);
    }
  }
  return keep;
}

/** Quadratic-curve control point bending an edge sideways; the bend side is stable per edge id. */
export function bend(a: Vec, b: Vec, id: string, amount = 0.14) {
  const mx = (a.x + b.x) / 2,
    my = (a.y + b.y) / 2;
  const dx = b.x - a.x,
    dy = b.y - a.y;
  const side = seed(id, 11) < 0 ? -1 : 1;
  return { x: mx - dy * amount * side, y: my + dx * amount * side };
}
