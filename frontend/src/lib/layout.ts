export interface Pt { x: number; y: number }

/** Small force-directed layout (Fruchterman-Reingold). Deterministic: nodes start on a circle. */
export function forceLayout(
  ids: string[],
  edges: [string, string][],
  w = 800,
  h = 520,
  iterations = 250,
): Record<string, Pt> {
  const n = ids.length;
  const pos: Record<string, Pt> = {};
  if (n === 0) return pos;
  ids.forEach((id, i) => {
    const a = (2 * Math.PI * i) / n;
    pos[id] = { x: w / 2 + (Math.cos(a) * w) / 4, y: h / 2 + (Math.sin(a) * h) / 4 };
  });
  const k = Math.sqrt((w * h) / n) * 0.45;
  const padX = 110; // room for the node labels, which extend sideways
  const padY = 45;
  const links = edges.filter(([a, b]) => pos[a] && pos[b] && a !== b);

  for (let it = 0; it < iterations; it++) {
    const d: Record<string, Pt> = Object.fromEntries(ids.map((id) => [id, { x: 0, y: 0 }]));
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const a = pos[ids[i]!]!, b = pos[ids[j]!]!;
        const dx = a.x - b.x, dy = a.y - b.y;
        const dist = Math.max(Math.hypot(dx, dy), 0.01);
        const f = (k * k) / dist;
        d[ids[i]!]!.x += (dx / dist) * f; d[ids[i]!]!.y += (dy / dist) * f;
        d[ids[j]!]!.x -= (dx / dist) * f; d[ids[j]!]!.y -= (dy / dist) * f;
      }
    }
    for (const [s, t] of links) {
      const a = pos[s]!, b = pos[t]!;
      const dx = a.x - b.x, dy = a.y - b.y;
      const dist = Math.max(Math.hypot(dx, dy), 0.01);
      const f = (dist * dist) / k;
      d[s]!.x -= (dx / dist) * f; d[s]!.y -= (dy / dist) * f;
      d[t]!.x += (dx / dist) * f; d[t]!.y += (dy / dist) * f;
    }
    const temp = (w / 10) * (1 - it / iterations) + 0.5;
    for (const id of ids) {
      const p = pos[id]!, v = d[id]!;
      v.x += (w / 2 - p.x) * 0.5; v.y += (h / 2 - p.y) * 0.5; // gravity: keeps nodes (and loose components) off the walls
      const m = Math.max(Math.hypot(v.x, v.y), 0.01);
      p.x = Math.min(w - padX, Math.max(padX, p.x + (v.x / m) * Math.min(m, temp)));
      p.y = Math.min(h - padY, Math.max(padY, p.y + (v.y / m) * Math.min(m, temp)));
    }
  }
  return pos;
}