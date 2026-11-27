import { useEffect, useMemo, useRef, useState } from "react";
import type { GraphEdge, GraphNode } from "../api/types";
import { forceLayout, type Pt } from "../lib/layout";

const W = 800;
const H = 520;
const TYPES = ["actor", "domain", "ip", "hash", "cve"];

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedId?: string | null;
  onSelect?: (id: string) => void;
  compact?: boolean;
}

const short = (s: string) => (s.length > 22 ? `${s.slice(0, 20)}…` : s);

export function GraphView({ nodes, edges, selectedId, onSelect, compact }: Props) {
  const sig = nodes.map((n) => n.id).join("|") + "#" + edges.map((e) => `${e.source}>${e.relation}>${e.target}`).join("|");
  const base = useMemo(
    () => forceLayout(nodes.map((n) => n.id), edges.map((e) => [e.source, e.target] as [string, string]), W, H),
    [sig],
  );
  const [moved, setMoved] = useState<Record<string, Pt>>({});
  const [hover, setHover] = useState<string | null>(null);
  const drag = useRef<string | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  useEffect(() => setMoved({}), [sig]);

  const pos = (id: string): Pt => moved[id] ?? base[id] ?? { x: W / 2, y: H / 2 };
  const focus = hover ?? selectedId ?? null;
  const linked = (e: GraphEdge) => focus !== null && (e.source === focus || e.target === focus);
  const near = new Set(focus ? [focus, ...edges.filter(linked).flatMap((e) => [e.source, e.target])] : []);

  function toSvg(ev: React.PointerEvent): Pt | null {
    const el = svg.current;
    const m = el?.getScreenCTM();
    if (!el || !m) return null;
    const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(m.inverse());
    return { x: Math.min(W - 20, Math.max(20, p.x)), y: Math.min(H - 20, Math.max(20, p.y)) };
  }

  return (
    <div className="graph-wrap">
      <svg
        ref={svg}
        viewBox={`0 0 ${W} ${H}`}
        className={compact ? "graph graph-compact" : "graph"}
        role="group"
        aria-label={`Relationship graph with ${nodes.length} indicators and ${edges.length} relationships`}
        onPointerMove={(ev) => {
          if (!drag.current) return;
          const p = toSvg(ev);
          if (p) setMoved((m) => ({ ...m, [drag.current!]: p }));
        }}
        onPointerUp={() => (drag.current = null)}
        onPointerLeave={() => (drag.current = null)}
      >
        {edges.map((e, i) => {
          const a = pos(e.source), b = pos(e.target);
          const on = linked(e);
          return (
            <g key={i} className={`edge${on ? " on" : focus ? " dim" : ""}`}>
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} />
              {on && (
                <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2} textAnchor="middle" className="edge-label">
                  {e.relation.replace(/_/g, " ")}
                </text>
              )}
            </g>
          );
        })}
        {nodes.map((n) => {
          const p = pos(n.id);
          const cls = `node n-${n.type}${n.id === selectedId ? " selected" : ""}${focus && !near.has(n.id) ? " dim" : ""}`;
          return (
            <g
              key={n.id}
              className={cls}
              transform={`translate(${p.x},${p.y})`}
              tabIndex={0}
              role="button"
              aria-label={`${n.type} ${n.value}`}
              onPointerDown={(ev) => {
                drag.current = n.id;
                (ev.target as Element).setPointerCapture?.(ev.pointerId);
              }}
              onClick={() => onSelect?.(n.id)}
              onKeyDown={(ev) => (ev.key === "Enter" || ev.key === " ") && onSelect?.(n.id)}
              onPointerEnter={() => setHover(n.id)}
              onPointerLeave={() => setHover(null)}
              onFocus={() => setHover(n.id)}
              onBlur={() => setHover(null)}
            >
              <circle r={n.id === selectedId ? 15 : 12} />
              <text y={28} textAnchor="middle">{short(n.value)}</text>
            </g>
          );
        })}
      </svg>
      <ul className="legend" aria-label="Legend">
        {TYPES.map((t) => (
          <li key={t}><span className={`dot n-${t}`} />{t}</li>
        ))}
      </ul>
    </div>
  );
}