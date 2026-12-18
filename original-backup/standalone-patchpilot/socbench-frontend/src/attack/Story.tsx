/* Kill-chain story view: one case's attack path as time-ordered step cards grouped into ATT&CK tactic columns. */
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { gsap } from "gsap";
import { ArrowRight, Clock, ShieldAlert } from "lucide-react";
import { ICON } from "./Graph2D";
import {
  TACTIC_LABEL,
  TACTIC_ORDER,
  TACTIC_SHORT,
  TYPE_NAME,
  nodeColor,
  stepNodes,
  storyColumns,
  when,
  type AttackPathRecord,
  type GraphNode,
  type Mode,
  type PathStep,
} from "./types";

type Props = {
  path: AttackPathRecord;
  steps: PathStep[];
  nodes: GraphNode[];
  index: number;
  mode: Mode;
  reducedMotion: boolean;
  selectedId: string | null;
  onPick: (i: number) => void;
  onSelect: (id: string | null) => void;
};

type Link = { d: string; i: number };

function duration(steps: PathStep[]) {
  const times = steps
    .map((s) => (s.at ? new Date(s.at).getTime() : NaN))
    .filter((t) => !Number.isNaN(t));
  if (times.length < 2) return null;
  const mins = Math.round((Math.max(...times) - Math.min(...times)) / 60000);
  if (mins < 60) return `${mins} min`;
  const h = Math.floor(mins / 60);
  return `${h} h ${mins % 60} min`;
}

export function Story({
  path,
  steps,
  nodes,
  index,
  mode,
  reducedMotion,
  selectedId,
  onPick,
  onSelect,
}: Props) {
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const columns = useMemo(() => storyColumns(steps), [steps]);
  const covered = useMemo(
    () => new Set(steps.map((s) => s.tactic).filter(Boolean) as string[]),
    [steps],
  );
  const techniques = useMemo(() => {
    const names = new Map<string, string>();
    for (const n of nodes)
      if (n.type === "technique") {
        const [id, ...rest] = n.label.split(" ");
        names.set(id.toUpperCase(), rest.join(" "));
      }
    return names;
  }, [nodes]);
  const current = index >= 0 ? steps[index] : null;
  const span = duration(steps);

  const scroller = useRef<HTMLDivElement>(null);
  const track = useRef<HTMLDivElement>(null);
  const linkRefs = useRef<(SVGPathElement | null)[]>([]);
  const [links, setLinks] = useState<Link[]>([]);
  const [box, setBox] = useState({ w: 0, h: 0 });

  /* measure cards and draw connectors between consecutive steps */
  useLayoutEffect(() => {
    const el = track.current;
    if (!el) return;
    const measure = () => {
      const origin = el.getBoundingClientRect();
      const cards = [...el.querySelectorAll<HTMLElement>("[data-step]")].sort(
        (a, b) => Number(a.dataset.step) - Number(b.dataset.step),
      );
      const out: Link[] = [];
      for (let i = 1; i < cards.length; i++) {
        const a = cards[i - 1].getBoundingClientRect();
        const b = cards[i].getBoundingClientRect();
        const sameColumn = Math.abs(a.left - b.left) < 4;
        const nextRow = b.top > a.bottom - 4 && b.left < a.left - 4;
        if (nextRow) {
          /* wrapped onto the next row: drop down, run back left in the row gap, enter the card from its left */
          const x1 = a.left - origin.left + a.width / 2;
          const y1 = a.bottom - origin.top;
          const x2 = b.left - origin.left;
          const y2 = b.top - origin.top + 34;
          const colTop = [...el.querySelectorAll<HTMLElement>(".ap-story-col")]
            .map((c) => c.getBoundingClientRect().top - origin.top)
            .filter((t) => t > y1 - 1)
            .sort((p, q) => p - q)[0];
          const mid = colTop !== undefined ? colTop - 18 : (y1 + y2) / 2;
          const gx = x2 - 22;
          out.push({
            d: `M${x1},${y1} L${x1},${mid} L${gx},${mid} L${gx},${y2} L${x2},${y2}`,
            i,
          });
        } else if (sameColumn) {
          const x = a.left - origin.left + 22;
          const y1 = a.bottom - origin.top;
          const y2 = b.top - origin.top;
          out.push({ d: `M${x},${y1} L${x},${y2}`, i });
        } else {
          const x1 = a.right - origin.left;
          const y1 = a.top - origin.top + 34;
          const x2 = b.left - origin.left;
          const y2 = b.top - origin.top + 34;
          const dx = Math.max(24, (x2 - x1) / 2);
          out.push({
            d: `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`,
            i,
          });
        }
      }
      setLinks(out);
      setBox({ w: el.scrollWidth, h: el.scrollHeight });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [columns]);

  /* entrance: columns and cards rise in sequence, connectors draw left to right */
  useLayoutEffect(() => {
    const el = track.current;
    if (!el || reducedMotion) return;
    const ctx = gsap.context(() => {
      const tl = gsap.timeline();
      tl.fromTo(
        ".ap-story-col-head",
        { opacity: 0, y: -8 },
        { opacity: 1, y: 0, duration: 0.4, stagger: 0.07, ease: "power2.out", clearProps: "all" },
      );
      tl.fromTo(
        ".ap-card",
        { opacity: 0, y: 18, scale: 0.97 },
        { opacity: 1, y: 0, scale: 1, duration: 0.5, stagger: 0.08, ease: "power3.out", clearProps: "all" },
        0.1,
      );
      tl.fromTo(
        ".ap-killchain li",
        { opacity: 0, scaleY: 0.4 },
        { opacity: 1, scaleY: 1, duration: 0.35, stagger: 0.025, ease: "power2.out", clearProps: "all" },
        0,
      );
    }, el.parentElement ?? el);
    return () => ctx.revert();
  }, [path.caseId, reducedMotion]);

  /* replay: draw connectors up to the current step and bring the current card into view */
  useLayoutEffect(() => {
    linkRefs.current.forEach((p, k) => {
      if (!p) return;
      const i = links[k]?.i ?? 0;
      const len = p.getTotalLength?.() ?? 0;
      const shown = index < 0 || i <= index;
      gsap.killTweensOf(p);
      if (reducedMotion || index < 0) {
        gsap.set(p, { strokeDasharray: len, strokeDashoffset: shown ? 0 : len });
        return;
      }
      if (i === index)
        gsap.fromTo(
          p,
          { strokeDasharray: len, strokeDashoffset: len },
          { strokeDashoffset: 0, duration: 0.7, ease: "power2.inOut" },
        );
      else gsap.set(p, { strokeDasharray: len, strokeDashoffset: shown ? 0 : len });
    });
    const card = track.current?.querySelector<HTMLElement>(`[data-step="${index}"]`);
    if (card && index >= 0) {
      const r = card.getBoundingClientRect();
      if (r.bottom > window.innerHeight || r.top < 0)
        card.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "nearest" });
    }
  }, [index, links, reducedMotion]);

  return (
    <div className="ap-story" aria-label={`Attack story for ${path.title}`}>
      <div className="ap-story-head">
        <span className={`ap-sev ap-sev-${path.severity}`}>{path.severity}</span>
        <a className="ap-story-title" href={`#/cases/${encodeURIComponent(path.caseId)}`}>
          {path.title}
        </a>
        <span className="ap-story-meta">
          <span className="ap-cap">
            <ShieldAlert size={14} aria-hidden="true" /> {path.status}
          </span>
          <span>
            {steps.length} step{steps.length === 1 ? "" : "s"}
          </span>
          {span && (
            <span>
              <Clock size={14} aria-hidden="true" /> {span} end to end
            </span>
          )}
          <span>
            {covered.size} of {TACTIC_ORDER.length} ATT&amp;CK tactics
          </span>
        </span>
      </div>

      <ol className="ap-killchain" aria-label="ATT&CK tactics reached by this case">
        {TACTIC_ORDER.map((t) => {
          const on = covered.has(t);
          const now = current?.tactic === t;
          return (
            <li
              key={t}
              className={(on ? "is-on" : "") + (now ? " is-now" : "")}
              title={TACTIC_LABEL[t] + (on ? " · seen in this case" : " · not seen")}
            >
              <span>{TACTIC_SHORT[t]}</span>
            </li>
          );
        })}
      </ol>

      <div className="ap-story-scroll" ref={scroller}>
        <div className="ap-story-track" ref={track}>
          <svg
            className="ap-story-links"
            width={box.w}
            height={box.h}
            aria-hidden="true"
          >
            <defs>
              <marker
                id="ap-story-arrow"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M0,0 L10,5 L0,10 z" className="ap-story-arrowhead" />
              </marker>
            </defs>
            {links.map((l, k) => (
              <path
                key={k}
                ref={(el) => {
                  linkRefs.current[k] = el;
                }}
                d={l.d}
                className={
                  "ap-story-link" +
                  (index >= 0 && l.i === index ? " is-now" : "") +
                  (index >= 0 && l.i > index ? " is-future" : "")
                }
                markerEnd="url(#ap-story-arrow)"
              />
            ))}
          </svg>
          {columns.map((col, ci) => (
            <section
              key={col.key + ci}
              className={"ap-story-col" + (col.stage ? "" : " is-untagged")}
              data-tactic={col.key}
            >
              <header className="ap-story-col-head">
                <span className="ap-story-stage">
                  {col.stage ? String(col.stage).padStart(2, "0") : col.key === "detection" ? "!" : "·"}
                </span>
                <span>{col.label}</span>
              </header>
              {col.steps.map(({ step, index: i }) => {
                const ents = stepNodes(step)
                  .map((id) => byId.get(id))
                  .filter(Boolean) as GraphNode[];
                const state =
                  index < 0 ? "" : i === index ? " is-current" : i < index ? " is-done" : " is-future";
                return (
                  <article
                    key={i}
                    data-step={i}
                    className={"ap-card" + state}
                    aria-current={i === index ? "step" : undefined}
                  >
                    <button
                      type="button"
                      className="ap-card-hit"
                      onClick={() => onPick(i)}
                      aria-label={`Step ${i + 1}: ${step.label}`}
                    />
                    <div className="ap-card-top">
                      <span className="ap-card-n">{i + 1}</span>
                      <time dateTime={step.at ?? undefined}>{when(step.at)}</time>
                      <span className="ap-card-kind">{step.kind.replace(/_/g, " ")}</span>
                    </div>
                    <p className="ap-card-label">{step.label}</p>
                    {step.techniques.length > 0 && (
                      <ul className="ap-card-tech" aria-label="ATT&CK techniques">
                        {step.techniques.map((t) => (
                          <li key={t}>
                            <code>{t}</code>
                            {techniques.get(t.toUpperCase()) && (
                              <span>{techniques.get(t.toUpperCase())}</span>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                    {ents.length > 0 && (
                      <ul className="ap-card-ents" aria-label="Entities involved">
                        {ents.map((n) => {
                          const Icon = ICON[n.type];
                          return (
                            <li key={n.id}>
                              <button
                                type="button"
                                aria-pressed={selectedId === n.id}
                                onClick={() => onSelect(selectedId === n.id ? null : n.id)}
                                title={`${TYPE_NAME[n.type]}: ${n.label}`}
                              >
                                <i style={{ background: nodeColor(n, mode) }} aria-hidden="true">
                                  <Icon size={10} />
                                </i>
                                <span>{n.label}</span>
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                    <footer className="ap-card-foot">
                      {step.evidenceId ? (
                        <span>
                          Evidence <code>{step.evidenceId}</code>
                        </span>
                      ) : (
                        <span>Source alert</span>
                      )}
                      {i < steps.length - 1 && <ArrowRight size={13} aria-hidden="true" />}
                    </footer>
                  </article>
                );
              })}
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}
