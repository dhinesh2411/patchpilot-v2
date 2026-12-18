import { useEffect, useRef, useState } from "react";
import type { SceneHandle } from "./scene3d";
import type { GraphEdge, GraphNode, Mode } from "./types";
import type { Playhead } from "./Graph2D";

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  shared: Set<string>;
  selectedId: string | null;
  highlightId: string | null;
  playhead: Playhead | null;
  mode: Mode;
  reducedMotion: boolean;
  autoRotate: boolean;
  onSelect: (id: string | null) => void;
};

export function Graph3D(props: Props) {
  const host = useRef<HTMLDivElement>(null);
  const handle = useRef<SceneHandle | null>(null);
  const select = useRef(props.onSelect);
  select.current = props.onSelect;
  const [state, setState] = useState<
    "loading" | "ready" | "no-webgl" | "error"
  >("loading");
  const { nodes, edges, shared } = props;

  useEffect(() => {
    let cancelled = false;
    setState("loading");
    import("./scene3d")
      .then((mod) => {
        if (cancelled || !host.current) return;
        if (!mod.webglAvailable()) return setState("no-webgl");
        handle.current = mod.createScene(
          host.current,
          {
            nodes,
            edges,
            shared,
            mode: props.mode,
            reducedMotion: props.reducedMotion,
          },
          (id) => select.current(id),
        );
        setState("ready");
      })
      .catch(() => !cancelled && setState("error"));
    return () => {
      cancelled = true;
      handle.current?.dispose();
      handle.current = null;
    };
  }, [nodes, edges, shared, props.reducedMotion]);

  useEffect(() => handle.current?.setMode(props.mode), [props.mode, state]);
  useEffect(
    () => handle.current?.setSelected(props.selectedId),
    [props.selectedId, state],
  );
  useEffect(() => {
    if (props.highlightId) handle.current?.focus(props.highlightId);
  }, [props.highlightId, state]);
  useEffect(
    () =>
      handle.current?.setAutoRotate(props.autoRotate && !props.reducedMotion),
    [props.autoRotate, props.reducedMotion, state],
  );
  const ph = props.playhead;
  useEffect(() => {
    handle.current?.setPlayhead(
      ph?.nodeId ?? null,
      ph?.prevNodeId ?? null,
      ph?.trail ?? [],
      props.reducedMotion,
    );
  }, [ph?.index, ph?.nodeId, ph?.trail.length, props.reducedMotion, state]);

  return (
    <div className="ap-canvas ap-canvas-3d" ref={host}>
      {state === "loading" && (
        <div className="ap-overlay">Loading 3D view…</div>
      )}
      {state === "no-webgl" && (
        <div className="ap-overlay" role="status">
          3D view needs WebGL, which this browser has turned off. Use the 2D
          view or the table view instead.
        </div>
      )}
      {state === "error" && (
        <div className="ap-overlay" role="alert">
          The 3D view could not load. Use the 2D view or the table view instead.
        </div>
      )}
      {state === "ready" && (
        <p className="ap-hint">
          Drag to orbit · scroll to zoom · click an entity to fly to it
        </p>
      )}
    </div>
  );
}
