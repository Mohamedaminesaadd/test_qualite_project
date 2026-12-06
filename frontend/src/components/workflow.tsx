// The seven-agent workflow of a scan, drawn from the backend's real state.
//
// Nodes and edges mirror STAGES in backend/services/worker/src/aisec_worker/workflow/stages.py
// (the API exposes each agent's and gate's state, but not the dependency graph itself). The
// statuses come only from GET /api/v1/scans/{id}/workflow; nothing here is simulated.
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from "react";
import { fmtDate, fmtDuration, since } from "../format";
import { useNow } from "../hooks";
import type { AgentDefinition, Stage, Workflow, WorkflowAgent } from "../types";
import { Icon } from "./icons";
import { Badge, cx, IconButton, StatusBadge, StatusIcon, statusSpec } from "./ui";

export interface StageDef {
  stage: string;
  step: number;
  flow: "planning" | "execution";
  /** agent key, or null for deterministic code */
  agent: string | null;
  dependsOn: string[];
  /** label for deterministic stages (agents use the backend's title) */
  label: string;
  description: string;
}

export const STAGE_GRAPH: StageDef[] = [
  { stage: "preflight", step: 0, flow: "planning", agent: null, dependsOn: [], label: "Preflight checks",
    description: "Deterministic checks before planning: the scan matches the lab scope and the target's authorization is active." },
  { stage: "reconnaissance", step: 1, flow: "planning", agent: "recon", dependsOn: ["preflight"], label: "Reconnaissance", description: "" },
  { stage: "risk_analysis", step: 2, flow: "planning", agent: "security_analyst", dependsOn: ["reconnaissance"], label: "Risk analysis", description: "" },
  { stage: "test_design", step: 3, flow: "planning", agent: "test_designer", dependsOn: ["reconnaissance", "risk_analysis"], label: "Test design", description: "" },
  { stage: "payload_validation", step: 4, flow: "planning", agent: "payload_validator", dependsOn: ["test_design"], label: "Payload validation", description: "" },
  { stage: "policy_gate", step: 5, flow: "planning", agent: null, dependsOn: ["payload_validation"], label: "Security policy gate",
    description: "Code decides which tests may run: authorized target, active authorization, category coverage, endpoint in scope, and every test checked against the reviewed safe catalogue. The Payload Validator agent can only reject or escalate." },
  { stage: "approval_request", step: 5, flow: "planning", agent: null, dependsOn: ["policy_gate"], label: "Approval request",
    description: "Stores the plan with a SHA-256 hash covering the scan, target, authorization, catalogue and every test, then waits for a human decision outside any LLM." },
  { stage: "execution_authorization", step: 5, flow: "execution", agent: null, dependsOn: ["approval_request"], label: "Execution authorization",
    description: "Before anything runs, code re-verifies that a human approved this exact plan hash, that the approval has not expired, that the target authorization is still active and that each test still passes the policy." },
  { stage: "test_execution", step: 6, flow: "execution", agent: "executor", dependsOn: ["execution_authorization"], label: "Test execution", description: "" },
  { stage: "result_analysis", step: 7, flow: "execution", agent: "result_analyzer", dependsOn: ["test_execution"], label: "Result analysis", description: "" },
  { stage: "report_generation", step: 8, flow: "execution", agent: "report_generator", dependsOn: ["result_analysis"], label: "Report generation", description: "" },
];

export const STAGE_BY_NAME: Record<string, StageDef> = Object.fromEntries(STAGE_GRAPH.map((s) => [s.stage, s]));
export const downstreamOf = (stage: string): StageDef[] => STAGE_GRAPH.filter((s) => s.dependsOn.includes(stage));

/** "Agent n": position among the seven agents, in the backend's workflow order. */
export function agentNumber(agentKey: string): number {
  return STAGE_GRAPH.filter((s) => s.agent).findIndex((s) => s.agent === agentKey) + 1;
}

export type Phase = "done" | "running" | "failed" | "waiting" | "idle";
export function phaseOf(status?: string | null): Phase {
  switch (status) {
    case "succeeded": case "completed": case "skipped": return "done";
    case "running": return "running";
    case "failed": case "cancelled": return "failed";
    case "waiting": case "awaiting_human_approval": return "waiting";
    default: return "idle";
  }
}

/** One node of the graph with the real state attached. */
export interface GraphNode {
  def: StageDef;
  /** null when no scan is selected */
  status: string | null;
  agent?: WorkflowAgent;
  gate?: Stage & { step: number };
  catalog?: AgentDefinition;
}

export function buildNodes(flow: Workflow | undefined, catalog: AgentDefinition[] | undefined): GraphNode[] {
  return STAGE_GRAPH.map((def) => {
    if (def.agent) {
      const agent = flow?.agents.find((a) => a.key === def.agent);
      return { def, status: agent?.status ?? null, agent, catalog: catalog?.find((c) => c.key === def.agent) };
    }
    const gate = flow?.deterministic_steps.find((d) => d.stage === def.stage);
    return { def, status: gate?.status ?? null, gate };
  });
}

export const nodeTitle = (n: GraphNode): string => (n.def.agent ? n.agent?.title ?? n.catalog?.title ?? n.def.label : n.def.label);

function liveDuration(n: GraphNode): string {
  if (n.agent) return n.agent.status === "running" ? fmtDuration(since(n.agent.started_at)) : fmtDuration(n.agent.duration_s);
  if (n.gate) return n.gate.status === "running" ? fmtDuration(since(n.gate.started_at)) : fmtDuration(n.gate.duration_s);
  return "—";
}

// -- layout (display only: dragging a node never changes the backend order) -----------------------

const AW = 184, AH = 142, GW = 152, GH = 112;
const OX = 40, OY = 64;
const ROW1 = 0, ROW2 = 270;
const RIGHT = 1360; // right edge of the approval request, the last planning node
const BASE: Record<string, { x: number; y: number }> = {
  preflight: { x: 0, y: ROW1 + (AH - GH) / 2 },
  reconnaissance: { x: 180, y: ROW1 },
  risk_analysis: { x: 392, y: ROW1 },
  test_design: { x: 604, y: ROW1 },
  payload_validation: { x: 816, y: ROW1 },
  policy_gate: { x: 1028, y: ROW1 + (AH - GH) / 2 },
  approval_request: { x: 1208, y: ROW1 + (AH - GH) / 2 },
  execution_authorization: { x: 1208, y: ROW2 + (AH - GH) / 2 },
  test_execution: { x: 996, y: ROW2 },
  result_analysis: { x: 784, y: ROW2 },
  report_generation: { x: 572, y: ROW2 },
};
const EXEC_LEFT = 572;
const CONTENT_W = RIGHT + OX * 2;
const CONTENT_H = ROW2 + AH + OY + 56;

type Rect = { x: number; y: number; w: number; h: number };

function rectOf(stage: string, offsets: Record<string, { dx: number; dy: number }>): Rect {
  const b = BASE[stage];
  const o = offsets[stage] ?? { dx: 0, dy: 0 };
  const isAgent = Boolean(STAGE_BY_NAME[stage].agent);
  return { x: OX + b.x + o.dx, y: OY + b.y + o.dy, w: isAgent ? AW : GW, h: isAgent ? AH : GH };
}

function edgePath(a: Rect, b: Rect): { d: string; mx: number; my: number } {
  const acx = a.x + a.w / 2, acy = a.y + a.h / 2, bcx = b.x + b.w / 2, bcy = b.y + b.h / 2;
  if (Math.abs(acy - bcy) < 70) {
    if (Math.abs(acx - bcx) > 360) {
      // dependency that skips a step: arc under the row
      const sy = a.y + a.h, ey = b.y + b.h, drop = 64;
      return { d: `M${acx},${sy} C${acx},${sy + drop} ${bcx},${ey + drop} ${bcx},${ey}`, mx: (acx + bcx) / 2, my: Math.max(sy, ey) + drop * 0.75 };
    }
    const right = bcx > acx;
    const sx = right ? a.x + a.w : a.x, ex = right ? b.x : b.x + b.w;
    const c = Math.max(30, Math.abs(ex - sx) / 2) * (right ? 1 : -1);
    return { d: `M${sx},${acy} C${sx + c},${acy} ${ex - c},${bcy} ${ex},${bcy}`, mx: (sx + ex) / 2, my: (acy + bcy) / 2 };
  }
  const down = bcy > acy;
  const sy = down ? a.y + a.h : a.y, ey = down ? b.y : b.y + b.h;
  const c = Math.max(30, Math.abs(ey - sy) / 2) * (down ? 1 : -1);
  return { d: `M${acx},${sy} C${acx},${sy + c} ${bcx},${ey - c} ${bcx},${ey}`, mx: (acx + bcx) / 2, my: (sy + ey) / 2 };
}

type EdgeState = "done" | "active" | "failed" | "waiting" | "idle";
function edgeState(from: GraphNode, to: GraphNode, human: boolean, approval?: string): EdgeState {
  const a = phaseOf(from.status), b = phaseOf(to.status);
  if (human) {
    if (approval === "approved") return b === "failed" ? "failed" : "done";
    if (approval === "rejected") return "failed";
    if (approval === "awaiting_human_approval") return "waiting";
  }
  if (a !== "done") return "idle";
  if (b === "running") return "active";
  if (b === "failed") return "failed";
  if (b === "done") return "done";
  return "idle";
}
const EDGE_CLASS: Record<EdgeState, string> = {
  done: "stroke-accent-fg",
  active: "stroke-accent-fg edge-active",
  failed: "stroke-danger",
  waiting: "stroke-warning edge-active",
  idle: "stroke-line-strong",
};
const MARKER_FILL: Record<EdgeState, string> = {
  done: "fill-accent-fg", active: "fill-accent-fg", failed: "fill-danger", waiting: "fill-warning", idle: "fill-line-strong",
};

const NODE_RING: Record<Phase, string> = {
  done: "border-success/45",
  running: "border-accent-fg ring-4 ring-accent-fg/15",
  failed: "border-danger/60",
  waiting: "border-warning/60",
  idle: "border-line-strong",
};

// -- the interactive canvas ----------------------------------------------------------------------

type View = { x: number; y: number; k: number };
const clampK = (k: number) => Math.min(2, Math.max(0.25, k));

export function WorkflowGraph({ nodes, approvalStatus, selected, onSelect, className }: {
  nodes: GraphNode[];
  approvalStatus?: string;
  selected: string | null;
  onSelect: (stage: string) => void;
  className?: string;
}) {
  const uid = useId().replaceAll(":", "");
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 0.6 });
  const viewRef = useRef(view);
  viewRef.current = view;
  const [offsets, setOffsets] = useState<Record<string, { dx: number; dy: number }>>({});
  const touched = useRef(false);
  const pointers = useRef(new Map<number, { x: number; y: number }>());
  const gesture = useRef<{ kind: "pan" | "node" | "pinch"; sx: number; sy: number; ox: number; oy: number; id?: string; moved: boolean; dist?: number; k0?: number } | null>(null);
  const suppressClick = useRef(false);
  const anyRunning = nodes.some((n) => n.status === "running");
  useNow(1000, anyRunning);

  const fit = useCallback(() => {
    const el = box.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    const k = clampK(Math.min((width - 24) / CONTENT_W, (height - 24) / CONTENT_H, 1.1));
    setView({ k, x: (width - CONTENT_W * k) / 2, y: (height - CONTENT_H * k) / 2 });
  }, []);

  useLayoutEffect(() => {
    fit();
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => { if (!touched.current) fit(); });
    ro.observe(el);
    return () => ro.disconnect();
  }, [fit]);

  const zoomAt = useCallback((factor: number, px?: number, py?: number) => {
    touched.current = true;
    setView((v) => {
      const el = box.current;
      const r = el?.getBoundingClientRect();
      const cx = px ?? (r ? r.width / 2 : 0), cy = py ?? (r ? r.height / 2 : 0);
      const k = clampK(v.k * factor);
      return { k, x: cx - ((cx - v.x) * k) / v.k, y: cy - ((cy - v.y) * k) / v.k };
    });
  }, []);

  // Ctrl/⌘ + wheel (and trackpad pinch) zooms; a plain wheel scrolls the page as usual.
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (!(e.ctrlKey || e.metaKey)) return;
      e.preventDefault();
      const r = el.getBoundingClientRect();
      zoomAt(Math.exp(-e.deltaY * 0.01), e.clientX - r.left, e.clientY - r.top);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [zoomAt]);

  const local = (e: ReactPointerEvent) => {
    const r = box.current!.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  };

  const onPointerDown = (e: ReactPointerEvent, nodeId?: string) => {
    if (e.button !== 0 && e.pointerType === "mouse") return;
    const p = local(e);
    pointers.current.set(e.pointerId, p);
    box.current?.setPointerCapture(e.pointerId);
    if (pointers.current.size === 2) {
      const [a, b] = [...pointers.current.values()];
      gesture.current = { kind: "pinch", sx: (a.x + b.x) / 2, sy: (a.y + b.y) / 2, ox: 0, oy: 0, moved: true, dist: Math.hypot(a.x - b.x, a.y - b.y), k0: viewRef.current.k };
      return;
    }
    const o = nodeId ? offsets[nodeId] ?? { dx: 0, dy: 0 } : { dx: viewRef.current.x, dy: viewRef.current.y };
    gesture.current = { kind: nodeId ? "node" : "pan", sx: p.x, sy: p.y, ox: o.dx, oy: o.dy, id: nodeId, moved: false };
  };

  const onPointerMove = (e: ReactPointerEvent) => {
    const g = gesture.current;
    if (!g || !pointers.current.has(e.pointerId)) return;
    const p = local(e);
    pointers.current.set(e.pointerId, p);
    if (g.kind === "pinch" && pointers.current.size >= 2) {
      const [a, b] = [...pointers.current.values()];
      const dist = Math.hypot(a.x - b.x, a.y - b.y);
      const target = clampK(g.k0! * (dist / g.dist!));
      touched.current = true;
      setView((v) => ({ k: target, x: g.sx - ((g.sx - v.x) * target) / v.k, y: g.sy - ((g.sy - v.y) * target) / v.k }));
      return;
    }
    const dx = p.x - g.sx, dy = p.y - g.sy;
    if (!g.moved && Math.hypot(dx, dy) < 4) return;
    g.moved = true;
    touched.current = true;
    if (g.kind === "pan") setView((v) => ({ ...v, x: g.ox + dx, y: g.oy + dy }));
    else if (g.kind === "node" && g.id) {
      const k = viewRef.current.k;
      setOffsets((o) => ({ ...o, [g.id!]: { dx: g.ox + dx / k, dy: g.oy + dy / k } }));
    }
  };

  const onPointerUp = (e: ReactPointerEvent) => {
    pointers.current.delete(e.pointerId);
    const g = gesture.current;
    if (g && g.kind === "node" && g.moved) suppressClick.current = true;
    if (pointers.current.size === 0) gesture.current = null;
  };

  const onKeyDown = (e: ReactKeyboardEvent) => {
    if (e.target !== box.current) return;
    const step = 48;
    const keys: Record<string, () => void> = {
      "+": () => zoomAt(1.2), "=": () => zoomAt(1.2), "-": () => zoomAt(1 / 1.2), "0": fit,
      ArrowLeft: () => setView((v) => ({ ...v, x: v.x + step })), ArrowRight: () => setView((v) => ({ ...v, x: v.x - step })),
      ArrowUp: () => setView((v) => ({ ...v, y: v.y + step })), ArrowDown: () => setView((v) => ({ ...v, y: v.y - step })),
    };
    if (keys[e.key]) { e.preventDefault(); touched.current = true; keys[e.key](); }
  };

  const byStage = Object.fromEntries(nodes.map((n) => [n.def.stage, n]));
  const edges = STAGE_GRAPH.flatMap((to) => to.dependsOn.map((from) => {
    const human = from === "approval_request" && to.stage === "execution_authorization";
    const geo = edgePath(rectOf(from, offsets), rectOf(to.stage, offsets));
    const state = edgeState(byStage[from], byStage[to.stage], human, approvalStatus);
    const linked = selected === from || selected === to.stage;
    return { key: `${from}->${to.stage}`, human, geo, state, linked };
  }));
  const humanEdge = edges.find((e) => e.human)!;
  const moved = Object.keys(offsets).length > 0;
  const lanePlanning = { x: OX - 20, y: OY - 44, w: RIGHT + 40, h: AH + 44 + 80 };
  const laneExec = { x: OX + EXEC_LEFT - 20, y: OY + ROW2 - 40, w: RIGHT - EXEC_LEFT + 40, h: AH + 40 + 20 };

  return (
    <div ref={box} tabIndex={0} role="application"
      aria-label="Workflow graph. Drag to pan, Control or Command plus scroll to zoom, plus and minus keys to zoom, zero to fit. Tab to reach each step."
      onPointerDown={(e) => onPointerDown(e)} onPointerMove={onPointerMove} onPointerUp={onPointerUp} onPointerCancel={onPointerUp} onKeyDown={onKeyDown}
      className={cx("relative cursor-grab touch-none overflow-hidden rounded-2xl border border-line bg-surface-2/50 outline-none select-none focus-visible:ring-2 focus-visible:ring-accent-fg/50 active:cursor-grabbing", className)}
      style={{ backgroundImage: "radial-gradient(var(--line-strong) 1px, transparent 1px)", backgroundSize: `${22 * view.k}px ${22 * view.k}px`, backgroundPosition: `${view.x}px ${view.y}px` }}>
      <div className="absolute top-0 left-0 origin-top-left" style={{ transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})`, width: CONTENT_W, height: CONTENT_H }}>
        {/* lanes */}
        <div className="absolute rounded-[28px] border border-dashed border-line bg-accent-fg/[0.025]" style={{ left: lanePlanning.x, top: lanePlanning.y, width: lanePlanning.w, height: lanePlanning.h }}>
          <span className="absolute top-3 left-5 text-[12px] font-semibold tracking-[0.06em] text-fg-subtle uppercase">Planning flow · agents 1–4 → deterministic gate</span>
        </div>
        <div className="absolute rounded-[28px] border border-dashed border-line bg-purple/[0.025]" style={{ left: laneExec.x, top: laneExec.y, width: laneExec.w, height: laneExec.h }}>
          <span className="absolute top-3 left-5 text-[12px] font-semibold tracking-[0.06em] text-fg-subtle uppercase">Execution flow · agents 5–7 (after human approval)</span>
        </div>

        <svg className="absolute top-0 left-0 overflow-visible" width={CONTENT_W} height={CONTENT_H} aria-hidden>
          <defs>
            {(["done", "active", "failed", "waiting", "idle"] as EdgeState[]).map((s) => (
              <marker key={s} id={`${uid}-${s}`} viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M0,1 L9,5 L0,9 z" className={MARKER_FILL[s]} />
              </marker>
            ))}
          </defs>
          {edges.map((e) => (
            <path key={e.key} d={e.geo.d} fill="none" markerEnd={`url(#${uid}-${e.state})`}
              className={cx(EDGE_CLASS[e.state], "transition-opacity", selected && !e.linked ? "opacity-30" : "opacity-90")}
              strokeWidth={e.linked ? 3 : e.state === "idle" ? 1.5 : 2.25} strokeDasharray={e.state === "idle" ? "5 6" : undefined} />
          ))}
        </svg>

        {/* human decision on the approval -> authorization edge */}
        <div className="absolute -translate-x-1/2 -translate-y-1/2" style={{ left: humanEdge.geo.mx, top: humanEdge.geo.my }}>
          <span className={cx("inline-flex items-center gap-1.5 rounded-full border bg-elevated px-2.5 py-1 text-[12px] font-semibold whitespace-nowrap shadow-card",
            approvalStatus === "approved" ? "border-success/40 text-success" : approvalStatus === "rejected" ? "border-danger/40 text-danger" : approvalStatus === "awaiting_human_approval" ? "border-warning/50 text-warning" : "border-line text-fg-muted")}>
            <Icon name="user" className="size-3.5" />Human decision{approvalStatus ? ` · ${statusSpec(approvalStatus).label.toLowerCase()}` : ""}
          </span>
        </div>

        {nodes.map((n) => {
          const r = rectOf(n.def.stage, offsets);
          return (
            <NodeCard key={n.def.stage} node={n} rect={r} selected={selected === n.def.stage}
              onPointerDown={(e) => { e.stopPropagation(); onPointerDown(e, n.def.stage); }}
              onClick={() => { if (suppressClick.current) { suppressClick.current = false; return; } onSelect(n.def.stage); }} />
          );
        })}
      </div>

      <div className="absolute right-3 bottom-3 flex items-center gap-0.5 rounded-full border border-line bg-elevated/90 p-1 shadow-card backdrop-blur" onPointerDown={(e) => e.stopPropagation()}>
        <IconButton icon="zoomOut" label="Zoom out" onClick={() => zoomAt(1 / 1.2)} className="size-8" />
        <span className="w-11 text-center text-[11.5px] font-medium text-fg-muted tabular-nums">{Math.round(view.k * 100)}%</span>
        <IconButton icon="zoomIn" label="Zoom in" onClick={() => zoomAt(1.2)} className="size-8" />
        <IconButton icon="fit" label="Fit to screen" onClick={() => { touched.current = false; fit(); }} className="size-8" />
        {moved && <IconButton icon="refresh" label="Reset node positions" onClick={() => setOffsets({})} className="size-8" />}
      </div>
      <div className="pointer-events-none absolute bottom-3 left-3 hidden rounded-full bg-elevated/80 px-3 py-1 text-[11.5px] text-fg-subtle backdrop-blur md:block">
        Drag to pan · Ctrl/⌘ + scroll or pinch to zoom · drag a step to move it (display only)
      </div>
    </div>
  );
}

function NodeCard({ node, rect, selected, onPointerDown, onClick }: {
  node: GraphNode;
  rect: Rect;
  selected: boolean;
  onPointerDown: (e: ReactPointerEvent) => void;
  onClick: () => void;
}) {
  const phase = node.status ? phaseOf(node.status) : "idle";
  const common = cx("absolute flex flex-col overflow-hidden text-left shadow-card transition-[box-shadow,border-color] outline-none focus-visible:ring-4 focus-visible:ring-accent-fg/40 cursor-pointer",
    NODE_RING[phase], selected && "ring-4 ring-accent-fg/35 border-accent-fg");
  const style = { left: rect.x, top: rect.y, width: rect.w, height: rect.h };
  if (!node.def.agent) {
    return (
      <button type="button" onPointerDown={onPointerDown} onClick={onClick} style={style} aria-pressed={selected}
        aria-label={`Step ${node.def.step}, ${node.def.label}, deterministic code, ${node.status ? statusSpec(node.status).label : "no scan selected"}`}
        className={cx(common, "rounded-2xl border-2 border-dashed bg-elevated px-3 py-2.5")}>
        <div className="flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1 text-[11px] font-semibold tracking-wide text-fg-subtle uppercase"><Icon name="shield" className="size-3.5" />Step {node.def.step} · code</span>
          {node.status && <StatusIcon status={node.status} />}
        </div>
        <div className="mt-1 text-[15px] leading-snug font-semibold text-fg">{node.def.label}</div>
        <div className="mt-auto truncate text-[12.5px] text-fg-muted">{node.gate?.note ?? (node.status ? statusSpec(node.status).label : "Deterministic · not an AI agent")}</div>
      </button>
    );
  }
  const a = node.agent;
  const no = agentNumber(node.def.agent);
  return (
    <button type="button" onPointerDown={onPointerDown} onClick={onClick} style={style} aria-pressed={selected}
      aria-label={`Agent ${no}, ${nodeTitle(node)}, ${node.status ? statusSpec(node.status).label : "no scan selected"}`}
      className={cx(common, "rounded-[18px] border bg-elevated p-3")}>
      {phase === "running" && <span className="absolute inset-x-0 top-0 h-0.5 animate-shimmer bg-accent-fg" aria-hidden />}
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5">
          <span className={cx("flex size-5 items-center justify-center rounded-full text-[11px] font-bold", phase === "done" ? "bg-success/15 text-success" : phase === "running" ? "bg-accent-fg/15 text-accent-fg" : phase === "failed" ? "bg-danger/15 text-danger" : "bg-fg/[0.07] text-fg-muted")}>{no}</span>
          <span className="text-[11px] font-semibold tracking-wide text-fg-subtle uppercase">Agent {no} · step {node.def.step}</span>
        </span>
        {node.status && <StatusIcon status={node.status} />}
      </div>
      <div className="mt-1.5 line-clamp-2 text-[15px] leading-snug font-semibold tracking-[-0.01em] text-fg">{nodeTitle(node)}</div>
      <div className="truncate text-[12.5px] text-fg-muted">{a?.role ?? node.catalog?.role ?? ""}</div>
      <div className="mt-auto flex items-center gap-1.5 overflow-hidden pt-1.5 text-[11.5px] whitespace-nowrap text-fg-subtle">
        {node.status ? <span className={cx("font-medium", { done: "text-success", running: "text-accent-fg", failed: "text-danger", waiting: "text-warning", idle: "text-fg-subtle" }[phase])}>{statusSpec(node.status).label}</span> : <span>No scan selected</span>}
        {a && a.runs > 0 && <><span aria-hidden>·</span><span className="tabular-nums">{liveDuration(node)}</span></>}
        {a && a.runs > 1 && <><span aria-hidden>·</span><span title={`${a.runs} runs`}>×{a.runs}</span></>}
      </div>
      {a?.current_task && <div className="truncate font-mono text-[11px] text-accent-fg">▸ {a.current_task}</div>}
      {a?.error && <span className="absolute top-2.5 right-8 text-danger" title={`${a.error.code ?? "error"}: ${a.error.message ?? ""}`}><Icon name="alert" className="size-3.5" /></span>}
    </button>
  );
}

// -- list form (accessible alternative to the graph, and the scan page's timeline) ----------------

export function StageList({ nodes, onSelect, selected }: { nodes: GraphNode[]; onSelect?: (stage: string) => void; selected?: string | null }) {
  useNow(1000, nodes.some((n) => n.status === "running"));
  return (
    <ol className="relative space-y-1">
      {nodes.map((n, i) => {
        const phase = n.status ? phaseOf(n.status) : "idle";
        const last = i === nodes.length - 1;
        const isAgent = Boolean(n.def.agent);
        const content = (
          <>
            <span className="relative flex w-7 shrink-0 justify-center self-stretch">
              {!last && <span className={cx("absolute top-7 -bottom-2 w-px", phase === "done" ? "bg-success/40" : "bg-line-strong")} aria-hidden />}
              <span className={cx("relative mt-0.5 flex size-6 items-center justify-center rounded-full text-[11px] font-bold ring-1 ring-inset",
                isAgent ? "" : "rounded-md",
                phase === "done" ? "bg-success/12 text-success ring-success/30" : phase === "running" ? "bg-accent-fg/15 text-accent-fg ring-accent-fg/40" : phase === "failed" ? "bg-danger/12 text-danger ring-danger/30" : phase === "waiting" ? "bg-warning/15 text-warning ring-warning/40" : "bg-surface-2 text-fg-subtle ring-line-strong")}>
                {isAgent ? agentNumber(n.def.agent!) : <Icon name="shield" className="size-3.5" />}
              </span>
            </span>
            <span className="min-w-0 flex-1 pb-2">
              <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-[14px] font-semibold text-fg">{nodeTitle(n)}</span>
                {!isAgent && <Badge>code</Badge>}
                {n.status && <StatusBadge status={n.status} />}
                {n.agent && n.agent.runs > 1 && <Badge>{n.agent.runs} runs{n.agent.failed_runs ? `, ${n.agent.failed_runs} failed` : ""}</Badge>}
              </span>
              <span className="mt-0.5 block text-[12.5px] text-fg-muted">
                {n.agent?.output_summary ?? n.gate?.note ?? n.agent?.stage_note ?? (isAgent ? n.agent?.role ?? n.catalog?.role : n.def.description.split(":")[0])}
              </span>
              {n.agent?.current_task && <span className="mt-0.5 block font-mono text-[11.5px] text-accent-fg">▸ {n.agent.current_task}</span>}
              {n.agent?.error && <span className="mt-0.5 block text-[12px] text-danger"><code>{n.agent.error.code}</code> {n.agent.error.message}</span>}
              {n.gate?.error_code && <span className="mt-0.5 block text-[12px] text-danger"><code>{n.gate.error_code}</code></span>}
            </span>
            <span className="shrink-0 text-right text-[12px] text-fg-subtle tabular-nums">{(n.agent?.runs || n.gate?.started_at) ? liveDuration(n) : ""}</span>
          </>
        );
        return (
          <li key={n.def.stage}>
            {onSelect ? (
              <button type="button" onClick={() => onSelect(n.def.stage)} aria-pressed={selected === n.def.stage}
                className={cx("flex w-full items-start gap-3 rounded-xl px-2 py-1.5 text-left transition hover:bg-fg/[0.04]", selected === n.def.stage && "bg-accent-fg/[0.08]")}>
                {content}
              </button>
            ) : <div className="flex items-start gap-3 px-2 py-1.5">{content}</div>}
          </li>
        );
      })}
    </ol>
  );
}

/** One agent as a card (used by the report preview). */
export function AgentRow({ a }: { a: WorkflowAgent }) {
  const phase = phaseOf(a.status);
  return (
    <div className={cx("rounded-2xl border bg-surface-2/50 p-3.5", phase === "running" ? "border-accent-fg/50" : phase === "failed" ? "border-danger/40" : "border-line")}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="flex size-6 items-center justify-center rounded-full bg-fg/[0.08] text-xs font-semibold text-fg">{agentNumber(a.key) || a.step}</span>
            <span className="font-semibold text-fg">{a.title}</span>
            <StatusBadge status={a.status} />
          </div>
          {a.role && <div className="mt-0.5 text-xs text-fg-subtle">{a.role} · stage <code>{a.stage}</code></div>}
        </div>
        <div className="text-right text-xs text-fg-muted">
          <div>started {fmtDate(a.started_at)}</div>
          <div>duration <span className="font-medium text-fg">{a.status === "running" ? fmtDuration(since(a.started_at)) : fmtDuration(a.duration_s)}</span></div>
        </div>
      </div>
      <p className="mt-2 text-[13px] text-fg-muted">{a.output_summary ?? (a.status === "skipped" ? a.stage_note ?? "stage completed without this agent" : "—")}</p>
      {a.error && <p className="mt-1 text-[12.5px] text-danger"><code>{a.error.code}</code> {a.error.message}</p>}
    </div>
  );
}
