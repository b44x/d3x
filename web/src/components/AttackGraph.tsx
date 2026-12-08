"use client";

import "@xyflow/react/dist/style.css";

import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type NodeTypes,
} from "@xyflow/react";
import { Bug, Database, FileText, Globe, Link2, Lock, LockOpen, MoreHorizontal, Radio, Server, Smartphone, SquareStack, Zap } from "lucide-react";
import { memo, useMemo } from "react";

import type { AttackSurfaceGraph, GraphNode, Severity } from "@/lib/types";
import { cn, SEVERITY_META } from "@/lib/utils";

type NodeData = GraphNode & Record<string, unknown>;
type FlowNode = Node<NodeData>;

const COLUMN_X = { actor: 0, entry: 300, component: 640, app: 980 } as const;
const ROW_GAP = { actor: 140, entry: 72, component: 86, app: 0 } as const;

const COMPONENT_ICON: Record<string, typeof Smartphone> = {
  activity: Smartphone,
  "activity-alias": SquareStack,
  service: Server,
  receiver: Radio,
  provider: Database,
};

const SEVERITY_RING: Record<Severity, string> = {
  critical: "border-rose-500/80 shadow-glow-rose",
  high: "border-rose-400/70 shadow-[0_0_18px_-6px_rgb(251_113_133/0.6)]",
  medium: "border-amber-400/60",
  low: "border-yellow-300/40",
  info: "border-cyan-400/40",
};

/** Layered layout with barycentric ordering to reduce edge crossings. */
function layout(graph: AttackSurfaceGraph): { nodes: FlowNode[]; edges: Edge[] } {
  const byKind = { actor: [] as GraphNode[], entry: [] as GraphNode[], component: [] as GraphNode[], app: [] as GraphNode[] };
  for (const n of graph.nodes) byKind[n.kind].push(n);

  const typeOrder = ["provider", "service", "receiver", "activity", "activity-alias"];
  const sevRank = (n: GraphNode) => (n.severity ? SEVERITY_META[n.severity].rank : -1);
  byKind.component.sort(
    (a, b) =>
      typeOrder.indexOf(String(a.data.type)) - typeOrder.indexOf(String(b.data.type)) ||
      sevRank(b) - sevRank(a) ||
      a.label.localeCompare(b.label),
  );
  const compIndex = new Map(byKind.component.map((n, i) => [n.id, i]));
  const targets = new Map<string, number[]>();
  for (const e of graph.edges) {
    const idx = compIndex.get(e.target);
    if (idx !== undefined) targets.set(e.source, [...(targets.get(e.source) ?? []), idx]);
  }
  const bary = (id: string) => {
    const t = targets.get(id);
    return t?.length ? t.reduce((a, b) => a + b, 0) / t.length : Number.MAX_SAFE_INTEGER;
  };
  byKind.entry.sort((a, b) => bary(a.id) - bary(b.id));

  const heights = {
    entry: byKind.entry.length * ROW_GAP.entry,
    component: byKind.component.length * ROW_GAP.component,
  };
  const span = Math.max(heights.entry, heights.component, 300);

  const nodes: FlowNode[] = [];
  (Object.keys(byKind) as (keyof typeof byKind)[]).forEach((kind) => {
    const list = byKind[kind];
    const gap = kind === "actor" ? Math.min(ROW_GAP.actor, span / Math.max(list.length, 1)) : ROW_GAP[kind];
    const total = (list.length - 1) * gap;
    list.forEach((n, i) => {
      nodes.push({
        id: n.id,
        type: kind,
        position: { x: COLUMN_X[kind], y: span / 2 - total / 2 + i * gap },
        data: n as NodeData,
        draggable: true,
      });
    });
  });

  const edges: Edge[] = graph.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label ?? undefined,
    animated: e.dangerous,
    style: {
      stroke: e.dangerous ? "rgb(244 63 94 / 0.85)" : "rgb(82 82 91 / 0.7)",
      strokeWidth: e.dangerous ? 1.6 : 1.1,
    },
    labelStyle: { fill: "rgb(161 161 170)", fontSize: 10 },
    labelBgStyle: { fill: "rgb(9 9 11)" },
    markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: e.dangerous ? "rgb(244 63 94)" : "rgb(82 82 91)" },
  }));
  return { nodes, edges };
}

const hidden = "!h-1.5 !w-1.5 !min-w-0 !border-0 !bg-zinc-600";

const ActorNode = memo(({ data }: NodeProps<FlowNode>) => {
  const Icon = data.id === "actor:browser" ? Globe : Bug;
  return (
    <div className="flex w-[190px] items-center gap-3 rounded-xl border border-rose-500/40 bg-gradient-to-br from-rose-500/15 to-zinc-950 px-3 py-2.5 shadow-glow-rose">
      <div className="rounded-lg bg-rose-500/20 p-1.5 text-rose-300">
        <Icon className="h-4 w-4" />
      </div>
      <div className="min-w-0">
        <p className="text-xs font-semibold text-rose-100">{data.label}</p>
        <p className="truncate text-2xs text-rose-300/70">{data.subtitle}</p>
      </div>
      <Handle type="source" position={Position.Right} className={hidden} />
    </div>
  );
});
ActorNode.displayName = "ActorNode";

const EntryNode = memo(({ data }: NodeProps<FlowNode>) => {
  const kind = String(data.data.entry ?? "");
  const local = kind === "uri" && /^(file|content):/.test(data.label);
  const Icon = kind === "more" ? MoreHorizontal : local ? FileText : kind === "uri" ? Link2 : kind === "authority" ? Database : Zap;
  const detail = Array.isArray(data.data.detail) ? (data.data.detail as string[]) : [];
  return (
    <div
      title={detail.length ? detail.join("\n") : data.label}
      className={cn(
        "flex w-[240px] items-center gap-2 rounded-lg border bg-zinc-900/90 px-2.5 py-1.5",
        kind === "more" ? "border-dashed border-zinc-700" : "border-zinc-700/80",
      )}
    >
      <Handle type="target" position={Position.Left} className={hidden} />
      <Icon
        className={cn(
          "h-3.5 w-3.5 shrink-0",
          kind === "more" ? "text-zinc-500" : kind === "uri" ? "text-amber-400" : "text-violet-300",
        )}
      />
      <div className="min-w-0">
        <p className="truncate font-mono text-[11px] text-zinc-200">
          {data.label}
        </p>
        <p className="text-[10px] uppercase tracking-wide text-zinc-500">{data.subtitle}</p>
      </div>
      <Handle type="source" position={Position.Right} className={hidden} />
    </div>
  );
});
EntryNode.displayName = "EntryNode";

const ComponentNode = memo(({ data, selected }: NodeProps<FlowNode>) => {
  const Icon = COMPONENT_ICON[String(data.data.type)] ?? Smartphone;
  const guarded = Boolean(data.data.guarded);
  const exported = Boolean(data.data.exported);
  const sev = data.severity;
  return (
    <div
      className={cn(
        "w-[250px] rounded-xl border bg-zinc-900/95 px-3 py-2 transition-shadow",
        sev ? SEVERITY_RING[sev] : "border-zinc-700/80",
        selected && "ring-2 ring-cyan-400/60",
      )}
    >
      <Handle type="target" position={Position.Left} className={hidden} />
      <div className="flex items-center gap-2">
        <div className={cn("rounded-md p-1", exported ? "bg-amber-400/10 text-amber-300" : "bg-zinc-800 text-zinc-400")}>
          <Icon className="h-3.5 w-3.5" />
        </div>
        <p className="min-w-0 flex-1 truncate text-xs font-semibold text-zinc-100" title={String(data.data.name)}>
          {data.label}
        </p>
        {guarded ? (
          <Lock className="h-3.5 w-3.5 text-emerald-400" aria-label="permission-guarded" />
        ) : exported ? (
          <LockOpen className="h-3.5 w-3.5 text-rose-400" aria-label="unguarded" />
        ) : null}
      </div>
      <div className="mt-1.5 flex items-center gap-1.5">
        <span className="rounded bg-zinc-800 px-1.5 py-px text-[10px] uppercase tracking-wide text-zinc-400">{data.subtitle}</span>
        {Boolean(data.data.launcher) && <span className="rounded bg-cyan-400/10 px-1.5 py-px text-[10px] text-cyan-300">launcher</span>}
        {sev && (
          <span className={cn("ml-auto rounded px-1.5 py-px text-[10px] font-semibold uppercase", SEVERITY_META[sev].bg, SEVERITY_META[sev].text)}>
            {sev}
          </span>
        )}
      </div>
      <Handle type="source" position={Position.Right} className={hidden} />
    </div>
  );
});
ComponentNode.displayName = "ComponentNode";

const AppNode = memo(({ data }: NodeProps<FlowNode>) => (
  <div className="w-[220px] rounded-2xl border border-cyan-400/40 bg-gradient-to-br from-cyan-400/10 via-zinc-900 to-emerald-400/5 px-4 py-3 shadow-glow">
    <Handle type="target" position={Position.Left} className={hidden} />
    <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-cyan-400/80">Target app</p>
    <p className="mt-1 truncate font-mono text-xs text-zinc-100" title={data.label}>
      {data.label}
    </p>
    <p className="mt-0.5 text-2xs text-zinc-500">{data.subtitle}</p>
  </div>
));
AppNode.displayName = "AppNode";

const NODE_TYPES: NodeTypes = { actor: ActorNode, entry: EntryNode, component: ComponentNode, app: AppNode };

export function AttackGraph({
  graph,
  onSelectComponent,
  className,
}: {
  graph: AttackSurfaceGraph;
  onSelectComponent?: (fqcn: string) => void;
  className?: string;
}) {
  const { nodes, edges } = useMemo(() => layout(graph), [graph]);

  return (
    <div className={cn("relative h-[620px] overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950", className)}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: 0.15 }}
        minZoom={0.2}
        maxZoom={1.75}
        proOptions={{ hideAttribution: true }}
        colorMode="dark"
        nodesConnectable={false}
        onNodeClick={(_, node) => {
          if (node.type === "component") onSelectComponent?.(String(node.data.data.name));
        }}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="rgb(39 39 42)" />
        <MiniMap
          pannable
          zoomable
          className="!rounded-lg !border !border-zinc-800 !bg-zinc-950"
          maskColor="rgb(9 9 11 / 0.7)"
          nodeColor={(n) =>
            n.type === "actor" ? "rgb(244 63 94)" : n.type === "app" ? "rgb(34 211 238)" : n.type === "entry" ? "rgb(113 113 122)" : "rgb(245 158 11)"
          }
        />
        <Controls showInteractive={false} className="!rounded-lg !border !border-zinc-800 !shadow-none" />
      </ReactFlow>
      <div className="pointer-events-none absolute left-3 top-3 flex flex-wrap gap-3 rounded-lg border border-zinc-800 bg-zinc-950/90 px-3 py-2 text-2xs text-zinc-400 backdrop-blur">
        <Legend dot="bg-rose-500" label="Attacker" />
        <Legend dot="bg-zinc-500" label="Entry point" />
        <Legend dot="bg-amber-400" label="Exported component" />
        <Legend dot="bg-cyan-400" label="App" />
        <span className="flex items-center gap-1.5">
          <span className="h-px w-4 bg-rose-500" /> exploitable path
        </span>
      </div>
    </div>
  );
}

function Legend({ dot, label }: { dot: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className={cn("h-2 w-2 rounded-full", dot)} />
      {label}
    </span>
  );
}
