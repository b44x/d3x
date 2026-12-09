"use client";

import {
  Activity,
  Bot,
  Copy,
  FileCode2,
  GitCompareArrows,
  KeyRound,
  Loader2,
  Network,
  ShieldAlert,
  Square,
  TerminalSquare,
  Timer,
} from "lucide-react";
import { Fragment, useMemo, useState, type ReactNode } from "react";

import type { Finding, Severity } from "@/lib/types";
import { SEVERITIES } from "@/lib/types";
import { useJobStream } from "@/lib/use-job-stream";
import { cn, formatBytes, riskColor, SEVERITY_META } from "@/lib/utils";
import { useJobView, useWorkspace, type WorkspaceTab } from "@/store/workspace";
import { AttackGraph } from "./AttackGraph";
import { DiffPanel } from "./DiffPanel";
import { FindingsTable } from "./FindingsTable";
import { ManifestViewer, PermissionsMatrix } from "./ManifestInspector";
import { ActivityLog, PipelineProgress } from "./PipelineProgress";
import { PocPanel } from "./PocPanel";
import { Button } from "./ui/button";
import { Card, EmptyState, Pill, Skeleton, Tabs } from "./ui/primitives";

export function JobWorkspace({ jobId }: { jobId: string }) {
  const { job, live, report } = useJobView(jobId);
  const stream = useJobStream(jobId);
  const tab = useWorkspace((s) => s.tab);
  const setTab = useWorkspace((s) => s.setTab);
  const [focusComponent, setFocusComponent] = useState<string | null>(null);

  const pkg = report?.package ?? live?.package ?? null;
  const findings: Finding[] = report?.findings ?? live?.findings ?? [];
  const counts = useMemo(() => {
    if (report) return report.counts;
    const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
    const seen = new Set<string>();
    for (const f of findings) if (!seen.has(f.id)) (seen.add(f.id), c[f.severity]++);
    return c;
  }, [report, findings]);
  const running = job?.status === "running" || job?.status === "queued";
  const summary = report?.summary ?? (live?.summaryStream || null);

  if (!job) return <Skeleton className="h-96 w-full" />;

  const exported = pkg?.components.filter((c) => c.exported && c.enabled).length ?? 0;
  const dangerous = pkg?.uses_permissions.filter((p) => p.dangerous).length ?? 0;
  const deepLinks = pkg?.components.reduce((n, c) => n + c.intent_filters.filter((f) => f.is_deep_link).length, 0) ?? 0;

  const tabs: { id: WorkspaceTab; label: string; icon: ReactNode; count?: number }[] = [
    { id: "graph", label: "Attack surface", icon: <Network className="h-3.5 w-3.5" /> },
    { id: "findings", label: "Findings", icon: <ShieldAlert className="h-3.5 w-3.5" />, count: Object.values(counts).reduce((a, b) => a + b, 0) },
    { id: "poc", label: "PoC", icon: <TerminalSquare className="h-3.5 w-3.5" />, count: report?.pocs?.filter((p) => !p.guarded).length },
    { id: "diff", label: "Diff", icon: <GitCompareArrows className="h-3.5 w-3.5" /> },
    { id: "manifest", label: "Manifest", icon: <FileCode2 className="h-3.5 w-3.5" /> },
    { id: "permissions", label: "Permissions", icon: <KeyRound className="h-3.5 w-3.5" /> },
    { id: "activity", label: "Activity", icon: <Activity className="h-3.5 w-3.5" /> },
  ];

  return (
    <div className="animate-fade-in space-y-5">
      {/* header */}
      <Card className="relative overflow-hidden p-5">
        <div className="pointer-events-none absolute -right-24 -top-24 h-64 w-64 rounded-full bg-cyan-400/10 blur-3xl" />
        <div className="relative flex flex-wrap items-start justify-between gap-6">
          <div className="flex min-w-0 items-start gap-4">
            <div className="grid h-12 w-12 shrink-0 place-items-center rounded-xl border border-zinc-700 bg-gradient-to-br from-zinc-800 to-zinc-900 font-mono text-sm font-bold uppercase text-cyan-300">
              {(pkg?.package_name.split(".").pop() ?? job.file_name).slice(0, 2)}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="truncate font-mono text-lg font-semibold text-zinc-50">{pkg?.package_name ?? job.file_name}</h1>
                {pkg?.debuggable && <Pill tone="rose">debuggable</Pill>}
                {pkg?.allow_backup && <Pill tone="amber">allowBackup</Pill>}
                {pkg?.uses_cleartext_traffic && <Pill tone="amber">cleartext</Pill>}
                {running && (
                  <Pill tone="cyan">
                    <Loader2 className="h-3 w-3 animate-spin" /> {stream === "reconnecting" ? "reconnecting" : "live"}
                  </Pill>
                )}
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-500">
                <span>{job.file_name}</span>
                {pkg && (
                  <>
                    <span>
                      v{pkg.version_name ?? "?"} <span className="text-zinc-600">({pkg.version_code ?? "?"})</span>
                    </span>
                    <span>
                      SDK {pkg.min_sdk ?? "?"} → {pkg.target_sdk ?? "?"}
                    </span>
                    <span>{formatBytes(pkg.size_bytes)}</span>
                    <HashChip hash={pkg.sha256} />
                  </>
                )}
                {report && (
                  <span className="flex items-center gap-1">
                    <Timer className="h-3 w-3" /> {report.duration_s}s
                  </span>
                )}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-5">
            {running && (
              <Button
                size="sm"
                variant="danger"
                onClick={() => void useWorkspace.getState().api().cancelJob(jobId).catch(() => undefined)}
              >
                <Square className="h-3 w-3" /> Stop
              </Button>
            )}
            <RiskGauge score={report?.risk_score ?? null} />
          </div>
        </div>
      </Card>

      {/* stats */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        {(["critical", "high", "medium", "low"] as const).map((s) => (
          <StatTile key={s} label={SEVERITY_META[s].label} value={counts[s]} tone={s} onClick={() => setTab("findings")} />
        ))}
        <StatTile label="Exported" value={exported} hint="components" alert={exported > 0} />
        <StatTile label="Deep links" value={deepLinks} hint="intent filters" alert={deepLinks > 0} />
        <StatTile label="Dangerous" value={dangerous} hint="permissions" alert={dangerous > 3} />
      </div>

      {live && (running || live.status === "failed" || live.status === "cancelled") && <PipelineProgress live={live} />}
      {job.status === "failed" && !live && (
        <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">{job.error}</p>
      )}

      {summary && (
        <Card className="border-cyan-400/20 p-5">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-2xs font-semibold uppercase tracking-[0.14em] text-cyan-300/80">
              <Bot className="h-3.5 w-3.5" /> Executive summary
            </h2>
            {report && Object.keys(report.models_used).length > 0 && (
              <div className="flex flex-wrap gap-1">
                {Object.entries(report.models_used).map(([task, model]) => (
                  <Pill key={task} tone="violet">
                    <span className="text-violet-400/60">{task.replace("_", " ")}</span> {model}
                  </Pill>
                ))}
              </div>
            )}
          </div>
          <MarkdownLite text={summary} streaming={!report} />
        </Card>
      )}

      {report?.warnings.length ? (
        <div className="space-y-1 rounded-lg border border-amber-400/20 bg-amber-400/[0.04] px-4 py-2.5 text-xs text-amber-200/90">
          {report.warnings.map((w) => (
            <p key={w}>⚠ {w}</p>
          ))}
        </div>
      ) : null}

      {/* tabs */}
      <div>
        <Tabs tabs={tabs} value={tab} onChange={setTab} />
        <div className="pt-5">
          {tab === "graph" &&
            (report ? (
              report.graph.nodes.length > 2 ? (
                <AttackGraph
                  graph={report.graph}
                  onSelectComponent={(c) => {
                    setFocusComponent(c);
                    setTab("manifest");
                  }}
                />
              ) : (
                <EmptyState icon={<Network className="h-5 w-5" />} title="No exported attack surface">
                  This package exposes no exported components to other apps.
                </EmptyState>
              )
            ) : (
              <GraphPlaceholder failed={job.status === "failed"} />
            ))}
          {tab === "findings" && <FindingsTable jobId={jobId} findings={findings} />}
          {tab === "poc" &&
            (report ? (
              <PocPanel jobId={jobId} pocs={report.pocs ?? []} packageName={report.package.package_name} />
            ) : (
              <Skeleton className="h-96 w-full" />
            ))}
          {tab === "diff" && (report ? <DiffPanel jobId={jobId} /> : <Skeleton className="h-96 w-full" />)}
          {tab === "manifest" &&
            (report ? <ManifestViewer jobId={jobId} focusComponent={focusComponent} /> : <Skeleton className="h-[560px] w-full" />)}
          {tab === "permissions" &&
            (pkg ? <PermissionsMatrix pkg={pkg} findings={findings} /> : <Skeleton className="h-96 w-full" />)}
          {tab === "activity" &&
            (live ? (
              <ActivityLog logs={live.logs} className="[&>div:last-child]:max-h-[600px]" />
            ) : (
              <EmptyState icon={<Activity className="h-5 w-5" />} title="Activity log is session-scoped">
                Live pipeline logs are only available for analyses run in this browser session.
              </EmptyState>
            ))}
        </div>
      </div>

      {running && live && tab !== "activity" && <ActivityLog logs={live.logs} />}
    </div>
  );
}

function StatTile({
  label,
  value,
  hint,
  tone,
  alert,
  onClick,
}: {
  label: string;
  value: number;
  hint?: string;
  tone?: Severity;
  alert?: boolean;
  onClick?: () => void;
}) {
  const m = tone ? SEVERITY_META[tone] : null;
  const hot = m ? value > 0 : alert;
  return (
    <button
      onClick={onClick}
      disabled={!onClick}
      className={cn(
        "group rounded-xl border bg-zinc-900/40 px-4 py-3 text-left transition-colors",
        hot && m ? cn(m.border, "hover:bg-zinc-900") : "border-zinc-800",
        onClick ? "cursor-pointer" : "cursor-default",
      )}
    >
      <p className="flex items-center gap-1.5 text-2xs font-medium uppercase tracking-wider text-zinc-500">
        {m && <span className={cn("h-1.5 w-1.5 rounded-full", hot ? m.dot : "bg-zinc-700")} />}
        {label}
      </p>
      <p
        className={cn(
          "mt-1 font-mono text-2xl font-semibold tabular-nums",
          m ? (hot ? m.text : "text-zinc-600") : hot ? "text-amber-300" : "text-emerald-400",
        )}
      >
        {value}
      </p>
      {hint && <p className="text-2xs text-zinc-600">{hint}</p>}
    </button>
  );
}

function RiskGauge({ score }: { score: number | null }) {
  const r = 30;
  const c = 2 * Math.PI * r;
  const pct = score === null ? 0 : score / 100;
  const color = score === null ? "stroke-zinc-700" : score >= 65 ? "stroke-rose-500" : score >= 30 ? "stroke-amber-400" : "stroke-emerald-400";
  return (
    <div className="flex items-center gap-3">
      <div className="relative h-[76px] w-[76px]">
        <svg viewBox="0 0 76 76" className="h-full w-full -rotate-90">
          <circle cx="38" cy="38" r={r} className="fill-none stroke-zinc-800" strokeWidth="6" />
          <circle
            cx="38"
            cy="38"
            r={r}
            className={cn("fill-none transition-[stroke-dashoffset] duration-700", color)}
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={c}
            strokeDashoffset={c * (1 - pct)}
          />
        </svg>
        <div className="absolute inset-0 grid place-items-center">
          {score === null ? (
            <Loader2 className="h-4 w-4 animate-spin text-zinc-600" />
          ) : (
            <span className={cn("font-mono text-xl font-bold tabular-nums", riskColor(score))}>{score}</span>
          )}
        </div>
      </div>
      <div className="text-2xs uppercase tracking-wider text-zinc-500">
        Risk
        <br />
        score
      </div>
    </div>
  );
}

function HashChip({ hash }: { hash: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      onClick={() => {
        void navigator.clipboard.writeText(hash);
        setCopied(true);
        setTimeout(() => setCopied(false), 1000);
      }}
      className="flex items-center gap-1 font-mono text-zinc-500 hover:text-zinc-300"
      title={hash}
    >
      sha256:{hash.slice(0, 12)}…
      <Copy className={cn("h-3 w-3", copied && "text-emerald-400")} />
    </button>
  );
}

function GraphPlaceholder({ failed }: { failed: boolean }) {
  return (
    <div className="relative grid h-[420px] place-items-center overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950">
      <div className="absolute inset-0 bg-[radial-gradient(rgb(39_39_42)_1px,transparent_1px)] [background-size:22px_22px]" />
      <div className="relative text-center">
        {failed ? (
          <p className="text-sm text-rose-300">Analysis failed before the graph could be built.</p>
        ) : (
          <>
            <Loader2 className="mx-auto h-6 w-6 animate-spin text-cyan-400" />
            <p className="mt-3 text-sm text-zinc-300">Mapping attack surface…</p>
            <p className="mt-1 text-xs text-zinc-500">The graph renders when the report is ready.</p>
          </>
        )}
      </div>
    </div>
  );
}

/** Minimal, XSS-safe markdown: paragraphs, bullet/numbered lists, **bold** and `code`. */
function MarkdownLite({ text, streaming }: { text: string; streaming?: boolean }) {
  const blocks = text.trim().split(/\n{2,}/);
  const inline = (s: string) =>
    s.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) =>
      part.startsWith("**") && part.endsWith("**") ? (
        <strong key={i} className="font-semibold text-zinc-50">
          {part.slice(2, -2)}
        </strong>
      ) : part.startsWith("`") && part.endsWith("`") ? (
        <code key={i} className="rounded bg-zinc-800 px-1 font-mono text-[12px] text-cyan-300">
          {part.slice(1, -1)}
        </code>
      ) : (
        <Fragment key={i}>{part}</Fragment>
      ),
    );
  return (
    <div className="space-y-2 text-sm leading-relaxed text-zinc-300">
      {blocks.map((b, i) => {
        const lines = b.split("\n");
        if (lines.every((l) => /^\s*([-*]|\d+\.)\s+/.test(l))) {
          return (
            <ul key={i} className="ml-4 list-disc space-y-1 marker:text-cyan-500">
              {lines.map((l, j) => (
                <li key={j}>{inline(l.replace(/^\s*([-*]|\d+\.)\s+/, ""))}</li>
              ))}
            </ul>
          );
        }
        return <p key={i}>{inline(b)}</p>;
      })}
      {streaming && <span className="inline-block h-4 w-1.5 animate-pulse bg-cyan-400 align-middle" />}
    </div>
  );
}
