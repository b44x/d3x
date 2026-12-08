"use client";

import { Github, Plus, Settings2, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";

import type { Health, Job } from "@/lib/types";
import { cn, relativeTime, SEVERITY_META } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";

export function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <div className="relative grid h-8 w-8 place-items-center rounded-lg border border-cyan-400/40 bg-gradient-to-br from-cyan-400/20 to-emerald-400/10 shadow-glow">
        <span className="font-mono text-sm font-bold text-cyan-300">d3</span>
      </div>
      <div className="leading-tight">
        <p className="font-mono text-sm font-semibold tracking-tight text-zinc-100">d3x</p>
        <p className="text-[10px] uppercase tracking-[0.18em] text-zinc-500">AppSec · RE</p>
      </div>
    </div>
  );
}

const STATUS_DOT: Record<Job["status"], string> = {
  queued: "bg-zinc-500",
  running: "bg-cyan-400 animate-pulse",
  completed: "bg-emerald-400",
  failed: "bg-rose-500",
  cancelled: "bg-zinc-600",
};

export function Sidebar() {
  const jobs = useWorkspace((s) => s.jobs);
  const activeJobId = useWorkspace((s) => s.activeJobId);
  const setActiveJob = useWorkspace((s) => s.setActiveJob);
  const setSettingsOpen = useWorkspace((s) => s.setSettingsOpen);
  const apiBase = useWorkspace((s) => s.apiBase);
  const apiToken = useWorkspace((s) => s.apiToken);
  const [health, setHealth] = useState<Health | null | "down">(null);

  useEffect(() => {
    let alive = true;
    const { api, setJobs } = useWorkspace.getState();
    const poll = () =>
      api()
        .health()
        .then((h) => alive && setHealth(h))
        .catch(() => alive && setHealth("down"));
    poll();
    api()
      .listJobs()
      .then((j) => alive && setJobs(j))
      .catch(() => undefined);
    const t = setInterval(poll, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [apiBase, apiToken]);

  const remove = async (id: string) => {
    const { api, removeJob } = useWorkspace.getState();
    await api().deleteJob(id).catch(() => undefined);
    removeJob(id);
  };

  return (
    <aside className="flex h-screen w-72 shrink-0 flex-col border-r border-zinc-800/80 bg-zinc-950">
      <div className="flex h-14 items-center border-b border-zinc-800/80 px-4">
        <Logo />
      </div>
      <div className="p-3">
        <button
          onClick={() => setActiveJob(null)}
          className="flex h-9 w-full items-center justify-center gap-2 rounded-md border border-zinc-800 bg-zinc-900/60 text-sm text-zinc-200 transition-colors hover:border-cyan-400/40 hover:text-cyan-200"
        >
          <Plus className="h-4 w-4" /> New analysis
        </button>
      </div>
      <p className="px-4 pb-2 pt-1 text-2xs font-semibold uppercase tracking-[0.14em] text-zinc-600">Analyses</p>
      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 pb-3">
        {jobs.length === 0 && <p className="px-2 py-6 text-center text-xs text-zinc-600">No analyses yet</p>}
        {jobs.map((j) => {
          const active = j.id === activeJobId;
          const crit = (j.finding_counts.critical ?? 0) + (j.finding_counts.high ?? 0);
          const med = j.finding_counts.medium ?? 0;
          return (
            <div
              key={j.id}
              className={cn(
                "group relative flex cursor-pointer items-start gap-2.5 rounded-md px-2.5 py-2 transition-colors",
                active ? "bg-zinc-800/70" : "hover:bg-zinc-900",
              )}
              onClick={() => setActiveJob(j.id)}
            >
              {active && <span className="absolute inset-y-2 left-0 w-0.5 rounded-full bg-cyan-400" />}
              <span className={cn("mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full", STATUS_DOT[j.status])} />
              <div className="min-w-0 flex-1">
                <p className="truncate font-mono text-xs text-zinc-200">{j.package_name ?? j.file_name}</p>
                <div className="mt-0.5 flex items-center gap-2 text-2xs text-zinc-500">
                  <span>{j.status === "running" ? `${Math.round(j.progress * 100)}%` : relativeTime(j.created_at)}</span>
                  {crit > 0 && <span className={SEVERITY_META.high.text}>{crit} high+</span>}
                  {med > 0 && <span className={SEVERITY_META.medium.text}>{med} med</span>}
                </div>
              </div>
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  void remove(j.id);
                }}
                className="invisible rounded p-1 text-zinc-600 hover:bg-zinc-800 hover:text-rose-400 group-hover:visible"
                aria-label="Delete analysis"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
      </nav>
      <div className="space-y-2 border-t border-zinc-800/80 p-3">
        <div className="flex items-center justify-between rounded-md bg-zinc-900/60 px-2.5 py-2 text-2xs">
          <span className="flex items-center gap-2 text-zinc-400">
            <span className={cn("h-1.5 w-1.5 rounded-full", health === "down" ? "bg-rose-500" : health ? "bg-emerald-400" : "bg-zinc-600")} />
            {health === "down" ? "API unreachable" : health ? `API v${health.version}` : "Connecting…"}
          </span>
          {health && health !== "down" && (
            <span className="flex gap-1.5 font-mono">
              {Object.entries(health.tools).map(([k, v]) => (
                <span key={k} className={v ? "text-emerald-400/80" : "text-zinc-600 line-through"}>
                  {k}
                </span>
              ))}
            </span>
          )}
        </div>
        <button
          onClick={() => setSettingsOpen(true)}
          className="flex h-8 w-full items-center gap-2 rounded-md px-2.5 text-xs text-zinc-400 transition-colors hover:bg-zinc-900 hover:text-zinc-100"
        >
          <Settings2 className="h-3.5 w-3.5" /> Models & connection
        </button>
        <a
          href="https://github.com/b44x/d3x"
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center justify-between px-2.5 pt-1 text-2xs text-zinc-600 transition-colors hover:text-zinc-300"
        >
          <span className="flex items-center gap-1.5 font-mono">
            <Github className="h-3 w-3" /> b44x/d3x
          </span>
          <span>© Michell Hoduń</span>
        </a>
      </div>
    </aside>
  );
}
