"use client";

import { Check, CircleDashed, Loader2, MinusCircle, XCircle } from "lucide-react";
import { useEffect, useRef } from "react";

import { STAGES, type Stage } from "@/lib/types";
import { cn, STAGE_LABEL } from "@/lib/utils";
import type { LiveJob, LogLine, StageStatus } from "@/store/workspace";

const ICON: Record<StageStatus, React.ReactNode> = {
  pending: <CircleDashed className="h-3.5 w-3.5 text-zinc-600" />,
  running: <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-400" />,
  completed: <Check className="h-3.5 w-3.5 text-emerald-400" />,
  skipped: <MinusCircle className="h-3.5 w-3.5 text-zinc-600" />,
  failed: <XCircle className="h-3.5 w-3.5 text-rose-400" />,
};

export function PipelineProgress({ live }: { live: LiveJob }) {
  const pct = Math.round(live.progress * 100);
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
      <div className="mb-3 flex items-center justify-between">
        <p className="text-sm font-medium text-zinc-200">
          {live.status === "failed" ? "Pipeline failed" : live.status === "cancelled" ? "Cancelled" : live.status === "completed" ? "Analysis complete" : "Analyzing…"}
        </p>
        <span className="font-mono text-xs text-zinc-400">{pct}%</span>
      </div>
      <div className="relative h-1.5 overflow-hidden rounded-full bg-zinc-800">
        <div
          className={cn(
            "h-full rounded-full transition-[width] duration-500",
            live.status === "failed" ? "bg-rose-500" : "bg-gradient-to-r from-cyan-500 via-cyan-400 to-emerald-400",
          )}
          style={{ width: `${pct}%` }}
        />
        {live.status === "running" && (
          <div className="absolute inset-0 -translate-x-full animate-shimmer bg-gradient-to-r from-transparent via-white/20 to-transparent" />
        )}
      </div>
      <ol className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4 xl:grid-cols-7">
        {STAGES.map((s: Stage) => {
          const st = live.stages[s]?.status ?? "pending";
          return (
            <li key={s} className="flex min-w-0 items-center gap-2" title={live.stages[s]?.message}>
              {ICON[st]}
              <span className={cn("truncate text-xs", st === "running" ? "text-zinc-100" : st === "pending" ? "text-zinc-600" : "text-zinc-400")}>
                {STAGE_LABEL[s]}
              </span>
            </li>
          );
        })}
      </ol>
      {live.error && (
        <p className="mt-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 font-mono text-xs text-rose-300">{live.error}</p>
      )}
    </div>
  );
}

const LEVEL_CLASS: Record<LogLine["level"], string> = {
  info: "text-zinc-400",
  warn: "text-amber-300",
  error: "text-rose-400",
};

export function ActivityLog({ logs, follow = true, className }: { logs: LogLine[]; follow?: boolean; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (follow && ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [logs, follow]);

  return (
    <div className={cn("overflow-hidden rounded-xl border border-zinc-800 bg-[#0b0b0e]", className)}>
      <div className="flex h-8 items-center gap-2 border-b border-zinc-800/80 px-3 text-2xs uppercase tracking-wider text-zinc-500">
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" /> live pipeline log
      </div>
      <div ref={ref} className="max-h-72 overflow-y-auto p-3 font-mono text-[11.5px] leading-relaxed">
        {logs.length === 0 && <p className="text-zinc-600">Waiting for events…</p>}
        {logs.map((l) => (
          <div key={l.seq} className="flex gap-3">
            <span className="shrink-0 text-zinc-600">{new Date(l.ts).toLocaleTimeString([], { hour12: false })}</span>
            <span className="w-24 shrink-0 truncate text-cyan-500/70">{l.stage ?? "-"}</span>
            <span className={cn("min-w-0 break-words", LEVEL_CLASS[l.level])}>{l.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
