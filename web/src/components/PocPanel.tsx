"use client";

import { Check, ChevronDown, Copy, Database, Download, Lock, LockOpen, Radio, Server, Smartphone, SquareStack, TerminalSquare } from "lucide-react";
import { useMemo, useState } from "react";

import type { ComponentPoc, ComponentType } from "@/lib/types";
import { cn, shortName } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";
import { Button } from "./ui/button";
import { EmptyState, Pill } from "./ui/primitives";

const TYPE_ICON: Record<ComponentType, typeof Smartphone> = {
  activity: Smartphone,
  "activity-alias": SquareStack,
  service: Server,
  receiver: Radio,
  provider: Database,
};

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
      }}
      className="shrink-0 rounded p-1 text-zinc-500 transition-colors hover:bg-zinc-800 hover:text-zinc-200"
      aria-label={label}
      title={label}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
    </button>
  );
}

function PocCard({ poc }: { poc: ComponentPoc }) {
  const Icon = TYPE_ICON[poc.type] ?? Smartphone;
  return (
    <div className={cn("rounded-xl border bg-zinc-900/40", poc.guarded ? "border-zinc-800" : "border-amber-400/25")}>
      <div className="flex flex-wrap items-center gap-2 border-b border-zinc-800/80 px-4 py-2.5">
        <div className={cn("rounded-md p-1", poc.guarded ? "bg-zinc-800 text-zinc-400" : "bg-amber-400/10 text-amber-300")}>
          <Icon className="h-3.5 w-3.5" />
        </div>
        <p className="text-sm font-semibold text-zinc-100" title={poc.component}>
          {shortName(poc.component)}
        </p>
        <Pill>{poc.type}</Pill>
        {poc.guarded ? (
          <Pill tone="emerald">
            <Lock className="h-3 w-3" /> {shortName(poc.permission ?? "")}
          </Pill>
        ) : (
          <Pill tone="rose">
            <LockOpen className="h-3 w-3" /> any app
          </Pill>
        )}
        <span className="ml-auto truncate font-mono text-2xs text-zinc-600">{poc.component}</span>
      </div>

      <div className="space-y-3 px-4 py-3">
        {poc.extras.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-2xs uppercase tracking-wide text-zinc-500">Reads</span>
            {poc.extras.map((e) => (
              <span
                key={`${e.type}:${e.key}`}
                title={e.value ? `payload: ${e.value}` : "not sent by default"}
                className={cn(
                  "rounded border px-1.5 py-px font-mono text-[10px]",
                  e.type === "parcelable" ? "border-rose-400/30 text-rose-300" : "border-zinc-700 text-zinc-300",
                  e.value === null && e.type !== "parcelable" && "text-zinc-500",
                )}
              >
                {e.type === "query" ? `?${e.key}` : e.key}
                <span className="text-zinc-600"> {e.type}</span>
              </span>
            ))}
          </div>
        )}

        <ul className="space-y-1.5">
          {poc.commands.map((c) => (
            <li key={c.command}>
              <p className="mb-0.5 text-2xs text-zinc-500">{c.label}</p>
              <div className="flex items-start gap-2 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5">
                <code className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-xs text-cyan-200">{c.command}</code>
                <CopyButton text={c.command} />
              </div>
            </li>
          ))}
        </ul>

        {poc.notes.length > 0 && (
          <ul className="space-y-1 text-xs text-amber-200/80">
            {poc.notes.map((n) => (
              <li key={n}>• {n}</li>
            ))}
          </ul>
        )}

        {poc.kotlin && (
          <details className="group">
            <summary className="flex cursor-pointer list-none items-center gap-1.5 text-2xs uppercase tracking-wide text-zinc-500 hover:text-zinc-300">
              <ChevronDown className="h-3 w-3 transition-transform group-open:rotate-180" /> From an attacker app (Kotlin)
            </summary>
            <div className="mt-1.5 flex items-start gap-2 rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-2">
              <pre className="min-w-0 flex-1 overflow-x-auto font-mono text-xs text-zinc-300">{poc.kotlin}</pre>
              <CopyButton text={poc.kotlin} />
            </div>
          </details>
        )}
      </div>
    </div>
  );
}

export function PocPanel({ jobId, pocs, packageName }: { jobId: string; pocs: ComponentPoc[]; packageName: string }) {
  const [openOnly, setOpenOnly] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const shown = useMemo(() => (openOnly ? pocs.filter((p) => !p.guarded) : pocs), [pocs, openOnly]);
  const guardedCount = pocs.filter((p) => p.guarded).length;

  const download = async () => {
    setError(null);
    try {
      const script = await useWorkspace.getState().api().getPocScript(jobId);
      const url = URL.createObjectURL(new Blob([script], { type: "text/x-shellscript" }));
      const a = Object.assign(document.createElement("a"), { href: url, download: `d3x-poc-${packageName}.sh` });
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  if (pocs.length === 0) {
    return (
      <EmptyState icon={<TerminalSquare className="h-5 w-5" />} title="Nothing to invoke">
        This package exposes no exported components.
      </EmptyState>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-zinc-800 bg-zinc-900/40 px-4 py-3">
        <TerminalSquare className="h-4 w-4 text-cyan-400" />
        <p className="text-sm text-zinc-300">
          <span className="font-semibold text-zinc-100">{pocs.reduce((n, p) => n + p.commands.length, 0)}</span> adb commands for{" "}
          <span className="font-semibold text-zinc-100">{pocs.length}</span> exported components. Extras and deep-link parameters come from the
          decompiled code.
        </p>
        <label className="ml-auto flex cursor-pointer items-center gap-2 text-xs text-zinc-400">
          <input type="checkbox" checked={openOnly} onChange={(e) => setOpenOnly(e.target.checked)} className="accent-cyan-400" />
          Hide {guardedCount} signature-guarded
        </label>
        <Button size="sm" variant="secondary" onClick={download}>
          <Download className="h-3.5 w-3.5" /> poc.sh
        </Button>
      </div>
      {error && <p className="text-xs text-rose-400">{error}</p>}
      <p className="text-2xs text-zinc-500">Run against a test device or emulator. Only test apps you are authorized to test.</p>
      <div className="grid gap-3 xl:grid-cols-2">
        {shown.map((p) => (
          <PocCard key={p.component} poc={p} />
        ))}
      </div>
    </div>
  );
}
