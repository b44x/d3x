"use client";

import { BadgeCheck, Bot, ChevronRight, CircleHelp, FileCode2, Search, ShieldAlert, ShieldOff, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { ApiError } from "@/lib/api";
import type { Finding, Severity, SourceFile } from "@/lib/types";
import { SEVERITIES } from "@/lib/types";
import { cn, SEVERITY_META, shortName } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";
import { CodeViewer } from "./CodeViewer";
import { EmptyState, Pill, SeverityBadge, Skeleton } from "./ui/primitives";

type SourceFilter = "all" | "static" | "llm";

export function FindingsTable({ jobId, findings }: { jobId: string; findings: Finding[] }) {
  const [active, setActive] = useState<Set<Severity>>(new Set(SEVERITIES));
  const [source, setSource] = useState<SourceFilter>("all");
  const [query, setQuery] = useState("");
  const selectedId = useWorkspace((s) => s.selectedFindingId);
  const select = useWorkspace((s) => s.selectFinding);

  const unique = useMemo(() => {
    const seen = new Map<string, Finding>();
    for (const f of findings) if (!seen.has(f.id)) seen.set(f.id, f);
    return [...seen.values()].sort(
      (a, b) => SEVERITY_META[b.severity].rank - SEVERITY_META[a.severity].rank || b.confidence - a.confidence,
    );
  }, [findings]);

  const counts = useMemo(() => {
    const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
    for (const f of unique) c[f.severity]++;
    return c;
  }, [unique]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return unique.filter(
      (f) =>
        active.has(f.severity) &&
        (source === "all" || f.source === source) &&
        (!q ||
          [f.title, f.rule_id, f.component, f.file, f.cwe, f.category, f.description]
            .filter(Boolean)
            .some((v) => String(v).toLowerCase().includes(q))),
    );
  }, [unique, active, source, query]);

  const selected = unique.find((f) => f.id === selectedId) ?? null;

  const toggle = (s: Severity) =>
    setActive((prev) => {
      const next = new Set(prev);
      if (next.has(s) && next.size === 1) return new Set(SEVERITIES);
      if (prev.size === SEVERITIES.length) return new Set([s]);
      next.has(s) ? next.delete(s) : next.add(s);
      return next;
    });

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,0.9fr)]">
      <div className="min-w-0">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          {SEVERITIES.map((s) => {
            const m = SEVERITY_META[s];
            const on = active.has(s);
            return (
              <button
                key={s}
                onClick={() => toggle(s)}
                className={cn(
                  "flex h-7 items-center gap-1.5 rounded-md border px-2 text-xs transition-colors",
                  on ? cn(m.border, m.bg, m.text) : "border-zinc-800 text-zinc-500 hover:text-zinc-300",
                )}
              >
                <span className={cn("h-1.5 w-1.5 rounded-full", on ? m.dot : "bg-zinc-600")} />
                {m.label}
                <span className="font-mono text-2xs opacity-80">{counts[s]}</span>
              </button>
            );
          })}
          <div className="ml-1 flex h-7 items-center rounded-md border border-zinc-800 p-0.5 text-xs">
            {(["all", "static", "llm"] as const).map((s) => (
              <button
                key={s}
                onClick={() => setSource(s)}
                className={cn(
                  "h-full rounded px-2 transition-colors",
                  source === s ? "bg-zinc-800 text-zinc-100" : "text-zinc-500 hover:text-zinc-300",
                )}
              >
                {s === "all" ? "All" : s === "static" ? "Static" : "AI"}
              </button>
            ))}
          </div>
          <div className="relative ml-auto w-full sm:w-64">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by rule, CWE, class…"
              className="h-7 w-full rounded-md border border-zinc-800 bg-zinc-950 pl-8 pr-2 text-xs text-zinc-200 placeholder:text-zinc-600 focus:border-cyan-400/40 focus:outline-none"
            />
          </div>
        </div>

        <div className="overflow-hidden rounded-xl border border-zinc-800">
          {visible.length === 0 ? (
            <EmptyState icon={<ShieldAlert className="h-5 w-5" />} title="No findings match">
              Adjust the severity or source filters.
            </EmptyState>
          ) : (
            <ul className="divide-y divide-zinc-800/70">
              {visible.map((f) => (
                <li key={f.id}>
                  <button
                    onClick={() => select(f.id === selectedId ? null : f.id)}
                    className={cn(
                      "group grid w-full grid-cols-[88px_minmax(0,1fr)_auto] items-center gap-3 px-3 py-2.5 text-left transition-colors",
                      f.id === selectedId ? "bg-cyan-400/[0.06]" : "hover:bg-zinc-900/70",
                    )}
                  >
                    <SeverityBadge severity={f.severity} />
                    <div className="min-w-0">
                      <p className={cn("truncate text-sm", f.ai_verdict === "false_positive" ? "text-zinc-500" : "text-zinc-100")}>
                        {f.title}
                      </p>
                      <p className="mt-0.5 flex items-center gap-2 truncate font-mono text-2xs text-zinc-500">
                        <span>{f.rule_id}</span>
                        {f.cwe && <span className="text-zinc-600">{f.cwe}</span>}
                        <span className="truncate text-zinc-400">
                          {f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : f.component ? shortName(f.component) : "AndroidManifest.xml"}
                        </span>
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {f.ai_verdict && <VerdictPill verdict={f.ai_verdict} />}
                      {f.source === "llm" && (
                        <Pill tone="violet">
                          <Bot className="h-3 w-3" /> AI
                        </Pill>
                      )}
                      <ConfidenceBar value={f.confidence} />
                      <ChevronRight className="h-4 w-4 text-zinc-600 transition-transform group-hover:translate-x-0.5" />
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <div className="min-w-0 xl:sticky xl:top-4 xl:self-start">
        {selected ? (
          <FindingDetail jobId={jobId} finding={selected} onClose={() => select(null)} />
        ) : (
          <div className="rounded-xl border border-dashed border-zinc-800">
            <EmptyState icon={<FileCode2 className="h-5 w-5" />} title="Select a finding">
              Evidence, remediation guidance and the decompiled source will appear here.
            </EmptyState>
          </div>
        )}
      </div>
    </div>
  );
}

function ConfidenceBar({ value }: { value: number }) {
  return (
    <div className="hidden w-12 items-center sm:flex" title={`Confidence ${Math.round(value * 100)}%`}>
      <div className="h-1 w-full overflow-hidden rounded-full bg-zinc-800">
        <div
          className={cn("h-full rounded-full", value >= 0.8 ? "bg-emerald-400" : value >= 0.6 ? "bg-cyan-400" : "bg-zinc-500")}
          style={{ width: `${Math.round(value * 100)}%` }}
        />
      </div>
    </div>
  );
}

function FindingDetail({ jobId, finding, onClose }: { jobId: string; finding: Finding; onClose: () => void }) {
  const [source, setSource] = useState<SourceFile | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setSource(null);
    setError(null);
    if (!finding.file) return;
    let cancelled = false;
    setLoading(true);
    useWorkspace
      .getState()
      .api()
      .getSource(jobId, finding.file)
      .then((s) => !cancelled && setSource(s))
      .catch((e: unknown) => !cancelled && setError(e instanceof ApiError ? e.message : "Failed to load source"))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [jobId, finding.file]);

  const m = SEVERITY_META[finding.severity];

  return (
    <div className={cn("animate-fade-in overflow-hidden rounded-xl border bg-zinc-900/40", m.border)}>
      <div className={cn("flex items-start justify-between gap-3 border-b border-zinc-800/80 px-4 py-3", m.bg)}>
        <div className="min-w-0">
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={finding.severity} />
            <Pill>{finding.category.replace("_", " ")}</Pill>
            {finding.cwe && <Pill tone="amber">{finding.cwe}</Pill>}
            {finding.masvs && <Pill tone="cyan">{finding.masvs}</Pill>}
            {finding.source === "llm" && (
              <Pill tone="violet">
                <Bot className="h-3 w-3" />
                {finding.model ?? "AI"}
              </Pill>
            )}
            {finding.ai_verdict && <VerdictPill verdict={finding.ai_verdict} />}
          </div>
          <h3 className="text-sm font-semibold text-zinc-50">{finding.title}</h3>
          <p className="mt-0.5 font-mono text-2xs text-zinc-500">
            {finding.rule_id} · confidence {Math.round(finding.confidence * 100)}%
          </p>
        </div>
        <button onClick={onClose} className="rounded p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200" aria-label="Close">
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="space-y-4 px-4 py-4 text-sm">
        <Block title="Description">{finding.description}</Block>
        {finding.ai_verdict && (
          <Block title="AI review">
            <span className="text-zinc-300">{VERDICT_META[finding.ai_verdict].long}</span>
            {finding.ai_note && <span className="text-zinc-400">: {finding.ai_note}</span>}
          </Block>
        )}
        {finding.component && (
          <Block title="Component">
            <code className="break-all font-mono text-xs text-amber-300">{finding.component}</code>
          </Block>
        )}
        {finding.evidence && (
          <Block title="Evidence">
            <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-xs text-rose-200">
              {finding.evidence}
            </pre>
          </Block>
        )}
        {finding.recommendation && (
          <Block title="Remediation">
            <p className="rounded-md border border-emerald-400/20 bg-emerald-400/[0.06] p-2.5 text-xs leading-relaxed text-emerald-100/90">
              {finding.recommendation}
            </p>
          </Block>
        )}
        {finding.file && (
          <Block title="Source">
            {loading && <Skeleton className="h-64 w-full" />}
            {error && <p className="text-xs text-zinc-500">{error}</p>}
            {source && (
              <CodeViewer
                code={source.content}
                language={source.language}
                title={`${source.path}${source.truncated ? " (truncated)" : ""}`}
                focusLine={finding.line}
                maxHeight="max-h-[420px]"
              />
            )}
          </Block>
        )}
      </div>
    </div>
  );
}

function Block({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h4 className="mb-1.5 text-2xs font-semibold uppercase tracking-[0.12em] text-zinc-500">{title}</h4>
      <div className="text-[13px] leading-relaxed text-zinc-300">{children}</div>
    </section>
  );
}

const VERDICT_META = {
  confirmed: { label: "AI confirmed", long: "Confirmed by AI code review", tone: "rose", Icon: BadgeCheck },
  false_positive: { label: "AI: likely FP", long: "AI code review marked this as a likely false positive", tone: "emerald", Icon: ShieldOff },
  uncertain: { label: "AI unsure", long: "AI code review could not decide", tone: "zinc", Icon: CircleHelp },
} as const;

function VerdictPill({ verdict }: { verdict: NonNullable<Finding["ai_verdict"]> }) {
  const { label, tone, Icon } = VERDICT_META[verdict];
  return (
    <Pill tone={tone}>
      <Icon className="h-3 w-3" /> {label}
    </Pill>
  );
}
