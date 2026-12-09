"use client";

import { ArrowLeftRight, ArrowRight, GitCompareArrows, Loader2, TriangleAlert } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";

import { ApiError } from "@/lib/api";
import type { ChangeKind, Job, ReportDiff } from "@/lib/types";
import { cn, relativeTime, riskColor, shortName } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";
import { Card, EmptyState, Pill, SeverityBadge } from "./ui/primitives";

const MARK: Record<ChangeKind, { sign: string; cls: string }> = {
  added: { sign: "+", cls: "text-emerald-400" },
  removed: { sign: "−", cls: "text-rose-400" },
  changed: { sign: "~", cls: "text-amber-300" },
};

/** The analysis to compare against by default: the newest older run of the same app. */
function defaultBase(current: Job, jobs: Job[]): string | null {
  const done = jobs.filter((j) => j.id !== current.id && j.status === "completed");
  const same = done.filter((j) => j.package_name && j.package_name === current.package_name);
  const older = same.filter((j) => j.created_at < current.created_at);
  const pick = older[0] ?? same[0] ?? null;
  return pick?.id ?? null;
}

export function DiffPanel({ jobId }: { jobId: string }) {
  const jobs = useWorkspace((s) => s.jobs);
  const current = jobs.find((j) => j.id === jobId);
  const candidates = useMemo(
    () =>
      jobs
        .filter((j) => j.id !== jobId && j.status === "completed")
        .sort((a, b) => Number(b.package_name === current?.package_name) - Number(a.package_name === current?.package_name)),
    [jobs, jobId, current?.package_name],
  );
  const [other, setOther] = useState<string | null>(null);
  const [swapped, setSwapped] = useState(false);
  const [diff, setDiff] = useState<ReportDiff | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (current) setOther(defaultBase(current, jobs));
    setSwapped(false);
  }, [jobId]);

  useEffect(() => {
    setDiff(null);
    setError(null);
    if (!other) return;
    const [head, base] = swapped ? [other, jobId] : [jobId, other];
    let cancelled = false;
    setLoading(true);
    useWorkspace
      .getState()
      .api()
      .getDiff(head, base)
      .then((d) => !cancelled && setDiff(d))
      .catch((e: unknown) => !cancelled && setError(e instanceof ApiError ? e.message : "Failed to compare"))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [jobId, other, swapped]);

  if (!current) return null;
  if (candidates.length === 0)
    return (
      <EmptyState icon={<GitCompareArrows className="h-5 w-5" />} title="Nothing to compare with yet">
        Analyze another version of {current.package_name ?? "this app"} and pick it here to see what changed: new exported
        components, deep links, permissions, and findings that appeared or were fixed.
      </EmptyState>
    );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-zinc-500">Compare</span>
        <span className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-zinc-300">
          {swapped ? "this analysis" : "older"}
        </span>
        <ArrowRight className="h-3.5 w-3.5 text-zinc-600" />
        <span className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 font-mono text-zinc-300">
          {swapped ? "newer" : "this analysis"}
        </span>
        <select
          value={other ?? ""}
          onChange={(e) => setOther(e.target.value || null)}
          className="ml-2 h-8 min-w-[260px] rounded-md border border-zinc-800 bg-zinc-900 px-2 text-xs text-zinc-200 outline-none focus:border-cyan-500/60"
          aria-label="Analysis to compare with"
        >
          <option value="">Pick an analysis…</option>
          {candidates.map((j) => (
            <option key={j.id} value={j.id}>
              {j.file_name} · {relativeTime(j.created_at)}
            </option>
          ))}
        </select>
        <button
          onClick={() => setSwapped((v) => !v)}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-zinc-800 px-2 text-zinc-400 transition-colors hover:bg-zinc-800 hover:text-zinc-200"
          title="Swap which side is older"
        >
          <ArrowLeftRight className="h-3.5 w-3.5" /> Swap
        </button>
        {loading && <Loader2 className="h-4 w-4 animate-spin text-zinc-500" />}
      </div>

      {error && <p className="text-sm text-rose-300">{error}</p>}
      {diff && <DiffView diff={diff} jobId={jobId} />}
    </div>
  );
}

function DiffView({ diff, jobId }: { diff: ReportDiff; jobId: string }) {
  const select = useWorkspace((s) => s.selectFinding);
  const setTab = useWorkspace((s) => s.setTab);
  const added = diff.findings.filter((f) => f.change === "added");
  const fixed = diff.findings.filter((f) => f.change === "removed");
  const surface =
    diff.settings.length +
    diff.components.length +
    diff.permissions.length +
    diff.native_libs_added.length +
    diff.native_libs_removed.length;
  const warnings = [
    !diff.same_package && `Different packages: ${diff.base.package_name} and ${diff.head.package_name}.`,
    diff.downgrade && "The newer side has a lower versionCode. Swap the sides if they are the wrong way round.",
    diff.ai_findings_ignored > 0 && `${diff.ai_findings_ignored} AI findings are left out: two LLM runs on the same code differ.`,
  ].filter(Boolean) as string[];
  const headIsThis = diff.head.job_id === jobId;

  return (
    <div className="space-y-4">
      <Card className="flex flex-wrap items-center gap-x-8 gap-y-3 p-4">
        <div>
          <p className="text-2xs uppercase tracking-wide text-zinc-500">Version</p>
          <p className="mt-0.5 font-mono text-sm text-zinc-200">
            <span className="text-zinc-400">{diff.base.version_name ?? diff.base.sha256.slice(0, 12)}</span>
            <span className="mx-1.5 text-zinc-600">→</span>
            {diff.head.version_name ?? diff.head.sha256.slice(0, 12)}
          </p>
        </div>
        <div>
          <p className="text-2xs uppercase tracking-wide text-zinc-500">Risk</p>
          <p className="mt-0.5 font-mono text-sm">
            <span className={riskColor(diff.base.risk_score)}>{diff.base.risk_score}</span>
            <span className="mx-1.5 text-zinc-600">→</span>
            <span className={riskColor(diff.head.risk_score)}>{diff.head.risk_score}</span>
            <span
              className={cn(
                "ml-2 text-xs",
                diff.risk_delta > 0 ? "text-rose-300" : diff.risk_delta < 0 ? "text-emerald-300" : "text-zinc-500",
              )}
            >
              {diff.risk_delta > 0 ? "+" : ""}
              {diff.risk_delta}
            </span>
          </p>
        </div>
        <Stat label="New findings" value={added.length} tone={added.length ? "text-rose-300" : "text-zinc-500"} />
        <Stat label="Fixed" value={fixed.length} tone={fixed.length ? "text-emerald-300" : "text-zinc-500"} />
        <Stat label="Unchanged" value={diff.unchanged_findings} tone="text-zinc-400" />
        <Stat label="Surface changes" value={surface} tone={surface ? "text-amber-300" : "text-zinc-500"} />
      </Card>

      {warnings.map((w) => (
        <p key={w} className="flex items-center gap-2 text-xs text-amber-300/90">
          <TriangleAlert className="h-3.5 w-3.5 shrink-0" /> {w}
        </p>
      ))}

      {surface === 0 && diff.findings.length === 0 && (
        <EmptyState icon={<GitCompareArrows className="h-5 w-5" />} title="No changes">
          The manifest and the static findings are the same in both versions.
        </EmptyState>
      )}

      {surface > 0 && (
        <Section title="Attack surface" count={surface}>
          {diff.settings.map((s) => (
            <Row key={`s:${s.field}`} kind="changed" worse={s.worse} label="setting" name={s.field}>
              <span className="font-mono">
                {s.before ?? "—"} <span className="text-zinc-600">→</span> {s.after ?? "—"}
              </span>
            </Row>
          ))}
          {diff.components.map((c) => (
            <Row
              key={`c:${c.name}`}
              kind={c.change}
              worse={c.worse}
              label={c.type}
              name={shortName(c.name)}
              title={c.name}
              tag={
                (c.exported_after || c.exported_before) && (
                  <Pill tone={c.reachable ? "rose" : "zinc"}>
                    {c.exported_after && !c.reachable ? "exported · guarded" : "exported"}
                  </Pill>
                )
              }
            >
              {c.details.map((d) => (
                <span key={d} className="block font-mono">
                  {d}
                </span>
              ))}
            </Row>
          ))}
          {diff.permissions.map((p) => (
            <Row
              key={`p:${p.declared}:${p.name}`}
              kind={p.change}
              worse={p.change === "added" && p.dangerous}
              label={p.declared ? "declares" : "permission"}
              name={p.name.replace(/^android\.permission\./, "")}
              title={p.name}
              tag={p.dangerous && <Pill tone="amber">dangerous</Pill>}
            >
              {p.details.map((d) => (
                <span key={d} className="block font-mono">
                  {d}
                </span>
              ))}
            </Row>
          ))}
          {diff.native_libs_added.map((l) => (
            <Row key={`n+:${l}`} kind="added" label="native lib" name={l} mono />
          ))}
          {diff.native_libs_removed.map((l) => (
            <Row key={`n-:${l}`} kind="removed" label="native lib" name={l} mono />
          ))}
        </Section>
      )}

      {diff.findings.length > 0 && (
        <Section title="Findings" count={diff.findings.length}>
          {diff.findings.map(({ change, finding: f }, i) => {
            const open = change === "added" && headIsThis;
            return (
              <button
                key={`${change}:${f.id}:${i}`}
                disabled={!open}
                onClick={() => {
                  select(f.id);
                  setTab("findings");
                }}
                className={cn(
                  "flex w-full items-center gap-3 px-4 py-2 text-left",
                  open ? "transition-colors hover:bg-zinc-800/40" : "cursor-default",
                )}
                title={open ? "Open in Findings" : undefined}
              >
                <span
                  className={cn(
                    "w-12 shrink-0 text-2xs font-bold tracking-wide",
                    change === "added" ? "text-rose-300" : "text-emerald-300",
                  )}
                >
                  {change === "added" ? "NEW" : "FIXED"}
                </span>
                <SeverityBadge severity={f.severity} className={cn(change === "removed" && "opacity-60")} />
                <span className="min-w-0 flex-1">
                  <span className={cn("block truncate text-sm", change === "added" ? "text-zinc-100" : "text-zinc-400 line-through decoration-zinc-600")}>
                    {f.title}
                  </span>
                  <span className="block truncate font-mono text-2xs text-zinc-500">
                    {f.rule_id} · {f.file ? `${f.file}:${f.line ?? ""}` : (f.component ?? "manifest")}
                  </span>
                </span>
              </button>
            );
          })}
        </Section>
      )}
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div>
      <p className="text-2xs uppercase tracking-wide text-zinc-500">{label}</p>
      <p className={cn("mt-0.5 font-mono text-sm font-semibold tabular-nums", tone)}>{value}</p>
    </div>
  );
}

function Section({ title, count, children }: { title: string; count: number; children: ReactNode }) {
  return (
    <Card className="overflow-hidden p-0">
      <div className="flex items-center gap-2 border-b border-zinc-800/80 px-4 py-2.5">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-zinc-400">{title}</h3>
        <span className="font-mono text-2xs text-zinc-600">{count}</span>
      </div>
      <div className="divide-y divide-zinc-800/60">{children}</div>
    </Card>
  );
}

function Row({
  kind,
  worse,
  label,
  name,
  title,
  tag,
  mono,
  children,
}: {
  kind: ChangeKind;
  worse?: boolean;
  label: string;
  name: string;
  title?: string;
  tag?: ReactNode;
  mono?: boolean;
  children?: ReactNode;
}) {
  const m = MARK[kind];
  return (
    <div className={cn("flex items-start gap-3 px-4 py-2", worse && "bg-rose-500/[0.04]")}>
      <span className={cn("w-3 shrink-0 text-center font-mono text-sm font-bold", m.cls)}>{m.sign}</span>
      <span className="w-24 shrink-0 pt-px text-2xs uppercase tracking-wide text-zinc-500">{label}</span>
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-2">
          <span
            title={title}
            className={cn("text-sm", mono && "font-mono text-xs", worse ? "text-rose-200" : kind === "removed" ? "text-zinc-400" : "text-zinc-200")}
          >
            {name}
          </span>
          {tag}
        </span>
        {children && <span className="mt-0.5 block text-2xs text-zinc-400">{children}</span>}
      </span>
    </div>
  );
}
