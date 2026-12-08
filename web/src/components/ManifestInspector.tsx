"use client";

import { FileCode2, Lock, LockOpen, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import type { AppComponent, AppPackage, Finding, Permission, Severity } from "@/lib/types";
import { cn, SEVERITY_META, shortName } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";
import { CodeViewer } from "./CodeViewer";
import { EmptyState, Pill, SectionTitle, SeverityBadge, Skeleton } from "./ui/primitives";

const STRONG = ["signature", "signatureorsystem", "knownsigner", "internal"];
const SENSITIVE = new Set([
  "android.permission.SYSTEM_ALERT_WINDOW",
  "android.permission.REQUEST_INSTALL_PACKAGES",
  "android.permission.QUERY_ALL_PACKAGES",
  "android.permission.MANAGE_EXTERNAL_STORAGE",
  "android.permission.BIND_ACCESSIBILITY_SERVICE",
  "android.permission.BIND_DEVICE_ADMIN",
]);

/** Syntax-highlighted AndroidManifest.xml with component search/highlight. */
export function ManifestViewer({ jobId, focusComponent }: { jobId: string; focusComponent?: string | null }) {
  const [xml, setXml] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState(focusComponent ? shortName(focusComponent) : "");

  useEffect(() => {
    let cancelled = false;
    useWorkspace
      .getState()
      .api()
      .getManifest(jobId)
      .then((t) => !cancelled && setXml(t))
      .catch(() => !cancelled && setError("Manifest not available yet"));
    return () => {
      cancelled = true;
    };
  }, [jobId]);

  useEffect(() => {
    if (focusComponent) setQuery(shortName(focusComponent));
  }, [focusComponent]);

  const marks = useMemo(() => {
    const q = query.trim();
    if (!xml || q.length < 2) return [];
    const out: number[] = [];
    xml.split("\n").forEach((line, i) => line.includes(q) && out.push(i + 1));
    return out;
  }, [xml, query]);

  if (error) return <EmptyState icon={<FileCode2 className="h-5 w-5" />} title={error} />;
  if (xml === null) return <Skeleton className="h-[560px] w-full" />;

  return (
    <div>
      <div className="mb-3 flex items-center gap-3">
        <div className="relative w-72">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Highlight component, permission, scheme…"
            className="h-8 w-full rounded-md border border-zinc-800 bg-zinc-950 pl-8 pr-2 font-mono text-xs text-zinc-200 placeholder:font-sans placeholder:text-zinc-600 focus:border-cyan-400/40 focus:outline-none"
          />
        </div>
        {query.length >= 2 && <span className="text-2xs text-zinc-500">{marks.length} matching lines</span>}
      </div>
      <CodeViewer code={xml} language="xml" title="AndroidManifest.xml" markLines={marks} maxHeight="max-h-[640px]" />
    </div>
  );
}

function protectionTone(p: Permission): { label: string; tone: "rose" | "amber" | "emerald" | "zinc" } {
  if (SENSITIVE.has(p.name)) return { label: "sensitive", tone: "rose" };
  if (p.dangerous) return { label: "dangerous", tone: "amber" };
  return { label: "normal", tone: "zinc" };
}

/** Requested/declared permissions + exported-component protection matrix. */
export function PermissionsMatrix({ pkg, findings }: { pkg: Omit<AppPackage, "manifest_xml">; findings: Finding[] }) {
  const declaredLevels = useMemo(
    () => new Map(pkg.declared_permissions.map((p) => [p.name, (p.protection_level ?? "normal").toLowerCase()])),
    [pkg.declared_permissions],
  );
  const isStrong = (perm: string | null) => {
    if (!perm) return false;
    const level = declaredLevels.get(perm);
    if (level !== undefined) return STRONG.some((s) => level.includes(s));
    return perm.startsWith("android.permission.BIND_");
  };
  const sevByComponent = useMemo(() => {
    const out = new Map<string, Severity>();
    for (const f of findings) {
      if (!f.component) continue;
      const cur = out.get(f.component);
      if (!cur || SEVERITY_META[f.severity].rank > SEVERITY_META[cur].rank) out.set(f.component, f.severity);
    }
    return out;
  }, [findings]);

  const perms = [...pkg.uses_permissions].sort((a, b) => {
    const score = (p: Permission) => (SENSITIVE.has(p.name) ? 2 : p.dangerous ? 1 : 0);
    return score(b) - score(a) || a.name.localeCompare(b.name);
  });
  const exported = pkg.components.filter((c) => c.exported && c.enabled);

  return (
    <div className="space-y-8">
      <section>
        <SectionTitle
          aside={
            <span className="text-2xs text-zinc-500">
              {perms.filter((p) => p.dangerous).length} dangerous · {perms.length} total
            </span>
          }
        >
          Requested permissions
        </SectionTitle>
        <div className="grid grid-cols-1 gap-2 md:grid-cols-2 2xl:grid-cols-3">
          {perms.map((p) => {
            const t = protectionTone(p);
            return (
              <div
                key={p.name}
                className={cn(
                  "flex items-center justify-between gap-3 rounded-lg border px-3 py-2",
                  t.tone === "rose" ? "border-rose-500/30 bg-rose-500/[0.05]" : t.tone === "amber" ? "border-amber-400/20 bg-amber-400/[0.04]" : "border-zinc-800 bg-zinc-900/30",
                )}
              >
                <div className="min-w-0">
                  <p className="truncate font-mono text-xs text-zinc-200" title={p.name}>
                    {p.name.replace(/^android\.permission\./, "")}
                  </p>
                  <p className="truncate text-2xs text-zinc-500">
                    {p.name.startsWith("android.permission.") ? "android.permission" : p.name.split(".").slice(0, -1).join(".")}
                    {p.max_sdk ? ` · maxSdk ${p.max_sdk}` : ""}
                  </p>
                </div>
                <Pill tone={t.tone}>{t.label}</Pill>
              </div>
            );
          })}
        </div>
      </section>

      {pkg.declared_permissions.length > 0 && (
        <section>
          <SectionTitle>Custom permissions declared</SectionTitle>
          <div className="overflow-hidden rounded-xl border border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-900/60 text-2xs uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-3 py-2 font-medium">Permission</th>
                  <th className="px-3 py-2 font-medium">protectionLevel</th>
                  <th className="px-3 py-2 font-medium">Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {pkg.declared_permissions.map((p) => {
                  const strong = isStrong(p.name);
                  return (
                    <tr key={p.name}>
                      <td className="px-3 py-2 font-mono text-zinc-200">{p.name}</td>
                      <td className="px-3 py-2 font-mono text-zinc-400">{p.protection_level}</td>
                      <td className="px-3 py-2">
                        {strong ? (
                          <Pill tone="emerald">
                            <ShieldCheck className="h-3 w-3" /> restricts 3rd-party apps
                          </Pill>
                        ) : (
                          <Pill tone="rose">
                            <ShieldAlert className="h-3 w-3" /> any app can obtain
                          </Pill>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section>
        <SectionTitle aside={<span className="text-2xs text-zinc-500">{exported.length} exported</span>}>
          Component protection matrix
        </SectionTitle>
        <div className="overflow-x-auto rounded-xl border border-zinc-800">
          <table className="w-full min-w-[820px] text-left text-xs">
            <thead className="bg-zinc-900/60 text-2xs uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-3 py-2 font-medium">Component</th>
                <th className="px-3 py-2 font-medium">Type</th>
                <th className="px-3 py-2 font-medium">Exported</th>
                <th className="px-3 py-2 font-medium">Guard</th>
                <th className="px-3 py-2 font-medium">Entry points</th>
                <th className="px-3 py-2 font-medium">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {exported.map((c) => (
                <ComponentRow key={c.name} c={c} guarded={isStrong(c.permission)} severity={sevByComponent.get(c.name)} />
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function ComponentRow({ c, guarded, severity }: { c: AppComponent; guarded: boolean; severity?: Severity }) {
  const entries = [
    ...c.intent_filters.flatMap((f) =>
      f.is_deep_link ? f.schemes.map((s) => `${s}://${f.hosts[0] ?? ""}`) : f.actions.map((a) => a.split(".").pop() ?? a),
    ),
    ...c.authorities.map((a) => `content://${a}`),
  ];
  const unique = [...new Set(entries)];
  return (
    <tr className="hover:bg-zinc-900/40">
      <td className="max-w-[320px] px-3 py-2">
        <p className="truncate font-mono text-zinc-100" title={c.name}>
          {shortName(c.name)}
        </p>
        <p className="truncate text-2xs text-zinc-500">{c.name}</p>
      </td>
      <td className="px-3 py-2 text-zinc-400">{c.type}</td>
      <td className="px-3 py-2">
        <Pill tone={c.exported_explicit ? "amber" : "violet"}>{c.exported_explicit ? "explicit" : "implicit"}</Pill>
      </td>
      <td className="px-3 py-2">
        {c.permission ? (
          <span className={cn("flex items-center gap-1.5 font-mono", guarded ? "text-emerald-300" : "text-amber-300")}>
            {guarded ? <Lock className="h-3 w-3" /> : <LockOpen className="h-3 w-3" />}
            {c.permission.split(".").pop()}
          </span>
        ) : (
          <span className="flex items-center gap-1.5 text-rose-400">
            <LockOpen className="h-3 w-3" /> none
          </span>
        )}
      </td>
      <td className="max-w-[260px] px-3 py-2">
        <div className="flex flex-wrap gap-1">
          {unique.slice(0, 4).map((e) => (
            <span key={e} className="rounded bg-zinc-800/80 px-1.5 py-px font-mono text-2xs text-zinc-300">
              {e}
            </span>
          ))}
          {unique.length > 4 && <span className="text-2xs text-zinc-500">+{unique.length - 4}</span>}
          {unique.length === 0 && <span className="text-2xs text-zinc-600">explicit intent only</span>}
        </div>
      </td>
      <td className="px-3 py-2">{severity ? <SeverityBadge severity={severity} /> : <span className="text-zinc-600">—</span>}</td>
    </tr>
  );
}
