"use client";

import {
  CheckCircle2,
  Cloud,
  Eye,
  EyeOff,
  HardDrive,
  KeyRound,
  Loader2,
  PlugZap,
  Route,
  Server,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { ApiError } from "@/lib/api";
import {
  ANALYSIS_TASKS,
  type AnalysisTask,
  type LLMSettings,
  type LLMSettingsUpdate,
  type ProviderCatalogItem,
  type ProviderKind,
  type ProviderTestResult,
  type TaskRoute,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";
import { Button } from "./ui/button";
import { Input, Label, Pill, SectionTitle, Skeleton, Switch } from "./ui/primitives";
import { Sheet } from "./ui/sheet";

const TASK_META: Record<AnalysisTask, { label: string; hint: string }> = {
  manifest_triage: { label: "Manifest triage", hint: "Fast; a local model is usually enough" },
  code_review: { label: "Deep code review", hint: "Reasoning models (e.g. DeepSeek-R1) shine here" },
  summary: { label: "Executive summary", hint: "Streamed into the dashboard" },
};

interface ProfileDraft {
  api_key: string; // "" = unchanged
  clear_key: boolean;
  base_url: string;
  default_model: string;
  temperature: number;
  max_tokens: number;
}

export function ModelSettingsDrawer() {
  const open = useWorkspace((s) => s.settingsOpen);
  const setOpen = useWorkspace((s) => s.setSettingsOpen);
  const close = useCallback(() => setOpen(false), [setOpen]);

  const [catalog, setCatalog] = useState<ProviderCatalogItem[] | null>(null);
  const [settings, setSettings] = useState<LLMSettings | null>(null);
  const [selected, setSelected] = useState<ProviderKind>("ollama");
  const [drafts, setDrafts] = useState<Partial<Record<ProviderKind, ProfileDraft>>>({});
  const [routing, setRouting] = useState<Record<AnalysisTask, TaskRoute> | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [active, setActive] = useState<ProviderKind>("ollama");
  const [maxFiles, setMaxFiles] = useState(12);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [test, setTest] = useState<{ loading: boolean; result?: ProviderTestResult }>({ loading: false });

  const apiBase = useWorkspace((s) => s.apiBase);
  const apiToken = useWorkspace((s) => s.apiToken);
  const [connBase, setConnBase] = useState(apiBase);
  const [connToken, setConnToken] = useState(apiToken);

  const hydrate = useCallback((s: LLMSettings) => {
    setSettings(s);
    setEnabled(s.enabled);
    setActive(s.active_provider);
    setSelected((cur) => cur ?? s.active_provider);
    setRouting(s.routing);
    setMaxFiles(s.max_code_files);
    const d: Partial<Record<ProviderKind, ProfileDraft>> = {};
    for (const [k, p] of Object.entries(s.profiles) as [ProviderKind, LLMSettings["profiles"][ProviderKind]][]) {
      d[k] = {
        api_key: "",
        clear_key: false,
        base_url: p.base_url ?? "",
        default_model: p.default_model,
        temperature: p.temperature,
        max_tokens: p.max_tokens,
      };
    }
    setDrafts(d);
  }, []);

  useEffect(() => {
    if (!open) return;
    setConnBase(apiBase);
    setConnToken(apiToken);
    setLoadError(null);
    setSaved(false);
    const api = useWorkspace.getState().api();
    Promise.all([api.providers(), api.getLLMSettings()])
      .then(([cat, s]) => {
        setCatalog(cat);
        hydrate(s);
        setSelected(s.active_provider);
      })
      .catch((e: unknown) => setLoadError(e instanceof ApiError ? e.message : "Failed to load settings"));
  }, [open, apiBase, apiToken, hydrate]);

  const spec = catalog?.find((c) => c.kind === selected);
  const draft = drafts[selected];
  const profile = settings?.profiles[selected];
  const privacy = useMemo(() => {
    if (!catalog || !routing) return null;
    const used = new Set<ProviderKind>(
      ANALYSIS_TASKS.filter((t) => routing[t]?.enabled !== false).map((t) => routing[t]?.provider ?? active),
    );
    return [...used].every((k) => catalog.find((c) => c.kind === k)?.local);
  }, [catalog, routing, active]);

  const patchDraft = (patch: Partial<ProfileDraft>) =>
    setDrafts((d) => ({ ...d, [selected]: { ...(d[selected] as ProfileDraft), ...patch } }));

  const save = async () => {
    if (!settings || !routing) return;
    setSaving(true);
    setSaved(false);
    try {
      const profiles: LLMSettingsUpdate["profiles"] = {};
      for (const [k, d] of Object.entries(drafts) as [ProviderKind, ProfileDraft][]) {
        profiles[k] = {
          api_key: d.clear_key ? "" : d.api_key ? d.api_key : null,
          base_url: d.base_url,
          default_model: d.default_model,
          temperature: d.temperature,
          max_tokens: d.max_tokens,
        };
      }
      const next = await useWorkspace
        .getState()
        .api()
        .updateLLMSettings({ enabled, active_provider: active, profiles, routing, max_code_files: maxFiles });
      hydrate(next);
      setSaved(true);
    } catch (e) {
      setLoadError(e instanceof ApiError ? e.message : "Failed to save");
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    if (!draft) return;
    setTest({ loading: true });
    try {
      const result = await useWorkspace
        .getState()
        .api()
        .testProvider({
          provider: selected,
          model: draft.default_model || undefined,
          api_key: draft.api_key || undefined,
          base_url: draft.base_url || undefined,
        });
      setTest({ loading: false, result });
    } catch (e) {
      setTest({
        loading: false,
        result: {
          ok: false,
          provider: selected,
          model: draft.default_model,
          latency_ms: null,
          detail: e instanceof ApiError ? e.message : "Test failed",
          models: [],
        },
      });
    }
  };

  const modelOptions = [...new Set([...(spec?.suggested_models ?? []), ...(test.result?.provider === selected ? test.result.models : [])])];

  return (
    <Sheet
      open={open}
      onClose={close}
      title="AI model configuration"
      description="Route each analysis task to a different provider. Keys are stored server-side (0600) and never echoed back."
      footer={
        <div className="flex items-center justify-between gap-3">
          <div className="text-xs">
            {saved && (
              <span className="flex items-center gap-1.5 text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" /> Saved
              </span>
            )}
            {loadError && <span className="text-rose-400">{loadError}</span>}
          </div>
          <div className="flex gap-2">
            <Button variant="ghost" onClick={close}>
              Close
            </Button>
            <Button variant="primary" onClick={save} disabled={!settings || saving}>
              {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              Save changes
            </Button>
          </div>
        </div>
      }
    >
      {!settings || !catalog || !draft || !routing ? (
        loadError ? (
          <ConnectionCard base={connBase} token={connToken} setBase={setConnBase} setToken={setConnToken} error={loadError} />
        ) : (
          <div className="space-y-3">
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-40 w-full" />
            <Skeleton className="h-56 w-full" />
          </div>
        )
      ) : (
        <div className="space-y-8">
          {/* master switch + privacy posture */}
          <div
            className={cn(
              "flex items-center justify-between gap-4 rounded-xl border p-4",
              enabled ? "border-cyan-400/30 bg-cyan-400/[0.05]" : "border-zinc-800 bg-zinc-900/40",
            )}
          >
            <div>
              <p className="text-sm font-medium text-zinc-100">AI-assisted analysis</p>
              <p className="mt-0.5 text-xs text-zinc-500">
                {enabled ? "LLM tasks run after static rules." : "Static analysis only. No data leaves this machine."}
              </p>
            </div>
            <div className="flex items-center gap-3">
              {enabled && privacy !== null && (
                <Pill tone={privacy ? "emerald" : "amber"}>
                  {privacy ? <ShieldCheck className="h-3 w-3" /> : <Cloud className="h-3 w-3" />}
                  {privacy ? "Offline privacy mode" : "Cloud models in use"}
                </Pill>
              )}
              <Switch checked={enabled} onChange={setEnabled} label="Enable AI analysis" />
            </div>
          </div>

          {/* provider grid */}
          <section>
            <SectionTitle>Providers</SectionTitle>
            <div className="grid grid-cols-2 gap-2">
              {catalog.map((c) => {
                const p = settings.profiles[c.kind];
                const isSel = c.kind === selected;
                const ready = !c.requires_api_key || p?.api_key_set || drafts[c.kind]?.api_key;
                return (
                  <button
                    key={c.kind}
                    onClick={() => {
                      setSelected(c.kind);
                      setTest({ loading: false });
                      setShowKey(false);
                    }}
                    className={cn(
                      "relative rounded-lg border p-3 text-left transition-all",
                      isSel ? "border-cyan-400/50 bg-cyan-400/[0.06] shadow-glow" : "border-zinc-800 hover:border-zinc-700 hover:bg-zinc-900/60",
                    )}
                  >
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-sm font-medium text-zinc-100">
                        {c.local ? <HardDrive className="h-3.5 w-3.5 text-emerald-400" /> : <Cloud className="h-3.5 w-3.5 text-zinc-400" />}
                        {c.label}
                      </span>
                      {active === c.kind && <Pill tone="cyan">active</Pill>}
                    </div>
                    <p className="mt-1 line-clamp-2 text-2xs leading-relaxed text-zinc-500">{c.description}</p>
                    <span className={cn("absolute bottom-2 right-2 h-1.5 w-1.5 rounded-full", ready ? "bg-emerald-400" : "bg-zinc-600")} />
                  </button>
                );
              })}
            </div>
          </section>

          {/* selected provider config */}
          {spec && (
            <section className="space-y-4 rounded-xl border border-zinc-800 bg-zinc-900/30 p-4">
              <div className="flex items-center justify-between">
                <h4 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                  <Server className="h-4 w-4 text-cyan-400" /> {spec.label}
                </h4>
                <Button size="sm" variant={active === selected ? "outline" : "secondary"} disabled={active === selected} onClick={() => setActive(selected)}>
                  {active === selected ? "Active provider" : "Set as active"}
                </Button>
              </div>

              {spec.requires_api_key || selected === "custom" || selected === "ollama" ? (
                <div>
                  <Label hint={profile?.api_key_set && !draft.clear_key ? `stored: ${profile.api_key_hint}` : spec.requires_api_key ? "required" : "optional"}>
                    API key
                  </Label>
                  <div className="relative">
                    <KeyRound className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                    <Input
                      type={showKey ? "text" : "password"}
                      autoComplete="off"
                      spellCheck={false}
                      value={draft.api_key}
                      onChange={(e) => patchDraft({ api_key: e.target.value, clear_key: false })}
                      placeholder={profile?.api_key_set ? "•••••••• (leave blank to keep)" : "sk-…"}
                      className="pl-9 pr-20 font-mono"
                    />
                    <div className="absolute right-1.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
                      {profile?.api_key_set && (
                        <button
                          onClick={() => patchDraft({ api_key: "", clear_key: !draft.clear_key })}
                          className={cn("rounded px-1.5 py-0.5 text-2xs", draft.clear_key ? "bg-rose-500/20 text-rose-300" : "text-zinc-500 hover:text-zinc-300")}
                        >
                          {draft.clear_key ? "will clear" : "clear"}
                        </button>
                      )}
                      <button onClick={() => setShowKey((v) => !v)} className="rounded p-1 text-zinc-500 hover:text-zinc-200" aria-label="Toggle key visibility">
                        {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  </div>
                </div>
              ) : null}

              <div>
                <Label hint={`default: ${spec.default_base_url}`}>Base URL</Label>
                <Input value={draft.base_url} onChange={(e) => patchDraft({ base_url: e.target.value })} placeholder={spec.default_base_url} className="font-mono text-xs" />
              </div>

              <div>
                <Label>Default model</Label>
                <Input
                  list={`models-${selected}`}
                  value={draft.default_model}
                  onChange={(e) => patchDraft({ default_model: e.target.value })}
                  className="font-mono text-xs"
                />
                <datalist id={`models-${selected}`}>
                  {modelOptions.map((m) => (
                    <option key={m} value={m} />
                  ))}
                </datalist>
                {spec.suggested_models.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {spec.suggested_models.map((m) => (
                      <button
                        key={m}
                        onClick={() => patchDraft({ default_model: m })}
                        className={cn(
                          "rounded border px-1.5 py-0.5 font-mono text-2xs transition-colors",
                          draft.default_model === m ? "border-cyan-400/40 bg-cyan-400/10 text-cyan-300" : "border-zinc-800 text-zinc-400 hover:text-zinc-200",
                        )}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <Label hint={draft.temperature.toFixed(2)}>Temperature</Label>
                  <input
                    type="range"
                    min={0}
                    max={1.5}
                    step={0.05}
                    value={draft.temperature}
                    onChange={(e) => patchDraft({ temperature: Number(e.target.value) })}
                    className="w-full accent-cyan-400"
                  />
                  <div className="flex justify-between text-2xs text-zinc-600">
                    <span>precise</span>
                    <span>creative</span>
                  </div>
                </div>
                <div>
                  <Label>Max output tokens</Label>
                  <Input
                    type="number"
                    min={256}
                    max={200000}
                    step={256}
                    value={draft.max_tokens}
                    onChange={(e) => patchDraft({ max_tokens: Math.max(1, Number(e.target.value) || 1) })}
                    className="font-mono"
                  />
                </div>
              </div>

              <div className="flex items-center gap-3 border-t border-zinc-800/80 pt-4">
                <Button size="sm" variant="secondary" onClick={runTest} disabled={test.loading}>
                  {test.loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlugZap className="h-3.5 w-3.5" />}
                  Test connection
                </Button>
                {test.result && (
                  <span className={cn("flex min-w-0 items-center gap-1.5 text-xs", test.result.ok ? "text-emerald-400" : "text-rose-400")}>
                    {test.result.ok ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> : <XCircle className="h-3.5 w-3.5 shrink-0" />}
                    <span className="truncate">
                      {test.result.ok
                        ? `Reachable · ${test.result.latency_ms ?? "?"} ms · ${test.result.models.length} models`
                        : test.result.detail}
                      {test.result.ok && test.result.detail ? ` · ${test.result.detail}` : ""}
                    </span>
                  </span>
                )}
              </div>
            </section>
          )}

          {/* routing */}
          <section>
            <SectionTitle aside={<Route className="h-3.5 w-3.5 text-zinc-600" />}>Task routing</SectionTitle>
            <div className="divide-y divide-zinc-800/70 overflow-hidden rounded-xl border border-zinc-800">
              {ANALYSIS_TASKS.map((task) => {
                const r = routing[task] ?? { enabled: true, provider: null, model: null, temperature: null };
                const set = (patch: Partial<TaskRoute>) => setRouting({ ...routing, [task]: { ...r, ...patch } });
                const effective = r.provider ?? active;
                return (
                  <div key={task} className={cn("grid grid-cols-[1fr_auto] gap-3 p-3", !r.enabled && "opacity-50")}>
                    <div>
                      <p className="text-sm text-zinc-200">{TASK_META[task].label}</p>
                      <p className="text-2xs text-zinc-500">{TASK_META[task].hint}</p>
                    </div>
                    <Switch checked={r.enabled} onChange={(v) => set({ enabled: v })} label={`Enable ${task}`} />
                    <div className="col-span-2 grid grid-cols-2 gap-2">
                      <select
                        value={r.provider ?? ""}
                        disabled={!r.enabled}
                        onChange={(e) => set({ provider: (e.target.value || null) as ProviderKind | null })}
                        className="h-8 rounded-md border border-zinc-800 bg-zinc-950 px-2 text-xs text-zinc-200 focus:border-cyan-400/40 focus:outline-none"
                      >
                        <option value="">Active ({catalog.find((c) => c.kind === active)?.label})</option>
                        {catalog.map((c) => (
                          <option key={c.kind} value={c.kind}>
                            {c.label}
                            {c.local ? " · local" : ""}
                          </option>
                        ))}
                      </select>
                      <Input
                        value={r.model ?? ""}
                        disabled={!r.enabled}
                        onChange={(e) => set({ model: e.target.value || null })}
                        placeholder={drafts[effective]?.default_model ?? "default model"}
                        className="h-8 font-mono text-xs"
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="mt-3 flex items-center justify-between rounded-lg border border-zinc-800 px-3 py-2">
              <span className="text-xs text-zinc-400">Max files sent to code review</span>
              <Input
                type="number"
                min={0}
                max={500}
                value={maxFiles}
                onChange={(e) => setMaxFiles(Math.max(0, Math.min(500, Number(e.target.value) || 0)))}
                className="h-7 w-20 text-right font-mono text-xs"
              />
            </div>
          </section>

          <ConnectionCard base={connBase} token={connToken} setBase={setConnBase} setToken={setConnToken} />
        </div>
      )}
    </Sheet>
  );
}

function ConnectionCard({
  base,
  token,
  setBase,
  setToken,
  error,
}: {
  base: string;
  token: string;
  setBase: (v: string) => void;
  setToken: (v: string) => void;
  error?: string;
}) {
  const apply = () => useWorkspace.getState().setConnection(base, token);
  return (
    <section>
      <SectionTitle>Backend connection</SectionTitle>
      {error && <p className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">{error}</p>}
      <div className="space-y-3 rounded-xl border border-zinc-800 p-4">
        <div>
          <Label>d3x API URL</Label>
          <Input value={base} onChange={(e) => setBase(e.target.value)} className="font-mono text-xs" />
        </div>
        <div>
          <Label hint="only if D3X_API_TOKEN is set">API token</Label>
          <Input type="password" value={token} onChange={(e) => setToken(e.target.value)} className="font-mono text-xs" autoComplete="off" />
        </div>
        <Button size="sm" variant="outline" onClick={apply}>
          Apply connection
        </Button>
      </div>
    </section>
  );
}
