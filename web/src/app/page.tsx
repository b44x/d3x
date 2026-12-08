"use client";

import { Cloud, HardDrive, Settings2 } from "lucide-react";
import { useEffect, useState } from "react";

import { Dropzone } from "@/components/Dropzone";
import { JobWorkspace } from "@/components/JobWorkspace";
import { ModelSettingsDrawer } from "@/components/ModelSettingsDrawer";
import { Sidebar } from "@/components/Sidebar";
import { Button } from "@/components/ui/button";
import { Pill } from "@/components/ui/primitives";
import type { Health } from "@/lib/types";
import { useWorkspace } from "@/store/workspace";

export default function Home() {
  const activeJobId = useWorkspace((s) => s.activeJobId);
  const jobs = useWorkspace((s) => s.jobs);
  const setSettingsOpen = useWorkspace((s) => s.setSettingsOpen);
  const settingsOpen = useWorkspace((s) => s.settingsOpen);
  const [hydrated, setHydrated] = useState(false);
  const [health, setHealth] = useState<Health | null>(null);

  // Persisted store rehydrates on the client only; avoid SSR/CSR mismatch.
  useEffect(() => setHydrated(true), []);

  useEffect(() => {
    if (settingsOpen) return;
    useWorkspace
      .getState()
      .api()
      .health()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, [settingsOpen]);

  const active = activeJobId && jobs.some((j) => j.id === activeJobId) ? activeJobId : null;
  const offline = health?.active_provider === "ollama" || health?.active_provider === "lmstudio";

  if (!hydrated) return <div className="h-screen bg-zinc-950" />;

  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar />
      <main className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-zinc-800/80 bg-zinc-950/80 px-6 backdrop-blur">
          <div className="flex items-center gap-2 text-sm">
            <span className="text-zinc-500">Workspace</span>
            <span className="text-zinc-700">/</span>
            <span className="font-medium text-zinc-200">{active ? "Analysis" : "New analysis"}</span>
          </div>
          <div className="flex items-center gap-2">
            {health &&
              (health.llm_enabled ? (
                <Pill tone={offline ? "emerald" : "amber"}>
                  {offline ? <HardDrive className="h-3 w-3" /> : <Cloud className="h-3 w-3" />}
                  {offline ? "Offline AI" : "Cloud AI"} · {health.active_provider}
                </Pill>
              ) : (
                <Pill>AI disabled · static only</Pill>
              ))}
            <Button size="sm" variant="outline" onClick={() => setSettingsOpen(true)}>
              <Settings2 className="h-3.5 w-3.5" /> Models
            </Button>
          </div>
        </header>
        <div className="flex-1 overflow-y-auto">
          <div className="mx-auto max-w-[1600px] px-6 py-6">
            {active ? (
              <JobWorkspace key={active} jobId={active} />
            ) : (
              <div className="mx-auto max-w-3xl pt-10">
                <div className="mb-8 text-center">
                  <p className="mb-3 inline-flex items-center gap-2 rounded-full border border-zinc-800 bg-zinc-900/60 px-3 py-1 text-2xs uppercase tracking-[0.16em] text-zinc-400">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> local-first · no telemetry
                  </p>
                  <h1 className="bg-gradient-to-b from-zinc-50 to-zinc-400 bg-clip-text text-4xl font-semibold tracking-tight text-transparent">
                    Reverse engineer. Map. Exploit-proof.
                  </h1>
                  <p className="mx-auto mt-3 max-w-xl text-sm text-zinc-500">
                    Decompile Android packages with JADX, chart every exported entry point, and let your choice of
                    local or cloud LLMs hunt the logic bugs static rules miss.
                  </p>
                </div>
                <Dropzone />
              </div>
            )}
          </div>
        </div>
      </main>
      <ModelSettingsDrawer />
    </div>
  );
}
