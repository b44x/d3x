"use client";

import { AlertTriangle, Binary, Cpu, FileArchive, Loader2, ShieldCheck, Sparkles, UploadCloud } from "lucide-react";
import { useCallback, useRef, useState, type DragEvent } from "react";

import { ApiError } from "@/lib/api";
import { cn, formatBytes } from "@/lib/utils";
import { useWorkspace } from "@/store/workspace";
import { Switch } from "./ui/primitives";

const MAX_BYTES = 512 * 1024 * 1024;
const ACCEPT = [".apk", ".xapk", ".apks"];

async function validateFile(file: File): Promise<string | null> {
  const lower = file.name.toLowerCase();
  if (!ACCEPT.some((ext) => lower.endsWith(ext))) return `"${file.name}" is not an .apk or .xapk file`;
  if (file.size === 0) return "File is empty";
  if (file.size > MAX_BYTES) return `File is ${formatBytes(file.size)}; the limit is ${formatBytes(MAX_BYTES)}`;
  const magic = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  if (!(magic[0] === 0x50 && magic[1] === 0x4b && magic[2] === 0x03 && magic[3] === 0x04)) {
    return "Not a ZIP container (bad magic bytes). APK/XAPK files must start with PK\\x03\\x04";
  }
  return null;
}

type Phase = { kind: "idle" } | { kind: "validating" } | { kind: "uploading"; progress: number; name: string } | { kind: "error"; message: string };

export function Dropzone({ compact = false }: { compact?: boolean }) {
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const [dragging, setDragging] = useState(false);
  const [decompile, setDecompile] = useState(true);
  const [useLlm, setUseLlm] = useState(true);
  const [includeLibs, setIncludeLibs] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const depth = useRef(0);

  const start = useCallback(
    async (file: File) => {
      setPhase({ kind: "validating" });
      const error = await validateFile(file);
      if (error) {
        setPhase({ kind: "error", message: error });
        return;
      }
      const { api, upsertJob, setActiveJob, setTab } = useWorkspace.getState();
      setPhase({ kind: "uploading", progress: 0, name: file.name });
      try {
        const { job } = await api().upload(
          file,
          { decompile, use_llm: useLlm, include_libraries: includeLibs },
          (progress) => setPhase({ kind: "uploading", progress, name: file.name }),
        );
        upsertJob(job);
        setActiveJob(job.id);
        setTab("graph");
        setPhase({ kind: "idle" });
      } catch (err) {
        setPhase({ kind: "error", message: err instanceof ApiError ? err.message : "Upload failed" });
      }
    },
    [decompile, useLlm, includeLibs],
  );

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    depth.current = 0;
    setDragging(false);
    const files = Array.from(e.dataTransfer.files);
    if (files.length > 1) {
      setPhase({ kind: "error", message: "Drop a single .apk or .xapk at a time" });
      return;
    }
    if (files[0]) void start(files[0]);
  };

  const busy = phase.kind === "uploading" || phase.kind === "validating";

  return (
    <div className="w-full">
      <div
        role="button"
        tabIndex={0}
        aria-label="Upload APK or XAPK"
        onClick={() => !busy && input.current?.click()}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && !busy && input.current?.click()}
        onDragEnter={(e) => {
          e.preventDefault();
          depth.current += 1;
          setDragging(true);
        }}
        onDragLeave={() => {
          depth.current -= 1;
          if (depth.current <= 0) setDragging(false);
        }}
        onDragOver={(e) => e.preventDefault()}
        onDrop={onDrop}
        className={cn(
          "group relative flex cursor-pointer flex-col items-center justify-center overflow-hidden rounded-2xl border border-dashed transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/50",
          compact ? "gap-2 px-6 py-8" : "gap-4 px-10 py-16",
          dragging
            ? "scale-[1.01] border-cyan-400/80 bg-cyan-400/[0.06] shadow-glow"
            : "border-zinc-700/80 bg-zinc-900/30 hover:border-zinc-500 hover:bg-zinc-900/50",
          phase.kind === "error" && "border-rose-500/50",
          busy && "cursor-progress",
        )}
      >
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_center,rgb(34_211_238/0.08),transparent_60%)] opacity-0 transition-opacity group-hover:opacity-100" />
        <input
          ref={input}
          type="file"
          accept={ACCEPT.join(",")}
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void start(file);
          }}
        />

        {phase.kind === "uploading" ? (
          <div className="flex w-full max-w-sm flex-col items-center gap-3">
            <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
            <p className="truncate font-mono text-sm text-zinc-200">{phase.name}</p>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
              <div
                className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-[width] duration-150"
                style={{ width: `${Math.round(phase.progress * 100)}%` }}
              />
            </div>
            <p className="text-xs text-zinc-500">
              {phase.progress < 1 ? `Uploading ${Math.round(phase.progress * 100)}%` : "Starting analysis pipeline…"}
            </p>
          </div>
        ) : (
          <>
            <div
              className={cn(
                "relative rounded-2xl border p-4 transition-colors",
                dragging ? "border-cyan-400/50 bg-cyan-400/10 text-cyan-300" : "border-zinc-700 bg-zinc-900 text-zinc-400",
              )}
            >
              {phase.kind === "validating" ? (
                <Loader2 className="h-7 w-7 animate-spin" />
              ) : (
                <UploadCloud className="h-7 w-7" />
              )}
            </div>
            <div className="text-center">
              <p className={cn("font-semibold text-zinc-100", compact ? "text-sm" : "text-lg")}>
                {dragging ? "Release to analyze" : "Drop an APK or XAPK to begin"}
              </p>
              <p className="mt-1 text-xs text-zinc-500">
                or click to browse · up to {formatBytes(MAX_BYTES)} · processed 100% locally
              </p>
            </div>
          </>
        )}

        {phase.kind === "error" && (
          <div className="flex items-center gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-300">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            {phase.message}
          </div>
        )}
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-zinc-400">
        <Toggle icon={<Binary className="h-3.5 w-3.5" />} label="Decompile sources (JADX)" checked={decompile} onChange={setDecompile} />
        <Toggle icon={<Sparkles className="h-3.5 w-3.5" />} label="AI analysis" checked={useLlm} onChange={setUseLlm} />
        <Toggle icon={<FileArchive className="h-3.5 w-3.5" />} label="Scan 3rd-party libraries" checked={includeLibs} onChange={setIncludeLibs} />
      </div>

      {!compact && (
        <div className="mt-10 grid grid-cols-1 gap-3 sm:grid-cols-3">
          {[
            { icon: <Cpu className="h-4 w-4" />, title: "JADX + Apktool", body: "Async subprocess pipeline decodes manifest, resources and Java/Kotlin." },
            { icon: <ShieldCheck className="h-4 w-4" />, title: "30+ AppSec rules", body: "Exported components, deep links, TLS, crypto, secrets, WebView, SQLi." },
            { icon: <Sparkles className="h-4 w-4" />, title: "Multi-LLM triage", body: "Route tasks to Ollama, DeepSeek-R1, Claude or any OpenAI-compatible model." },
          ].map((c) => (
            <div key={c.title} className="rounded-xl border border-zinc-800/80 bg-zinc-900/30 p-4">
              <div className="mb-2 flex items-center gap-2 text-cyan-300">
                {c.icon}
                <span className="text-sm font-medium text-zinc-200">{c.title}</span>
              </div>
              <p className="text-xs leading-relaxed text-zinc-500">{c.body}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Toggle({ icon, label, checked, onChange }: { icon: React.ReactNode; label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-center gap-2">
      <Switch checked={checked} onChange={onChange} label={label} />
      <span className="flex items-center gap-1.5">
        {icon}
        {label}
      </span>
    </label>
  );
}
