"use client";

import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";

import { createApiClient, DEFAULT_API_BASE, type ApiClient } from "@/lib/api";
import type {
  AnalysisReport,
  AppPackage,
  Finding,
  Job,
  JobStatus,
  ProgressEvent,
  Severity,
  Stage,
} from "@/lib/types";

export type StageStatus = "pending" | "running" | "completed" | "skipped" | "failed";

export interface LogLine {
  seq: number;
  ts: string;
  level: "info" | "warn" | "error";
  stage: Stage | null;
  message: string;
}

export interface LiveJob {
  lastSeq: number;
  status: JobStatus;
  progress: number;
  stage: Stage | null;
  stages: Partial<Record<Stage, { status: StageStatus; message: string }>>;
  logs: LogLine[];
  findings: Finding[];
  package: Omit<AppPackage, "manifest_xml"> | null;
  summaryStream: string;
  error: string | null;
}

const MAX_LOGS = 600;

const emptyLive = (): LiveJob => ({
  lastSeq: 0,
  status: "queued",
  progress: 0,
  stage: null,
  stages: {},
  logs: [],
  findings: [],
  package: null,
  summaryStream: "",
  error: null,
});

export type WorkspaceTab = "graph" | "findings" | "poc" | "diff" | "manifest" | "permissions" | "activity";

interface WorkspaceState {
  // persisted connection prefs
  apiBase: string;
  apiToken: string;
  // session state
  jobs: Job[];
  activeJobId: string | null;
  live: Record<string, LiveJob>;
  reports: Record<string, AnalysisReport>;
  selectedFindingId: string | null;
  tab: WorkspaceTab;
  settingsOpen: boolean;

  api: () => ApiClient;
  setConnection: (apiBase: string, apiToken: string) => void;
  setJobs: (jobs: Job[]) => void;
  upsertJob: (job: Job) => void;
  removeJob: (id: string) => void;
  setActiveJob: (id: string | null) => void;
  applyEvent: (event: ProgressEvent) => void;
  setReport: (report: AnalysisReport) => void;
  selectFinding: (id: string | null) => void;
  setTab: (tab: WorkspaceTab) => void;
  setSettingsOpen: (open: boolean) => void;
}

export const useWorkspace = create<WorkspaceState>()(
  persist(
    (set, get) => ({
      apiBase: DEFAULT_API_BASE,
      apiToken: "",
      jobs: [],
      activeJobId: null,
      live: {},
      reports: {},
      selectedFindingId: null,
      tab: "graph",
      settingsOpen: false,

      api: () => createApiClient({ baseUrl: get().apiBase, token: get().apiToken || undefined }),
      setConnection: (apiBase, apiToken) => set({ apiBase: apiBase.trim() || DEFAULT_API_BASE, apiToken }),

      setJobs: (jobs) => set({ jobs }),
      upsertJob: (job) =>
        set((s) => {
          const exists = s.jobs.some((j) => j.id === job.id);
          return { jobs: exists ? s.jobs.map((j) => (j.id === job.id ? job : j)) : [job, ...s.jobs] };
        }),
      removeJob: (id) =>
        set((s) => {
          const { [id]: _l, ...live } = s.live;
          const { [id]: _r, ...reports } = s.reports;
          return {
            jobs: s.jobs.filter((j) => j.id !== id),
            live,
            reports,
            activeJobId: s.activeJobId === id ? null : s.activeJobId,
          };
        }),
      setActiveJob: (id) => set({ activeJobId: id, selectedFindingId: null }),

      applyEvent: (event) =>
        set((s) => {
          const prev = s.live[event.job_id] ?? emptyLive();
          if (event.seq <= prev.lastSeq) return s; // replay after reconnect
          const live: LiveJob = { ...prev, lastSeq: event.seq };
          if (event.progress !== null) live.progress = event.progress;
          if (event.stage) live.stage = event.stage;
          if (live.status === "queued") live.status = "running";

          switch (event.type) {
            case "stage": {
              if (event.stage) {
                const raw = String(event.data.status ?? "started");
                const status: StageStatus = raw === "started" ? "running" : raw === "skipped" ? "skipped" : "completed";
                live.stages = { ...live.stages, [event.stage]: { status, message: event.message } };
              }
              live.logs = pushLog(live.logs, event);
              break;
            }
            case "log":
            case "progress":
              live.logs = pushLog(live.logs, event);
              break;
            case "finding":
              live.findings = [...live.findings, event.data.finding as Finding];
              break;
            case "package":
              live.package = event.data.package as LiveJob["package"];
              break;
            case "llm_token":
              live.summaryStream += String(event.data.delta ?? "");
              break;
            case "done":
              live.status = "completed";
              live.progress = 1;
              live.logs = pushLog(live.logs, event);
              break;
            case "error":
              live.status = event.data.code === "cancelled" ? "cancelled" : "failed";
              live.error = event.message;
              if (live.stage) live.stages = { ...live.stages, [live.stage]: { status: "failed", message: event.message } };
              live.logs = pushLog(live.logs, { ...event, level: "error" });
              break;
          }

          const jobs = s.jobs.map((j) =>
            j.id === event.job_id
              ? {
                  ...j,
                  status: live.status,
                  progress: live.progress,
                  stage: live.stage,
                  error: live.error,
                  package_name: live.package?.package_name ?? j.package_name,
                  finding_counts: countFindings(live.findings),
                }
              : j,
          );
          return { live: { ...s.live, [event.job_id]: live }, jobs };
        }),

      setReport: (report) =>
        set((s) => ({
          reports: { ...s.reports, [report.job_id]: report },
          jobs: s.jobs.map((j) =>
            j.id === report.job_id ? { ...j, finding_counts: report.counts, package_name: report.package.package_name } : j,
          ),
        })),
      selectFinding: (id) => set({ selectedFindingId: id }),
      setTab: (tab) => set({ tab }),
      setSettingsOpen: (settingsOpen) => set({ settingsOpen }),
    }),
    {
      name: "d3x-workspace",
      storage: createJSONStorage(() => localStorage),
      partialize: (s) => ({ apiBase: s.apiBase, apiToken: s.apiToken, activeJobId: s.activeJobId }),
    },
  ),
);

function pushLog(logs: LogLine[], e: ProgressEvent): LogLine[] {
  if (!e.message) return logs;
  const next = [...logs, { seq: e.seq, ts: e.ts, level: e.level, stage: e.stage, message: e.message }];
  return next.length > MAX_LOGS ? next.slice(next.length - MAX_LOGS) : next;
}

function countFindings(findings: Finding[]): Partial<Record<Severity, number>> {
  const out: Partial<Record<Severity, number>> = {};
  const seen = new Set<string>();
  for (const f of findings) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    out[f.severity] = (out[f.severity] ?? 0) + 1;
  }
  return out;
}

/** Selector: the best data available for a job (final report beats live stream). */
export function useJobView(jobId: string | null) {
  const job = useWorkspace((s) => s.jobs.find((j) => j.id === jobId) ?? null);
  const live = useWorkspace((s) => (jobId ? s.live[jobId] : undefined));
  const report = useWorkspace((s) => (jobId ? s.reports[jobId] : undefined));
  return { job, live, report };
}
