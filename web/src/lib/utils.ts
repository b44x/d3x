import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

import type { Severity, Stage } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const SEVERITY_META: Record<
  Severity,
  { label: string; rank: number; text: string; bg: string; border: string; dot: string }
> = {
  critical: {
    label: "Critical",
    rank: 4,
    text: "text-rose-300",
    bg: "bg-rose-500/15",
    border: "border-rose-500/40",
    dot: "bg-rose-500",
  },
  high: {
    label: "High",
    rank: 3,
    text: "text-rose-400",
    bg: "bg-rose-400/10",
    border: "border-rose-400/30",
    dot: "bg-rose-400",
  },
  medium: {
    label: "Medium",
    rank: 2,
    text: "text-amber-400",
    bg: "bg-amber-400/10",
    border: "border-amber-400/30",
    dot: "bg-amber-400",
  },
  low: {
    label: "Low",
    rank: 1,
    text: "text-yellow-300",
    bg: "bg-yellow-300/10",
    border: "border-yellow-300/25",
    dot: "bg-yellow-300",
  },
  info: {
    label: "Info",
    rank: 0,
    text: "text-cyan-400",
    bg: "bg-cyan-400/10",
    border: "border-cyan-400/25",
    dot: "bg-cyan-400",
  },
};

export const STAGE_LABEL: Record<Stage, string> = {
  ingest: "Ingest",
  extract: "JADX extraction",
  manifest: "Manifest",
  static_scan: "Static rules",
  llm_manifest: "AI manifest triage",
  llm_code: "AI code review",
  report: "Report",
};

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[i]}`;
}

export function relativeTime(iso: string): string {
  const diff = (Date.now() - new Date(iso).getTime()) / 1000;
  if (diff < 45) return "just now";
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
  return `${Math.round(diff / 86400)}d ago`;
}

export function shortName(fqcn: string): string {
  return fqcn.split(".").pop() ?? fqcn;
}

export function riskColor(score: number): string {
  if (score >= 65) return "text-rose-400";
  if (score >= 30) return "text-amber-400";
  return "text-emerald-400";
}
