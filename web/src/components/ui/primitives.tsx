"use client";

import { forwardRef, type HTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";

import type { Severity } from "@/lib/types";
import { cn, SEVERITY_META } from "@/lib/utils";

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("rounded-xl border border-zinc-800/80 bg-zinc-900/40 backdrop-blur-sm", className)} {...props} />;
}

export function SectionTitle({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-3 flex items-center justify-between">
      <h3 className="text-2xs font-semibold uppercase tracking-[0.14em] text-zinc-500">{children}</h3>
      {aside}
    </div>
  );
}

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const m = SEVERITY_META[severity];
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1.5 rounded border px-1.5 text-2xs font-semibold uppercase tracking-wide",
        m.bg,
        m.border,
        m.text,
        className,
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full", m.dot, severity === "critical" && "animate-pulse")} />
      {m.label}
    </span>
  );
}

export function Pill({
  children,
  tone = "zinc",
  className,
}: {
  children: ReactNode;
  tone?: "zinc" | "cyan" | "emerald" | "amber" | "rose" | "violet";
  className?: string;
}) {
  const tones = {
    zinc: "border-zinc-700/70 bg-zinc-800/50 text-zinc-300",
    cyan: "border-cyan-400/30 bg-cyan-400/10 text-cyan-300",
    emerald: "border-emerald-400/30 bg-emerald-400/10 text-emerald-300",
    amber: "border-amber-400/30 bg-amber-400/10 text-amber-300",
    rose: "border-rose-400/30 bg-rose-400/10 text-rose-300",
    violet: "border-violet-400/30 bg-violet-400/10 text-violet-300",
  } as const;
  return (
    <span className={cn("inline-flex h-5 items-center gap-1 rounded-full border px-2 text-2xs font-medium", tones[tone], className)}>
      {children}
    </span>
  );
}

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      "h-9 w-full rounded-md border border-zinc-800 bg-zinc-950/80 px-3 text-sm text-zinc-100 placeholder:text-zinc-600 transition-colors focus:border-cyan-400/50 focus:outline-none focus:ring-2 focus:ring-cyan-400/15",
      className,
    )}
    {...props}
  />
));
Input.displayName = "Input";

export function Label({ children, hint }: { children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="mb-1.5 flex items-baseline justify-between">
      <span className="text-xs font-medium text-zinc-300">{children}</span>
      {hint && <span className="text-2xs text-zinc-500">{hint}</span>}
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label?: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/50 disabled:opacity-50",
        checked ? "border-cyan-400/50 bg-cyan-400/80" : "border-zinc-700 bg-zinc-800",
      )}
    >
      <span
        className={cn(
          "inline-block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform",
          checked ? "translate-x-[18px]" : "translate-x-[3px] bg-zinc-400",
        )}
      />
    </button>
  );
}

export function Tabs<T extends string>({
  tabs,
  value,
  onChange,
}: {
  tabs: { id: T; label: string; icon?: ReactNode; count?: number }[];
  value: T;
  onChange: (id: T) => void;
}) {
  return (
    <div role="tablist" className="flex items-center gap-1 border-b border-zinc-800/80">
      {tabs.map((t) => {
        const active = t.id === value;
        return (
          <button
            key={t.id}
            role="tab"
            aria-selected={active}
            onClick={() => onChange(t.id)}
            className={cn(
              "relative -mb-px flex h-10 items-center gap-2 px-3 text-sm transition-colors",
              active ? "text-zinc-100" : "text-zinc-500 hover:text-zinc-300",
            )}
          >
            {t.icon}
            {t.label}
            {t.count !== undefined && (
              <span
                className={cn(
                  "rounded px-1.5 font-mono text-2xs",
                  active ? "bg-cyan-400/15 text-cyan-300" : "bg-zinc-800 text-zinc-400",
                )}
              >
                {t.count}
              </span>
            )}
            {active && <span className="absolute inset-x-2 -bottom-px h-px bg-cyan-400 shadow-[0_0_8px_rgb(34_211_238)]" />}
          </button>
        );
      })}
    </div>
  );
}

export function EmptyState({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-16 text-center">
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-3 text-zinc-500">{icon}</div>
      <p className="text-sm font-medium text-zinc-300">{title}</p>
      {children && <div className="max-w-sm text-xs text-zinc-500">{children}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div className={cn("relative overflow-hidden rounded-md bg-zinc-800/50", className)}>
      <div className="absolute inset-0 -translate-x-full animate-shimmer bg-gradient-to-r from-transparent via-zinc-700/20 to-transparent" />
    </div>
  );
}
