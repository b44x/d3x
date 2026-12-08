"use client";

import { Check, Copy, WrapText } from "lucide-react";
import { memo, useEffect, useMemo, useRef, useState } from "react";

import { highlight, TOKEN_CLASS } from "@/lib/highlight";
import { cn } from "@/lib/utils";

interface CodeViewerProps {
  code: string;
  language: string;
  title?: string;
  /** 1-based line to highlight and scroll to. */
  focusLine?: number | null;
  /** Lines (1-based) to softly mark, e.g. matches for a component name. */
  markLines?: number[];
  className?: string;
  maxHeight?: string;
}

export const CodeViewer = memo(function CodeViewer({
  code,
  language,
  title,
  focusLine,
  markLines,
  className,
  maxHeight = "max-h-[640px]",
}: CodeViewerProps) {
  const lines = useMemo(() => highlight(code, language), [code, language]);
  const marks = useMemo(() => new Set(markLines ?? []), [markLines]);
  const [wrap, setWrap] = useState(false);
  const [copied, setCopied] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);
  const gutter = String(lines.length).length;

  useEffect(() => {
    const target = focusLine ?? markLines?.[0];
    if (!target || !scroller.current) return;
    const el = scroller.current.querySelector<HTMLElement>(`[data-line="${target}"]`);
    if (el) scroller.current.scrollTop = el.offsetTop - scroller.current.clientHeight / 3;
  }, [focusLine, markLines, lines]);

  const copy = async () => {
    await navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className={cn("overflow-hidden rounded-lg border border-zinc-800 bg-[#0b0b0e]", className)}>
      <div className="flex h-9 items-center justify-between border-b border-zinc-800/80 bg-zinc-900/50 px-3">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex gap-1">
            <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
            <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
            <span className="h-2.5 w-2.5 rounded-full bg-zinc-700" />
          </span>
          <span className="truncate font-mono text-2xs text-zinc-400">{title}</span>
          <span className="rounded bg-zinc-800 px-1.5 font-mono text-2xs uppercase text-zinc-500">{language}</span>
        </div>
        <div className="flex items-center gap-1">
          <button
            onClick={() => setWrap((w) => !w)}
            className={cn("rounded p-1 text-zinc-500 hover:text-zinc-200", wrap && "text-cyan-300")}
            aria-label="Toggle line wrap"
          >
            <WrapText className="h-3.5 w-3.5" />
          </button>
          <button onClick={copy} className="rounded p-1 text-zinc-500 hover:text-zinc-200" aria-label="Copy">
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>
      <div ref={scroller} className={cn("relative overflow-auto py-2 font-mono text-[12px] leading-[1.6]", maxHeight)}>
        {lines.map((tokens, i) => {
          const n = i + 1;
          const focused = n === focusLine;
          const marked = marks.has(n);
          return (
            <div
              key={n}
              data-line={n}
              className={cn(
                "flex min-w-max pr-4",
                focused && "bg-rose-500/15 shadow-[inset_2px_0_0_rgb(244_63_94)]",
                !focused && marked && "bg-cyan-400/[0.07] shadow-[inset_2px_0_0_rgb(34_211_238)]",
                wrap && "min-w-0",
              )}
            >
              <span
                className={cn(
                  "sticky left-0 select-none bg-[#0b0b0e] pl-3 pr-4 text-right text-zinc-600",
                  (focused || marked) && "text-zinc-300",
                )}
                style={{ minWidth: `${gutter + 3}ch` }}
              >
                {n}
              </span>
              <span className={cn(wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre")}>
                {tokens.length === 0 ? " " : tokens.map((t, j) => <span key={j} className={TOKEN_CLASS[t.kind]}>{t.text}</span>)}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
});
