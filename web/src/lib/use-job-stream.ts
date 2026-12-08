"use client";

import { useEffect, useRef, useState } from "react";

import { useWorkspace } from "@/store/workspace";
import type { EventType, ProgressEvent } from "./types";

const EVENT_TYPES: EventType[] = ["stage", "log", "progress", "finding", "package", "llm_token", "done", "error"];

export type StreamState = "idle" | "connecting" | "open" | "reconnecting" | "closed";

/**
 * Subscribes to a job's SSE stream, feeds events into the workspace store and
 * fetches the final report on completion. Resumes from the last seen sequence
 * number so tab switches and reconnects never duplicate findings.
 */
export function useJobStream(jobId: string | null): StreamState {
  const [state, setState] = useState<StreamState>("idle");
  const apiBase = useWorkspace((s) => s.apiBase);
  const apiToken = useWorkspace((s) => s.apiToken);
  const jobStatus = useWorkspace((s) => s.jobs.find((j) => j.id === jobId)?.status);
  const hasReport = useWorkspace((s) => (jobId ? Boolean(s.reports[jobId]) : false));
  const fetchingReport = useRef<string | null>(null);

  // Load the report for finished jobs (e.g. from a previous session).
  useEffect(() => {
    if (!jobId || hasReport || jobStatus !== "completed" || fetchingReport.current === jobId) return;
    fetchingReport.current = jobId;
    const { api, setReport } = useWorkspace.getState();
    api()
      .getReport(jobId)
      .then(setReport)
      .catch(() => undefined)
      .finally(() => {
        fetchingReport.current = null;
      });
  }, [jobId, jobStatus, hasReport]);

  useEffect(() => {
    if (!jobId || jobStatus === undefined) return;
    if (jobStatus === "completed" || jobStatus === "failed" || jobStatus === "cancelled") {
      // Terminal: nothing to stream unless we have never seen its events.
      if (useWorkspace.getState().live[jobId]) {
        setState("closed");
        return;
      }
    }

    const { api, applyEvent } = useWorkspace.getState();
    const after = useWorkspace.getState().live[jobId]?.lastSeq ?? 0;
    const source = new EventSource(api().eventsUrl(jobId, after));
    setState("connecting");
    let terminated = false;

    const onEvent = (msg: MessageEvent<string>) => {
      let event: ProgressEvent;
      try {
        event = JSON.parse(msg.data) as ProgressEvent;
      } catch {
        return;
      }
      applyEvent(event);
      if (event.type === "done" || event.type === "error") {
        terminated = true;
        source.close();
        setState("closed");
        if (event.type === "done") {
          useWorkspace
            .getState()
            .api()
            .getReport(jobId)
            .then(useWorkspace.getState().setReport)
            .catch(() => undefined);
        }
      }
    };

    for (const type of EVENT_TYPES) source.addEventListener(type, onEvent as EventListener);
    source.onopen = () => setState("open");
    source.onerror = () => {
      if (terminated) return;
      setState(source.readyState === EventSource.CLOSED ? "closed" : "reconnecting");
    };

    return () => {
      for (const type of EVENT_TYPES) source.removeEventListener(type, onEvent as EventListener);
      source.close();
    };
  }, [jobId, apiBase, apiToken, jobStatus === undefined]);

  return state;
}
