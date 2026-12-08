"""In-process job registry with per-job event bus (replayable, multi-subscriber) and disk persistence."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import shutil
from collections.abc import AsyncIterator
from pathlib import Path

from pydantic import ValidationError

from d3x_core.domain.entities import Severity
from d3x_core.domain.errors import D3xError, JobNotFoundError
from d3x_core.domain.events import EventType, ProgressEvent, Stage
from d3x_core.domain.jobs import AnalysisOptions, AnalysisReport, Job, JobStatus
from d3x_core.services.orchestrator import AnalysisOrchestrator

log = logging.getLogger("d3x.jobs")

_DURABLE_EVENTS = {EventType.STAGE, EventType.FINDING, EventType.PACKAGE, EventType.DONE, EventType.ERROR}


class EventBus:
    """Fan-out of ProgressEvents with history replay (supports SSE Last-Event-ID resume)."""

    def __init__(self, history_limit: int = 5000) -> None:
        self._history: list[ProgressEvent] = []
        self._subscribers: set[asyncio.Queue[ProgressEvent]] = set()
        self._seq = 0
        self._limit = history_limit
        self.closed = False

    async def publish(self, event: ProgressEvent) -> ProgressEvent:
        self._seq += 1
        event.seq = self._seq
        self._history.append(event)
        if len(self._history) > self._limit:
            # Drop the oldest ephemeral events first; durable ones are needed to rebuild UI state.
            for i, old in enumerate(self._history):
                if old.type not in _DURABLE_EVENTS:
                    del self._history[i]
                    break
            else:
                del self._history[0]
        for queue in list(self._subscribers):
            queue.put_nowait(event)
        if event.terminal:
            self.closed = True
        return event

    async def subscribe(self, after_seq: int = 0) -> AsyncIterator[ProgressEvent]:
        queue: asyncio.Queue[ProgressEvent] = asyncio.Queue()
        backlog = [e for e in self._history if e.seq > after_seq]
        self._subscribers.add(queue)
        try:
            for event in backlog:
                yield event
                if event.terminal:
                    return
            if self.closed:
                return
            last = backlog[-1].seq if backlog else after_seq
            while True:
                event = await queue.get()
                if event.seq <= last:
                    continue
                yield event
                if event.terminal:
                    return
        finally:
            self._subscribers.discard(queue)


class JobManager:
    def __init__(self, orchestrator: AnalysisOrchestrator, workspace: Path, max_parallel: int = 2) -> None:
        self.orchestrator = orchestrator
        self.workspace = workspace
        self._jobs: dict[str, Job] = {}
        self._buses: dict[str, EventBus] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._reports: dict[str, AnalysisReport] = {}
        self._sources: dict[str, Path] = {}
        self._slots = asyncio.Semaphore(max_parallel)

    # -- persistence -------------------------------------------------------------------
    def job_dir(self, job_id: str) -> Path:
        return self.workspace / "jobs" / job_id

    def load_existing(self) -> int:
        root = self.workspace / "jobs"
        if not root.is_dir():
            return 0
        loaded = 0
        for meta in root.glob("*/job.json"):
            try:
                job = Job.model_validate_json(meta.read_text(encoding="utf-8"))
            except (OSError, ValidationError):
                continue
            if not job.status.terminal:
                job.status, job.error = JobStatus.FAILED, "Interrupted by server restart"
            self._jobs[job.id] = job
            sources = meta.parent / "work" / "jadx" / "sources"
            if sources.is_dir():
                self._sources[job.id] = sources
            loaded += 1
        return loaded

    def _persist_job(self, job: Job) -> None:
        path = self.job_dir(job.id) / "job.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(job.model_dump_json(indent=2), encoding="utf-8")

    # -- queries -----------------------------------------------------------------------
    def list_jobs(self) -> list[Job]:
        return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)

    def get(self, job_id: str) -> Job:
        try:
            return self._jobs[job_id]
        except KeyError as exc:
            raise JobNotFoundError(f"Job {job_id} not found") from exc

    def report(self, job_id: str) -> AnalysisReport | None:
        self.get(job_id)
        if job_id in self._reports:
            return self._reports[job_id]
        path = self.job_dir(job_id) / "report.json"
        if path.is_file():
            try:
                report = AnalysisReport.model_validate_json(path.read_text(encoding="utf-8"))
            except ValidationError:
                return None
            self._reports[job_id] = report
            return report
        return None

    def sources_dir(self, job_id: str) -> Path | None:
        self.get(job_id)
        return self._sources.get(job_id)

    def bus(self, job_id: str) -> EventBus:
        job = self.get(job_id)
        bus = self._buses.get(job_id)
        if bus is None:
            # Job from a previous run: synthesize a terminal event so SSE clients don't hang.
            bus = EventBus()
            self._buses[job_id] = bus
            terminal = EventType.DONE if job.status is JobStatus.COMPLETED else EventType.ERROR
            bus._seq = 0
            bus._history.append(
                ProgressEvent(seq=1, job_id=job_id, type=terminal, message=job.error or "", progress=1.0)
            )
            bus._seq = 1
            bus.closed = True
        return bus

    # -- commands ----------------------------------------------------------------------
    def new_job_id(self) -> str:
        return secrets.token_hex(6)

    def create(self, job_id: str, upload_path: Path, file_name: str, options: AnalysisOptions) -> Job:
        job = Job(id=job_id, file_name=file_name, options=options)
        self._jobs[job_id] = job
        self._buses[job_id] = EventBus()
        self._persist_job(job)
        self._tasks[job_id] = asyncio.create_task(self._run(job, upload_path), name=f"d3x-job-{job_id}")
        return job

    async def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        task = self._tasks.get(job_id)
        if task and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        return job

    async def delete(self, job_id: str) -> None:
        await self.cancel(job_id)
        self._jobs.pop(job_id, None)
        self._buses.pop(job_id, None)
        self._reports.pop(job_id, None)
        self._sources.pop(job_id, None)
        await asyncio.to_thread(shutil.rmtree, self.job_dir(job_id), True)

    async def shutdown(self) -> None:
        for job_id in list(self._tasks):
            await self.cancel(job_id)

    # -- execution ---------------------------------------------------------------------
    async def _run(self, job: Job, upload_path: Path) -> None:
        bus = self._buses[job.id]

        async def sink(event: ProgressEvent) -> None:
            if event.stage is not None:
                job.stage = event.stage
            if event.progress is not None:
                job.progress = event.progress
            if event.type is EventType.PACKAGE:
                job.package_name = event.message
            elif event.type is EventType.FINDING:
                sev = Severity(event.data["finding"]["severity"])
                job.finding_counts[sev] = job.finding_counts.get(sev, 0) + 1
            job.touch()
            await bus.publish(event)

        try:
            async with self._slots:
                job.status = JobStatus.RUNNING
                job.touch()
                self._persist_job(job)
                report, extraction = await self.orchestrator.run(
                    job.id, upload_path, self.job_dir(job.id) / "work", job.options, sink
                )
            self._reports[job.id] = report
            if extraction.sources_dir:
                self._sources[job.id] = extraction.sources_dir
            await asyncio.to_thread(
                (self.job_dir(job.id) / "report.json").write_text, report.model_dump_json(), "utf-8"
            )
            job.status, job.progress, job.stage = JobStatus.COMPLETED, 1.0, Stage.REPORT
            job.finding_counts = report.counts
            job.touch()
            self._persist_job(job)
            await bus.publish(
                ProgressEvent(
                    job_id=job.id,
                    type=EventType.DONE,
                    stage=Stage.REPORT,
                    progress=1.0,
                    message=f"Analysis complete in {report.duration_s}s",
                    data={"risk_score": report.risk_score, "counts": {k.value: v for k, v in report.counts.items()}},
                )
            )
        except asyncio.CancelledError:
            job.status, job.error = JobStatus.CANCELLED, "Cancelled by user"
            job.touch()
            self._persist_job(job)
            await bus.publish(
                ProgressEvent(
                    job_id=job.id,
                    type=EventType.ERROR,
                    stage=job.stage,
                    message="Cancelled by user",
                    level="warn",
                    data={"code": "cancelled"},
                )
            )
            raise
        except D3xError as exc:
            await self._fail(job, bus, exc.message, exc.code, exc.detail)
        except Exception as exc:
            log.exception("job %s crashed", job.id)
            await self._fail(job, bus, f"Internal error: {exc}", "internal_error", None)
        finally:
            self._tasks.pop(job.id, None)
            with contextlib.suppress(OSError):
                upload_path.unlink(missing_ok=True)  # noqa: ASYNC240 - single cheap syscall

    async def _fail(self, job: Job, bus: EventBus, message: str, code: str, detail: str | None) -> None:
        job.status, job.error = JobStatus.FAILED, message
        job.touch()
        self._persist_job(job)
        await bus.publish(
            ProgressEvent(
                job_id=job.id,
                type=EventType.ERROR,
                stage=job.stage,
                message=message,
                level="error",
                data={"code": code, "detail": detail},
            )
        )


def dump_json(obj: object) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str)
