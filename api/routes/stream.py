"""Server-Sent Events stream of job progress, findings and LLM tokens (resumable via Last-Event-ID)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import StreamingResponse

from api.deps import ContainerDep
from d3x_core.domain.events import ProgressEvent

router = APIRouter(prefix="/jobs", tags=["stream"])

KEEPALIVE_S = 15.0


def format_sse(event: ProgressEvent) -> str:
    payload = event.model_dump_json()
    return f"id: {event.seq}\nevent: {event.type.value}\ndata: {payload}\n\n"


@router.get("/{job_id}/events")
async def stream_events(
    job_id: str,
    request: Request,
    c: ContainerDep,
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    after: Annotated[int | None, Query(ge=0)] = None,
) -> StreamingResponse:
    bus = c.jobs.bus(job_id)
    resume = last_event_id or ""
    start = after if after is not None else (int(resume) if resume.isdigit() else 0)

    async def generate() -> AsyncIterator[str]:
        yield "retry: 3000\n\n"
        queue: asyncio.Queue[str | None] = asyncio.Queue()

        async def pump() -> None:
            try:
                async for event in bus.subscribe(after_seq=start):
                    await queue.put(format_sse(event))
            finally:
                await queue.put(None)

        task = asyncio.create_task(pump())
        try:
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=KEEPALIVE_S)
                except TimeoutError:
                    if await request.is_disconnected():
                        break
                    yield ": keep-alive\n\n"
                    continue
                if item is None:
                    break
                yield item
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )
