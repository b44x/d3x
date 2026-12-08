"""Progress events emitted by the analysis pipeline (consumed by SSE and the CLI)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Stage(StrEnum):
    INGEST = "ingest"
    EXTRACT = "extract"
    MANIFEST = "manifest"
    STATIC_SCAN = "static_scan"
    LLM_MANIFEST = "llm_manifest"
    LLM_CODE = "llm_code"
    REPORT = "report"


STAGE_ORDER: tuple[Stage, ...] = tuple(Stage)


class EventType(StrEnum):
    STAGE = "stage"  # a stage started/finished
    LOG = "log"  # free-form log line
    PROGRESS = "progress"  # numeric progress update
    FINDING = "finding"  # a new finding was produced
    PACKAGE = "package"  # AppPackage metadata is available
    LLM_TOKEN = "llm_token"  # noqa: S105  # streamed LLM output (summary)
    DONE = "done"  # terminal: success
    ERROR = "error"  # terminal: failure


class ProgressEvent(BaseModel):
    seq: int = 0
    job_id: str
    type: EventType
    stage: Stage | None = None
    message: str = ""
    progress: float | None = Field(default=None, ge=0.0, le=1.0)
    level: str = "info"
    data: dict[str, Any] = Field(default_factory=dict)
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def terminal(self) -> bool:
        return self.type in {EventType.DONE, EventType.ERROR}
