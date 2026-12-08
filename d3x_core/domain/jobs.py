"""Analysis job aggregate and final report."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field, computed_field

from d3x_core.domain.entities import AppPackage, Finding, Severity
from d3x_core.domain.events import Stage
from d3x_core.domain.graph import AttackSurfaceGraph
from d3x_core.domain.poc import ComponentPoc


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def terminal(self) -> bool:
        return self in {JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED}


class AnalysisOptions(BaseModel):
    decompile: bool = Field(default=True, description="Run JADX source decompilation (slower).")
    use_llm: bool = Field(default=True, description="Run LLM tasks if LLM settings are enabled.")
    include_libraries: bool = Field(default=False, description="Scan third-party library code too.")
    max_code_files: int | None = Field(default=None, ge=0, le=500)


def _now() -> datetime:
    return datetime.now(UTC)


class Job(BaseModel):
    id: str
    file_name: str
    status: JobStatus = JobStatus.QUEUED
    stage: Stage | None = None
    progress: float = 0.0
    error: str | None = None
    options: AnalysisOptions = Field(default_factory=AnalysisOptions)
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    package_name: str | None = None
    finding_counts: dict[Severity, int] = Field(default_factory=dict)

    def touch(self) -> None:
        self.updated_at = _now()


class AnalysisReport(BaseModel):
    job_id: str
    package: AppPackage
    findings: list[Finding] = Field(default_factory=list)
    graph: AttackSurfaceGraph = Field(default_factory=AttackSurfaceGraph)
    pocs: list[ComponentPoc] = Field(default_factory=list)
    summary: str | None = None
    models_used: dict[str, str] = Field(default_factory=dict)
    duration_s: float = 0.0
    warnings: list[str] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=_now)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def counts(self) -> dict[Severity, int]:
        out = {s: 0 for s in Severity}
        for f in self.findings:
            out[f.severity] += 1
        return out

    @computed_field  # type: ignore[prop-decorator]
    @property
    def risk_score(self) -> int:
        """0-100 heuristic risk score weighted by severity and saturating."""
        weights = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4, Severity.LOW: 1, Severity.INFO: 0}
        raw = sum(weights[f.severity] * max(f.confidence, 0.25) for f in self.findings)
        return min(100, round(100 * (1 - 0.985**raw)))
