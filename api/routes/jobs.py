"""Job lifecycle, report, graph, manifest and decompiled-source endpoints."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response, status
from fastapi.responses import PlainTextResponse

from api.deps import ContainerDep
from api.models.schemas import JobOut, SourceFileOut
from d3x_core.domain.diff import ReportDiff
from d3x_core.domain.entities import Finding, Severity
from d3x_core.domain.graph import AttackSurfaceGraph
from d3x_core.domain.jobs import AnalysisReport
from d3x_core.domain.poc import ComponentPoc
from d3x_core.services.poc_generator import poc_script
from d3x_core.services.report_diff import diff_reports

router = APIRouter(prefix="/jobs", tags=["jobs"])

MAX_SOURCE_BYTES = 512 * 1024
_LANG = {".java": "java", ".kt": "kotlin", ".xml": "xml", ".smali": "smali", ".json": "json"}


def _report_or_409(c: ContainerDep, job_id: str) -> AnalysisReport:
    report = c.jobs.report(job_id)
    if report is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Report not available yet; job still running or failed")
    return report


@router.get("", response_model=list[JobOut])
async def list_jobs(c: ContainerDep) -> list[JobOut]:
    return [JobOut.model_validate(j, from_attributes=True) for j in c.jobs.list_jobs()]


@router.get("/{job_id}", response_model=JobOut)
async def get_job(job_id: str, c: ContainerDep) -> JobOut:
    return JobOut.model_validate(c.jobs.get(job_id), from_attributes=True)


@router.post("/{job_id}/cancel", response_model=JobOut)
async def cancel_job(job_id: str, c: ContainerDep) -> JobOut:
    return JobOut.model_validate(await c.jobs.cancel(job_id), from_attributes=True)


@router.delete("/{job_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_job(job_id: str, c: ContainerDep) -> Response:
    c.jobs.get(job_id)
    await c.jobs.delete(job_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{job_id}/report", response_model=AnalysisReport)
async def get_report(job_id: str, c: ContainerDep) -> AnalysisReport:
    report = _report_or_409(c, job_id)
    return report.model_copy(update={"package": report.package.model_copy(update={"manifest_xml": ""})})


@router.get("/{job_id}/diff/{base_id}", response_model=ReportDiff)
async def get_diff(job_id: str, base_id: str, c: ContainerDep) -> ReportDiff:
    """What changed from the older analysis ``base_id`` to this one."""
    if job_id == base_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Pick two different analyses")
    return diff_reports(_report_or_409(c, base_id), _report_or_409(c, job_id))


@router.get("/{job_id}/findings", response_model=list[Finding])
async def get_findings(
    job_id: str,
    c: ContainerDep,
    min_severity: Annotated[Severity, Query()] = Severity.INFO,
) -> list[Finding]:
    return [f for f in _report_or_409(c, job_id).findings if f.severity.rank >= min_severity.rank]


@router.get("/{job_id}/graph", response_model=AttackSurfaceGraph)
async def get_graph(job_id: str, c: ContainerDep) -> AttackSurfaceGraph:
    return _report_or_409(c, job_id).graph


@router.get("/{job_id}/pocs", response_model=list[ComponentPoc])
async def get_pocs(job_id: str, c: ContainerDep) -> list[ComponentPoc]:
    return _report_or_409(c, job_id).pocs


@router.get("/{job_id}/poc.sh", response_class=PlainTextResponse)
async def get_poc_script(job_id: str, c: ContainerDep) -> PlainTextResponse:
    report = _report_or_409(c, job_id)
    name = "d3x-poc-" + re.sub(r"[^A-Za-z0-9._-]", "_", report.package.package_name) + ".sh"
    return PlainTextResponse(
        poc_script(report.package, report.pocs),
        media_type="text/x-shellscript",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/{job_id}/manifest", response_class=PlainTextResponse)
async def get_manifest(job_id: str, c: ContainerDep) -> PlainTextResponse:
    return PlainTextResponse(_report_or_409(c, job_id).package.manifest_xml, media_type="application/xml")


@router.get("/{job_id}/source", response_model=SourceFileOut)
async def get_source(job_id: str, c: ContainerDep, path: Annotated[str, Query(max_length=1024)]) -> SourceFileOut:
    root = c.jobs.sources_dir(job_id)
    if root is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No decompiled sources for this job")
    roots = [root.resolve(), (root.parent / "resources").resolve()]
    candidate: Path | None = None
    for base in roots:
        resolved = (base / path).resolve()
        if not resolved.is_relative_to(base):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Path escapes the job workspace")
        if resolved.is_file():
            candidate = resolved
            break
    if candidate is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Source file not found: {path}")
    data = candidate.read_bytes()
    truncated = len(data) > MAX_SOURCE_BYTES
    return SourceFileOut(
        path=path,
        content=data[:MAX_SOURCE_BYTES].decode("utf-8", errors="replace"),
        language=_LANG.get(Path(path).suffix, "text"),
        truncated=truncated,
    )
