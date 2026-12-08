"""POST /upload: streamed, size-capped, validated APK/XAPK ingestion that starts a job immediately."""

from __future__ import annotations

import re
from typing import Annotated

import aiofiles
from fastapi import APIRouter, File, Form, UploadFile, status

from api.deps import ContainerDep
from api.models.schemas import JobOut, UploadResponse
from d3x_core.adapters.extractors.package_input import validate_header
from d3x_core.domain.errors import InvalidPackageError
from d3x_core.domain.jobs import AnalysisOptions

router = APIRouter(tags=["upload"])

_CHUNK = 1 << 20
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str | None) -> str:
    base = (name or "upload.apk").replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = _SAFE_NAME.sub("_", base).strip("._") or "upload.apk"
    return cleaned[:128]


@router.post("/upload", response_model=UploadResponse, status_code=status.HTTP_202_ACCEPTED)
async def upload_package(
    c: ContainerDep,
    file: Annotated[UploadFile, File(description=".apk or .xapk")],
    decompile: Annotated[bool, Form()] = True,
    use_llm: Annotated[bool, Form()] = True,
    include_libraries: Annotated[bool, Form()] = False,
) -> UploadResponse:
    name = safe_filename(file.filename)
    job_id = c.jobs.new_job_id()
    dest_dir = c.jobs.job_dir(job_id)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name

    written = 0
    first = True
    try:
        async with aiofiles.open(dest, "wb") as out:
            while chunk := await file.read(_CHUNK):
                if first:
                    validate_header(chunk[:4], name)
                    first = False
                written += len(chunk)
                if written > c.settings.max_upload_bytes:
                    raise InvalidPackageError(f"File exceeds the {c.settings.max_upload_mb} MiB upload limit")
                await out.write(chunk)
        if first:
            raise InvalidPackageError("Empty upload")
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    finally:
        await file.close()

    options = AnalysisOptions(decompile=decompile, use_llm=use_llm, include_libraries=include_libraries)
    job = c.jobs.create(job_id, dest, name, options)
    return UploadResponse(
        job=JobOut.model_validate(job, from_attributes=True),
        events_url=f"/api/v1/jobs/{job.id}/events",
        report_url=f"/api/v1/jobs/{job.id}/report",
    )
