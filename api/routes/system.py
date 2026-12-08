"""Health and toolchain diagnostics."""

from __future__ import annotations

from fastapi import APIRouter

from api.deps import ContainerDep
from api.models.schemas import HealthOut
from d3x_core import __version__

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthOut)
async def health(c: ContainerDep) -> HealthOut:
    llm = c.llm_store.load()
    return HealthOut(
        version=__version__,
        tools=await c.extractor.check_tools(),
        llm_enabled=llm.enabled,
        active_provider=llm.active_provider,
    )
