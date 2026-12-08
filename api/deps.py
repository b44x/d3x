"""Application container and FastAPI dependencies."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from d3x_core.adapters.extractors.jadx_adapter import JadxAdapter
from d3x_core.adapters.llm.factory import LLMProviderFactory
from d3x_core.config import Settings
from d3x_core.services.job_manager import JobManager
from d3x_core.services.llm_settings_store import LLMSettingsStore
from d3x_core.services.orchestrator import AnalysisOrchestrator


@dataclass(slots=True)
class Container:
    settings: Settings
    extractor: JadxAdapter
    llm_store: LLMSettingsStore
    llm_factory: LLMProviderFactory
    jobs: JobManager

    @classmethod
    def build(cls, settings: Settings) -> Container:
        settings.ensure_dirs()
        extractor = JadxAdapter(settings)
        store = LLMSettingsStore(settings.llm_settings_path)
        factory = LLMProviderFactory()
        orchestrator = AnalysisOrchestrator(extractor, store.load, factory)
        jobs = JobManager(orchestrator, settings.workspace)
        jobs.load_existing()
        return cls(settings, extractor, store, factory, jobs)


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


ContainerDep = Annotated[Container, Depends(get_container)]

_bearer = HTTPBearer(auto_error=False)


async def require_token(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> None:
    """Optional bearer auth, enabled by setting D3X_API_TOKEN.

    EventSource cannot send headers, so ``?token=`` is accepted as a fallback.
    """
    expected = get_container(request).settings.api_token
    if not expected:
        return
    supplied = credentials.credentials if credentials else request.query_params.get("token", "")
    if not secrets.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Invalid or missing API token", headers={"WWW-Authenticate": "Bearer"}
        )
