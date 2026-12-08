"""FastAPI entry point: ``uvicorn api.main:app`` or ``d3x serve``."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from api.deps import Container, require_token
from api.routes import jobs, llm, stream, system, upload
from d3x_core import __version__
from d3x_core.config import Settings, get_settings
from d3x_core.domain.errors import (
    D3xError,
    InvalidPackageError,
    JobNotFoundError,
    LLMAuthError,
    ToolNotFoundError,
)

log = logging.getLogger("d3x.api")

_STATUS: dict[type[D3xError], int] = {
    InvalidPackageError: 422,
    JobNotFoundError: status.HTTP_404_NOT_FOUND,
    ToolNotFoundError: status.HTTP_503_SERVICE_UNAVAILABLE,
    LLMAuthError: status.HTTP_401_UNAUTHORIZED,
}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        container = Container.build(settings)
        app.state.container = container
        log.info("d3x API ready (workspace=%s)", settings.workspace)
        try:
            yield
        finally:
            await container.jobs.shutdown()

    app = FastAPI(
        title="d3x API",
        version=__version__,
        description="Local AI-driven Android AppSec & reverse engineering platform.",
        lifespan=lifespan,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Last-Event-ID"],
    )

    @app.exception_handler(D3xError)
    async def d3x_error_handler(_: Request, exc: D3xError) -> JSONResponse:
        code = next((v for k, v in _STATUS.items() if isinstance(exc, k)), status.HTTP_400_BAD_REQUEST)
        return JSONResponse(status_code=code, content={"error": exc.code, "message": exc.message, "detail": exc.detail})

    deps = [Depends(require_token)]
    for router in (upload.router, jobs.router, stream.router, llm.router):
        app.include_router(router, prefix="/api/v1", dependencies=deps)
    app.include_router(system.router, prefix="/api/v1")  # unauthenticated liveness/toolchain probe
    return app


app = create_app()
