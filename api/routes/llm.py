"""LLM provider catalog, settings (masked) and live connectivity tests."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import SecretStr

from api.deps import ContainerDep
from api.models.schemas import (
    LLMSettingsOut,
    LLMSettingsUpdate,
    ProviderCatalogItem,
    ProviderTestRequest,
    ProviderTestResponse,
    provider_catalog,
)
from d3x_core.domain.errors import LLMError
from d3x_core.domain.llm import LLMConfig

router = APIRouter(prefix="/llm", tags=["llm"])


@router.get("/providers", response_model=list[ProviderCatalogItem])
async def list_providers() -> list[ProviderCatalogItem]:
    return provider_catalog()


@router.get("/settings", response_model=LLMSettingsOut)
async def get_settings(c: ContainerDep) -> LLMSettingsOut:
    return LLMSettingsOut.from_settings(c.llm_store.load())


@router.put("/settings", response_model=LLMSettingsOut)
async def update_settings(body: LLMSettingsUpdate, c: ContainerDep) -> LLMSettingsOut:
    current = c.llm_store.load().model_copy(deep=True)
    if body.enabled is not None:
        current.enabled = body.enabled
    if body.active_provider is not None:
        current.active_provider = body.active_provider
    if body.max_code_files is not None:
        current.max_code_files = body.max_code_files
    if body.max_concurrency is not None:
        current.max_concurrency = body.max_concurrency
    if body.routing is not None:
        current.routing.update(body.routing)
    for kind, patch in body.profiles.items():
        profile = current.profiles[kind]
        if patch.api_key is not None:
            profile.api_key = SecretStr(patch.api_key.strip()) if patch.api_key.strip() else None
        if patch.base_url is not None:
            profile.base_url = patch.base_url.strip() or None
        if patch.default_model:
            profile.default_model = patch.default_model.strip()
        if patch.temperature is not None:
            profile.temperature = patch.temperature
        if patch.max_tokens is not None:
            profile.max_tokens = patch.max_tokens
        if patch.timeout_s is not None:
            profile.timeout_s = patch.timeout_s
    saved = await c.llm_store.save(current)
    return LLMSettingsOut.from_settings(saved)


@router.post("/test", response_model=ProviderTestResponse)
async def test_provider(body: ProviderTestRequest, c: ContainerDep) -> ProviderTestResponse:
    profile = c.llm_store.load().profiles[body.provider]
    key = SecretStr(body.api_key) if body.api_key else profile.api_key
    model = body.model or profile.default_model
    try:
        config = LLMConfig(
            provider=body.provider,
            model=model,
            api_key=key,
            base_url=body.base_url or profile.base_url,
            timeout_s=20,
            max_retries=0,
        )
        async with c.llm_factory.create(config) as provider:
            health = await provider.health_check()
    except LLMError as exc:
        return ProviderTestResponse(
            ok=False, provider=body.provider, model=model, latency_ms=None, detail=exc.message, models=[]
        )
    return ProviderTestResponse(**health.model_dump())
