"""Request/response schemas for the REST API. Secrets never leave the server unmasked."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from d3x_core.adapters.llm.factory import PROVIDERS
from d3x_core.domain.entities import Severity
from d3x_core.domain.events import Stage
from d3x_core.domain.jobs import AnalysisOptions, JobStatus
from d3x_core.domain.llm import AnalysisTask, LLMProviderKind, LLMSettings, ProviderProfile, TaskRoute


class ErrorResponse(BaseModel):
    error: str
    message: str
    detail: str | None = None


class HealthOut(BaseModel):
    status: Literal["ok"] = "ok"
    version: str
    tools: dict[str, str | None]
    llm_enabled: bool
    active_provider: LLMProviderKind


class JobOut(BaseModel):
    id: str
    file_name: str
    status: JobStatus
    stage: Stage | None
    progress: float
    error: str | None
    package_name: str | None
    finding_counts: dict[Severity, int]
    options: AnalysisOptions
    created_at: datetime
    updated_at: datetime


class UploadResponse(BaseModel):
    job: JobOut
    events_url: str
    report_url: str


class SourceFileOut(BaseModel):
    path: str
    content: str
    language: str
    truncated: bool


# -- LLM settings -----------------------------------------------------------------------


def mask_key(value: str | None) -> str | None:
    if not value:
        return None
    if len(value) <= 8:
        return "••••"
    return f"{value[:3]}…{value[-4:]}"


class ProviderProfileOut(BaseModel):
    api_key_set: bool
    api_key_hint: str | None
    base_url: str | None
    default_model: str
    temperature: float
    max_tokens: int
    timeout_s: float

    @classmethod
    def from_profile(cls, p: ProviderProfile) -> ProviderProfileOut:
        key = p.api_key.get_secret_value() if p.api_key else None
        return cls(
            api_key_set=bool(key),
            api_key_hint=mask_key(key),
            base_url=p.base_url,
            default_model=p.default_model,
            temperature=p.temperature,
            max_tokens=p.max_tokens,
            timeout_s=p.timeout_s,
        )


class LLMSettingsOut(BaseModel):
    enabled: bool
    active_provider: LLMProviderKind
    profiles: dict[LLMProviderKind, ProviderProfileOut]
    routing: dict[AnalysisTask, TaskRoute]
    max_code_files: int
    max_concurrency: int

    @classmethod
    def from_settings(cls, s: LLMSettings) -> LLMSettingsOut:
        return cls(
            enabled=s.enabled,
            active_provider=s.active_provider,
            profiles={k: ProviderProfileOut.from_profile(v) for k, v in s.profiles.items()},
            routing=s.routing,
            max_code_files=s.max_code_files,
            max_concurrency=s.max_concurrency,
        )


class ProviderProfileUpdate(BaseModel):
    api_key: str | None = Field(default=None, description="null = keep current, '' = clear, value = set")
    base_url: str | None = None
    default_model: str | None = None
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1, le=200_000)
    timeout_s: float | None = Field(default=None, gt=0, le=3600)


class LLMSettingsUpdate(BaseModel):
    enabled: bool | None = None
    active_provider: LLMProviderKind | None = None
    profiles: dict[LLMProviderKind, ProviderProfileUpdate] = Field(default_factory=dict)
    routing: dict[AnalysisTask, TaskRoute] | None = None
    max_code_files: int | None = Field(default=None, ge=0, le=500)
    max_concurrency: int | None = Field(default=None, ge=1, le=32)


class ProviderCatalogItem(BaseModel):
    kind: LLMProviderKind
    label: str
    description: str
    default_base_url: str
    default_model: str
    suggested_models: list[str]
    requires_api_key: bool
    local: bool


def provider_catalog() -> list[ProviderCatalogItem]:
    return [
        ProviderCatalogItem(
            kind=s.kind,
            label=s.label,
            description=s.description,
            default_base_url=s.default_base_url,
            default_model=s.default_model,
            suggested_models=list(s.suggested_models),
            requires_api_key=s.requires_api_key,
            local=s.local,
        )
        for s in PROVIDERS.values()
    ]


class ProviderTestRequest(BaseModel):
    provider: LLMProviderKind
    model: str | None = None
    api_key: str | None = Field(default=None, description="Optional unsaved key to test; falls back to stored key")
    base_url: str | None = None


class ProviderTestResponse(BaseModel):
    ok: bool
    provider: LLMProviderKind
    model: str
    latency_ms: float | None
    detail: str | None
    models: list[str]
