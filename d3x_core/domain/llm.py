"""LLM configuration and message types shared by every provider adapter."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class LLMProviderKind(StrEnum):
    DEEPSEEK = "deepseek"
    OLLAMA = "ollama"
    LMSTUDIO = "lmstudio"
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    OPENROUTER = "openrouter"
    CUSTOM = "custom"

    @property
    def is_local(self) -> bool:
        return self in {LLMProviderKind.OLLAMA, LLMProviderKind.LMSTUDIO}


class AnalysisTask(StrEnum):
    """Units of LLM work. Each can be routed to a different provider/model."""

    MANIFEST_TRIAGE = "manifest_triage"
    CODE_REVIEW = "code_review"
    SUMMARY = "summary"


class LLMConfig(BaseModel):
    """Fully-resolved configuration used to instantiate one provider adapter."""

    model_config = ConfigDict(frozen=True)

    provider: LLMProviderKind
    model: str
    api_key: SecretStr | None = None
    base_url: str | None = None
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=1, le=200_000)
    timeout_s: float = Field(default=120.0, gt=0)
    max_retries: int = Field(default=2, ge=0, le=10)
    extra_headers: dict[str, str] = Field(default_factory=dict)


class ProviderProfile(BaseModel):
    """Persisted per-provider credentials and defaults."""

    api_key: SecretStr | None = None
    base_url: str | None = None
    default_model: str
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=1, le=200_000)
    timeout_s: float = Field(default=120.0, gt=0)


class TaskRoute(BaseModel):
    """Which provider (and optionally which model) handles a given analysis task."""

    enabled: bool = True
    provider: LLMProviderKind | None = Field(default=None, description="None = use the active provider.")
    model: str | None = Field(default=None, description="None = use the provider's default model.")
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)


class LLMSettings(BaseModel):
    enabled: bool = False
    active_provider: LLMProviderKind = LLMProviderKind.OLLAMA
    profiles: dict[LLMProviderKind, ProviderProfile] = Field(default_factory=dict)
    routing: dict[AnalysisTask, TaskRoute] = Field(default_factory=dict)
    max_code_files: int = Field(default=12, ge=0, le=500)
    max_concurrency: int = Field(default=3, ge=1, le=32)

    def resolve(self, task: AnalysisTask) -> LLMConfig | None:
        """Resolve the effective LLMConfig for a task, or None if the task is disabled."""
        if not self.enabled:
            return None
        route = self.routing.get(task, TaskRoute())
        if not route.enabled:
            return None
        kind = route.provider or self.active_provider
        profile = self.profiles.get(kind)
        if profile is None:
            return None
        return LLMConfig(
            provider=kind,
            model=route.model or profile.default_model,
            api_key=profile.api_key,
            base_url=profile.base_url,
            temperature=route.temperature if route.temperature is not None else profile.temperature,
            max_tokens=profile.max_tokens,
            timeout_s=profile.timeout_s,
        )


class ChatMessage(BaseModel):
    model_config = ConfigDict(frozen=True)

    role: Literal["system", "user", "assistant"]
    content: str


class TokenUsage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0


class LLMResponse(BaseModel):
    content: str
    model: str
    provider: LLMProviderKind
    reasoning: str | None = None
    usage: TokenUsage = Field(default_factory=TokenUsage)
    finish_reason: str | None = None


class StreamChunk(BaseModel):
    kind: Literal["text", "reasoning"] = "text"
    delta: str
