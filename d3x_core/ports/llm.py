"""LLM port: the single interface every model provider adapter implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Sequence
from typing import ClassVar, Self

from pydantic import BaseModel

from d3x_core.domain.llm import ChatMessage, LLMConfig, LLMProviderKind, LLMResponse, StreamChunk


class ProviderHealth(BaseModel):
    ok: bool
    provider: LLMProviderKind
    model: str
    latency_ms: float | None = None
    detail: str | None = None
    models: list[str] = []


class BaseLLMProvider(ABC):
    kind: ClassVar[LLMProviderKind]
    default_base_url: ClassVar[str]
    requires_api_key: ClassVar[bool] = True

    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    @property
    def model(self) -> str:
        return self.config.model

    @property
    def base_url(self) -> str:
        return (self.config.base_url or self.default_base_url).rstrip("/")

    @abstractmethod
    async def complete(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> LLMResponse:
        """Run a non-streaming chat completion."""

    @abstractmethod
    def stream(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> AsyncIterator[StreamChunk]:
        """Stream a chat completion as text/reasoning deltas."""

    @abstractmethod
    async def list_models(self) -> list[str]:
        """List models available on the provider endpoint."""

    @abstractmethod
    async def health_check(self) -> ProviderHealth: ...

    @abstractmethod
    async def aclose(self) -> None: ...

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()
