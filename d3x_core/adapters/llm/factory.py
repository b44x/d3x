"""Provider registry + factory. Adding a provider = one adapter class + one catalog entry."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from d3x_core.adapters.llm.anthropic_adapter import AnthropicAdapter
from d3x_core.adapters.llm.base_http import HTTPLLMProvider
from d3x_core.adapters.llm.deepseek_adapter import DEEPSEEK_CHAT, DEEPSEEK_REASONER, DeepSeekAdapter
from d3x_core.adapters.llm.ollama_adapter import OllamaAdapter
from d3x_core.adapters.llm.openai_adapter import (
    CustomOpenAIAdapter,
    LMStudioAdapter,
    OpenAIAdapter,
    OpenRouterAdapter,
)
from d3x_core.domain.errors import LLMError
from d3x_core.domain.llm import LLMConfig, LLMProviderKind
from d3x_core.ports.llm import BaseLLMProvider


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    kind: LLMProviderKind
    label: str
    adapter: type[HTTPLLMProvider]
    default_model: str
    suggested_models: tuple[str, ...]
    description: str

    @property
    def default_base_url(self) -> str:
        return self.adapter.default_base_url

    @property
    def requires_api_key(self) -> bool:
        return self.adapter.requires_api_key

    @property
    def local(self) -> bool:
        return self.kind.is_local


PROVIDERS: dict[LLMProviderKind, ProviderSpec] = {
    spec.kind: spec
    for spec in (
        ProviderSpec(
            LLMProviderKind.OLLAMA,
            "Ollama",
            OllamaAdapter,
            "qwen2.5-coder:14b",
            ("qwen2.5-coder:14b", "qwen2.5-coder:7b", "deepseek-r1:14b", "llama3.1:8b"),
            "Offline local inference. Code never leaves the machine.",
        ),
        ProviderSpec(
            LLMProviderKind.LMSTUDIO,
            "LM Studio",
            LMStudioAdapter,
            "local-model",
            ("local-model",),
            "Offline local inference via LM Studio's OpenAI-compatible server.",
        ),
        ProviderSpec(
            LLMProviderKind.DEEPSEEK,
            "DeepSeek",
            DeepSeekAdapter,
            DEEPSEEK_CHAT,
            (DEEPSEEK_CHAT, DEEPSEEK_REASONER),
            "DeepSeek-V3 (chat) and DeepSeek-R1 (reasoner) for deep code logic.",
        ),
        ProviderSpec(
            LLMProviderKind.ANTHROPIC,
            "Anthropic",
            AnthropicAdapter,
            "claude-sonnet-4-5",
            ("claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"),
            "Claude models via the Anthropic Messages API.",
        ),
        ProviderSpec(
            LLMProviderKind.OPENAI,
            "OpenAI",
            OpenAIAdapter,
            "gpt-4.1-mini",
            ("gpt-4.1", "gpt-4.1-mini", "o4-mini"),
            "OpenAI Chat Completions API.",
        ),
        ProviderSpec(
            LLMProviderKind.OPENROUTER,
            "OpenRouter",
            OpenRouterAdapter,
            "deepseek/deepseek-r1",
            ("deepseek/deepseek-r1", "deepseek/deepseek-chat", "anthropic/claude-sonnet-4.5"),
            "One key, hundreds of hosted models.",
        ),
        ProviderSpec(
            LLMProviderKind.CUSTOM,
            "Custom (OpenAI-compatible)",
            CustomOpenAIAdapter,
            "default",
            (),
            "vLLM, llama.cpp, LiteLLM or any OpenAI-compatible base URL.",
        ),
    )
}


class LLMProviderFactory:
    """Builds provider adapters from resolved configs, optionally sharing one HTTP client."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client

    @staticmethod
    def spec(kind: LLMProviderKind) -> ProviderSpec:
        try:
            return PROVIDERS[kind]
        except KeyError as exc:
            raise LLMError(f"Unknown LLM provider: {kind}") from exc

    def create(self, config: LLMConfig) -> BaseLLMProvider:
        return self.spec(config.provider).adapter(config, client=self._client)
