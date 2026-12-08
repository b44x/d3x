"""OpenAI Chat Completions adapter, reused for OpenRouter, LM Studio and custom endpoints."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Sequence
from typing import Any, ClassVar

from d3x_core.adapters.llm.base_http import HTTPLLMProvider, iter_sse_data
from d3x_core.domain.errors import LLMResponseError
from d3x_core.domain.llm import ChatMessage, LLMProviderKind, LLMResponse, StreamChunk, TokenUsage


class OpenAIAdapter(HTTPLLMProvider):
    kind: ClassVar[LLMProviderKind] = LLMProviderKind.OPENAI
    default_base_url: ClassVar[str] = "https://api.openai.com/v1"
    supports_json_mode: ClassVar[bool] = True

    def headers(self) -> dict[str, str]:
        headers = super().headers()
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def json_mode_enabled(self) -> bool:
        return self.supports_json_mode

    def build_payload(self, messages: Sequence[ChatMessage], *, json_mode: bool, stream: bool) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.model_dump() for m in messages],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "stream": stream,
        }
        if json_mode and self.json_mode_enabled():
            payload["response_format"] = {"type": "json_object"}
        if stream:
            payload["stream_options"] = {"include_usage": True}
        return payload

    async def complete(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> LLMResponse:
        data = await self.post_json(
            "/chat/completions", self.build_payload(messages, json_mode=json_mode, stream=False)
        )
        try:
            choice = data["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMResponseError(f"{self.kind.value}: missing choices in response", detail=str(data)[:500]) from exc
        usage = data.get("usage") or {}
        return LLMResponse(
            content=message.get("content") or "",
            reasoning=message.get("reasoning_content") or message.get("reasoning"),
            model=data.get("model", self.model),
            provider=self.kind,
            finish_reason=choice.get("finish_reason"),
            usage=TokenUsage(
                input_tokens=int(usage.get("prompt_tokens") or 0),
                output_tokens=int(usage.get("completion_tokens") or 0),
            ),
        )

    async def stream(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> AsyncIterator[StreamChunk]:
        payload = self.build_payload(messages, json_mode=json_mode, stream=True)
        async with self.open_stream("/chat/completions", payload) as response:
            async for data in iter_sse_data(response):
                if data.strip() == "[DONE]":
                    break
                try:
                    event = json.loads(data)
                except json.JSONDecodeError:
                    continue
                if err := event.get("error"):
                    raise LLMResponseError(f"{self.kind.value}: stream error", detail=str(err)[:500])
                for choice in event.get("choices") or []:
                    delta = choice.get("delta") or {}
                    if reasoning := delta.get("reasoning_content") or delta.get("reasoning"):
                        yield StreamChunk(kind="reasoning", delta=reasoning)
                    if content := delta.get("content"):
                        yield StreamChunk(kind="text", delta=content)

    async def list_models(self) -> list[str]:
        data = await self.get_json("/models")
        items = data.get("data", []) if isinstance(data, dict) else []
        return sorted(str(m["id"]) for m in items if isinstance(m, dict) and "id" in m)


class OpenRouterAdapter(OpenAIAdapter):
    kind: ClassVar[LLMProviderKind] = LLMProviderKind.OPENROUTER
    default_base_url: ClassVar[str] = "https://openrouter.ai/api/v1"

    def headers(self) -> dict[str, str]:
        return {"HTTP-Referer": "https://github.com/b44x/d3x", "X-Title": "d3x", **super().headers()}


class LMStudioAdapter(OpenAIAdapter):
    """LM Studio's local OpenAI-compatible server. Fully offline."""

    kind: ClassVar[LLMProviderKind] = LLMProviderKind.LMSTUDIO
    default_base_url: ClassVar[str] = "http://localhost:1234/v1"
    requires_api_key: ClassVar[bool] = False
    supports_json_mode: ClassVar[bool] = False  # LM Studio only accepts json_schema


class CustomOpenAIAdapter(OpenAIAdapter):
    """Any OpenAI-compatible endpoint (vLLM, llama.cpp server, LiteLLM, Together, Groq...)."""

    kind: ClassVar[LLMProviderKind] = LLMProviderKind.CUSTOM
    default_base_url: ClassVar[str] = "http://localhost:8080/v1"
    requires_api_key: ClassVar[bool] = False
    supports_json_mode: ClassVar[bool] = False
