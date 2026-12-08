"""Ollama native /api/chat adapter: 100% local, offline privacy mode."""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from typing import Any, ClassVar

from d3x_core.adapters.llm.base_http import HTTPLLMProvider, iter_ndjson
from d3x_core.domain.errors import LLMResponseError
from d3x_core.domain.llm import ChatMessage, LLMProviderKind, LLMResponse, StreamChunk, TokenUsage

# Ollama silently truncates prompts longer than its default context (2-4k tokens), cutting off the
# instructions. Size num_ctx to the request, in a few fixed steps so the model is not reloaded every call.
_CTX_STEPS = (8192, 16384, 32768)
_CHARS_PER_TOKEN = 3  # conservative for code


def context_window(messages: Sequence[ChatMessage], max_output: int) -> int:
    needed = sum(len(m.content) for m in messages) // _CHARS_PER_TOKEN + min(max_output, 4096) + 256
    return next((step for step in _CTX_STEPS if step >= needed), _CTX_STEPS[-1])


class OllamaAdapter(HTTPLLMProvider):
    kind: ClassVar[LLMProviderKind] = LLMProviderKind.OLLAMA
    default_base_url: ClassVar[str] = "http://localhost:11434"
    requires_api_key: ClassVar[bool] = False

    @property
    def base_url(self) -> str:
        # Accept an OpenAI-style ".../v1" URL pasted by the user.
        url = super().base_url
        return url[:-3] if url.endswith("/v1") else url

    def headers(self) -> dict[str, str]:
        headers = super().headers()
        if self.api_key:  # reverse-proxied Ollama instances
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _payload(self, messages: Sequence[ChatMessage], *, json_mode: bool, stream: bool) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.model_dump() for m in messages],
            "stream": stream,
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_tokens,
                "num_ctx": context_window(messages, self.config.max_tokens),
            },
        }
        if json_mode:
            payload["format"] = "json"
        return payload

    async def complete(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> LLMResponse:
        data = await self.post_json("/api/chat", self._payload(messages, json_mode=json_mode, stream=False))
        message = data.get("message")
        if not isinstance(message, dict):
            raise LLMResponseError("ollama: response has no message", detail=str(data)[:500])
        return LLMResponse(
            content=message.get("content") or "",
            reasoning=message.get("thinking"),
            model=data.get("model", self.model),
            provider=self.kind,
            finish_reason=data.get("done_reason"),
            usage=TokenUsage(
                input_tokens=int(data.get("prompt_eval_count") or 0),
                output_tokens=int(data.get("eval_count") or 0),
            ),
        )

    async def stream(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> AsyncIterator[StreamChunk]:
        async with self.open_stream("/api/chat", self._payload(messages, json_mode=json_mode, stream=True)) as resp:
            async for event in iter_ndjson(resp):
                if err := event.get("error"):
                    raise LLMResponseError("ollama: stream error", detail=str(err)[:500])
                message = event.get("message") or {}
                if thinking := message.get("thinking"):
                    yield StreamChunk(kind="reasoning", delta=thinking)
                if content := message.get("content"):
                    yield StreamChunk(kind="text", delta=content)
                if event.get("done"):
                    break

    async def list_models(self) -> list[str]:
        data = await self.get_json("/api/tags")
        models = data.get("models", []) if isinstance(data, dict) else []
        return sorted(str(m["name"]) for m in models if isinstance(m, dict) and "name" in m)
