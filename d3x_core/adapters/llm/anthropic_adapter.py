"""Anthropic Messages API adapter."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Sequence
from typing import Any, ClassVar

from d3x_core.adapters.llm.base_http import HTTPLLMProvider, iter_sse_data
from d3x_core.domain.errors import LLMResponseError
from d3x_core.domain.llm import ChatMessage, LLMProviderKind, LLMResponse, StreamChunk, TokenUsage

ANTHROPIC_VERSION = "2023-06-01"


class AnthropicAdapter(HTTPLLMProvider):
    kind: ClassVar[LLMProviderKind] = LLMProviderKind.ANTHROPIC
    default_base_url: ClassVar[str] = "https://api.anthropic.com"

    @property
    def base_url(self) -> str:
        url = super().base_url
        return url[:-3] if url.endswith("/v1") else url

    def headers(self) -> dict[str, str]:
        return {**super().headers(), "x-api-key": self.api_key, "anthropic-version": ANTHROPIC_VERSION}

    def _payload(self, messages: Sequence[ChatMessage], *, json_mode: bool, stream: bool) -> dict[str, Any]:
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        if json_mode:
            system = (system + "\n\nRespond with a single valid JSON object and nothing else.").strip()
        turns = [{"role": m.role, "content": m.content} for m in messages if m.role != "system"]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.config.max_tokens,
            "temperature": min(self.config.temperature, 1.0),
            "messages": turns,
            "stream": stream,
        }
        if system:
            payload["system"] = system
        return payload

    async def complete(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> LLMResponse:
        data = await self.post_json("/v1/messages", self._payload(messages, json_mode=json_mode, stream=False))
        blocks = data.get("content")
        if not isinstance(blocks, list):
            raise LLMResponseError("anthropic: response has no content", detail=str(data)[:500])
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        thinking = "".join(b.get("thinking", "") for b in blocks if isinstance(b, dict) and b.get("type") == "thinking")
        usage = data.get("usage") or {}
        return LLMResponse(
            content=text,
            reasoning=thinking or None,
            model=data.get("model", self.model),
            provider=self.kind,
            finish_reason=data.get("stop_reason"),
            usage=TokenUsage(
                input_tokens=int(usage.get("input_tokens") or 0),
                output_tokens=int(usage.get("output_tokens") or 0),
            ),
        )

    async def stream(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> AsyncIterator[StreamChunk]:
        payload = self._payload(messages, json_mode=json_mode, stream=True)
        async with self.open_stream("/v1/messages", payload) as response:
            async for data in iter_sse_data(response):
                try:
                    event = json.loads(data)
                except json.JSONDecodeError:
                    continue
                etype = event.get("type")
                if etype == "error":
                    raise LLMResponseError("anthropic: stream error", detail=str(event.get("error"))[:500])
                if etype == "content_block_delta":
                    delta = event.get("delta") or {}
                    if delta.get("type") == "text_delta" and delta.get("text"):
                        yield StreamChunk(kind="text", delta=delta["text"])
                    elif delta.get("type") == "thinking_delta" and delta.get("thinking"):
                        yield StreamChunk(kind="reasoning", delta=delta["thinking"])
                elif etype == "message_stop":
                    break

    async def list_models(self) -> list[str]:
        data = await self.get_json("/v1/models?limit=100")
        items = data.get("data", []) if isinstance(data, dict) else []
        return sorted(str(m["id"]) for m in items if isinstance(m, dict) and "id" in m)
