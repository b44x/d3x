"""DeepSeek adapter (OpenAI-compatible) with R1 reasoning-model handling."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, ClassVar

from d3x_core.adapters.llm.openai_adapter import OpenAIAdapter
from d3x_core.domain.llm import ChatMessage, LLMProviderKind

# Chat (V3) and reasoner (R1) model names exposed by the DeepSeek API.
DEEPSEEK_CHAT = "deepseek-chat"
DEEPSEEK_REASONER = "deepseek-reasoner"


class DeepSeekAdapter(OpenAIAdapter):
    kind: ClassVar[LLMProviderKind] = LLMProviderKind.DEEPSEEK
    default_base_url: ClassVar[str] = "https://api.deepseek.com"

    @property
    def is_reasoner(self) -> bool:
        name = self.model.lower()
        return "reasoner" in name or "r1" in name

    def json_mode_enabled(self) -> bool:
        return not self.is_reasoner

    def build_payload(self, messages: Sequence[ChatMessage], *, json_mode: bool, stream: bool) -> dict[str, Any]:
        payload = super().build_payload(messages, json_mode=json_mode, stream=stream)
        if self.is_reasoner:
            # R1 ignores sampling params and rejects a trailing assistant prefix.
            payload.pop("temperature", None)
            payload["messages"] = [m for m in payload["messages"] if m["role"] != "assistant"] or payload["messages"]
        return payload
