from __future__ import annotations

import json

import httpx
import pytest
from pydantic import SecretStr

from d3x_core.adapters.llm.anthropic_adapter import AnthropicAdapter
from d3x_core.adapters.llm.deepseek_adapter import DeepSeekAdapter
from d3x_core.adapters.llm.factory import PROVIDERS, LLMProviderFactory
from d3x_core.adapters.llm.ollama_adapter import OllamaAdapter, context_window
from d3x_core.adapters.llm.openai_adapter import OpenAIAdapter
from d3x_core.domain.entities import Finding, FindingSource, Severity
from d3x_core.domain.errors import LLMAuthError, LLMRateLimitError, LLMResponseError
from d3x_core.domain.llm import (
    AnalysisTask,
    ChatMessage,
    LLMConfig,
    LLMProviderKind,
    LLMSettings,
    ProviderProfile,
    TaskRoute,
)
from d3x_core.services.llm_analyzer import extract_json, filter_manifest_findings, ground_findings, parse_findings

MSGS = [ChatMessage(role="system", content="sys"), ChatMessage(role="user", content="hi")]


def cfg(kind: LLMProviderKind, model: str = "m", key: str | None = "k", retries: int = 0) -> LLMConfig:
    return LLMConfig(provider=kind, model=model, api_key=SecretStr(key) if key else None, max_retries=retries)


def client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# -- JSON extraction -----------------------------------------------------------------


def test_extract_json_handles_reasoning_and_fences() -> None:
    text = '<think>{"not": "this"}</think>Sure!\n```json\n{"findings": [{"title": "x}y", "severity": "high"}]}\n```'
    assert extract_json(text)["findings"][0]["title"] == "x}y"


def test_extract_json_raises() -> None:
    with pytest.raises(LLMResponseError):
        extract_json("no json here")


def test_parse_findings_normalizes() -> None:
    text = json.dumps(
        {
            "findings": [
                {
                    "title": "Intent redirection in Router",
                    "severity": "Crit",
                    "category": "bogus",
                    "line": "12",
                    "confidence": 7,
                    "component": "null",
                },
                {"title": "x"},  # too short -> dropped
                "garbage",
            ]
        }
    )
    [f] = parse_findings(text, rule_id="D3X-LLM-SRC", model="m", file="a/B.java")
    assert f.severity is Severity.CRITICAL
    assert f.line == 12 and f.confidence == 1.0 and f.component is None
    assert f.source is FindingSource.LLM and f.file == "a/B.java"


# -- settings routing ----------------------------------------------------------------


def test_settings_resolve_per_task_routing() -> None:
    settings = LLMSettings(
        enabled=True,
        active_provider=LLMProviderKind.OLLAMA,
        profiles={
            LLMProviderKind.OLLAMA: ProviderProfile(default_model="qwen"),
            LLMProviderKind.DEEPSEEK: ProviderProfile(default_model="deepseek-chat", api_key=SecretStr("k")),
        },
        routing={
            AnalysisTask.CODE_REVIEW: TaskRoute(provider=LLMProviderKind.DEEPSEEK, model="deepseek-reasoner"),
            AnalysisTask.SUMMARY: TaskRoute(enabled=False),
        },
    )
    assert settings.resolve(AnalysisTask.MANIFEST_TRIAGE).model == "qwen"
    code = settings.resolve(AnalysisTask.CODE_REVIEW)
    assert (code.provider, code.model) == (LLMProviderKind.DEEPSEEK, "deepseek-reasoner")
    assert settings.resolve(AnalysisTask.SUMMARY) is None
    settings.enabled = False
    assert settings.resolve(AnalysisTask.MANIFEST_TRIAGE) is None


def test_factory_covers_every_provider() -> None:
    assert set(PROVIDERS) == set(LLMProviderKind)
    factory = LLMProviderFactory()
    for kind in LLMProviderKind:
        assert factory.create(cfg(kind)).kind is kind


def test_missing_key_rejected() -> None:
    with pytest.raises(LLMAuthError):
        DeepSeekAdapter(cfg(LLMProviderKind.DEEPSEEK, key=None))


# -- adapters over a mocked transport -----------------------------------------------


async def test_openai_complete_and_json_mode() -> None:
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        seen["auth"] = request.headers["authorization"]
        return httpx.Response(
            200,
            json={
                "model": "m",
                "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1},
            },
        )

    async with OpenAIAdapter(cfg(LLMProviderKind.OPENAI), client=client(handler)) as llm:
        resp = await llm.complete(MSGS, json_mode=True)
    assert resp.content == "ok" and resp.usage.input_tokens == 3
    assert seen["response_format"] == {"type": "json_object"} and seen["auth"] == "Bearer k"


async def test_deepseek_reasoner_payload_and_stream() -> None:
    body: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body.update(json.loads(request.content))
        sse = (
            'data: {"choices":[{"delta":{"reasoning_content":"think"}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})

    llm = DeepSeekAdapter(cfg(LLMProviderKind.DEEPSEEK, model="deepseek-reasoner"), client=client(handler))
    chunks = [c async for c in llm.stream(MSGS, json_mode=True)]
    assert "temperature" not in body and "response_format" not in body
    assert [c.kind for c in chunks] == ["reasoning", "text", "text"]
    assert "".join(c.delta for c in chunks if c.kind == "text") == "Hello"


async def test_anthropic_system_and_stream() -> None:
    body: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body.update(json.loads(request.content))
        assert request.headers["x-api-key"] == "k"
        assert request.url.path == "/v1/messages"
        sse = (
            "event: content_block_delta\n"
            'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"A"}}\n\n'
            'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        return httpx.Response(200, text=sse)

    llm = AnthropicAdapter(cfg(LLMProviderKind.ANTHROPIC), client=client(handler))
    chunks = [c.delta async for c in llm.stream(MSGS)]
    assert chunks == ["A"]
    assert body["system"] == "sys" and body["messages"] == [{"role": "user", "content": "hi"}]


async def test_ollama_ndjson_stream_and_models() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "m"}, {"name": "qwen"}]})
        lines = [{"message": {"content": "a"}}, {"message": {"content": "b"}}, {"done": True}]
        return httpx.Response(200, text="\n".join(json.dumps(x) for x in lines))

    llm = OllamaAdapter(cfg(LLMProviderKind.OLLAMA, key=None), client=client(handler))
    assert "".join([c.delta async for c in llm.stream(MSGS)]) == "ab"
    health = await llm.health_check()
    assert health.ok and health.models == ["m", "qwen"] and health.detail is None


async def test_error_mapping_and_retry() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "0"}, text="slow down")
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    llm = OpenAIAdapter(cfg(LLMProviderKind.OPENAI, retries=2), client=client(handler))
    assert (await llm.complete(MSGS)).content == "ok" and calls["n"] == 2

    no_retry = OpenAIAdapter(cfg(LLMProviderKind.OPENAI), client=client(lambda r: httpx.Response(429)))
    with pytest.raises(LLMRateLimitError):
        await no_retry.complete(MSGS)
    bad_key = OpenAIAdapter(cfg(LLMProviderKind.OPENAI, retries=3), client=client(lambda r: httpx.Response(401)))
    with pytest.raises(LLMAuthError):
        await bad_key.complete(MSGS)


def _f(title: str, **kw: object) -> Finding:
    base: dict[str, object] = {"rule_id": "R", "severity": Severity.HIGH, "category": "code", "description": ""}
    return Finding.model_validate(base | {"title": title} | kw)


def test_ollama_context_window_fits_prompt() -> None:
    small = [ChatMessage(role="user", content="x" * 1_000)]
    large = [ChatMessage(role="user", content="x" * 30_000)]
    assert context_window(small, 4096) == 8192
    assert context_window(large, 4096) == 16384
    assert context_window([ChatMessage(role="user", content="x" * 500_000)], 4096) == 32768


def test_ground_findings_drops_invented_code_and_snaps_lines() -> None:
    code = 'class A {\n  void a(Intent i) {\n    web.loadUrl(i.getStringExtra("u"));\n  }\n}\n'
    real = _f("WebView loads extra", line=40, evidence='    3 web.loadUrl(i.getStringExtra("u"));')
    echo = _f("Same line, other category", severity=Severity.LOW, evidence='web.loadUrl(i.getStringExtra("u"));')
    fake = _f("Invented", evidence="Runtime.getRuntime().exec(cmd);")
    bare = _f("No evidence")
    kept = ground_findings([echo, fake, real, bare], code)
    assert [(f.title, f.line) for f in kept] == [("WebView loads extra", 3)]


def test_manifest_findings_deduplicated_and_capped() -> None:
    static = [
        _f("Exported activity without permission: Deep", component="com.x.Deep", severity=Severity.LOW),
        _f("Weak custom permission 'INTERNAL'", severity=Severity.MEDIUM),
    ]
    llm = [
        _f("Weak Custom Permission 'INTERNAL'", component="com.x", source=FindingSource.LLM),
        _f("Unprotected exported activity without permission", component="Deep", source=FindingSource.LLM),
        _f("Intent redirection via deep link", component="com.x.Deep", source=FindingSource.LLM, confidence=0.9),
    ]
    [kept] = filter_manifest_findings(llm, static)
    assert kept.title == "Intent redirection via deep link"
    assert kept.severity is Severity.MEDIUM and kept.confidence == 0.6
