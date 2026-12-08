"""Shared HTTP plumbing for LLM adapters: retries, error mapping and SSE/NDJSON parsing."""

from __future__ import annotations

import asyncio
import json
import random
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

import httpx

from d3x_core.domain.errors import (
    LLMAuthError,
    LLMError,
    LLMRateLimitError,
    LLMResponseError,
    LLMTimeoutError,
)
from d3x_core.domain.llm import LLMConfig
from d3x_core.ports.llm import BaseLLMProvider, ProviderHealth

_RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}


class HTTPLLMProvider(BaseLLMProvider):
    """Base for providers spoken to over HTTP(S) with httpx."""

    def __init__(self, config: LLMConfig, client: httpx.AsyncClient | None = None) -> None:
        super().__init__(config)
        if self.requires_api_key and not (config.api_key and config.api_key.get_secret_value()):
            raise LLMAuthError(f"{self.kind.value}: API key is required but not configured")
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(config.timeout_s, connect=10.0),
            limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
        )

    # -- hooks -----------------------------------------------------------------
    def headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json", **self.config.extra_headers}

    @property
    def api_key(self) -> str:
        return self.config.api_key.get_secret_value() if self.config.api_key else ""

    # -- transport -------------------------------------------------------------
    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _raise_for_status(self, response: httpx.Response, body: str) -> None:
        status = response.status_code
        snippet = body[:500]
        label = f"{self.kind.value} HTTP {status}"
        if status in (401, 403):
            raise LLMAuthError(f"{label}: authentication failed", detail=snippet)
        if status == 429:
            retry_after = response.headers.get("retry-after")
            raise LLMRateLimitError(
                f"{label}: rate limited",
                retry_after=float(retry_after) if retry_after and retry_after.replace(".", "").isdigit() else None,
                detail=snippet,
            )
        if status == 404:
            raise LLMResponseError(f"{label}: endpoint or model '{self.model}' not found", detail=snippet)
        raise LLMError(f"{label}", detail=snippet)

    async def _backoff(self, attempt: int, exc: Exception) -> None:
        delay = min(30.0, (2**attempt) + random.uniform(0, 0.5))  # noqa: S311 - jitter, not crypto
        if isinstance(exc, LLMRateLimitError) and exc.retry_after:
            delay = min(60.0, exc.retry_after)
        await asyncio.sleep(delay)

    def _is_retryable(self, exc: Exception) -> bool:
        if isinstance(exc, LLMRateLimitError | LLMTimeoutError):
            return True
        if isinstance(exc, LLMAuthError | LLMResponseError):
            return False
        return isinstance(exc, LLMError)

    async def post_json(self, path: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        last: Exception | None = None
        for attempt in range(self.config.max_retries + 1):
            try:
                response = await self._client.post(url, json=payload, headers=self.headers())
                body = response.text
                if response.status_code >= 400:
                    if response.status_code not in _RETRYABLE_STATUS and response.status_code >= 500:
                        raise LLMResponseError(f"{self.kind.value} HTTP {response.status_code}", detail=body[:500])
                    self._raise_for_status(response, body)
                try:
                    data = response.json()
                except json.JSONDecodeError as exc:
                    raise LLMResponseError(f"{self.kind.value}: non-JSON response", detail=body[:500]) from exc
                if not isinstance(data, dict):
                    raise LLMResponseError(f"{self.kind.value}: unexpected response shape")
                return data
            except httpx.TimeoutException as exc:
                last = LLMTimeoutError(f"{self.kind.value}: request timed out after {self.config.timeout_s}s")
                last.__cause__ = exc
            except httpx.TransportError as exc:
                last = LLMError(f"{self.kind.value}: connection failed to {self.base_url}", detail=str(exc))
                last.__cause__ = exc
            except LLMError as exc:
                last = exc
            assert last is not None
            if attempt >= self.config.max_retries or not self._is_retryable(last):
                raise last
            await self._backoff(attempt, last)
        raise last or LLMError("unreachable")

    @asynccontextmanager
    async def open_stream(self, path: str, payload: Mapping[str, Any]) -> AsyncIterator[httpx.Response]:
        url = f"{self.base_url}{path}"
        try:
            async with self._client.stream("POST", url, json=payload, headers=self.headers()) as response:
                if response.status_code >= 400:
                    body = (await response.aread()).decode("utf-8", errors="replace")
                    self._raise_for_status(response, body)
                yield response
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(f"{self.kind.value}: stream timed out") from exc
        except httpx.TransportError as exc:
            raise LLMError(f"{self.kind.value}: connection failed to {self.base_url}", detail=str(exc)) from exc

    async def get_json(self, path: str) -> Any:
        try:
            response = await self._client.get(f"{self.base_url}{path}", headers=self.headers(), timeout=15.0)
        except httpx.TimeoutException as exc:
            raise LLMTimeoutError(f"{self.kind.value}: request timed out") from exc
        except httpx.TransportError as exc:
            raise LLMError(f"{self.kind.value}: connection failed to {self.base_url}", detail=str(exc)) from exc
        if response.status_code >= 400:
            self._raise_for_status(response, response.text)
        return response.json()

    async def health_check(self) -> ProviderHealth:
        started = time.perf_counter()
        try:
            models = await self.list_models()
        except LLMError as exc:
            return ProviderHealth(
                ok=False, provider=self.kind, model=self.model, detail=f"{exc.message} {exc.detail or ''}".strip()
            )
        latency = (time.perf_counter() - started) * 1000
        detail = None
        if models and self.model not in models:
            detail = f"Model '{self.model}' not listed by the endpoint"
        return ProviderHealth(
            ok=True, provider=self.kind, model=self.model, latency_ms=round(latency, 1), detail=detail, models=models
        )


async def iter_sse_data(response: httpx.Response) -> AsyncIterator[str]:
    """Yield the ``data:`` payload of each server-sent event."""
    buffer: list[str] = []
    async for line in response.aiter_lines():
        if line == "":
            if buffer:
                yield "\n".join(buffer)
                buffer.clear()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            buffer.append(line[5:].lstrip())
    if buffer:
        yield "\n".join(buffer)


async def iter_ndjson(response: httpx.Response) -> AsyncIterator[dict[str, Any]]:
    async for line in response.aiter_lines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            yield obj
