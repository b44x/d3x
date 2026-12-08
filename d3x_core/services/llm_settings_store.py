"""Persistent, env-seeded LLM settings (stored 0600 under D3X_HOME)."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path

from pydantic import SecretStr, ValidationError

from d3x_core.adapters.llm.factory import PROVIDERS
from d3x_core.domain.llm import AnalysisTask, LLMProviderKind, LLMSettings, ProviderProfile, TaskRoute

_ENV_KEYS: dict[LLMProviderKind, tuple[str, str]] = {
    LLMProviderKind.DEEPSEEK: ("DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL"),
    LLMProviderKind.ANTHROPIC: ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"),
    LLMProviderKind.OPENAI: ("OPENAI_API_KEY", "OPENAI_BASE_URL"),
    LLMProviderKind.OPENROUTER: ("OPENROUTER_API_KEY", "OPENROUTER_BASE_URL"),
    LLMProviderKind.OLLAMA: ("OLLAMA_API_KEY", "OLLAMA_BASE_URL"),
    LLMProviderKind.LMSTUDIO: ("LMSTUDIO_API_KEY", "LMSTUDIO_BASE_URL"),
    LLMProviderKind.CUSTOM: ("D3X_CUSTOM_API_KEY", "D3X_CUSTOM_BASE_URL"),
}


def default_settings() -> LLMSettings:
    profiles: dict[LLMProviderKind, ProviderProfile] = {}
    for kind, spec in PROVIDERS.items():
        key_var, url_var = _ENV_KEYS[kind]
        key = os.environ.get(key_var)
        profiles[kind] = ProviderProfile(
            api_key=SecretStr(key) if key else None,
            base_url=os.environ.get(url_var) or spec.default_base_url,
            default_model=os.environ.get(f"D3X_{kind.value.upper()}_MODEL") or spec.default_model,
            # Local models on CPU can need minutes for one long prompt.
            timeout_s=600.0 if spec.local else 120.0,
        )
    active = os.environ.get("D3X_LLM_PROVIDER")
    settings = LLMSettings(
        enabled=os.environ.get("D3X_LLM_ENABLED", "").lower() in {"1", "true", "yes"},
        active_provider=next((k for k in LLMProviderKind if k.value == active), LLMProviderKind.OLLAMA),
        profiles=profiles,
        routing={task: TaskRoute() for task in AnalysisTask},
    )
    return settings


class LLMSettingsStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = asyncio.Lock()
        self._cache: LLMSettings | None = None

    def load(self) -> LLMSettings:
        if self._cache is not None:
            return self._cache
        base = default_settings()
        if self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                stored = LLMSettings.model_validate(raw)
                # Fill in providers added since the file was written; keep env keys if file has none.
                for kind, profile in base.profiles.items():
                    current = stored.profiles.get(kind)
                    if current is None:
                        stored.profiles[kind] = profile
                    elif current.api_key is None and profile.api_key is not None:
                        current.api_key = profile.api_key
                for task in AnalysisTask:
                    stored.routing.setdefault(task, TaskRoute())
                base = stored
            except (OSError, ValueError, ValidationError):
                pass  # corrupt file: fall back to defaults, next save overwrites it
        self._cache = base
        return base

    async def save(self, settings: LLMSettings) -> LLMSettings:
        async with self._lock:
            await asyncio.to_thread(self._write, settings)
            self._cache = settings
            return settings

    def _write(self, settings: LLMSettings) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = settings.model_dump(mode="json")
        for kind, profile in settings.profiles.items():
            payload["profiles"][kind.value]["api_key"] = profile.api_key.get_secret_value() if profile.api_key else None
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".llm-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
