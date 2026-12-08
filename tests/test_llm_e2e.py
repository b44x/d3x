"""Full pipeline against a real local Ollama model. Opt-in: set D3X_E2E_OLLAMA_MODEL (e.g. qwen2.5-coder:3b).

Assertions only cover what must hold for any competent model: the pipeline completes without LLM errors,
every AI code finding points at code that really exists, and an unambiguous issue is never dismissed.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from test_pipeline import FIXTURES, FakeExtractor

from d3x_core.domain.entities import AIVerdict, FindingSource, Severity
from d3x_core.domain.events import ProgressEvent
from d3x_core.domain.jobs import AnalysisOptions
from d3x_core.domain.llm import LLMProviderKind, LLMSettings, ProviderProfile
from d3x_core.services.orchestrator import AnalysisOrchestrator

MODEL = os.environ.get("D3X_E2E_OLLAMA_MODEL")
pytestmark = pytest.mark.skipif(not MODEL, reason="set D3X_E2E_OLLAMA_MODEL to run against a local Ollama")


def ollama_settings() -> LLMSettings:
    assert MODEL
    profile = ProviderProfile(
        default_model=MODEL,
        base_url=os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434"),
        timeout_s=900,
    )
    return LLMSettings(enabled=True, active_provider=LLMProviderKind.OLLAMA, profiles={LLMProviderKind.OLLAMA: profile})


async def test_pipeline_with_real_ollama(tmp_path: Path) -> None:
    async def sink(_: ProgressEvent) -> None:
        return None

    apk = tmp_path / "vuln.apk"
    apk.write_bytes(b"PK\x03\x04")
    orch = AnalysisOrchestrator(FakeExtractor(), ollama_settings)
    report, _ = await orch.run("e2e", apk, tmp_path / "work", AnalysisOptions(), sink)

    assert not [w for w in report.warnings if "LLM" in w], report.warnings
    assert report.summary and "Enable an LLM provider" not in report.summary
    assert set(report.models_used) == {"manifest_triage", "code_review", "summary"}

    sources = FIXTURES / "sources"
    for f in report.findings:
        if f.source is FindingSource.LLM and f.file:
            lines = (sources / f.file).read_text().splitlines()
            assert f.line and 1 <= f.line <= len(lines), f
        if f.source is FindingSource.LLM and not f.file:
            assert f.severity.rank <= Severity.MEDIUM.rank and f.confidence <= 0.6, f  # capped hypotheses

    trust_all = next(f for f in report.findings if f.rule_id == "D3X-SRC-005")
    assert trust_all.ai_verdict is not AIVerdict.FALSE_POSITIVE, trust_all.ai_note
    print(
        "\n"
        + "\n".join(f"{f.severity.value:8} {f.rule_id:12} {f.ai_verdict or '':14} {f.title}" for f in report.findings)
    )
    print(report.summary)
