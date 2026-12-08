"""Orchestrator + API end-to-end with a fake extractor and fake LLM (no JADX/network needed)."""

from __future__ import annotations

import io
import json
import shutil
import zipfile
from collections.abc import AsyncIterator, Sequence
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from d3x_core.adapters.extractors.manifest_parser import parse_manifest
from d3x_core.config import Settings
from d3x_core.domain.events import EventType, ProgressEvent
from d3x_core.domain.jobs import AnalysisOptions
from d3x_core.domain.llm import (
    ChatMessage,
    LLMConfig,
    LLMProviderKind,
    LLMResponse,
    LLMSettings,
    ProviderProfile,
    StreamChunk,
)
from d3x_core.ports.extractor import BaseExtractor, ExtractionResult, ProgressCallback
from d3x_core.ports.llm import BaseLLMProvider, ProviderHealth
from d3x_core.services.job_manager import EventBus
from d3x_core.services.orchestrator import AnalysisOrchestrator

FIXTURES = Path(__file__).parent / "fixtures"


class FakeExtractor(BaseExtractor):
    async def check_tools(self) -> dict[str, str | None]:
        return {"jadx": "fake", "apktool": None, "java": "fake"}

    async def extract(
        self, package_path: Path, workdir: Path, *, decompile: bool = True, progress: ProgressCallback | None = None
    ) -> ExtractionResult:
        if progress:
            await progress("jadx: decompiled 5/10 classes", 0.5)
        sources = workdir / "jadx" / "sources"
        shutil.copytree(FIXTURES / "sources", sources, dirs_exist_ok=True)
        manifest = FIXTURES / "AndroidManifest.xml"
        pkg = parse_manifest(manifest.read_text(), file_name=package_path.name, sha256="f" * 64, size_bytes=10)
        return ExtractionResult(package=pkg, workdir=workdir, manifest_path=manifest, sources_dir=sources)


class FakeLLM(BaseLLMProvider):
    kind = LLMProviderKind.OLLAMA
    default_base_url = "http://fake"

    def __init__(self, config: LLMConfig, client: object = None) -> None:
        super().__init__(config)

    async def complete(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> LLMResponse:
        finding = {
            "title": "Intent redirection via deep link",
            "severity": "high",
            "category": "attack_surface",
            "line": 4,
            "description": "d",
            "recommendation": "r",
            "confidence": 0.8,
        }
        return LLMResponse(content=json.dumps({"findings": [finding]}), model=self.model, provider=self.kind)

    async def stream(self, messages: Sequence[ChatMessage], *, json_mode: bool = False) -> AsyncIterator[StreamChunk]:
        for word in ("Overall ", "risk ", "is high."):
            yield StreamChunk(delta=word)

    async def list_models(self) -> list[str]:
        return [self.model]

    async def health_check(self) -> ProviderHealth:
        return ProviderHealth(ok=True, provider=self.kind, model=self.model)

    async def aclose(self) -> None:
        return None


class FakeFactory:
    def create(self, config: LLMConfig) -> BaseLLMProvider:
        return FakeLLM(config)


def llm_settings() -> LLMSettings:
    return LLMSettings(enabled=True, profiles={LLMProviderKind.OLLAMA: ProviderProfile(default_model="fake")})


async def test_orchestrator_full_run(tmp_path: Path) -> None:
    events: list[ProgressEvent] = []

    async def sink(e: ProgressEvent) -> None:
        events.append(e)

    apk = tmp_path / "vuln.apk"
    apk.write_bytes(b"PK\x03\x04")
    orch = AnalysisOrchestrator(FakeExtractor(), llm_settings, FakeFactory())  # type: ignore[arg-type]
    report, _ = await orch.run("j1", apk, tmp_path / "work", AnalysisOptions(), sink)

    assert report.package.package_name == "com.example.vuln"
    assert any(f.source.value == "llm" for f in report.findings)
    assert any(f.rule_id == "D3X-SRC-005" for f in report.findings)
    assert report.summary == "Overall risk is high."
    assert set(report.models_used) == {"manifest_triage", "code_review", "summary"}
    types = {e.type for e in events}
    assert {EventType.STAGE, EventType.FINDING, EventType.PACKAGE, EventType.LLM_TOKEN} <= types
    progress = [e.progress for e in events if e.progress is not None]
    assert progress == sorted(progress) and progress[-1] == pytest.approx(1.0)
    assert report.graph.nodes and 0 < report.risk_score <= 100


async def test_event_bus_replay_and_resume() -> None:
    bus = EventBus()
    for i in range(3):
        await bus.publish(ProgressEvent(job_id="j", type=EventType.LOG, message=str(i)))
    await bus.publish(ProgressEvent(job_id="j", type=EventType.DONE))
    assert [e.message for e in [e async for e in bus.subscribe()]][:3] == ["0", "1", "2"]
    resumed = [e async for e in bus.subscribe(after_seq=2)]
    assert [e.seq for e in resumed] == [3, 4]


@pytest.fixture
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    from api import deps
    from api.main import create_app

    settings = Settings(
        home=tmp_path,
        workspace=tmp_path / "ws",
        jadx_bin=None,
        apktool_bin=None,
        jadx_threads=1,
        extract_timeout_s=60,
        max_upload_mb=1,
        max_unpacked_mb=10,
        api_token="s3cret",
        cors_origins=(),
    )
    monkeypatch.setattr(deps, "JadxAdapter", lambda _settings: FakeExtractor())
    return TestClient(create_app(settings))


def _apk_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00")
    return buf.getvalue()


def test_api_upload_stream_report(api_client: TestClient) -> None:
    auth = {"Authorization": "Bearer s3cret"}
    with api_client as c:
        assert c.get("/api/v1/jobs").status_code == 401
        assert c.get("/api/v1/health").status_code == 200

        bad = c.post("/api/v1/upload", files={"file": ("x.apk", b"not a zip")}, headers=auth)
        assert bad.status_code == 422 and bad.json()["error"] == "invalid_package"

        r = c.post(
            "/api/v1/upload",
            files={"file": ("../../evil name.apk", _apk_bytes())},
            data={"use_llm": "false"},
            headers=auth,
        )
        assert r.status_code == 202, r.text
        job = r.json()["job"]
        assert job["file_name"] == "evil_name.apk"

        with c.stream("GET", f"/api/v1/jobs/{job['id']}/events?token=s3cret") as s:
            body = "".join(s.iter_text())
        assert "event: package" in body and "event: done" in body

        report = c.get(f"/api/v1/jobs/{job['id']}/report", headers=auth).json()
        assert report["package"]["package_name"] == "com.example.vuln"
        assert report["counts"]["high"] >= 1

        src = c.get(f"/api/v1/jobs/{job['id']}/source", params={"path": "com/example/vuln/NetUtil.java"}, headers=auth)
        assert src.status_code == 200 and "TrustAll" in src.json()["content"]
        escape = c.get(f"/api/v1/jobs/{job['id']}/source", params={"path": "../../job.json"}, headers=auth)
        assert escape.status_code == 400

        settings = c.put(
            "/api/v1/llm/settings",
            headers=auth,
            json={"enabled": True, "profiles": {"deepseek": {"api_key": "sk-1234567890abcd"}}},
        ).json()
        assert settings["profiles"]["deepseek"]["api_key_hint"] == "sk-…abcd"
        assert "1234567890" not in json.dumps(settings)

        assert c.delete(f"/api/v1/jobs/{job['id']}", headers=auth).status_code == 204
        assert c.get(f"/api/v1/jobs/{job['id']}", headers=auth).status_code == 404
