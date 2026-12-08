"""AnalysisOrchestrator: runs the end-to-end pipeline and emits ProgressEvents."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from d3x_core.adapters.llm.factory import LLMProviderFactory
from d3x_core.domain.entities import AIVerdict, AppPackage, Finding, FindingSource, Severity
from d3x_core.domain.errors import D3xError, LLMError
from d3x_core.domain.events import STAGE_ORDER, EventType, ProgressEvent, Stage
from d3x_core.domain.jobs import AnalysisOptions, AnalysisReport
from d3x_core.domain.llm import AnalysisTask, LLMSettings
from d3x_core.ports.extractor import BaseExtractor, ExtractionResult
from d3x_core.ports.llm import BaseLLMProvider
from d3x_core.services.attack_surface import build_attack_surface
from d3x_core.services.llm_analyzer import LLMAnalyzer
from d3x_core.services.poc_generator import build_pocs
from d3x_core.services.security_scanner import scan_manifest, scan_sources, sort_findings
from d3x_core.services.taint import find_flows, flows_to_findings

EventSink = Callable[[ProgressEvent], Awaitable[None]]

STAGE_WEIGHTS: dict[Stage, float] = {
    Stage.INGEST: 0.02,
    Stage.EXTRACT: 0.48,
    Stage.MANIFEST: 0.04,
    Stage.STATIC_SCAN: 0.14,
    Stage.LLM_MANIFEST: 0.10,
    Stage.LLM_CODE: 0.17,
    Stage.REPORT: 0.05,
}


class _Emitter:
    def __init__(self, job_id: str, sink: EventSink) -> None:
        self.job_id = job_id
        self.sink = sink
        self.stage: Stage | None = None
        self.stage_frac = 0.0

    @property
    def overall(self) -> float:
        if self.stage is None:
            return 0.0
        done = sum(STAGE_WEIGHTS[s] for s in STAGE_ORDER[: STAGE_ORDER.index(self.stage)])
        return min(1.0, done + STAGE_WEIGHTS[self.stage] * self.stage_frac)

    async def emit(self, type_: EventType, message: str = "", *, level: str = "info", **data: Any) -> None:
        await self.sink(
            ProgressEvent(
                job_id=self.job_id,
                type=type_,
                stage=self.stage,
                message=message,
                progress=round(self.overall, 4),
                level=level,
                data=data,
            )
        )

    async def begin(self, stage: Stage, message: str) -> None:
        self.stage, self.stage_frac = stage, 0.0
        await self.emit(EventType.STAGE, message, status="started")

    async def end(self, message: str, **data: Any) -> None:
        self.stage_frac = 1.0
        await self.emit(EventType.STAGE, message, status="completed", **data)

    async def skip(self, stage: Stage, reason: str) -> None:
        self.stage, self.stage_frac = stage, 1.0
        await self.emit(EventType.STAGE, reason, status="skipped")

    async def progress(self, message: str, frac: float | None) -> None:
        if frac is not None:
            self.stage_frac = max(0.0, min(1.0, frac))
            await self.emit(EventType.PROGRESS, message)
        else:
            await self.emit(EventType.LOG, message)

    async def log(self, message: str, level: str = "info") -> None:
        await self.emit(EventType.LOG, message, level=level)


class AnalysisOrchestrator:
    def __init__(
        self,
        extractor: BaseExtractor,
        llm_settings: Callable[[], LLMSettings],
        llm_factory: LLMProviderFactory | None = None,
    ) -> None:
        self.extractor = extractor
        self.llm_settings = llm_settings
        self.llm_factory = llm_factory or LLMProviderFactory()

    async def run(
        self,
        job_id: str,
        package_path: Path,
        workdir: Path,
        options: AnalysisOptions,
        sink: EventSink,
    ) -> tuple[AnalysisReport, ExtractionResult]:
        started = time.perf_counter()
        em = _Emitter(job_id, sink)
        warnings: list[str] = []
        findings: list[Finding] = []
        models_used: dict[str, str] = {}

        async def add_findings(new: list[Finding]) -> None:
            for f in new:
                findings.append(f)
                await em.emit(EventType.FINDING, f.title, finding=f.model_dump(mode="json"))

        # 1. ingest ---------------------------------------------------------------------
        await em.begin(Stage.INGEST, f"Validating {package_path.name}")
        tools = await self.extractor.check_tools()
        await em.end(
            "Toolchain: " + ", ".join(f"{k}={'ok' if v else 'missing'}" for k, v in tools.items()), tools=tools
        )

        # 2. extract --------------------------------------------------------------------
        await em.begin(Stage.EXTRACT, "Decoding APK" + (" and decompiling sources" if options.decompile else ""))
        result = await self.extractor.extract(package_path, workdir, decompile=options.decompile, progress=em.progress)
        for w in result.warnings:
            warnings.append(w)
            await em.log(w, "warn")
        await em.end("Extraction complete")

        # 3. manifest -------------------------------------------------------------------
        package = result.package
        await em.begin(Stage.MANIFEST, "Parsing AndroidManifest.xml")
        await em.emit(
            EventType.PACKAGE, package.package_name, package=package.model_dump(mode="json", exclude={"manifest_xml"})
        )
        await em.end(
            f"{len(package.components)} components, {len(package.exported_components)} exported, "
            f"{len(package.uses_permissions)} permissions"
        )

        # 4. static scan ----------------------------------------------------------------
        await em.begin(Stage.STATIC_SCAN, "Running manifest & source rules")
        await add_findings(scan_manifest(package))
        for label, files, root, libs in await asyncio.to_thread(self._collect_scan_sets, result, options):
            await em.progress(f"Scanning {len(files)} {label}", 0.3)
            code_findings, stats = await asyncio.to_thread(scan_sources, files, root, include_libraries=libs)
            await add_findings(code_findings)
            await em.log(
                f"{label}: scanned {stats.files_scanned} files ({stats.files_skipped} library/oversized skipped, "
                f"{stats.hits_suppressed} repeated hits suppressed)"
            )
        if result.sources_dir is not None:
            await em.progress("Tracing data flow from exported entry points", 0.8)
            candidates = result.iter_source_files()
            flows, tstats = await asyncio.to_thread(find_flows, package, result.sources_dir, candidates)
            flow_findings = flows_to_findings(flows)
            # A traced flow says more than a pattern hit on the same line: keep the flow.
            covered = {(f.file, f.line, f.cwe) for f in flow_findings}
            findings[:] = [f for f in findings if (f.file, f.line, f.cwe) not in covered]
            await add_findings(flow_findings)
            await em.log(
                f"data flow: {tstats.flows} flows from attacker-controlled input in {tstats.files} files"
                + (f" ({tstats.errors} files could not be analysed)" if tstats.errors else "")
            )
        await em.end(f"{len(findings)} static findings")

        # 5/6. LLM tasks ----------------------------------------------------------------
        settings = self.llm_settings()
        use_llm = options.use_llm and settings.enabled
        summary: str | None = None

        async with AsyncExitStack() as stack:
            providers: dict[AnalysisTask, BaseLLMProvider] = {}

            def provider_for(task: AnalysisTask) -> BaseLLMProvider | None:
                if not use_llm:
                    return None
                if task in providers:
                    return providers[task]
                config = settings.resolve(task)
                if config is None:
                    return None
                try:
                    provider = self.llm_factory.create(config)
                except LLMError as exc:
                    warnings.append(f"{task.value}: {exc.message}")
                    return None
                providers[task] = provider
                stack.push_async_callback(provider.aclose)
                models_used[task.value] = f"{config.provider.value}/{config.model}"
                return provider

            manifest_llm = provider_for(AnalysisTask.MANIFEST_TRIAGE)
            if manifest_llm is None:
                await em.skip(Stage.LLM_MANIFEST, "LLM manifest triage disabled")
            else:
                await em.begin(Stage.LLM_MANIFEST, f"LLM manifest triage via {models_used['manifest_triage']}")
                try:
                    new = await LLMAnalyzer(manifest_llm).triage_manifest(package, findings)
                    await add_findings(new)
                    await em.end(f"LLM added {len(new)} manifest findings")
                except D3xError as exc:
                    warnings.append(f"LLM manifest triage failed: {exc.message}")
                    await em.log(f"LLM manifest triage failed: {exc.message}", "error")
                    await em.end("LLM manifest triage failed")

            code_llm = provider_for(AnalysisTask.CODE_REVIEW)
            limit = options.max_code_files if options.max_code_files is not None else settings.max_code_files
            if code_llm is None or result.sources_dir is None or limit == 0:
                await em.skip(Stage.LLM_CODE, "LLM code review disabled or no decompiled sources")
            else:
                await self._llm_code_review(
                    em,
                    code_llm,
                    result,
                    package,
                    findings,
                    add_findings,
                    limit,
                    settings.max_concurrency,
                    models_used["code_review"],
                    warnings,
                )

            # 7. report -----------------------------------------------------------------
            await em.begin(Stage.REPORT, "Building attack surface graph & report")
            ordered = sort_findings(findings)
            graph = build_attack_surface(package, ordered)
            pocs = await asyncio.to_thread(build_pocs, package, result.sources_dir)
            summary_llm = provider_for(AnalysisTask.SUMMARY)
            if summary_llm is not None:
                summary = await self._stream_summary(em, summary_llm, package, ordered, warnings)
            if not summary:
                summary = deterministic_summary(package, ordered)

        report = AnalysisReport(
            job_id=job_id,
            package=package,
            findings=ordered,
            graph=graph,
            pocs=pocs,
            summary=summary,
            models_used=models_used,
            duration_s=round(time.perf_counter() - started, 2),
            warnings=warnings,
        )
        await em.end("Report ready", risk_score=report.risk_score)
        return report, result

    # ------------------------------------------------------------------------------------
    @staticmethod
    def _collect_scan_sets(
        result: ExtractionResult, options: AnalysisOptions
    ) -> list[tuple[str, list[Path], Path, bool]]:
        sets: list[tuple[str, list[Path], Path, bool]] = []
        if result.sources_dir is not None:
            files = result.iter_source_files()
            if files:
                sets.append(("decompiled sources", files, result.sources_dir, options.include_libraries))
        if result.resources_dir is not None:
            res = [
                p
                for p in (
                    result.resources_dir / "res" / "values" / "strings.xml",
                    result.resources_dir / "values" / "strings.xml",
                )
                if p.is_file()
            ]
            if res:
                sets.append(("resource files", res, result.resources_dir, True))
        return sets

    async def _llm_code_review(
        self,
        em: _Emitter,
        provider: BaseLLMProvider,
        result: ExtractionResult,
        package: AppPackage,
        findings: list[Finding],
        add_findings: Callable[[list[Finding]], Awaitable[None]],
        limit: int,
        concurrency: int,
        model_label: str,
        warnings: list[str],
    ) -> None:
        assert result.sources_dir is not None
        targets = select_review_targets(result.sources_dir, package, findings, limit)
        await em.begin(Stage.LLM_CODE, f"LLM code review of {len(targets)} files via {model_label}")
        if not targets:
            await em.end("No review targets")
            return
        analyzer = LLMAnalyzer(provider)
        sem = asyncio.Semaphore(concurrency)
        done = 0
        failures = 0
        verdicts: dict[str, tuple[AIVerdict, str]] = {}
        hints_by_file: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            if f.file and f.source is FindingSource.STATIC:
                hints_by_file[f.file].append(f)

        async def review(rel: str) -> None:
            nonlocal done, failures
            async with sem:
                try:
                    review_result = await analyzer.review_code(
                        result.sources_dir / rel,  # type: ignore[operator]
                        rel,
                        hints_by_file[rel],
                        package,
                    )
                    verdicts.update(review_result.verdicts)
                    await add_findings(review_result.findings)
                except D3xError as exc:
                    failures += 1
                    await em.log(f"LLM review failed for {rel}: {exc.message}", "warn")
                done += 1
                await em.progress(f"LLM reviewed {done}/{len(targets)}: {rel}", done / len(targets))

        await asyncio.gather(*(review(rel) for rel in targets))
        applied = apply_verdicts(findings, verdicts)
        if applied:
            fps = sum(1 for v, _ in verdicts.values() if v is AIVerdict.FALSE_POSITIVE)
            await em.log(f"LLM reviewed {applied} static findings ({fps} marked as likely false positives)")
        if failures:
            warnings.append(f"LLM code review failed for {failures}/{len(targets)} files")
        await em.end(f"LLM code review complete ({failures} failures)")

    async def _stream_summary(
        self,
        em: _Emitter,
        provider: BaseLLMProvider,
        package: AppPackage,
        findings: list[Finding],
        warnings: list[str],
    ) -> str | None:
        parts: list[str] = []
        buffer: list[str] = []
        last_flush = time.monotonic()
        try:
            async for delta in LLMAnalyzer(provider).stream_summary(package, findings):
                parts.append(delta)
                buffer.append(delta)
                if time.monotonic() - last_flush > 0.08:
                    await em.emit(EventType.LLM_TOKEN, "", delta="".join(buffer))
                    buffer.clear()
                    last_flush = time.monotonic()
            if buffer:
                await em.emit(EventType.LLM_TOKEN, "", delta="".join(buffer))
        except D3xError as exc:
            warnings.append(f"LLM summary failed: {exc.message}")
            await em.log(f"LLM summary failed: {exc.message}", "warn")
            return None
        return "".join(parts).strip() or None


def apply_verdicts(findings: list[Finding], verdicts: dict[str, tuple[AIVerdict, str]]) -> int:
    """Record LLM verdicts on static findings in place. Likely false positives keep a low weight in the risk score
    instead of disappearing, so a reviewer can still overrule the model."""
    applied = 0
    for i, f in enumerate(findings):
        if (hit := verdicts.get(f.id)) is None:
            continue
        verdict, note = hit
        confidence = f.confidence
        if verdict is AIVerdict.FALSE_POSITIVE:
            confidence = min(confidence, 0.2)
        elif verdict is AIVerdict.CONFIRMED:
            confidence = max(confidence, 0.95)
        findings[i] = f.model_copy(update={"ai_verdict": verdict, "ai_note": note or None, "confidence": confidence})
        applied += 1
    return applied


def select_review_targets(sources_dir: Path, package: AppPackage, findings: list[Finding], limit: int) -> list[str]:
    """Pick the highest-value files for LLM review: static hits first, then exported components."""
    scores: dict[str, float] = defaultdict(float)
    for f in findings:
        if f.file and f.file.endswith((".java", ".kt")) and (sources_dir / f.file).is_file():
            scores[f.file] += 1 + f.severity.rank * 2
    for comp in package.exported_components:
        cls = comp.target_activity or comp.name
        rel = cls.replace(".", "/") + ".java"
        if (sources_dir / rel).is_file():
            scores[rel] += 6 + (4 if comp.deep_links else 0)
    return [p for p, _ in sorted(scores.items(), key=lambda kv: -kv[1])][:limit]


def deterministic_summary(package: AppPackage, findings: list[Finding]) -> str:
    counts = {s: sum(1 for f in findings if f.severity is s) for s in Severity}
    exported = len(package.exported_components)
    top = [f for f in findings if f.severity.rank >= Severity.HIGH.rank][:3]
    lines = [
        f"**{package.package_name}** exposes **{exported}** exported components and requests "
        f"**{len(package.uses_permissions)}** permissions. Static analysis produced "
        f"{counts[Severity.CRITICAL]} critical, {counts[Severity.HIGH]} high, {counts[Severity.MEDIUM]} medium and "
        f"{counts[Severity.LOW]} low findings.",
    ]
    if top:
        lines.append("Top issues: " + "; ".join(f"{f.title}" for f in top) + ".")
    lines.append("Enable an LLM provider for an AI-written attack-path narrative.")
    return " ".join(lines)
