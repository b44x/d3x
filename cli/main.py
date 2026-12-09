"""d3x CLI: ``d3x analyze app.apk`` and friends."""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from pydantic import SecretStr
from rich.table import Table

from cli.display import (
    BANNER,
    PipelineView,
    console,
    render_attack_surface,
    render_counts,
    render_diff_findings,
    render_diff_header,
    render_diff_surface,
    render_findings,
    render_package,
    render_pocs,
    render_summary,
)
from d3x_core import __version__
from d3x_core.adapters.extractors.jadx_adapter import JadxAdapter
from d3x_core.adapters.llm.factory import PROVIDERS, LLMProviderFactory
from d3x_core.config import get_settings
from d3x_core.domain.entities import Severity
from d3x_core.domain.errors import D3xError
from d3x_core.domain.jobs import AnalysisOptions, AnalysisReport
from d3x_core.domain.llm import AnalysisTask, LLMConfig, LLMProviderKind, LLMSettings, TaskRoute
from d3x_core.services.exporters import to_sarif
from d3x_core.services.llm_settings_store import LLMSettingsStore
from d3x_core.services.orchestrator import AnalysisOrchestrator
from d3x_core.services.poc_generator import poc_script
from d3x_core.services.report_diff import diff_reports

app = typer.Typer(
    name="d3x",
    help="Local, AI-driven Android AppSec & reverse-engineering toolkit.",
    no_args_is_help=True,
    rich_markup_mode="rich",
    pretty_exceptions_show_locals=False,
)


def _version(value: bool) -> None:
    if value:
        console.print(f"d3x {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _: Annotated[bool, typer.Option("--version", "-V", callback=_version, is_eager=True, help="Show version.")] = False,
) -> None:
    """d3x: decompile, map the attack surface and hunt vulnerabilities in Android apps."""


def _parse_task_routes(values: list[str]) -> dict[AnalysisTask, TaskRoute]:
    """Parse ``task=provider[:model]`` (e.g. ``code_review=deepseek:deepseek-reasoner``)."""
    routes: dict[AnalysisTask, TaskRoute] = {}
    for raw in values:
        try:
            task_s, _, target = raw.partition("=")
            provider_s, _, model = target.partition(":")
            routes[AnalysisTask(task_s.strip())] = TaskRoute(
                provider=LLMProviderKind(provider_s.strip()), model=model.strip() or None
            )
        except ValueError as exc:
            tasks = ", ".join(t.value for t in AnalysisTask)
            raise typer.BadParameter(f"{raw!r}: expected TASK=PROVIDER[:MODEL] with TASK in {{{tasks}}}") from exc
    return routes


def _effective_llm_settings(
    base: LLMSettings,
    *,
    use_llm: bool | None,
    provider: LLMProviderKind | None,
    model: str | None,
    api_key: str | None,
    base_url: str | None,
    routes: dict[AnalysisTask, TaskRoute],
) -> LLMSettings:
    settings = base.model_copy(deep=True)
    if provider is not None:
        settings.active_provider = provider
        settings.enabled = True
    if routes:
        settings.routing.update(routes)
        settings.enabled = True
    if use_llm is not None:
        settings.enabled = use_llm
    profile = settings.profiles[settings.active_provider]
    if model:
        profile.default_model = model
    if api_key:
        profile.api_key = SecretStr(api_key)
    if base_url:
        profile.base_url = base_url
    return settings


@app.command()
def analyze(
    package: Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True, help=".apk or .xapk file")],
    llm: Annotated[bool | None, typer.Option("--llm/--no-llm", help="Force-enable/disable LLM analysis.")] = None,
    provider: Annotated[LLMProviderKind | None, typer.Option("--provider", "-p", help="Active LLM provider.")] = None,
    model: Annotated[str | None, typer.Option("--model", "-m", help="Model for the active provider.")] = None,
    task_model: Annotated[
        list[str] | None,
        typer.Option(
            "--task",
            "-t",
            help="Per-task routing TASK=PROVIDER[:MODEL], repeatable. "
            "e.g. -t manifest_triage=ollama:qwen2.5-coder:14b -t code_review=deepseek:deepseek-reasoner",
        ),
    ] = None,
    api_key: Annotated[str | None, typer.Option("--api-key", envvar="D3X_API_KEY", help="API key override.")] = None,
    base_url: Annotated[str | None, typer.Option("--base-url", help="Endpoint override for the provider.")] = None,
    decompile: Annotated[
        bool, typer.Option("--decompile/--manifest-only", help="Run JADX source decompilation.")
    ] = True,
    include_libs: Annotated[bool, typer.Option("--include-libs", help="Scan third-party library code.")] = False,
    max_files: Annotated[int | None, typer.Option("--max-files", min=0, help="Max files for LLM review.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Write the full JSON report here.")] = None,
    sarif_out: Annotated[Path | None, typer.Option("--sarif", help="Write a SARIF 2.1.0 report here.")] = None,
    poc_out: Annotated[
        Path | None, typer.Option("--poc-script", help="Write adb PoC commands for exported components here.")
    ] = None,
    min_severity: Annotated[Severity, typer.Option("--min-severity", help="Lowest severity to print.")] = Severity.LOW,
    fail_on: Annotated[Severity | None, typer.Option("--fail-on", help="Exit 2 if any finding >= severity.")] = None,
    workdir: Annotated[Path | None, typer.Option("--workdir", help="Keep decompiled output in this directory.")] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Stream every log line and finding.")] = False,
) -> None:
    """Decompile and audit an Android package end-to-end."""
    console.print(BANNER)
    console.print()
    settings = get_settings()
    settings.ensure_dirs()
    store = LLMSettingsStore(settings.llm_settings_path)
    llm_settings = _effective_llm_settings(
        store.load(),
        use_llm=llm,
        provider=provider,
        model=model,
        api_key=api_key,
        base_url=base_url,
        routes=_parse_task_routes(task_model or []),
    )
    mode = (
        "[green]offline[/]"
        if all((r.provider or llm_settings.active_provider).is_local for r in llm_settings.routing.values())
        else "[yellow]cloud[/]"
    )
    if llm_settings.enabled:
        routes = ", ".join(
            f"{t.value}→{cfg.provider.value}/{cfg.model}"
            for t in AnalysisTask
            if (cfg := llm_settings.resolve(t)) is not None
        )
        console.print(f"[dim]LLM ({mode}[dim]):[/] {routes}")
    else:
        console.print("[dim]LLM disabled: static analysis only (use --provider / --llm to enable)[/]")

    options = AnalysisOptions(
        decompile=decompile, use_llm=llm_settings.enabled, include_libraries=include_libs, max_code_files=max_files
    )
    report = _run_pipeline(package, options, llm_settings, workdir, verbose)

    _print_report(report, min_severity)

    if json_out:
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[dim]JSON report → {json_out}[/]")
    if sarif_out:
        sarif_out.write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")
        console.print(f"[dim]SARIF report → {sarif_out}[/]")
    if poc_out:
        poc_out.write_text(poc_script(report.package, report.pocs), encoding="utf-8")
        poc_out.chmod(0o755)
        console.print(f"[dim]PoC script → {poc_out}[/]")
    if fail_on and any(f.severity.rank >= fail_on.rank for f in report.findings):
        raise typer.Exit(2)


def _run_pipeline(
    package: Path, options: AnalysisOptions, llm_settings: LLMSettings, workdir: Path | None, verbose: bool
) -> AnalysisReport:
    settings = get_settings()
    orchestrator = AnalysisOrchestrator(JadxAdapter(settings), lambda: llm_settings, LLMProviderFactory())
    tmp: Path | None = None
    if workdir is None:
        tmp = Path(tempfile.mkdtemp(prefix="d3x-", dir=settings.workspace))
        workdir = tmp
    try:
        with PipelineView(verbose=verbose) as view:
            report, _ = asyncio.run(orchestrator.run("cli", package.resolve(), workdir, options, view.handle))
    except D3xError as exc:
        console.print(f"\n[bold red]✖ {exc.message}[/]")
        if exc.detail:
            console.print(f"[dim]{exc.detail[-2000:]}[/]")
        raise typer.Exit(1) from exc
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted[/]")
        raise typer.Exit(130) from None
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
    return report


def _load_or_analyze(path: Path, include_libs: bool, verbose: bool) -> AnalysisReport:
    """A saved ``--json`` report is read as is; a package is analyzed without the LLM."""
    if path.suffix.lower() == ".json":
        try:
            return AnalysisReport.model_validate_json(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            console.print(f"[bold red]✖ {path} is not a d3x JSON report[/]")
            raise typer.Exit(1) from exc
    console.print(f"[dim]Analyzing {path.name}…[/]")
    options = AnalysisOptions(decompile=True, use_llm=False, include_libraries=include_libs)
    return _run_pipeline(path, options, LLMSettings(enabled=False), None, verbose)


@app.command()
def diff(
    old: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="Older .apk/.xapk or JSON report")
    ],
    new: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="Newer .apk/.xapk or JSON report")
    ],
    json_out: Annotated[Path | None, typer.Option("--json", help="Write the diff as JSON here.")] = None,
    min_severity: Annotated[Severity, typer.Option("--min-severity", help="Lowest severity to print.")] = Severity.LOW,
    fail_on_new: Annotated[
        Severity | None, typer.Option("--fail-on-new", help="Exit 2 if the newer version adds a finding >= severity.")
    ] = None,
    include_libs: Annotated[bool, typer.Option("--include-libs", help="Scan third-party library code.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Stream every log line.")] = False,
) -> None:
    """Compare two versions of an app: new attack surface, new and fixed findings."""
    console.print(BANNER)
    console.print()
    get_settings().ensure_dirs()
    base = _load_or_analyze(old, include_libs, verbose)
    head = _load_or_analyze(new, include_libs, verbose)
    result = diff_reports(base, head)

    console.print()
    console.print(render_diff_header(result))
    if (surface := render_diff_surface(result)) is not None:
        console.print(surface)
    if (found := render_diff_findings(result, min_severity)) is not None:
        console.print(found)
    if result.empty:
        console.print("[dim]No changes in the manifest or in static findings.[/]")
    if json_out:
        json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[dim]JSON diff → {json_out}[/]")
    if fail_on_new and any(f.severity.rank >= fail_on_new.rank for f in result.new_findings):
        raise typer.Exit(2)


def _print_report(report: AnalysisReport, min_severity: Severity) -> None:
    console.print()
    console.print(render_package(report.package))
    if report.package.exported_components:
        console.print(render_attack_surface(report.package))
    console.print(render_findings(report.findings, min_severity))
    if report.pocs:
        console.print(render_pocs(report.pocs))
    console.print(render_counts(report))
    if panel := render_summary(report):
        console.print(panel)
    for w in report.warnings:
        console.print(f"[yellow]⚠ {w}[/]")


@app.command()
def providers() -> None:
    """List supported LLM providers and their defaults."""
    store = LLMSettingsStore(get_settings().llm_settings_path).load()
    table = Table(title="LLM providers", title_justify="left", header_style="bold grey70")
    for col in ("Provider", "Mode", "Default model", "Base URL", "Key"):
        table.add_column(col)
    for kind, spec in PROVIDERS.items():
        profile = store.profiles.get(kind)
        key = (
            "[green]set[/]"
            if profile and profile.api_key
            else ("[dim]n/a[/]" if not spec.requires_api_key else "[red]missing[/]")
        )
        active = " [cyan]●[/]" if store.active_provider is kind else ""
        table.add_row(
            f"{spec.label}{active}",
            "[green]local[/]" if spec.local else "cloud",
            profile.default_model if profile else spec.default_model,
            (profile.base_url if profile else None) or spec.default_base_url,
            key,
        )
    console.print(table)


@app.command("test-llm")
def test_llm(
    provider: Annotated[LLMProviderKind, typer.Argument(help="Provider to test.")],
    model: Annotated[str | None, typer.Option("--model", "-m")] = None,
    api_key: Annotated[str | None, typer.Option("--api-key", envvar="D3X_API_KEY")] = None,
    base_url: Annotated[str | None, typer.Option("--base-url")] = None,
) -> None:
    """Check connectivity/auth against an LLM provider and list its models."""
    profile = LLMSettingsStore(get_settings().llm_settings_path).load().profiles[provider]
    config = LLMConfig(
        provider=provider,
        model=model or profile.default_model,
        api_key=SecretStr(api_key) if api_key else profile.api_key,
        base_url=base_url or profile.base_url,
        timeout_s=20,
        max_retries=0,
    )

    async def run() -> None:
        async with LLMProviderFactory().create(config) as client:
            health = await client.health_check()
        status = "[green]✔ reachable[/]" if health.ok else "[red]✖ failed[/]"
        console.print(
            f"{status} {provider.value}/{health.model} {f'({health.latency_ms} ms)' if health.latency_ms else ''}"
        )
        if health.detail:
            console.print(f"[yellow]{health.detail}[/]")
        if health.models:
            console.print("[dim]models:[/] " + ", ".join(health.models[:30]))
        if not health.ok:
            raise typer.Exit(1)

    try:
        asyncio.run(run())
    except D3xError as exc:
        console.print(f"[red]✖ {exc.message}[/]")
        raise typer.Exit(1) from exc


@app.command()
def doctor() -> None:
    """Verify the extraction toolchain (Java, JADX, Apktool)."""
    settings = get_settings()
    tools = asyncio.run(JadxAdapter(settings).check_tools())
    table = Table(header_style="bold grey70")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Version / path", style="dim")
    paths = {"jadx": settings.jadx_bin, "apktool": settings.apktool_bin, "java": shutil.which("java")}
    for name, version in tools.items():
        table.add_row(name, "[green]ok[/]" if version else "[red]missing[/]", f"{version or ''} {paths[name] or ''}")
    console.print(table)
    console.print(f"[dim]workspace: {settings.workspace}[/]")
    if not tools["jadx"] and not tools["apktool"]:
        console.print("[red]Install JADX (recommended) or Apktool, or set D3X_JADX_BIN.[/]")
        raise typer.Exit(1)


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Bind address (keep 127.0.0.1 unless behind auth).")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port.")] = 8000,
    reload: Annotated[bool, typer.Option(help="Auto-reload (dev).")] = False,
) -> None:
    """Run the REST/SSE API server."""
    import uvicorn

    if host not in {"127.0.0.1", "localhost", "::1"} and not get_settings().api_token:
        console.print("[yellow]⚠ Binding to a non-loopback address without D3X_API_TOKEN set.[/]")
    uvicorn.run("api.main:app", host=host, port=port, reload=reload, log_level="info")


if __name__ == "__main__":
    sys.exit(app())
