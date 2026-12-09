"""Rich terminal rendering: live pipeline progress, package card, findings tables."""

from __future__ import annotations

from rich import box
from rich.console import Console, Group
from rich.markdown import Markdown
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskID, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

from d3x_core.domain.diff import Change, ReportDiff
from d3x_core.domain.entities import AIVerdict, AppPackage, Finding, Severity
from d3x_core.domain.events import EventType, ProgressEvent, Stage
from d3x_core.domain.jobs import AnalysisReport
from d3x_core.domain.poc import ComponentPoc

console = Console(highlight=False)

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red3",
    Severity.HIGH: "bold red1",
    Severity.MEDIUM: "bold dark_orange",
    Severity.LOW: "bold gold1",
    Severity.INFO: "bold cyan",
}

STAGE_LABEL: dict[Stage, str] = {
    Stage.INGEST: "Ingest & toolchain",
    Stage.EXTRACT: "JADX extraction",
    Stage.MANIFEST: "Manifest parsing",
    Stage.STATIC_SCAN: "Static rules",
    Stage.LLM_MANIFEST: "LLM manifest triage",
    Stage.LLM_CODE: "LLM code review",
    Stage.REPORT: "Report & attack graph",
}

_LOGO = "\n".join(
    (
        r"     _ _____",
        r"  __| |___ /_  __",
        r" / _` | |_ \ \/ /",
        r"| (_| |___) >  <",
        r" \__,_|____/_/\_\ ",
    )
)
BANNER = Text.assemble((_LOGO, "bold cyan"), ("  Android AppSec & RE · AI-driven · local-first", "dim"))


def severity_badge(sev: Severity) -> Text:
    return Text(f" {sev.value.upper():<8}", style=SEVERITY_STYLE[sev])


class PipelineView:
    """Translates ProgressEvents into a Rich multi-task progress display."""

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose
        self.progress = Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold]{task.description:<24}"),
            BarColumn(bar_width=32, complete_style="cyan", finished_style="green"),
            TextColumn("[dim]{task.fields[status]}", justify="left"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        )
        self.tasks: dict[Stage, TaskID] = {}
        self.counts: dict[Severity, int] = dict.fromkeys(Severity, 0)

    def __enter__(self) -> PipelineView:
        self.progress.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.progress.stop()

    def _task(self, stage: Stage) -> TaskID:
        if stage not in self.tasks:
            self.tasks[stage] = self.progress.add_task(STAGE_LABEL[stage], total=1.0, status="")
        return self.tasks[stage]

    async def handle(self, event: ProgressEvent) -> None:
        stage = event.stage
        if event.type is EventType.STAGE and stage is not None:
            task = self._task(stage)
            status = event.data.get("status")
            if status == "started":
                self.progress.update(task, completed=0, status=event.message[:60])
            elif status == "skipped":
                self.progress.update(task, completed=1.0, status=f"[dim]skipped · {event.message[:50]}")
            else:
                self.progress.update(task, completed=1.0, status=f"[green]{event.message[:60]}")
        elif event.type is EventType.PROGRESS and stage is not None:
            task = self._task(stage)
            frac = self._stage_fraction(event)
            self.progress.update(task, completed=frac, status=event.message[:60])
        elif event.type is EventType.FINDING:
            sev = Severity(event.data["finding"]["severity"])
            self.counts[sev] += 1
            if self.verbose or sev.rank >= Severity.HIGH.rank:
                self.progress.console.print(Text.assemble(severity_badge(sev), " ", event.message))
        elif event.type is EventType.LOG and (self.verbose or event.level in {"warn", "error"}):
            style = {"warn": "yellow", "error": "red"}.get(event.level, "dim")
            self.progress.console.print(f"[{style}]  › {event.message}[/]")

    @staticmethod
    def _stage_fraction(event: ProgressEvent) -> float:
        msg = event.message
        # Messages like "jadx: decompiled 120/500 classes" or "LLM reviewed 3/12".
        for token in msg.split():
            if "/" in token:
                a, _, b = token.partition("/")
                if a.isdigit() and b.rstrip(":").isdigit() and int(b.rstrip(":")) > 0:
                    return int(a) / int(b.rstrip(":"))
        return 0.5


def _flag(value: bool | None) -> str:
    """Render a risky boolean flag: True is bad."""
    if value is None:
        return "[dim]default[/]"
    return "[red]yes[/]" if value else "[green]no[/]"


def render_package(pkg: AppPackage) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim")
    grid.add_column()
    rows = [
        ("Package", f"[bold]{pkg.package_name}[/]"),
        ("Version", f"{pkg.version_name or '?'} ({pkg.version_code or '?'})"),
        ("SDK", f"min {pkg.min_sdk or '?'} · target {pkg.target_sdk or '?'}"),
        ("SHA-256", f"[dim]{pkg.sha256}[/]"),
        ("Debuggable", _flag(pkg.debuggable)),
        ("allowBackup", _flag(pkg.allow_backup)),
        ("Cleartext", _flag(pkg.uses_cleartext_traffic)),
        ("Components", f"{len(pkg.components)} total · [bold dark_orange]{len(pkg.exported_components)}[/] exported"),
        (
            "Permissions",
            f"{len(pkg.uses_permissions)} requested · {sum(p.dangerous for p in pkg.uses_permissions)} dangerous",
        ),
    ]
    for k, v in rows:
        grid.add_row(k, v)
    return Panel(grid, title="[bold]Package[/]", border_style="grey35", box=box.ROUNDED)


_VERDICT_TAG = {
    AIVerdict.CONFIRMED: "[red]AI✓[/]",
    AIVerdict.FALSE_POSITIVE: "[green]FP?[/]",
    AIVerdict.UNCERTAIN: "[dim]AI?[/]",
}


def _source_tag(f: Finding) -> str:
    if f.source.value == "llm":
        return "AI"
    return _VERDICT_TAG[f.ai_verdict] if f.ai_verdict else ""


def render_findings(findings: list[Finding], min_severity: Severity = Severity.INFO, limit: int = 60) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold grey70", expand=True, show_lines=False)
    table.add_column("Severity", no_wrap=True, width=10)
    table.add_column("Rule", style="dim", no_wrap=True)
    table.add_column("Finding", ratio=3)
    table.add_column("Location", ratio=2, style="cyan")
    table.add_column("Src", no_wrap=True, style="dim")
    shown = [f for f in findings if f.severity.rank >= min_severity.rank]
    for f in shown[:limit]:
        loc = f"{f.file}:{f.line}" if f.file else (f.component or "manifest")
        title = Text(f.title)
        if f.cwe:
            title.append(f"  {f.cwe}", style="dim")
        if f.ai_verdict is AIVerdict.FALSE_POSITIVE:
            title.stylize("dim")
        table.add_row(severity_badge(f.severity), f.rule_id, title, loc, _source_tag(f))
    if len(shown) > limit:
        table.caption = f"… {len(shown) - limit} more (use --json for the full report)"
    return table


def render_counts(report: AnalysisReport) -> Panel:
    parts: list[Text] = []
    for sev in Severity:
        parts.append(
            Text.assemble((f" {sev.value.upper()} ", SEVERITY_STYLE[sev]), (f" {report.counts[sev]}  ", "bold"))
        )
    score = report.risk_score
    color = "green" if score < 30 else "dark_orange" if score < 65 else "red1"
    header = Text.assemble(
        ("Risk score ", "dim"), (f"{score}/100", f"bold {color}"), ("   ·   ", "dim"), (f"{report.duration_s}s", "dim")
    )
    return Panel(
        Group(header, Text(""), Text.assemble(*parts)), title="[bold]Results[/]", border_style="grey35", box=box.ROUNDED
    )


def render_summary(report: AnalysisReport) -> Panel | None:
    if not report.summary:
        return None
    subtitle = ", ".join(f"{k}: {v}" for k, v in report.models_used.items()) or "deterministic"
    return Panel(
        Markdown(report.summary),
        title="[bold]Executive summary[/]",
        subtitle=f"[dim]{subtitle}",
        border_style="cyan",
        box=box.ROUNDED,
    )


def render_attack_surface(pkg: AppPackage) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        header_style="bold grey70",
        expand=True,
        title="Exported attack surface",
        title_style="bold",
        title_justify="left",
    )
    table.add_column("Type", style="magenta", no_wrap=True)
    table.add_column("Component")
    table.add_column("Permission", style="dim")
    table.add_column("Entry points", style="cyan")
    for c in sorted(pkg.exported_components, key=lambda c: (c.type.value, c.name)):
        entries = c.deep_links or [a.rsplit(".", 1)[-1] for a in c.actions] or list(c.authorities)
        table.add_row(c.type.value, c.name, c.permission or "[red]none[/]", ", ".join(entries[:4]))
    return table


def render_pocs(pocs: list[ComponentPoc], limit: int = 6) -> Panel:
    """First command for each unguarded component; the full set goes to --poc-script / --json."""
    open_pocs = [p for p in pocs if not p.guarded and p.commands]
    body = Text()
    for poc in open_pocs[:limit]:
        body.append(f"# {poc.type.value} {poc.component.rsplit('.', 1)[-1]}", style="dim")
        if poc.extras:
            body.append(f"  extras: {', '.join(e.key for e in poc.extras[:5])}", style="dim")
        body.append("\n")
        body.append(poc.commands[0].command + "\n", style="cyan")
    total = sum(len(p.commands) for p in pocs)
    more = f"{total} commands for {len(pocs)} components · full set: --poc-script poc.sh"
    if not open_pocs:
        body.append("All exported components are guarded by signature-level permissions.\n", style="dim")
    return Panel(body, title="[bold]PoC[/]", subtitle=f"[dim]{more}[/]", border_style="grey35", box=box.ROUNDED)


# --- version diff --------------------------------------------------------------------

_MARK = {Change.ADDED: ("+", "green"), Change.REMOVED: ("−", "red"), Change.CHANGED: ("~", "yellow")}


def render_diff_header(diff: ReportDiff) -> Panel:
    delta = diff.risk_delta
    delta_style = "red" if delta > 0 else "green" if delta < 0 else "dim"
    new, fixed = len(diff.new_findings), len(diff.fixed_findings)
    body = Text.assemble(
        (diff.head.package_name, "bold"),
        "  ",
        (diff.base.label, "cyan"),
        " → ",
        (diff.head.label, "bold cyan"),
        "\n",
        ("risk ", "dim"),
        f"{diff.base.risk_score} → {diff.head.risk_score} ",
        (f"({delta:+d})", delta_style),
        ("   findings ", "dim"),
        (f"+{new} new", "bold red" if new else "dim"),
        "  ",
        (f"−{fixed} fixed", "bold green" if fixed else "dim"),
        (f"  {diff.unchanged_findings} unchanged", "dim"),
    )
    warn: list[str] = []
    if not diff.same_package:
        warn.append(f"different packages: {diff.base.package_name} vs {diff.head.package_name}")
    if diff.downgrade:
        warn.append("the newer report has a lower versionCode")
    if diff.ai_findings_ignored:
        warn.append(f"{diff.ai_findings_ignored} AI findings left out (not repeatable between runs)")
    if warn:
        body.append("\n" + "\n".join(f"⚠ {w}" for w in warn), style="yellow")
    return Panel(body, title="[bold]Version diff[/]", border_style="cyan", box=box.ROUNDED)


def render_diff_surface(diff: ReportDiff) -> Table | None:
    """Manifest-level changes: settings, components, permissions, native libraries."""
    table = Table(box=box.SIMPLE_HEAD, header_style="bold grey70", expand=True)
    table.add_column("", no_wrap=True, width=2)
    table.add_column("What", no_wrap=True)
    table.add_column("Name", ratio=2)
    table.add_column("Details", ratio=3)
    for s in diff.settings:
        table.add_row(
            Text("~", style="yellow"),
            "setting",
            Text(s.field, style="bold red" if s.worse else ""),
            f"{s.before or '—'} → {s.after or '—'}",
        )
    for c in diff.components:
        mark, color = _MARK[c.change]
        name = Text(c.name, style="bold red" if c.worse else "")
        if c.exported_after or c.exported_before:
            name.append("  exported", style="dim")
        table.add_row(Text(mark, style=color), c.type.value, name, "\n".join(c.details))
    for p in diff.permissions:
        mark, color = _MARK[p.change]
        what = "declares" if p.declared else "permission"
        name = Text(p.name, style="bold" if p.dangerous and p.change is Change.ADDED else "")
        if p.dangerous:
            name.append("  dangerous", style="dim red")
        table.add_row(Text(mark, style=color), what, name, "\n".join(p.details))
    for lib in diff.native_libs_added:
        table.add_row(Text("+", style="green"), "native lib", lib, "")
    for lib in diff.native_libs_removed:
        table.add_row(Text("−", style="red"), "native lib", lib, "")
    return table if table.row_count else None


def render_diff_findings(diff: ReportDiff, min_severity: Severity = Severity.INFO) -> Table | None:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold grey70", expand=True)
    table.add_column("", no_wrap=True, width=6)
    table.add_column("Severity", no_wrap=True, width=10)
    table.add_column("Rule", style="dim", no_wrap=True)
    table.add_column("Finding", ratio=3)
    table.add_column("Location", ratio=2, style="cyan")
    for ch in diff.findings:
        f = ch.finding
        if f.severity.rank < min_severity.rank:
            continue
        tag = Text("NEW", style="bold red") if ch.change is Change.ADDED else Text("FIXED", style="bold green")
        title = Text(f.title, style="" if ch.change is Change.ADDED else "dim")
        loc = f"{f.file}:{f.line}" if f.file else (f.component or "manifest")
        table.add_row(tag, severity_badge(f.severity), f.rule_id, title, loc)
    return table if table.row_count else None
