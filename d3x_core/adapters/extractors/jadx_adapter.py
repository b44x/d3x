"""JADX (primary) / Apktool (fallback) extraction adapter driven through async subprocesses."""

from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path

from d3x_core.adapters.extractors.manifest_parser import SdkInfo, parse_apktool_yml, parse_manifest
from d3x_core.adapters.extractors.package_input import prepare_package
from d3x_core.adapters.extractors.process import run_process, tool_version
from d3x_core.config import Settings, get_settings
from d3x_core.domain.errors import ExtractionError, ToolNotFoundError
from d3x_core.ports.extractor import BaseExtractor, ExtractionResult, ProgressCallback

_JADX_PROGRESS = re.compile(r"progress:\s*(\d+)\s+of\s+(\d+)", re.IGNORECASE)
_LOG_THROTTLE_S = 0.4


class JadxAdapter(BaseExtractor):
    """Decode an .apk/.xapk with JADX (sources + resources); fall back to Apktool for resources.

    * ``decompile=True``  -> ``jadx -d out`` (Java sources + decoded resources)
    * ``decompile=False`` -> ``jadx --no-src`` (resources/manifest only, much faster)
    * JADX missing        -> ``apktool d -s`` for the manifest (no Java sources)
    """

    name = "jadx"

    TOOLS_CACHE_S = 300.0

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._tools: tuple[float, dict[str, str | None]] | None = None

    async def check_tools(self) -> dict[str, str | None]:
        if self._tools and time.monotonic() - self._tools[0] < self.TOOLS_CACHE_S:
            return self._tools[1]
        jadx, apktool, java = await asyncio.gather(
            tool_version(self.settings.jadx_bin, "--version"),
            tool_version(self.settings.apktool_bin, "--version"),
            tool_version("java", "-version"),
        )
        tools = {"jadx": jadx, "apktool": apktool, "java": java}
        self._tools = (time.monotonic(), tools)
        return tools

    async def extract(
        self,
        package_path: Path,
        workdir: Path,
        *,
        decompile: bool = True,
        progress: ProgressCallback | None = None,
    ) -> ExtractionResult:
        async def report(msg: str, frac: float | None = None) -> None:
            if progress is not None:
                await progress(msg, frac)

        if not self.settings.jadx_bin and not self.settings.apktool_bin:
            raise ToolNotFoundError(
                "Neither jadx nor apktool is installed",
                detail="Install JADX (https://github.com/skylot/jadx) or set D3X_JADX_BIN.",
            )

        await asyncio.to_thread(workdir.mkdir, parents=True, exist_ok=True)
        prepared = await asyncio.to_thread(
            prepare_package, package_path, workdir, max_unpacked=self.settings.max_unpacked_bytes
        )
        if prepared.split_apks:
            await report(f"XAPK bundle: base={prepared.base_apk.name}, {len(prepared.split_apks)} split(s)")

        warnings: list[str] = []
        sources_dir: Path | None = None
        sdk = SdkInfo()

        if self.settings.jadx_bin:
            out = workdir / "jadx"
            await self._run_jadx(prepared.base_apk, out, decompile=decompile, report=report, warnings=warnings)
            manifest_path = out / "resources" / "AndroidManifest.xml"
            resources_dir = out / "resources"
            if decompile and (out / "sources").is_dir():
                sources_dir = out / "sources"
        else:
            if decompile:
                warnings.append("jadx not found: Java decompilation skipped, manifest-only analysis")
            out = workdir / "apktool"
            await self._run_apktool(prepared.base_apk, out, report=report)
            manifest_path = out / "AndroidManifest.xml"
            resources_dir = out / "res"
            sdk = parse_apktool_yml(out / "apktool.yml")

        if not manifest_path.is_file():
            raise ExtractionError("Decoder finished but produced no AndroidManifest.xml", detail=str(manifest_path))

        manifest_xml = manifest_path.read_text(encoding="utf-8", errors="replace")
        package = parse_manifest(
            manifest_xml,
            file_name=package_path.name,
            sha256=prepared.sha256,
            size_bytes=prepared.size_bytes,
            sdk_override=sdk,
        )
        package.native_libs = prepared.native_libs
        package.split_apks = prepared.split_apks
        await report(f"Manifest decoded: {package.package_name}", 1.0)

        return ExtractionResult(
            package=package,
            workdir=workdir,
            manifest_path=manifest_path,
            sources_dir=sources_dir,
            resources_dir=resources_dir if resources_dir.is_dir() else None,
            warnings=warnings,
        )

    async def _run_jadx(
        self,
        apk: Path,
        out: Path,
        *,
        decompile: bool,
        report: ProgressCallback,
        warnings: list[str],
    ) -> None:
        assert self.settings.jadx_bin
        cmd = [
            self.settings.jadx_bin,
            "--output-dir",
            str(out),
            "--threads-count",
            str(self.settings.jadx_threads),
            "--show-bad-code",
            "--log-level",
            "progress",
        ]
        if not decompile:
            cmd.append("--no-src")
        cmd.append(str(apk))

        last_emit = 0.0
        errors = 0

        async def on_line(line: str) -> None:
            nonlocal last_emit, errors
            now = time.monotonic()
            if "ERROR" in line:
                errors += 1
            if m := _JADX_PROGRESS.search(line):
                done, total = int(m.group(1)), max(int(m.group(2)), 1)
                if now - last_emit >= _LOG_THROTTLE_S or done >= total:
                    last_emit = now
                    await report(f"jadx: decompiled {done}/{total} classes", done / total)
            elif "ERROR" in line and now - last_emit >= _LOG_THROTTLE_S:
                last_emit = now
                await report(f"jadx: {line[:300]}", None)

        await report("jadx: " + ("decompiling sources + resources" if decompile else "decoding resources"), 0.0)
        result = await run_process(cmd, timeout_s=self.settings.extract_timeout_s, on_line=on_line)
        if result.returncode != 0:
            if (out / "resources" / "AndroidManifest.xml").is_file():
                what = f"{errors} decompilation errors" if errors else f"exit code {result.returncode}"
                warnings.append(
                    f"JADX could not fully decompile some code ({what}); "
                    "analysis uses the partial output, affected methods may be missing or shown as bytecode"
                )
            else:
                raise ExtractionError(f"jadx failed (exit {result.returncode})", detail="\n".join(result.tail))

    async def _run_apktool(self, apk: Path, out: Path, *, report: ProgressCallback) -> None:
        assert self.settings.apktool_bin
        cmd = [self.settings.apktool_bin, "d", "-f", "-s", "-o", str(out), str(apk)]

        async def on_line(line: str) -> None:
            if line.startswith("I:"):
                await report(f"apktool: {line[2:].strip()[:200]}", None)

        await report("apktool: decoding resources", 0.0)
        result = await run_process(cmd, timeout_s=self.settings.extract_timeout_s, on_line=on_line)
        if result.returncode != 0:
            raise ExtractionError(f"apktool failed (exit {result.returncode})", detail="\n".join(result.tail))
