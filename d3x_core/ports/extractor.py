"""Extraction port: turns an .apk/.xapk on disk into a decoded workspace."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from d3x_core.domain.entities import AppPackage

ProgressCallback = Callable[[str, float | None], Awaitable[None]]
"""Async callback receiving (message, fraction_complete | None)."""


@dataclass(slots=True)
class ExtractionResult:
    package: AppPackage
    workdir: Path
    manifest_path: Path
    sources_dir: Path | None = None
    resources_dir: Path | None = None
    warnings: list[str] = field(default_factory=list)

    def iter_source_files(self, suffixes: tuple[str, ...] = (".java", ".kt")) -> list[Path]:
        if not self.sources_dir or not self.sources_dir.is_dir():
            return []
        return sorted(p for p in self.sources_dir.rglob("*") if p.suffix in suffixes and p.is_file())


class BaseExtractor(ABC):
    """Decodes an Android package into manifest, resources and (optionally) Java sources."""

    name: str = "extractor"

    @abstractmethod
    async def extract(
        self,
        package_path: Path,
        workdir: Path,
        *,
        decompile: bool = True,
        progress: ProgressCallback | None = None,
    ) -> ExtractionResult: ...

    @abstractmethod
    async def check_tools(self) -> dict[str, str | None]:
        """Return {tool_name: version-or-None} for every external binary this extractor needs."""
