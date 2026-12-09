"""What changed between two analyses of the same app."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field, computed_field

from d3x_core.domain.entities import ComponentType, Finding, Severity


class Change(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    CHANGED = "changed"


class VersionInfo(BaseModel):
    job_id: str
    package_name: str
    file_name: str
    sha256: str
    version_name: str | None = None
    version_code: str | None = None
    target_sdk: int | None = None
    risk_score: int
    counts: dict[Severity, int]

    @property
    def label(self) -> str:
        return self.version_name or self.version_code or self.sha256[:12]


class FieldChange(BaseModel):
    """An app-wide manifest setting that differs, e.g. ``debuggable`` or ``targetSdk``."""

    field: str
    before: str | None
    after: str | None
    worse: bool = Field(description="True when the new value widens the attack surface or weakens a default.")


class ComponentChange(BaseModel):
    name: str
    type: ComponentType
    change: Change
    exported_before: bool
    exported_after: bool
    reachable: bool = Field(
        default=False, description="Exported and not behind a permission other apps cannot get (in the newer version)."
    )
    details: list[str] = Field(default_factory=list, description="What changed, one line each.")
    worse: bool = False


class PermissionChange(BaseModel):
    name: str
    change: Change
    dangerous: bool = False
    declared: bool = Field(default=False, description="A <permission> the app declares, not one it uses.")
    details: list[str] = Field(default_factory=list)


class FindingChange(BaseModel):
    change: Change = Field(description="added: new in the newer version, removed: fixed or gone.")
    finding: Finding


class ReportDiff(BaseModel):
    base: VersionInfo
    head: VersionInfo
    same_package: bool
    downgrade: bool = Field(description="The newer report has a lower versionCode than the base.")
    settings: list[FieldChange] = Field(default_factory=list)
    components: list[ComponentChange] = Field(default_factory=list)
    permissions: list[PermissionChange] = Field(default_factory=list)
    deep_links_added: list[str] = Field(default_factory=list)
    deep_links_removed: list[str] = Field(default_factory=list)
    native_libs_added: list[str] = Field(default_factory=list)
    native_libs_removed: list[str] = Field(default_factory=list)
    findings: list[FindingChange] = Field(default_factory=list)
    unchanged_findings: int = 0
    ai_findings_ignored: int = Field(default=0, description="LLM findings left out because runs are not repeatable.")

    @property
    def new_findings(self) -> list[Finding]:
        return [c.finding for c in self.findings if c.change is Change.ADDED]

    @property
    def fixed_findings(self) -> list[Finding]:
        return [c.finding for c in self.findings if c.change is Change.REMOVED]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def risk_delta(self) -> int:
        return self.head.risk_score - self.base.risk_score

    @property
    def empty(self) -> bool:
        return not (
            self.settings
            or self.components
            or self.permissions
            or self.deep_links_added
            or self.deep_links_removed
            or self.native_libs_added
            or self.native_libs_removed
            or self.findings
        )
