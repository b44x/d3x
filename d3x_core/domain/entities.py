"""Pure domain entities describing an Android package and its security findings."""

from __future__ import annotations

import hashlib
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, computed_field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str | None, default: Severity | None = None) -> Severity:
        if value:
            normalized = value.strip().lower()
            aliases = {"crit": "critical", "med": "medium", "moderate": "medium", "informational": "info"}
            normalized = aliases.get(normalized, normalized)
            try:
                return cls(normalized)
            except ValueError:
                pass
        return default if default is not None else cls.INFO


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class ComponentType(StrEnum):
    ACTIVITY = "activity"
    ACTIVITY_ALIAS = "activity-alias"
    SERVICE = "service"
    RECEIVER = "receiver"
    PROVIDER = "provider"


class IntentFilter(BaseModel):
    model_config = ConfigDict(frozen=True)

    actions: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    schemes: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    mime_types: tuple[str, ...] = ()
    auto_verify: bool = False
    priority: int | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_deep_link(self) -> bool:
        return (
            "android.intent.action.VIEW" in self.actions
            and "android.intent.category.BROWSABLE" in self.categories
            and bool(self.schemes)
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_launcher(self) -> bool:
        return "android.intent.action.MAIN" in self.actions and "android.intent.category.LAUNCHER" in self.categories

    def uris(self) -> list[str]:
        """Render scheme://host/path combinations declared by this filter."""
        hosts = self.hosts or ("",)
        paths = self.paths or ("",)
        return sorted({f"{s}://{h}{p}" for s in self.schemes for h in hosts for p in paths})


class Component(BaseModel):
    name: str
    type: ComponentType
    exported: bool
    exported_explicit: bool = Field(description="True when android:exported is set in the manifest.")
    enabled: bool = True
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    authorities: tuple[str, ...] = ()
    grant_uri_permissions: bool = False
    task_affinity: str | None = None
    launch_mode: str | None = None
    target_activity: str | None = None
    process: str | None = None
    intent_filters: list[IntentFilter] = Field(default_factory=list)

    @property
    def short_name(self) -> str:
        return self.name.rsplit(".", 1)[-1]

    @property
    def deep_links(self) -> list[str]:
        return sorted({uri for f in self.intent_filters if f.is_deep_link for uri in f.uris()})

    @property
    def actions(self) -> list[str]:
        return sorted({a for f in self.intent_filters for a in f.actions})


class Permission(BaseModel):
    name: str
    protection_level: str | None = None
    dangerous: bool = False
    declared: bool = Field(default=False, description="Declared by the app via <permission>.")
    max_sdk: int | None = None


class AppPackage(BaseModel):
    """Everything the extraction engine learned about an APK."""

    package_name: str
    file_name: str
    sha256: str
    size_bytes: int
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    compile_sdk: int | None = None
    debuggable: bool = False
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    network_security_config: str | None = None
    test_only: bool = False
    application_class: str | None = None
    components: list[Component] = Field(default_factory=list)
    uses_permissions: list[Permission] = Field(default_factory=list)
    declared_permissions: list[Permission] = Field(default_factory=list)
    native_libs: list[str] = Field(default_factory=list)
    split_apks: list[str] = Field(default_factory=list)
    manifest_xml: str = ""

    @property
    def exported_components(self) -> list[Component]:
        return [c for c in self.components if c.exported and c.enabled]

    def declared_permission(self, name: str) -> Permission | None:
        return next((p for p in self.declared_permissions if p.name == name), None)


class FindingCategory(StrEnum):
    MANIFEST = "manifest"
    ATTACK_SURFACE = "attack_surface"
    PERMISSIONS = "permissions"
    NETWORK = "network"
    CRYPTO = "crypto"
    SECRETS = "secrets"
    WEBVIEW = "webview"
    STORAGE = "storage"
    INJECTION = "injection"
    CODE = "code"
    PRIVACY = "privacy"


class FindingSource(StrEnum):
    STATIC = "static"
    LLM = "llm"


class TraceStep(BaseModel):
    """One hop of a data flow, from the attacker-controlled source to the sink."""

    model_config = ConfigDict(frozen=True)

    line: int
    code: str
    note: str = ""
    file: str | None = None


class AIVerdict(StrEnum):
    """An LLM's review of a static finding against the decompiled code."""

    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    UNCERTAIN = "uncertain"


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: FindingCategory
    description: str
    recommendation: str = ""
    source: FindingSource = FindingSource.STATIC
    component: str | None = None
    file: str | None = None
    line: int | None = None
    evidence: str | None = None
    cwe: str | None = None
    masvs: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    model: str | None = Field(default=None, description="LLM that produced the finding, if any.")
    ai_verdict: AIVerdict | None = Field(default=None, description="LLM review of a static finding.")
    ai_note: str | None = None
    trace: list[TraceStep] = Field(default_factory=list, description="Data flow from source to sink.")

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        key = "|".join([self.rule_id, self.component or "", self.file or "", str(self.line or ""), self.title])
        return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:16]
